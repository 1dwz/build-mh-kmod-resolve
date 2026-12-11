/* mh_hook.c —— inline hook 计划层实现（形态 A/B/C + slack 搜索）
 *
 * freestanding：不用 libc（自带 memcpy/字节读写），不动态分配，全部固定上限。
 *
 * 数据流（一次 plan 调用）：
 *   target[0..entry_len)  ──读原始字节──>  entry_orig
 *                        ──重定位到 tramp──>  tramp_code = 重定位头 + 16 字节绝对跳回 target+entry_len
 *   entry_new = `B <hook>`(4B)  或  `ldr x17,#8; br x17; .quad <hook>`(16B)
 *
 * 内核侧只需：读 target 16 字节 → mh_hook_plan_*_ex() → (可选)查 PC 停点 → 按 plan 写字节 → 还原时写回 entry_orig。
 */
#include "mh_hook.h"

/* ------------------------------------------------------------------ *
 * 自带小工具（不引 libc，内核态也能编）
 * ------------------------------------------------------------------ */

static void h_copy(void *dst, const void *src, mh_u32 n)
{
    mh_u8       *d = (mh_u8 *)dst;
    const mh_u8 *s = (const mh_u8 *)src;
    mh_u32 i;
    for (i = 0; i < n; i++)
        d[i] = s[i];
}

static void h_zero(void *dst, mh_u32 n)
{
    mh_u8 *d = (mh_u8 *)dst;
    mh_u32 i;
    for (i = 0; i < n; i++)
        d[i] = 0;
}

/* 小端 32 位读写：入口/trampoline 都是指令字节流，不假设缓冲区 4 对齐 */
static mh_u32 h_get32(const mh_u8 *p)
{
    return (mh_u32)p[0] | ((mh_u32)p[1] << 8) | ((mh_u32)p[2] << 16) | ((mh_u32)p[3] << 24);
}

static void h_put32(mh_u8 *p, mh_u32 v)
{
    p[0] = (mh_u8)(v & 0xFFu);
    p[1] = (mh_u8)((v >> 8) & 0xFFu);
    p[2] = (mh_u8)((v >> 16) & 0xFFu);
    p[3] = (mh_u8)((v >> 24) & 0xFFu);
}

static int h_aligned4(mh_u64 v)
{
    return (v & 3u) == 0;
}

/* ------------------------------------------------------------------ *
 * 核心：一次 plan
 * ------------------------------------------------------------------ */

/* B 的 imm26 能表达的字节偏移：[-0x08000000, +0x07FFFFFC] */
#define H_B_MAX_POS  ((mh_i64)0x07FFFFFC)
#define H_B_MAX_NEG  ((mh_i64)-0x08000000)

/* form = MH_HOOK_FORM_B / _VENEER；orig16 = NULL 表示直接从 target 读 */
static mh_i64 plan_impl(mh_u64 target, mh_u64 tramp, mh_u64 hook,
                        const mh_u8 *orig16, mh_u32 form, struct mh_hook_plan *out)
{
    struct mh_reloc_out r;              /* ~1.8KB 栈上；kernel stack 16KB 也放得下 */
    mh_u32 words[MH_HOOK_MAX_SWALLOW];
    mh_u64 back;
    mh_u32 entry_len;
    mh_u32 i;
    mh_i64 rc;

    if (!out)
        return MH_HOOK_EINVAL;

    h_zero(out, (mh_u32)sizeof(*out));
    out->why = MH_HOOK_WHY_NONE;

    if (!target || !tramp || !hook) {
        out->why = MH_HOOK_WHY_NONE;
        return MH_HOOK_EINVAL;
    }
    if (form != MH_HOOK_FORM_B && form != MH_HOOK_FORM_VENEER)
        return MH_HOOK_EINVAL;
    if (!h_aligned4(target) || !h_aligned4(tramp) || !h_aligned4(hook))
        return MH_HOOK_EALIGN;

    entry_len = (form == MH_HOOK_FORM_VENEER) ? MH_HOOK_ENTRY_BYTES : 4u;

    /* ---- 距离门（只在 B 形式下有；veneer 无上限） ---- */
    if (form == MH_HOOK_FORM_B) {
        mh_i64 d_hook = (mh_i64)hook - (mh_i64)target;
        mh_i64 d_trmp = (mh_i64)tramp - (mh_i64)target;

        if (d_hook < H_B_MAX_NEG || d_hook > H_B_MAX_POS) {
            out->why = MH_HOOK_WHY_ENTRY_DIST;
            return MH_HOOK_ERANGE;
        }
        /* tramp 的 128MB 门：这是我们**故意加**的形态约束（不是 ISA 要求）。
         * 理由：B 形式的语义是「入口 4 字节 + trampoline 同片区」，tramp 已经飞出去
         * 128MB 说明调用方该换 veneer 了；在这里报 ERANGE 比让重定位某条 B.cond
         * 报 ENOSPC 更好归因（前者是「选错形态」，后者看起来像「指令不支持」）。 */
        if (d_trmp < H_B_MAX_NEG || d_trmp > H_B_MAX_POS) {
            out->why = MH_HOOK_WHY_TRAMP_DIST;
            return MH_HOOK_ERANGE;
        }
    }

    /* ---- 原字节 ---- */
    if (orig16) {
        h_copy(out->entry_orig, orig16, MH_HOOK_ENTRY_BYTES);
    } else {
        const mh_u8 *p = (const mh_u8 *)target;
        for (i = 0; i < MH_HOOK_ENTRY_BYTES; i++)
            out->entry_orig[i] = p[i];
    }

    /* ---- 重定位头 + 跳回 ---- */
    back = target + entry_len;
    for (i = 0; i < entry_len / 4u; i++)
        words[i] = h_get32(out->entry_orig + 4u * i);

    rc = mh_reloc_block_jumpback(tramp, target, words, entry_len / 4u, back, &r);
    if (rc != MH_RELOC_OK) {
        switch (rc) {
        case MH_RELOC_EUNSUP:
            out->why = MH_HOOK_WHY_RELOC_UNSUP;
            return MH_HOOK_EUNSUP;
        case MH_RELOC_ENOSPC:
            out->why = MH_HOOK_WHY_RELOC_RANGE;
            return MH_HOOK_ERANGE;
        case MH_RELOC_EALIGN:
            return MH_HOOK_EALIGN;
        case MH_RELOC_EINVAL:
        default:
            return MH_HOOK_EINVAL;
        }
    }
    if (r.code_bytes > MH_HOOK_TRAMP_BYTES) {
        out->why = MH_HOOK_WHY_BUF;
        return MH_HOOK_ENOSPC;
    }

    /* ---- 落 plan ---- */
    out->entry_addr = target;
    out->entry_len  = entry_len;
    out->non_atomic = (form == MH_HOOK_FORM_VENEER) ? 1u : 0u;

    out->tramp_addr = tramp;
    out->tramp_len  = r.code_bytes;
    out->tramp_pad  = 0;
    for (i = 0; i < r.n_out; i++)
        h_put32(out->tramp_code + 4u * i, r.code[i]);

    out->back_target   = back;
    out->orig_len      = entry_len;
    out->form          = form;
    out->reloc_entries = r.n_in;
    out->rewritten     = r.rewritten;

    /* ---- 入口新字节 ---- */
    if (form == MH_HOOK_FORM_B) {
        mh_i64  off = (mh_i64)hook - (mh_i64)target;
        mh_u32  insn = 0x14000000u | (((mh_u32)off >> 2) & 0x03FFFFFFu);

        h_put32(out->entry_new, insn);
        /* 后 12 字节不是本次要写的，但填成原值：万一调用方按 16 字节盲写，
         * 写下去的也还是原字节，结果等价（不会引入「半新半旧」）。 */
        h_copy(out->entry_new + 4, out->entry_orig + 4, 12);
    } else {
        mh_u32 jb[MH_RELOC_JUMP_INSNS];
        mh_reloc_emit_jump_back(jb, hook);
        for (i = 0; i < MH_RELOC_JUMP_INSNS; i++)
            h_put32(out->entry_new + 4u * i, jb[i]);
    }

    return MH_HOOK_OK;
}

/* ------------------------------------------------------------------ *
 * 对外：四种 plan 入口 + auto
 * ------------------------------------------------------------------ */

mh_i64 mh_hook_plan_b(mh_u64 target, mh_u64 tramp, mh_u64 hook, struct mh_hook_plan *out)
{
    return plan_impl(target, tramp, hook, 0, MH_HOOK_FORM_B, out);
}

mh_i64 mh_hook_plan_veneer(mh_u64 target, mh_u64 tramp, mh_u64 hook, struct mh_hook_plan *out)
{
    return plan_impl(target, tramp, hook, 0, MH_HOOK_FORM_VENEER, out);
}

mh_i64 mh_hook_plan_b_ex(mh_u64 target, mh_u64 tramp, mh_u64 hook,
                         const mh_u8 *orig16, struct mh_hook_plan *out)
{
    return plan_impl(target, tramp, hook, orig16, MH_HOOK_FORM_B, out);
}

mh_i64 mh_hook_plan_veneer_ex(mh_u64 target, mh_u64 tramp, mh_u64 hook,
                              const mh_u8 *orig16, struct mh_hook_plan *out)
{
    return plan_impl(target, tramp, hook, orig16, MH_HOOK_FORM_VENEER, out);
}

mh_i64 mh_hook_plan_auto(mh_u64 target, mh_u64 tramp, mh_u64 hook, struct mh_hook_plan *out)
{
    mh_i64 rc;

    rc = mh_hook_plan_b(target, tramp, hook, out);
    if (rc == MH_HOOK_OK)
        return rc;
    /* 只有「距离装不下」才值得退到 veneer；EUNSUP/EALIGN 换形态也没用 */
    if (rc == MH_HOOK_ERANGE && out && out->why != MH_HOOK_WHY_RELOC_RANGE)
        return mh_hook_plan_veneer(target, tramp, hook, out);
    return rc;
}

/* ------------------------------------------------------------------ *
 * 形态 C：PC 停点检查
 * ------------------------------------------------------------------ */

int mh_hook_pc_hits(mh_u64 target, unsigned len, mh_u64 pc)
{
    if (!len)
        return 0;
    if (pc < target)
        return 0;
    return (pc < target + (mh_u64)len) ? 1 : 0;
}

/* PC 停点检查的状态机（内核侧每轮采样调一次）：MH_HOOK_PC_RETRY_MAX 在这里被真正使用。
 * 计数口径：命中一次就 +1，累计到 MH_HOOK_PC_RETRY_MAX 次仍未错开 → BUSY。
 * 一旦错开（pc 不在区间）就把计数清零，下次重新开始。
 */
int mh_hook_pc_gate(unsigned *tries, mh_u64 target, unsigned len, mh_u64 pc)
{
    if (!tries || !len)
        return MH_HOOK_GATE_EINVAL;
    if (!mh_hook_pc_hits(target, len, pc)) {
        *tries = 0;
        return MH_HOOK_GATE_OK;
    }
    if (*tries >= MH_HOOK_PC_RETRY_MAX)
        return MH_HOOK_GATE_BUSY;
    (*tries)++;
    return MH_HOOK_GATE_RETRY;
}

/* ------------------------------------------------------------------ *
 * D4 主路径：在目标自身 r-xp 段里找「从不执行」的对齐填充
 * ------------------------------------------------------------------ */

/* 填充字：这三族在真实二进制里只出现在函数之间的对齐 padding 上，
 * 或者作为永不被执行的陷阱（UDF/BRK）。它们都是 4 字节，正好可以当落点。 */
static int h_is_pad_word(mh_u32 w)
{
    if (w == 0x00000000u)   /* UDF #0 */
        return 1;
    if (w == 0xD4200000u)   /* BRK #0 */
        return 1;
    if (w == 0xD503201Fu)   /* NOP */
        return 1;
    return 0;
}

/* 控制流终止指令：只有它后面跟着的 padding 才保证不被顺序执行到 */
static int h_is_term_word(mh_u32 w)
{
    if ((w & 0xFFFFFC1Fu) == 0xD65F0000u)   /* RET  {Xn} */
        return 1;
    if ((w & 0xFFFFFC1Fu) == 0xD61F0000u)   /* BR   Xn  */
        return 1;
    if ((w & 0xFC000000u) == 0x14000000u)   /* B    imm26 */
        return 1;
    return 0;
}

mh_u64 mh_hook_find_slack(mh_u64 lo, mh_u64 hi, mh_u32 need_bytes)
{
    mh_u64 need_words, run_start, a;

    if (!need_bytes || hi <= lo || need_bytes > (mh_u32)(hi - lo))
        return 0;

    need_words = ((mh_u64)need_bytes + 3u) / 4u;

    lo = (lo + 3u) & ~(mh_u64)3u;
    if (hi <= lo)
        return 0;

    run_start = 0;      /* 非 0 = 正在统计一段 padding，值是段首地址 */
    for (a = lo; a + 4u <= hi; a += 4u) {
        mh_u32 w = h_get32((const mh_u8 *)a);

        if (h_is_pad_word(w)) {
            if (!run_start) {
                /* 段首：要么在扫描起点，要么前面紧挨着终止指令 */
                if (a == lo || (a >= 4u && h_is_term_word(h_get32((const mh_u8 *)(a - 4u)))))
                    run_start = a;
            }
            if (run_start && (a + 4u - run_start) >= need_words * 4u)
                return run_start;
        } else {
            run_start = 0;
        }
    }
    return 0;
}

/* ------------------------------------------------------------------ *
 * 字节落地（宿主内直接写；内核侧走 access_process_vm，不用这两个）
 * ------------------------------------------------------------------ */

mh_u32 mh_hook_apply(mh_u8 *dst, const struct mh_hook_plan *plan)
{
    if (!dst || !plan || !plan->entry_len)
        return 0;
    h_copy(dst, plan->entry_new, plan->entry_len);
    return plan->entry_len;
}

mh_u32 mh_hook_restore(mh_u8 *dst, const struct mh_hook_plan *plan)
{
    if (!dst || !plan || !plan->entry_len)
        return 0;
    h_copy(dst, plan->entry_orig, plan->entry_len);
    return plan->entry_len;
}

const char *mh_hook_form_name(mh_u32 form)
{
    if (form == MH_HOOK_FORM_B)
        return "B";
    if (form == MH_HOOK_FORM_VENEER)
        return "VENEER";
    return "NONE";
}
