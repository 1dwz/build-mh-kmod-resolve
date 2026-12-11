/* mh_reloc.c —— ARM64 指令重定位器实现（freestanding，无 libc）
 *
 * 判定与改写的编码依据全部来自 llvm-objdump 实测的真值字（不是猜的）：
 *   adr   0x10000000   adrp  0x90000000   b     0x14000000   bl    0x94000000
 *   b.eq  0x54000000   bc.eq 0x54000010   cbz w 0x34000000   cbnz x 0xB5000000
 *   tbz   0x36180000   tbnz  0xB7400000   ldr w 0x18000000   ldr x 0x58000000
 *   ldrsw 0x98000000   prfm  0xD8000000   ldr s 0x1C000000   ldr d 0x5C000000
 *   ldr q 0x9C000000   ldraa 0xF8200420   ldrab 0xF8A00420
 *
 * 形态选择（写死在注释里，避免以后反复讨论）：
 *   本重定位器**只做 1:1 指令替换，不做一条扩多条**。
 *   理由：inline hook 的 trampoline 是热路径旁路，扩写会让落点搜索与还原表都变复杂，
 *   而扩写能解决的问题（ADR/ADRP 越界）用「换落点」或「M3 的 16 字节 veneer」都能解决。
 *   因此：ADR/ADRP 重算后装不下 → EUNSUP；分支/字面量 imm 装不下 → ENOSPC（换落点即可）。
 */
#include "mh_reloc.h"

/* ---- freestanding 小工具（不引 string.h） ---- */
static void mh_copy_bytes(void *dst, const void *src, mh_u32 n)
{
    unsigned char *d = (unsigned char *)dst;
    const unsigned char *s = (const unsigned char *)src;
    while (n--) *d++ = *s++;
}

static mh_i64 mh_sext(mh_u64 v, mh_uint bits)
{
    mh_u64 m = (mh_u64)1 << (bits - 1);
    mh_u64 x = v & ((((mh_u64)1) << bits) - 1);
    return (mh_i64)((x ^ m) - m);
}

/* ---- 字段抽取 ---- */
static mh_i64 x_imm21(mh_u32 in)   /* ADR/ADRP: immhi[23:5] immlo[30:29] */
{
    mh_u64 v = (((mh_u64)(in >> 5) & 0x7FFFFu) << 2) | ((mh_u64)(in >> 29) & 0x3u);
    return mh_sext(v, 21);
}
static mh_i64 x_imm26(mh_u32 in) { return mh_sext(in & 0x03FFFFFFu, 26) << 2; }
static mh_i64 x_imm19(mh_u32 in) { return mh_sext((in >> 5) & 0x7FFFFu, 19) << 2; }
static mh_i64 x_imm14(mh_u32 in) { return mh_sext((in >> 5) & 0x3FFFu, 14) << 2; }

/* ---- 字段回填（保留其余位） ---- */
static mh_u32 e_imm21(mh_u32 in, mh_i64 val)
{
    mh_u64 v = (mh_u64)val & (((mh_u64)1 << 21) - 1);
    mh_u32 immhi = (mh_u32)(v >> 2) & 0x7FFFFu;
    mh_u32 immlo = (mh_u32)(v & 0x3u);
    return (in & 0x9F00001Fu) | (immhi << 5) | (immlo << 29); /* 清 bit[30:29] 与 bit[23:5] */
}
static mh_u32 e_imm26(mh_u32 in, mh_i64 off)
{
    mh_u32 imm = ((mh_u32)off >> 2) & 0x03FFFFFFu;
    return (in & 0xFC000000u) | imm;
}
static mh_u32 e_imm19(mh_u32 in, mh_i64 off)
{
    mh_u32 imm = ((mh_u32)off >> 2) & 0x7FFFFu;
    return (in & 0xFF00001Fu) | (imm << 5);
}
static mh_u32 e_imm14(mh_u32 in, mh_i64 off)
{
    mh_u32 imm = ((mh_u32)off >> 2) & 0x3FFFu;
    return (in & 0xFFF8001Fu) | (imm << 5);
}

/* ---- 判定 ---- */
mh_uint mh_reloc_classify(mh_u32 in, mh_u64 pc, mh_u64 *target)
{
    if (target) *target = 0;

    /* ADR / ADRP: bits[28:24]=10000, op=bit31 */
    if ((in & 0x1F000000u) == 0x10000000u) {
        mh_i64 imm = x_imm21(in);
        if (in & 0x80000000u) {                     /* ADRP: 页对齐，imm 单位 = 4KB */
            if (target) *target = (mh_u64)((mh_i64)(pc & ~(mh_u64)0xFFF) + (imm << 12));
            return MH_RK_ADRP;
        }
        if (target) *target = (mh_u64)((mh_i64)pc + imm);
        return MH_RK_ADR;
    }

    /* B / BL: bits[31:26]=000101 */
    if ((in & 0x7C000000u) == 0x14000000u) {
        if (target) *target = (mh_u64)((mh_i64)pc + x_imm26(in));
        return (in & 0x80000000u) ? MH_RK_BL : MH_RK_B;
    }

    /* B.cond / BC.cond: bits[31:24]=01010100, bit4 = 0/1 */
    if ((in & 0xFF000000u) == 0x54000000u) {
        if (target) *target = (mh_u64)((mh_i64)pc + x_imm19(in));
        return (in & 0x00000010u) ? MH_RK_BCOND_INV : MH_RK_BCOND;
    }

    /* CBZ / CBNZ: bits[30:25]=011010 (bit31=sf, bit24=op) */
    if ((in & 0x7E000000u) == 0x34000000u) {
        if (target) *target = (mh_u64)((mh_i64)pc + x_imm19(in));
        return MH_RK_CBZ;
    }

    /* TBZ / TBNZ: bits[30:25]=011011 */
    if ((in & 0x7E000000u) == 0x36000000u) {
        if (target) *target = (mh_u64)((mh_i64)pc + x_imm14(in));
        return MH_RK_TBZ;
    }

    /* LDR/LDRSW/PRFM (literal, GPR): bits[29:24]=011000
     * 注意必须连 bit[25:24]=00 一起判：只掩 0x3C000000（bits29:26）会把
     * FMOV/SCVTF 这类 0x1E/0x1F 开头的 SIMD 转换指令误判成字面量加载，
     * 进而把它们的 imm19 位改写掉 → SIGILL。这是本测试实测抓到的 bug。 */
    if ((in & 0x3F000000u) == 0x18000000u) {
        if (target) *target = (mh_u64)((mh_i64)pc + x_imm19(in));
        switch (in >> 30) {
        case 0: case 1: return MH_RK_LDR_LIT;
        case 2:         return MH_RK_LDRSW_LIT;
        default:        return MH_RK_PRFM_LIT;
        }
    }

    /* LDR S/D/Q (literal, SIMD&FP): bits[29:24]=011100 */
    if ((in & 0x3F000000u) == 0x1C000000u) {
        if (target) *target = (mh_u64)((mh_i64)pc + x_imm19(in));
        return MH_RK_SIMD_LIT;
    }

    /* LDRAA / LDRAB (literal, 带符号 offset, ARMv8.3-PAuth)：位置相关但不支持
     * 实测编码 ldraa 0xF8200420 / ldrab 0xF8A00420；掩掉 imm10[21:12] 后只剩
     * bit31..22 + bit11..10 不变，据此判定（普通 LDR(imm) 的 bit11..10 不是 01，不会误判）。
     */
    if ((in & 0xFFC00C00u) == 0xF8000400u || (in & 0xFFC00C00u) == 0xF8800400u)
        return MH_RK_LDRAA;

    return MH_RK_COPY;
}

/* ---- 单条改写 ---- */
static mh_i64 mh_rewrite_one(mh_u32 in, mh_uint kind, mh_u64 target, mh_u64 npc, mh_u32 *out)
{
    mh_i64 off;

    switch (kind) {
    case MH_RK_COPY:
        *out = in;
        return MH_RELOC_OK;

    case MH_RK_ADR:
        off = (mh_i64)target - (mh_i64)npc;
        if (off < -0x100000 || off > 0x000FFFFC) return MH_RELOC_EUNSUP; /* ±1MB, 21 位 */
        *out = e_imm21(in, off);
        return MH_RELOC_OK;

    case MH_RK_ADRP: {
        mh_i64 tgt_page = (mh_i64)(target & ~(mh_u64)0xFFF);
        mh_i64 npc_page = (mh_i64)(npc & ~(mh_u64)0xFFF);
        mh_i64 pages = (tgt_page - npc_page) >> 12;
        if (pages < -(mh_i64)0x100000 || pages > (mh_i64)0xFFFFF) return MH_RELOC_EUNSUP; /* ±4GB */
        *out = e_imm21(in, pages);
        return MH_RELOC_OK;
    }

    case MH_RK_B:
    case MH_RK_BL:
        off = (mh_i64)target - (mh_i64)npc;
        if (off < -0x08000000 || off > 0x07FFFFFC) return MH_RELOC_ENOSPC; /* ±128MB, 26 位 */
        *out = e_imm26(in, off);
        return MH_RELOC_OK;

    case MH_RK_BCOND:
    case MH_RK_BCOND_INV:
    case MH_RK_CBZ:
    case MH_RK_LDR_LIT:
    case MH_RK_LDRSW_LIT:
    case MH_RK_PRFM_LIT:
    case MH_RK_SIMD_LIT:
        off = (mh_i64)target - (mh_i64)npc;
        if (off < -0x100000 || off > 0x000FFFFC) return MH_RELOC_ENOSPC; /* ±1MB, 19 位 */
        *out = e_imm19(in, off);
        return MH_RELOC_OK;

    case MH_RK_TBZ:
        off = (mh_i64)target - (mh_i64)npc;
        if (off < -0x8000 || off > 0x00007FFC) return MH_RELOC_ENOSPC;   /* ±32KB, 14 位 */
        *out = e_imm14(in, off);
        return MH_RELOC_OK;

    case MH_RK_LDRAA:
    default:
        return MH_RELOC_EUNSUP;
    }
}

mh_u32 mh_reloc_emit_jump_back(mh_u32 *dst, mh_u64 target)
{
    /* 固定形态（不许改）：
     *   +0  ldr x17, #8   0x58000051   （pc+8 处的 8 字节 → x17）
     *   +4  br  x17       0xD61F0220
     *   +8  .quad target
     * 用 ldr+br 而不是 b：跳回目标可能远超 ±128MB，且不依赖 trampoline 位置。
     * 代价是 x17（IP1，AAPCS64 里是 scratch）被吃掉 —— 这是已知且可接受的。
     */
    dst[0] = 0x58000051u;
    dst[1] = 0xD61F0220u;
    dst[2] = (mh_u32)(target & 0xFFFFFFFFu);
    dst[3] = (mh_u32)((target >> 32) & 0xFFFFFFFFu);
    return MH_RELOC_JUMP_BYTES;
}

mh_u32 mh_reloc_apply(mh_u32 *dst, const struct mh_reloc_out *out)
{
    if (!dst || !out) return 0;
    mh_copy_bytes(dst, out->code, out->code_bytes);
    return out->code_bytes;
}

mh_i64 mh_reloc_block(mh_u64 dst_addr, mh_u64 src_addr,
                      const mh_u32 *src, mh_u32 n_instr,
                      struct mh_reloc_out *out)
{
    return mh_reloc_block_jumpback(dst_addr, src_addr, src, n_instr, 0, out);
}

/* back_target != 0 时在末尾追加 16 字节跳回序列 */
mh_i64 mh_reloc_block_jumpback(mh_u64 dst_addr, mh_u64 src_addr,
                               const mh_u32 *src, mh_u32 n_instr,
                               mh_u64 back_target, struct mh_reloc_out *out)
{
    mh_u32 i;

    if (!out) return MH_RELOC_EINVAL;
    out->err = MH_RELOC_OK;
    out->err_index = 0;
    out->n_in = 0;
    out->n_out = 0;
    out->orig_bytes = 0;
    out->code_bytes = 0;
    out->rewritten = 0;

    if (!src || n_instr == 0 || n_instr > MH_RELOC_MAX_INSNS) return MH_RELOC_EINVAL;
    if ((src_addr & 3u) || (dst_addr & 3u)) return MH_RELOC_EALIGN;

    out->n_in = n_instr;
    out->orig_bytes = n_instr * 4;

    for (i = 0; i < n_instr; i++) {
        mh_u32 in = src[i];
        mh_u64 pc = src_addr + (mh_u64)i * 4u;
        mh_u64 npc = dst_addr + (mh_u64)i * 4u;
        mh_u64 target = 0;
        mh_u32 word = 0;
        mh_uint kind = mh_reloc_classify(in, pc, &target);
        mh_i64 rc = mh_rewrite_one(in, kind, target, npc, &word);

        out->ent[i].orig = in;
        out->ent[i].target = target;
        out->ent[i].kind = kind;
        out->ent[i].out = word;
        out->ent[i].rewritten = 0;

        if (rc != MH_RELOC_OK) {
            out->err = rc;
            out->err_index = i;
            out->n_out = i;
            out->code_bytes = i * 4;
            return rc;
        }
        if (word != in) {
            out->ent[i].rewritten = 1;
            out->rewritten++;
        }
        out->code[i] = word;
    }

    out->n_out = n_instr;
    out->code_bytes = n_instr * 4;

    if (back_target) {
        mh_reloc_emit_jump_back(&out->code[out->n_out], back_target);
        out->n_out += MH_RELOC_JUMP_INSNS;
        out->code_bytes += MH_RELOC_JUMP_BYTES;
    }
    out->err_index = n_instr;
    return MH_RELOC_OK;
}

const char *mh_reloc_kind_name(mh_uint kind)
{
    switch (kind) {
    case MH_RK_COPY:      return "COPY";
    case MH_RK_ADR:       return "ADR";
    case MH_RK_ADRP:      return "ADRP";
    case MH_RK_B:         return "B";
    case MH_RK_BL:        return "BL";
    case MH_RK_BCOND:     return "B.COND";
    case MH_RK_BCOND_INV: return "BC.COND";
    case MH_RK_CBZ:       return "CBZ";
    case MH_RK_TBZ:       return "TBZ";
    case MH_RK_LDR_LIT:   return "LDR.LIT";
    case MH_RK_LDRSW_LIT: return "LDRSW.LIT";
    case MH_RK_PRFM_LIT:  return "PRFM.LIT";
    case MH_RK_SIMD_LIT:  return "SIMD.LIT";
    case MH_RK_LDRAA:     return "LDRAA";
    default:              return "?";
    }
}
