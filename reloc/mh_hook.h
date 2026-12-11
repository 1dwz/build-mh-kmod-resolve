/* mh_hook.h —— 自研 inline hook 引擎的「计划层」（纯逻辑，可在用户态离线/真机单测）
 *
 * 分工（这是本文件存在的理由）：
 *   本层只回答四件事 —— **入口写哪些字节、写在哪、trampoline 是什么放在哪、原始字节是什么**。
 *   内核侧只负责「把 plan 里的字节按 plan 里的地址写下去」（access_process_vm + 刷 icache），
 *   一行业务判断都不做。这样整套 hook 逻辑可以脱离内核做真机单测（tests\reloc\hooktest.c）。
 *
 * 三种形态（AGENTS.md D3/D4/D5/D7）：
 *   形态 A  MH_HOOK_FORM_B      —— 入口一条 4 字节 `B <hook>`（单指令原子写），要求 hook 与
 *                                  （按本文件约定）trampoline 都在 ±128MB 内；trampoline 装
 *                                  「重定位后的原头部 + 16 字节绝对跳回」。
 *   形态 B  MH_HOOK_FORM_VENEER —— 入口 16 字节 `ldr x17,#8; br x17; .quad <hook>`，到 hook
 *                                  距离无上限，但**非原子**（non_atomic=1），写入口前必须做
 *                                  PC 停点检查（mh_hook_pc_hits + MH_HOOK_PC_RETRY_MAX）。
 *   形态 C  mh_hook_pc_hits()   —— 判断目标线程的 pc 是否落在被覆盖区间里。
 *
 * 一个必须说清楚的语义细节（别按字面猜）：
 *   入口跳的是 **hook**，不是 trampoline。trampoline 是给 hook 用的「原函数回放器」：
 *   hook 里 `blr tramp` → 执行重定位后的原头部 → 16 字节跳回 `target + orig_len` → 原函数余下部分。
 *   只有这样才能既改行为又拿到原逻辑（AGENTS.md 的 H1：改得动、还原得回、原逻辑拿得到）。
 *   若入口跳 trampoline，等价于什么都没改 —— 测试里那条 `call-orig` case 会当场变成基线值。
 *
 * freestanding：不 include 任何 libc 头，不用 malloc/stdio，固定上限数组。
 */
#ifndef MH_HOOK_H
#define MH_HOOK_H

#include "mh_reloc.h"

/* ---- 形态 ---- */
#define MH_HOOK_FORM_NONE    0
#define MH_HOOK_FORM_B       1   /* 入口 4 字节 B（原子） */
#define MH_HOOK_FORM_VENEER  2   /* 入口 16 字节 ldr/br/quad（非原子） */

/* ---- 错误码（负数，互相可区分） ---- */
#define MH_HOOK_OK        0
#define MH_HOOK_EINVAL  (-1)  /* 参数非法：空指针 / 地址为 0 */
#define MH_HOOK_ERANGE  (-2)  /* 距离装不下：B 形式要求 hook 与 tramp 都在 ±128MB；或重定位后 imm 越界 */
#define MH_HOOK_EUNSUP  (-3)  /* 头部指令族无法等价重定位（LDRAA/LDRAB、ADR/ADRP 越界） */
#define MH_HOOK_ENOSPC  (-4)  /* trampoline 缓冲不够 */
#define MH_HOOK_EALIGN  (-5)  /* target / tramp / hook 不是 4 字节对齐 */
#define MH_HOOK_EBUSY   (-6)  /* PC 停点检查重试用尽（目标线程一直停在补丁区间里） */

/* plan.why：失败时的细分原因（内核回执里能直接归因，不必再猜） */
#define MH_HOOK_WHY_NONE       0
#define MH_HOOK_WHY_ENTRY_DIST 1  /* |hook - target| 超出 B 的 ±128MB */
#define MH_HOOK_WHY_TRAMP_DIST 2  /* |tramp - target| 超出 B 形式的 128MB（该换 veneer） */
#define MH_HOOK_WHY_RELOC_RANGE 3 /* 重定位某条指令时 imm 装不下（往近处挪 tramp） */
#define MH_HOOK_WHY_RELOC_UNSUP 4 /* 重定位遇到不支持改写的指令族 */
#define MH_HOOK_WHY_BUF        5  /* trampoline 缓冲不足 */

/* 写入口前 PC 停点检查的重试上限。
 *
 * 数值 8 的理由：被覆盖的「尾部窗口」最多 12 字节（16 字节入口 - 4 字节首指令），
 * 一条指令 4 字节，因此最多只有 3 条指令会落在这个窗口里 —— 相对整个函数的执行时间，
 * 瞬时命中率极低；8 次采样足以跨过任何「恰好路过」的情形。
 * 反过来说，如果 8 次都命中，说明目标线程正在**补丁区间内部自旋**
 * （典型是入口处的紧循环 / 自跳转），这种目标本来就不该在运行中改字节，
 * 应当回 MH_HOOK_EBUSY 让上层放弃，而不是无限重试把内核拖死。
 * 采样间隔建议 50µs 起、倍增（8 次合计 ~12ms），间隔由调用方实现（内核侧 task state 循环）。
 */
#define MH_HOOK_PC_RETRY_MAX 8

/* 上面那个上限不是摆设：它就在这条状态机里用（内核侧每轮采样调一次）。
 * 用法：写入口前循环 { gate = mh_hook_pc_gate(&tries, target, entry_len, pc_of_task);
 *                        if (gate == RETRY) { 睡一会（50µs 起倍增）; continue; } }
 * 命中 ≥ MH_HOOK_PC_RETRY_MAX 次 → BUSY，调用方应当放弃本次写入，不要无限重试。
 */
#define MH_HOOK_GATE_OK      0   /* 可以写：pc 不在补丁区间 */
#define MH_HOOK_GATE_RETRY   1   /* 命中：等一会再采样 */
#define MH_HOOK_GATE_BUSY    2   /* 重试用尽：放弃本次写入 */
#define MH_HOOK_GATE_EINVAL (-1)  /* 参数错 */
int mh_hook_pc_gate(unsigned *tries, mh_u64 target, unsigned len, mh_u64 pc);

/* 形态 B 的一个真约束（本文件反复验证过）：veneer 的 16 字节写非原子，而且它**吃掉 16 字节**，
 * 所以调用方必须保证 target 开头这 16 字节都是**同一个函数**的完整指令（不含 ret 之后隔开的下一个函数）。
 * 短函数（如单条 mov + ret）只能用形态 A。头 16 字节里出现 PC 相对指令时要保证 tramp 落点在
 * 对应 imm 的范围内（B.cond/CBZ/LDR 字面量 ±1MB、TBZ ±32KB、ADR/ADRP ±1MB/±4GB）——
 * 落地表现为 mh_reloc 的 ENOSPC / EUNSUP，本文件把它们映成 MH_HOOK_ERANGE / MH_HOOK_EUNSUP，
 * 绝不静默跳过。
 */

/* ---- 尺寸常量 ---- */
#define MH_HOOK_ENTRY_BYTES  16              /* 入口最多覆盖 16 字节（veneer 宽度） */
#define MH_HOOK_TRAMP_BYTES  128             /* trampoline 上限：4 条重定位 + 16 字节跳回 */
#define MH_HOOK_MAX_SWALLOW  4               /* 最多吃掉 4 条整指令 */

/* ---- 一次 hook 的完整计划（内核侧照这个结构干活） ---- */
struct mh_hook_plan {
    /* 入口补丁：写到哪、写什么、原来是啥 */
    mh_u64 entry_addr;                        /* = target；入口首指令地址，4 对齐 */
    mh_u32 entry_len;                         /* 要写的字节数：4 (B) 或 16 (veneer) */
    mh_u32 non_atomic;                        /* 1 = 16 字节写非原子，必须先做 PC 停点检查 */
    mh_u8  entry_new[MH_HOOK_ENTRY_BYTES];    /* 新入口字节（前 entry_len 字节有效） */
    mh_u8  entry_orig[MH_HOOK_ENTRY_BYTES];   /* 原始入口字节（还原就写回这 entry_len 字节） */

    /* trampoline：放到哪、内容、长度 */
    mh_u64 tramp_addr;                        /* = tramp；重定位头部落点，4 对齐 */
    mh_u32 tramp_len;                         /* tramp_code 有效字节数（= orig_len + 16） */
    mh_u32 tramp_pad;                         /* 对齐填充，恒 0 */
    mh_u8  tramp_code[MH_HOOK_TRAMP_BYTES];   /* 小端指令字节：重定位后的原头部 + 16 字节跳回 */

    /* 跳回 */
    mh_u64 back_target;                       /* 跳回目标 = entry_addr + orig_len */
    mh_u32 orig_len;                          /* 被吃掉的整指令字节数（4 或 16） */

    /* 诊断 */
    mh_u32 form;                              /* MH_HOOK_FORM_B / _VENEER */
    mh_u32 reloc_entries;                     /* 重定位了几条指令 */
    mh_u32 rewritten;                         /* 其中 imm 被重算的条数 */
    mh_u32 why;                               /* 失败细分（MH_HOOK_WHY_*） */
};

/* 形态 A：入口一条 4 字节 B。
 * 约束：|hook - target| 与 |tramp - target| 都要在 ±128MB 内（B 的 imm26×4）。
 *       hook 的距离是入口跳转本身的要求；tramp 的距离是「同片区」要求 ——
 *       超出就是调用方选错形态（该走 veneer），在 plan 阶段就报 ERANGE，
 *       而不是等到重定位某条 B.cond 才报 ENOSPC。
 * 读原始字节：本函数直接从 target 读 16 字节（用户态/测试用）。内核侧请用 _ex 版本。
 */
mh_i64 mh_hook_plan_b(mh_u64 target, mh_u64 tramp, mh_u64 hook, struct mh_hook_plan *out);

/* 形态 B：入口 16 字节 literal veneer，hook 距离无上限，但非原子。 */
mh_i64 mh_hook_plan_veneer(mh_u64 target, mh_u64 tramp, mh_u64 hook, struct mh_hook_plan *out);

/* 内核侧专用：原始入口 16 字节由调用方用 access_process_vm 预读后传进来
 * （orig16 前 entry_len 字节会被用；不足 16 字节时按 16 传，上层补 0 即可）。
 */
mh_i64 mh_hook_plan_b_ex(mh_u64 target, mh_u64 tramp, mh_u64 hook,
                         const mh_u8 *orig16, struct mh_hook_plan *out);
mh_i64 mh_hook_plan_veneer_ex(mh_u64 target, mh_u64 tramp, mh_u64 hook,
                              const mh_u8 *orig16, struct mh_hook_plan *out);

/* 形态自适应：距离够就用 B（原子），否则 veneer（非原子）。out->form 告诉用了哪个。 */
mh_i64 mh_hook_plan_auto(mh_u64 target, mh_u64 tramp, mh_u64 hook, struct mh_hook_plan *out);

/* 形态 C：pc 是否落在 [target, target+len) 里。命中则调用方必须重试（上限 MH_HOOK_PC_RETRY_MAX）。
 * 为什么要这条：veneer 的 16 字节写非原子，若目标线程正停在被覆盖的后 12 字节里，
 * 会执行到「半新半旧」的指令；4 字节 B 也怕 pc 落在后 12 字节（那里即将被新内容覆盖）。
 * len 传 plan.entry_len 即可。
 */
int mh_hook_pc_hits(mh_u64 target, unsigned len, mh_u64 pc);

/* 在 [lo, hi) 里找一段「从不被执行」的对齐填充，返回可用起始地址；0 = 没找到。
 * 判定（保守，宁可返回 0 也不返回可能落在执行流中间的区域）：
 *   连续 ceil(need_bytes/4) 条字全是填充字 {0x00000000 UDF#0, 0xD4200000 BRK#0, 0xD503201F NOP}，
 *   且紧挨着它前面的那条指令是控制流终止指令（RET / ERET / BR / B），或它正好在 lo 处。
 * 这就是 AGENTS.md D4 的主路径：优先复用目标自身 r-xp 段里的 padding，而不是 mmap 新页。
 */
mh_u64 mh_hook_find_slack(mh_u64 lo, mh_u64 hi, mh_u32 need_bytes);

/* 把入口字节落到 dst（用户态/测试用；内核侧请按 plan 字段自己走 access_process_vm）。
 * 返回写入字节数。restore 写回 entry_orig。两者都不负责刷 icache。
 */
mh_u32 mh_hook_apply(mh_u8 *dst, const struct mh_hook_plan *plan);
mh_u32 mh_hook_restore(mh_u8 *dst, const struct mh_hook_plan *plan);

/* 形态名 */
const char *mh_hook_form_name(mh_u32 form);

#endif /* MH_HOOK_H */
