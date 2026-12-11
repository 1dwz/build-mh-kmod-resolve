/* mh_reloc.h —— ARM64 指令重定位器（L1 自研 hook 引擎的不可替代部件）
 *
 * 目的：把目标函数头部的 N 条整指令搬到异地（trampoline）后，每条指令的语义
 *       与在原地执行**完全一致**。PC 相对指令（ADR/ADRP/B/BL/B.cond/CBZ/TBZ/
 *       LDR 字面量族）按「新 PC」重算 imm 字段；位置无关指令原样拷贝。
 *
 * freestanding 约束（这条是硬要求，不允许被"方便"打破）：
 *   - 不依赖任何 libc：不用 malloc / stdio / string.h，不用 math，不用 128 位除法；
 *   - 只用固定上限数组，不做动态分配（内核侧要能直接编进去）；
 *   - 类型走本文件的 mh_u32/mh_u64 别名：用户态取 <stdint.h>，内核态取 <linux/types.h>。
 *
 * 落点/写回策略：本文件**不写** dst_addr 指向的内存（内核侧要靠 access_process_vm
 * 写，写不到也读不了裸指针）。dst_addr 只用于计算相对位移；重定位结果先落在
 * out->code[]，再由调用方用 mh_reloc_apply() 或自己的写路径落到目标页。
 *
 * 不许静默跳过：遇到「需要改写但改写不了」的指令一律返回错误码（EUNSUP/ENOSPC），
 * 绝不原样拷贝后假装成功 —— 那是随机崩溃的直接来源。
 */
#ifndef MH_RELOC_H
#define MH_RELOC_H

#ifdef __KERNEL__
#include <linux/types.h>
typedef u8  mh_u8;
typedef u32 mh_u32;
typedef u64 mh_u64;
typedef s64 mh_i64;
typedef unsigned int mh_uint;
#else
#include <stdint.h>
typedef uint8_t  mh_u8;
typedef uint32_t mh_u32;
typedef uint64_t mh_u64;
typedef int64_t  mh_i64;
typedef unsigned int mh_uint;
#endif

/* 单次重定位的指令条数上限（固定数组容量，不做动态分配） */
#define MH_RELOC_MAX_INSNS 64

/* 跳回序列固定 16 字节：ldr x17,#8 / br x17 / .quad target */
#define MH_RELOC_JUMP_BYTES 16
#define MH_RELOC_JUMP_INSNS 4

/* ---- 错误码：负数，且必须互相可区分 ---- */
#define MH_RELOC_OK        0
#define MH_RELOC_EINVAL  (-1)  /* 参数非法：空指针 / n_instr 为 0 或超上限 */
#define MH_RELOC_EALIGN  (-2)  /* 未对齐：src_addr 或 dst_addr 不是 4 的倍数 */
#define MH_RELOC_EUNSUP  (-3)  /* 不支持的指令：需改写但等价改写做不出来（LDRAA/LDRAB、ADR/ADRP 越界） */
#define MH_RELOC_ENOSPC  (-4)  /* 范围不够：分支/字面量 imm 装不下 —— 换落点即可解决（M3 用） */

/* ---- 指令族（判定结果） ---- */
enum mh_reloc_kind {
    MH_RK_COPY = 0,   /* 位置无关，原样拷贝 */
    MH_RK_ADR,        /* ADR  (imm21, 字节) */
    MH_RK_ADRP,       /* ADRP (imm21, 页) */
    MH_RK_B,          /* B    (imm26) */
    MH_RK_BL,         /* BL   (imm26) */
    MH_RK_BCOND,      /* B.cond  (bit4=0, imm19) */
    MH_RK_BCOND_INV,  /* BC.cond (bit4=1, imm19) —— ARMv8.8，字段与 B.cond 相同 */
    MH_RK_CBZ,        /* CBZ/CBNZ (imm19) */
    MH_RK_TBZ,        /* TBZ/TBNZ (imm14) */
    MH_RK_LDR_LIT,    /* LDR Wt/Xt (literal) (imm19) */
    MH_RK_LDRSW_LIT,  /* LDRSW Xt (literal) (imm19) */
    MH_RK_PRFM_LIT,   /* PRFM (literal) (imm19) */
    MH_RK_SIMD_LIT,   /* LDR St/Dt/Qt (literal) (imm19) */
    MH_RK_LDRAA,      /* LDRAA/LDRAB (literal, imm10) —— 不支持，EUNSUP */
    MH_RK__COUNT
};

/* 单条指令的重定位记录 */
struct mh_reloc_ent {
    mh_u32 orig;      /* 原指令字节 */
    mh_u32 out;       /* 产出指令字节（未改写时 == orig） */
    mh_u64 target;    /* 原 PC 下的绝对目标地址；位置无关指令为 0 */
    mh_u32 kind;      /* enum mh_reloc_kind */
    mh_u32 rewritten; /* 1 = imm 被重算过 */
};

/* 一次重定位的完整产出（固定尺寸，可放栈上） */
struct mh_reloc_out {
    mh_i64 err;        /* MH_RELOC_OK 或负错误码 */
    mh_u32 err_index;  /* 第一条失败的输入指令下标（成功时为 n_in） */
    mh_u32 n_in;       /* 输入条数 */
    mh_u32 n_out;      /* 输出条数（含跳回序列） */
    mh_u32 orig_bytes; /* 输入字节数 */
    mh_u32 code_bytes; /* 输出字节数 */
    mh_u32 rewritten;  /* 被改写的条数 */
    mh_u32 code[MH_RELOC_MAX_INSNS + MH_RELOC_JUMP_INSNS];
    struct mh_reloc_ent ent[MH_RELOC_MAX_INSNS];
};

/* 把 src[0..n_instr) 重定位到以 dst_addr 为起始的位置。
 * src_addr = 这批指令**原来所在**的地址（PC 基准，必须 4 对齐）。
 * 返回 MH_RELOC_OK 或负错误码；out 里保留失败前已成功的前缀（dmesg/回执可归因）。
 */
mh_i64 mh_reloc_block(mh_u64 dst_addr, mh_u64 src_addr,
                      const mh_u32 *src, mh_u32 n_instr,
                      struct mh_reloc_out *out);

/* 同上，并在末尾追加 16 字节跳回序列（跳回 back_target = 原函数 src_addr+n*4）。
 * 这是 M2 inline hook 的实际形态：trampoline = 重定位头 + 跳回。
 */
mh_i64 mh_reloc_block_jumpback(mh_u64 dst_addr, mh_u64 src_addr,
                               const mh_u32 *src, mh_u32 n_instr,
                               mh_u64 back_target, struct mh_reloc_out *out);

/* 把 out->code 落到 dst（4 对齐、可写），返回写入字节数 */
mh_u32 mh_reloc_apply(mh_u32 *dst, const struct mh_reloc_out *out);

/* 生成 16 字节跳回序列，返回 16 */
mh_u32 mh_reloc_emit_jump_back(mh_u32 *dst, mh_u64 target);

/* 单条指令判定（导出给测试与 M2 用）：返回 enum mh_reloc_kind，
 * 位置相关指令的绝对目标写入 *target（pc 为指令自身地址）。
 */
mh_uint mh_reloc_classify(mh_u32 insn, mh_u64 pc, mh_u64 *target);

/* 指令族名（测试回执用） */
const char *mh_reloc_kind_name(mh_uint kind);

#endif /* MH_RELOC_H */
