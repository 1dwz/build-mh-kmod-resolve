/* SPDX-License-Identifier: GPL-2.0 */
/*
 * memhelper_resolve.h —— 内核侧「按名字定位」（ioctl 25/26/27）
 *
 * 来历：src/artwalk/artwalk.c 是用户态已经真机验证过的 ART walker（读 /proc/<pid>/mem）。
 * 本头文件 + memhelper_resolve.c 把**同一套逻辑**搬进内核，只把「读目标内存」换成
 * mh_xmm()（access_process_vm），把「读 /proc/<pid>/maps」换成遍历 mm->mmap。
 *
 * 三层纪律（AGENTS.md D22/D29）不受影响：内核仍然不读盘、不解 JSON、不开端口。
 * 名字（类名/方法名/字段名/签名）是**调用方经 ioctl 传进来的 C 字符串**。
 */
#ifndef MEMHELPER_RESOLVE_H
#define MEMHELPER_RESOLVE_H

#include <linux/types.h>

/* ioctl 号：接在补丁表 21..24 之后 */
#define MH_IOCTL_RESOLVE          25
#define MH_IOCTL_APPLY_BY_NAME    26
#define MH_IOCTL_RESTORE_BY_NAME  27

/* APPLY 的 flags */
#define MH_APPLY_F_STUB    1u	/* value 是立即数，内核在目标 r-xp 段尾 slack 里生成 mov w0,#imm; ret */
#define MH_APPLY_F_GADGET  2u	/* value 是目标进程内现成的 entry 地址（调用方自备 gadget） */

/* ---------------------------------------------------------------- ioctl 25 的 modes
 *
 * 25 现在同时承担「方法解析」与「字段解析」（N6）。它们共用 struct mh_name_req/rep，
 * 靠 flags 区分，**不扩 struct**：mhctl 里有这个结构的逐字段副本，加字段会让
 * copy_to_user 写穿它的栈变量。
 *
 * flags 位定义（低 8 位是 mode，高位留给多路复用）：
 *   bit0 (0x01)  FIELD：这是字段解析（meth 传字段名）
 *   bit1 (0x02)  STATIC：字段限定在 sfields_（不给就 sfields_ → ifields_ 依次找，命中谁报谁）
 *   bit2 (0x04)  INST  ：字段限定在 ifields_
 *   bit7 (0x80)  MUX  ：把这次 ioctl 25 转给 memhelper_hooks.c（见下）
 *                       —— 子操作号放在 bit8..15
 */
#define MH_NM_F_FIELD     0x01u
#define MH_NM_F_STATIC    0x02u
#define MH_NM_F_INST      0x04u
#define MH_NM_F_MUX       0x80u
#define MH_NM_F_MUX_SHIFT 8

/* 字段解析命中时 rep 各字段的语义（复用，不改布局）：
 *   klass   = Class*
 *   am      = ArtField*（sfields_/ifields_ 里那一条的地址）
 *   entry   = 字段值地址 = klass + offset   ← A1 直写就是写这里
 *   orig    = access_flags_（type_flags：kAccPublic/Final/Volatile/Static… 的原始位图）
 *   methods = offset（u32）
 *   zone    = 10 = 静态字段（sfields_），11 = 实例字段（ifields_）
 *   sig_matched = 1 表示名字精确命中
 */

/*
 * 独立错误码：ioctl 直接返回这些负值（不落进 errno 区间，mhctl 用裸 syscall，
 * 按绝对值映射名字）。
 */
#define MH_E_NO_TASK        (-4001)
#define MH_E_NO_LIBART      (-4002)
#define MH_E_NO_RUNTIME     (-4003)
#define MH_E_NO_CLASSROOTS  (-4004)
#define MH_E_NO_CLASS       (-4005)
#define MH_E_NO_METHOD      (-4006)
#define MH_E_NO_DEX         (-4007)	/* 类已找到，但拿不到可解析的 dex（无 method_ids） */
#define MH_E_NO_METHODS     (-4008)	/* 类已找到但 methods_ = NULL（未 link / retired 占位） */
#define MH_E_NO_SLACK       (-4009)	/* 目标 r-xp 段尾没有可写 slack，生成不了 stub */
#define MH_E_NO_ARCHIVE     (-4010)	/* RESTORE 时既无存档也没给显式原值 */
#define MH_E_BAD_NAME       (-4011)	/* 传入的类名/方法名为空或过长 */
#define MH_E_SHORT_READ     (-4012)	/* 关键字段读不满（目标正在崩 / 地址失效） */
#define MH_E_NO_SIG         (-4013)	/* 同名方法存在但没有签名匹配的那一个 */
#define MH_E_VMA_TRUNC      (-4014)	/* vma 表被截断（目标映射数超过内核侧表长） */
/* N6 新增：字段 */
#define MH_E_NO_FIELD       (-4015)	/* 类里没有这个字段（sfields_/ifields_ 都翻遍） */
#define MH_E_NO_FIELDS      (-4016)	/* 类已找到但 ifields_/sfields_ 为 NULL（未 link） */

/* 类名缓冲：descriptor 或 dotted 都收，最长 127 字节 */
#define MH_NM_CLS_MAX   128
#define MH_NM_METH_MAX  64
#define MH_NM_SIG_MAX   64

struct mh_name_req {
	__u32 pid;
	__u32 flags;
	__u64 cls;	/* user ptr: 类名 C 字符串（Lcom/x/Y; 或 com.x.Y） */
	__u64 meth;	/* user ptr: 方法名 / 字段名 C 字符串 */
	__u64 sig;	/* user ptr: 签名（"()I"），可为 0 */
	__u64 value;	/* APPLY: 立即数（stub）或 entry 地址（gadget）；RESTORE: 可选显式原值 */
	__u64 out;	/* user ptr: struct mh_name_rep */
};

struct mh_name_rep {
	__u64 klass;
	__u64 am;
	__u64 entry;
	__u64 orig;
	__u64 stub;	/* 内核生成的 stub 地址，0 = 没用 */
	__s32 err;
	__u32 methods;
	__u32 scanned_mb;
	__u32 zone;
	__u32 sig_matched;
	__u32 loose;
	__u32 vmas;
};

/* ---- 给 memhelper_hooks.c 复用的映射探测（实现都在 resolve.c，避免重复遍历 mm） ---- */
struct mh_map {
	__u64 start;
	__u64 end;
	__u32 prot;	/* 1=r 2=w 4=x */
	__u32 shared;
	char name[48];	/* 文件名尾段（够区分 .so） */
};

/* 主可执行（按目标 mm->exe_file 指针相等，精确）的映射；返回条数或负错误码 */
int mh_maps_of_exe(int pid, struct mh_map *out, int cap);
/* 按文件名子串收集映射（模块名匹配）；返回条数或负错误码 */
int mh_maps_by_name(int pid, const char *needle, struct mh_map *out, int cap);
/* 全部可执行映射（gadget 扫描用）；返回条数或负错误码 */
int mh_maps_exec(int pid, struct mh_map *out, int cap);

/* 由 memhelper_main.c 提供 */
int mh_xmm(int pid, unsigned long addr, void *buf, int len, int write);
int mh_flush_icache(int pid, unsigned long addr, unsigned int len);

/* ioctl 25/26/27 的分发；返回 0 或负的 MH_E_* */
int mh_resolve_cmd(unsigned int nr, unsigned long arg);

/*
 * 给 memhelper_auto.c（T3 规则表引擎）用的最小入口：只解析不施加。
 * out 指向 3×u64 = {klass, am, entry}（与 memhelper_auto.h 里的 struct mh_art_res 布局相同）。
 * 故意用 void* 而不是 struct mh_art_res*：那个结构在 memhelper_auto.h 里也定义了，
 * 两个头被同一个 TU 包含时结构体重定义会直接编译失败，用 void* 两边都安全。
 */
int mh_art_resolve(int pid, const char *cls, const char *meth, const char *sig,
		   void *out);

/* 只要类地址（VHOOK 按 index 定位槽位时用）；返回 0 或负的 MH_E_* */
int mh_art_class(int pid, const char *cls, __u64 *klass_out);

#endif /* MEMHELPER_RESOLVE_H */
