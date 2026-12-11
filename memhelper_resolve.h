/* SPDX-License-Identifier: GPL-2.0 */
/*
 * memhelper_resolve.h —— 内核侧「按名字定位并施加」（ioctl 25/26/27）
 *
 * 来历：src/artwalk/artwalk.c 是用户态已经真机验证过的 ART walker（读 /proc/<pid>/mem）。
 * 本头文件 + memhelper_resolve.c 把**同一套逻辑**搬进内核，只把「读目标内存」换成
 * mh_xmm()（access_process_vm），把「读 /proc/<pid>/maps」换成遍历 mm->mmap。
 * 偏移量一个字没改，出处见 memhelper_resolve.c 顶部注释块。
 *
 * 三层纪律（AGENTS.md D22/D29）不受影响：内核仍然不读盘、不解 JSON、不开端口。
 * 名字（类名/方法名/签名）是**调用方经 ioctl 传进来的 C 字符串**，不是文件也不是 JSON。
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

/*
 * 独立错误码：ioctl 直接返回这些负值（不落进 errno 区间，mhctl 用裸 syscall，
 * 按绝对值映射名字）。要求「找不到要有独立错误码」—— 定性靠值，不靠字符串。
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

/* 类名缓冲：descriptor 或 dotted 都收，最长 127 字节 */
#define MH_NM_CLS_MAX   128
#define MH_NM_METH_MAX  64
#define MH_NM_SIG_MAX   64

struct mh_name_req {
	__u32 pid;
	__u32 flags;
	__u64 cls;	/* user ptr: 类名 C 字符串（Lcom/x/Y; 或 com.x.Y） */
	__u64 meth;	/* user ptr: 方法名 C 字符串 */
	__u64 sig;	/* user ptr: 签名（"()I"），可为 0 表示只按名匹配 */
	__u64 value;	/* APPLY: 立即数（stub）或 entry 地址（gadget）；RESTORE: 可选显式原值 */
	__u64 out;	/* user ptr: struct mh_name_rep */
};

struct mh_name_rep {
	__u64 klass;	/* Class* */
	__u64 am;	/* ArtMethod* */
	__u64 entry;	/* 读到的 entry（APPLY 时为写前原值，RESTORE 时为写前现值） */
	__u64 orig;	/* 存档的原 entry（APPLY） */
	__u64 stub;	/* 内核生成的 stub 地址，0 = 没用 */
	__s32 err;	/* 0 = ok，否则 MH_E_* */
	__u32 methods;	/* 该类 methods_ 的条数 */
	__u32 scanned_mb;	/* heap 扫描量（MiB） */
	__u32 zone;	/* 0 = class_roots，1 = heap 扫描 */
	__u32 sig_matched;	/* 1 = 签名命中；0 = 只按名命中 */
	__u32 loose;	/* 1 = 类名用的是「后缀 + 包名前缀」宽松匹配 */
	__u32 vmas;	/* 遍历到的 vma 条数 */
};

/* 由 memhelper_main.c 提供（跨 mm 读写与 icache 刷新的唯一入口） */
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

#endif /* MEMHELPER_RESOLVE_H */
