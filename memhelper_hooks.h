/* SPDX-License-Identifier: GPL-2.0 */
/*
 * memhelper_hooks.h —— A3（ART 内嵌 vtable）与 A4（GOT·PLT）两条 hook 形态
 *
 * ioctl：
 *   32 VHOOK    改 Class 内嵌 vtable 的第 i 项（或 raw 数组的第 i 项）
 *   33 VRESTORE 还原本 pid 的所有 vtable 槽
 *   34 GOTHOOK  改某个已加载 ELF 的 .rela.plt 对应 GOT slot（8 字节原子写）
 *   35 GOTRESTORE 还原本 pid 的所有 GOT 槽
 *
 * 纪律：
 *   - 不读盘：ELF 头 / PT_DYNAMIC / .rela.plt / .dynsym / .dynstr 全部从**已映射的内存**
 *     用 mh_xmm 读（这也是任务书的硬要求）。
 *   - 不改代码页：vtable 写在 Class 对象里（region space），GOT 写在 .got.plt（rw 映射），
 *     两条路径都不碰任何 r-xp 字节 —— 这是它们能过 D 类入口快照的原因（D2）。
 *   - 8 字节原子写：槽位都是 8 字节对齐。
 *
 * 局限（必须知道）：
 *   - 可实例化类的 vtable 内嵌在 **Class 对象自身**（region space），大对象会被 CC 搬。
 *     hook 期间如果发生移动 GC，槽位地址失效。稳妥做法是短暂施加（apply→观测→restore），
 *     长期驻留请走 A2（ArtMethod.entry，LinearAlloc 不搬）。
 *   - GOT 是模块级数据：改它影响该进程内**所有**走该 PLT 的调用点（这正是 A4 的语义）。
 */
#ifndef MEMHELPER_HOOKS_H
#define MEMHELPER_HOOKS_H

#include <linux/types.h>

#define MH_IOCTL_VHOOK          32
#define MH_IOCTL_VRESTORE       33
#define MH_IOCTL_GOTHOOK        34
#define MH_IOCTL_GOTRESTORE     35

/* 选项位：只用低 8 位（bit8..15 被 ioctl 25 的 mux 子操作号占用） */
#define MH_HOOK_F_STUB    0x01u	/* new_target 是立即数：内核在目标 exec 段里找现成的
				 * `movz w0,#imm16 ; ret` gadget 当目标（不写代码页） */
#define MH_HOOK_F_ALL     0x02u	/* restore：还原本 pid 全部槽（默认即此语义） */
#define MH_HOOK_F_RAW     0x04u	/* VHOOK：raw 模式，cls 字段直接是「函数指针数组基址」 */
#define MH_HOOK_F_BYSIG   0x08u	/* VHOOK：用 symbol(+sig) 找槽位而不是 index */

/* 错误码：接在 -4016 之后 */
#define MH_E_NO_VTABLE   (-4017)	/* 该类没有内嵌 vtable（接口/抽象类走 vtable_ 指针） */
#define MH_E_IDX_OOR     (-4018)	/* index 越界 */
#define MH_E_NO_ELF      (-4019)	/* 找不到 ELF 头 / PT_DYNAMIC */
#define MH_E_NO_SYM      (-4020)	/* .rela.plt 里没有这个符号 */
#define MH_E_NO_STASH    (-4021)	/* restore 时没有存档 */
#define MH_E_STASH_FULL  (-4022)	/* 存档表满（MH_HOOK_MAX_STASH） */
#define MH_E_NO_GADGET   (-4023)	/* 目标里没有 `movz w0,#imm; ret` gadget */
#define MH_E_BAD_ELF     (-4024)	/* ELF 结构不可用（未映射 / 非 RELA） */

/* 结构说明：前 8 字节与 struct mh_name_req 对齐（u32 pid / u32 flags），
 * 这样 ioctl 25 的 mux 转发只看 header 就能分流。 */
struct mh_hook_req {
	__u32 pid;
	__u32 flags;
	__u64 cls;		/* VHOOK: 类名 C 字符串；RAW 模式：数组基址（整数） */
	__u64 symbol;		/* GOTHOOK: 符号名；VHOOK+BYSIG: 方法名 */
	__u64 sig;		/* VHOOK+BYSIG: 签名，可 0 */
	__u64 index;		/* VHOOK: 第 i 项 */
	__u64 new_target;	/* 新指针；带 STUB 位时是立即数 */
	__u64 module;		/* GOTHOOK: 模块名 C 字符串；0 = 主可执行 */
	__u64 out;		/* user ptr: struct mh_hook_rep */
};

struct mh_hook_rep {
	__u64 slot;	/* 被写的槽地址 */
	__u64 old;	/* 写前原值 */
	__u64 newv;	/* 写入值 */
	__u64 aux;	/* 诊断：load_bias / vtable 长度 / .rela.plt 条数 … */
	__u64 klass_hint;	/* VHOOK：解析到的 Class* */
	__u64 vtable_ptr;	/* VHOOK：Class+0x24 的原始值（instantiable 应为 0） */
	__s32 err;
	__u32 index;
	__u32 entries;	/* restore: 还原条数 */
	__u32 mode;	/* 0 = ART vtable，1 = raw 数组，2 = GOT/PLT */
	__u32 resv;
};

/*
 * ioctl 32..35 的分发（也由 ioctl 25 的 mux 位转发进来，同一个凨数）。
 * 声明成 weak：万一某次构建里 Makefile 没带 memhelper_hooks.o，
 * 模块仍然能编并能加载（mux 路径返回 -ENOTTY），而不是直接链接失败。
 */
extern int mh_hooks_cmd(unsigned int nr, unsigned long arg) __attribute__((weak));

#endif /* MEMHELPER_HOOKS_H */
