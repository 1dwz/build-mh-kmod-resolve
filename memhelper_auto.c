/*
 * memhelper_auto.c — 重启后无人干预自动施加（T3 执行侧）
 *
 * 设计约束（全部来自 AGENTS.md，不许违反）：
 *   D22：内核不读盘、不解 JSON。规则表由用户态一次性进程（mhctl）通过 ioctl 交进来，
 *        内核只拿到一段字节 blob（header 256 B + records N*512 B，格式见 docs/rule-table.md），
 *        校验 magic/version/crc32 后整段留在内核内存里，不持有任何用户态指针。
 *   D29：不开任何端口、不建 socket。
 *   D14：不用 execve、不挂 exec 事件。用「内核线程轮询 + for_each_process 认 comm」。
 *   P3 ：零用户态常驻 —— 施加完全发生在内核线程里，用户态只在开机跑一次 load 就退出。
 *
 * 施加动作（D16 优先级）：
 *   action=1 force_return → A2：把 ArtMethod.entry_point_ 指向一段「常量返回」代码。
 *        先找目标自身 r-xp 段里**现成的** gadget（结构面零新增）；找不到才在目标自己的
 *        **私有** r-xp 段尾 slack 里生成 stub（不 mmap 新页、不新增 vma，D4）。
 *   action=0 set_field    → A1：字段直写（Class 基址 + offset）。
 *   两种动作写前都过 expect_orig 校验（N10，防版本漂移写坏）。
 *
 * ============================ 打磨记录（2026-12-12 晚） ============================
 * N4  轮询 1000 ms → 100 ms。实测「进程出现 → applied」原来 2.4~3.0 s，原因有二：
 *     ① 1 s 的 tick 粒度把「类已 link」的白白等掉一整拍；② gadget 扫描是一次性 192 MB。
 *     现在 100 ms 一拍，并且 gadget 扫描拆成**跨 tick 续扫**（每拍最多 16 MiB，带游标），
 *     同时按「boot-framework → *.oat → *.odex/.art → *.so → 其它」重排可执行区段：
 *     ART 的常量返回桩都在 boot oat 里，正常第一拍就命中。
 * N5  `movz w0,#imm16; ret` 只覆盖 16 位（>0xffff 直接 -ERANGE）。现在按值生成 1~2 条指令：
 *     movz / movn（±16 位）、movz+movk（任意 u32）。先搜现成 gadget（8 或 12 字节模式），
 *     搜不到再落 stub。负数用 movn 或 movz+movk（补码 32 位精确）。
 * N9  单 blob 槽 → 4 个 pkg 槽（按 header pkg 名区分）。同名表整槽替换（先还原旧表施加项）。
 *     另提供 ioctl 36 UNLOAD_PKG 按 pkg 卸载；同时支持「空表 = 卸载该 pkg」，
 *     这条不需要改 main.c 的路由，现在就能驱动。
 * N10 写前读目标当前值比对 expect_orig（record 0x022 expect_len / 0x040 expect_orig，
 *     flags bit3 F_HAS_EXPECT）。不符 → 拒写、独立错误码 MH_E_ORIG_MISMATCH(-4015)、
 *     dmesg 打 E_ORIG_MISMATCH，并把 (pkg,pid,rule) 标成「拒绝态」不再重试（D28 事务语义：
 *     要么按预期写，要么明确拒绝，绝不硬写）。
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/kthread.h>
#include <linux/delay.h>
#include <linux/jiffies.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/sched/mm.h>
#include <linux/string.h>
#include <linux/mutex.h>
#include <linux/uaccess.h>
#include <linux/slab.h>
#include <linux/mm.h>
#include <linux/fs.h>
#include <linux/dcache.h>
#include <linux/pid.h>
#include <linux/errno.h>

#include "memhelper_auto.h"
#include "memhelper_resolve.h"

#define TAG "memhelper"

/* ============================ blob 布局（docs/rule-table.md） ============================ */
#define HDR_SIZE        256
#define REC_SIZE        512
#define REC_COUNT_OFF   0x08
#define REC_TOTAL_OFF   0x18
#define REC_RULES_BYTES 0x14
#define REC_CRC32       0x28
#define REC_VERSION     1

/* header 0x50 起 64 字节 pkg */
#define HDR_PKG_OFF     0x50

/* record 字段偏移 */
#define R_KIND       0x014
#define R_ACTION     0x016
#define R_TEMPLATE   0x01c
#define R_FLAGS      0x01e
#define R_VALUE_LEN  0x020
#define R_EXPECT_LEN 0x022
#define R_VALUE_KIND 0x024
#define R_OFFSET     0x028
#define R_RULE_INDEX 0x030
#define R_VALUE      0x038
#define R_EXPECT     0x040
#define R_CLASS      0x050
#define R_NAME       0x090
#define R_SIG        0x0d0
#define R_PROCESS    0x170

#define RFLAG_ENABLED    0x0001
#define RFLAG_HAS_OFFSET 0x0004
#define RFLAG_HAS_EXPECT 0x0008
#define RFLAG_HAS_PROCESS 0x0010

#define K_FIELD  0
#define K_METHOD 1
#define A_SET_FIELD    0
#define A_FORCE_RETURN 1
#define T_RET_TRUE   0
#define T_RET_FALSE  1
#define T_RET_ZERO   2
#define T_RET_MINUS1 3
#define T_RET_U32    4
#define VK_BOOL 1
#define VK_INT  2

/* ArtMethod.entry_point_from_quick_compiled_code_ 的偏移（docs/art-layout.md 实测） */
#define MH_AM_ENTRY 0x18

/* ARM64 常量返回指令 */
#define INSN_MOVZ_W0(i)     (0x52800000u | (((u32)(i) & 0xffffu) << 5))
#define INSN_MOVN_W0(i)     (0x12800000u | (((u32)(i) & 0xffffu) << 5))
#define INSN_MOVK_W0(i, hw) (0x72800000u | (((u32)(hw) & 1u) << 21) | \
			     (((u32)(i) & 0xffffu) << 5))
#define INSN_RET            0xd65f03c0u

/* ============================== 容量 ============================== */
#define MH_AR_MAX_PKG    4      /* N9：多规则槽位（按 pkg 区分） */
#define MH_AR_MAX_RULES  64     /* 单个 pkg 的表内规则上限（docs/rule-table.md §6） */
#define MH_AR_MAX_SLOT   128    /* 施加项槽位（跨 pkg × pid，还原用） */
#define MH_AR_MAX_GC     24     /* gadget/stub 缓存条目 */
#define MH_AR_MAX_XR     32     /* 目标可执行区段快照上限 */

#define MH_AR_POLL_MS    100    /* N4：轮询粒度 */
#define MH_GC_CHUNK      (64UL * 1024)          /* N4：一次 mh_xmm 读 64 KiB（不是一页一页读） */
#define MH_GC_BUDGET     (32UL * 1024 * 1024)   /* N4：每拍最多扫 32 MiB 代码 */
#define MH_GC_CAP        (64UL * 1024 * 1024)   /* 认命上限：扫完这么多还是没 gadget 就用 stub */
#define MH_AR_MAX_HINT   8

/* ============================== 内部状态 ============================== */
struct mh_ar_pkg {
	int  used;
	char name[64];          /* header 里的 pkg（N9 的区分键） */
	char *blob;             /* 整段（header + total*512），内核自己的一分拷贝 */
	u32  len;
	u32  nrules;
	u32  total;
	u32  applied;
	u32  errors;
	u32  skipped;
	u32  reverts;
	u32  last_rule;
	s32  last_err;
};

/* 施加项（还原用）。kind 决定还原时写回 4 还是 8 字节：
 * 老版本用 `new_val != 0` 猜动作，stub 地址或立即数恰好为 0 时就会走错分支。 */
struct mh_ar_slot {
	int  used;
	int  pkg;               /* mh_ar_pkg[] 下标 */
	int  pid;
	u32  idx;               /* 表内规则下标 */
	u32  kind;              /* 1 = entry(A2)  0 = field(A1) */
	u32  state;             /* 1 = 已施加  2 = expect_orig 不符已拒绝 */
	u64  target_addr;       /* field: Class+off；entry: ArtMethod+0x18 */
	u32  old32;
	u64  old64;
};

/* gadget/stub 缓存 + 跨 tick 续扫游标（N4/N5 的核心状态） */
struct mh_ar_gc {
	int  used;
	int  pid;
	u32  kind;              /* 0 = 搜现成 gadget；1 = 生成的 stub */
	u32  pw[3];             /* 要找的指令字（含结尾 ret） */
	u32  pn;                /* 指令条数（含 ret）：2（8B）或 3（12B） */
	u64  addr;              /* 命中/生成后的地址 */
	u32  state;             /* 0 = 扫描中  1 = 命中  2 = 扫完没找到 */
	u32  rng;               /* 续扫游标：区段下标 */
	u64  pos;               /* 续扫游标：区内地址 */
	u64  scanned;           /* 已扫字节 */
};

static struct mh_ar_pkg  mh_ar_pkg[MH_AR_MAX_PKG];
static struct mh_ar_slot mh_ar_slot[MH_AR_MAX_SLOT];
static struct mh_ar_gc   mh_ar_gc[MH_AR_MAX_GC];
static struct mh_astat   mh_ar_stat;
static int               mh_ar_armed;
static struct task_struct *mh_ar_task;
static DEFINE_MUTEX(mh_ar_lock);

/* N4：跨 pid 的 gadget 地址提示缓存。
 *
 * 为什么可以跨 pid：ART 的 boot oat 由 zygote 预装载，同一 boot 里所有 app 进程都映在
 * 同一个虚拟地址（实测 boot-framework.oat 在两次启动的进程里命中同一地址段）。
 * 所以第一次扫到的地址，下一次 App 冷启可以直接用，**用前先回读校验指令字节** ——
 * 校验不过就当没有（换 boot / 被别的映射占位 / 进程换了映射）。
 * 这把「重启 App 后重新扫 6 MB」变成「读 12 字节」。
 */
struct mh_ar_hint {
	int used;
	u32 pw[3];
	u32 pn;
	u64 addr;
};
static struct mh_ar_hint mh_ar_hint[MH_AR_MAX_HINT];

/* ============================== 小工具 ============================== */
static u32 rd32(const void *p) { const u8 *b = p; return b[0] | (b[1] << 8) | (b[2] << 16) | ((u32)b[3] << 24); }
static u16 rd16(const void *p) { const u8 *b = p; return (u16)(b[0] | (b[1] << 8)); }
static u64 rd64(const void *p) { const u8 *b = p; return (u64)rd32(b) | ((u64)rd32(b + 4) << 32); }
static void wr64(void *p, u64 v) { u8 *b = p; int i; for (i = 0; i < 8; i++) b[i] = (u8)(v >> (8 * i)); }

/* CRC32（IEEE，与 zlib.crc32 一致）—— 自包含，不依赖符号 */
static u32 mh_crc32(const u8 *p, u32 n)
{
	static const u32 tab[16] = {
		0x00000000, 0x1db71064, 0x3b6e20c8, 0x26d930ac,
		0x76dc4190, 0x6b6b51f4, 0x4db26158, 0x5005713c,
		0xedb88320, 0xf00f9344, 0xd6d6a3e8, 0xcb61b38c,
		0x9b64c2b0, 0x86d3d2d4, 0xa00ae278, 0xbdbdf21c
	};
	u32 c = 0xffffffffu;

	while (n--) {
		c ^= *p++;
		c = (c >> 4) ^ tab[c & 0x0f];
		c = (c >> 4) ^ tab[c & 0x0f];
	}
	return ~c;
}

/* 定长字段取值：确保 NUL 结尾，返回长度 */
static int fld(const char *base, u32 off, u32 cap, char *out, u32 outsz)
{
	u32 n = 0;
	const char *s = base + off;

	while (n < cap - 1 && n < outsz - 1 && s[n])
		n++;
	memcpy(out, s, n);
	out[n] = '\0';
	return (int)n;
}

static int mh_has_sub(const char *s, const char *sub)
{
	int i, j;

	if (!s || !sub || !sub[0])
		return 0;
	for (i = 0; s[i]; i++) {
		for (j = 0; sub[j] && s[i + j] == sub[j]; j++)
			;
		if (!sub[j])
			return 1;
	}
	return 0;
}

static int mh_has_suffix(const char *s, const char *sfx)
{
	int n = strlen(s), m = strlen(sfx);

	if (m > n)
		return 0;
	return !strcmp(s + n - m, sfx);
}

static int mh_all_zero(const u8 *p, u32 n)
{
	u32 i;

	for (i = 0; i < n; i++)
		if (p[i])
			return 0;
	return 1;
}

static const char *mh_errname(int rc)
{
	switch (rc) {
	case 0:                    return "E_OK";
	case MH_E_ORIG_MISMATCH:   return "E_ORIG_MISMATCH";
	case MH_E_NO_SLOT:         return "E_NO_SLOT";
	case MH_E_PKG_NOT_FOUND:   return "E_PKG_NOT_FOUND";
	case MH_E_STUB_FAIL:       return "E_STUB_FAIL";
	case MH_E_NO_CLASS:        return "E_NO_CLASS";
	case MH_E_NO_METHOD:       return "E_NO_METHOD";
	case MH_E_NO_METHODS:      return "E_NO_METHODS";
	case MH_E_NO_SIG:          return "E_NO_SIG";
	case MH_E_SHORT_READ:      return "E_SHORT_READ";
	case MH_E_NO_LIBART:       return "E_NO_LIBART";
	case -EAGAIN:              return "E_PENDING";
	default:                   return "E_OTHER";
	}
}

/* ============================ r-xp 区段快照 ============================
 * down_read / mmap_read_lock 在本机不可用（rwsem_down_read_slowpath 未导出），
 * 只有 down_read_trylock 导出。所以：拿锁 -> 抄一份可执行区段 -> 放锁 -> 再去读内存。
 * 扫的时候绝不再持 mmap_lock，避免与 access_process_vm 内的 mmap_lock 互等。
 */
struct mh_xr {
	u64 start, end;
	u64 flags;
	u8  prio;               /* 0 = boot oat（ART 常量桩所在地）… 4 = 其它 */
	u8  priv;               /* 1 = 私有可写回（stub 只能落这里） */
};

/* 优先扫 ART 的 oat：`mov w0,#imm; ret` 这类常量返回桩都由 AOT 编译器生成在那里 */
static u8 mh_xr_prio(const char *n)
{
	if (!n || !n[0])
		return 4;
	if (mh_has_sub(n, "boot-framework") || mh_has_sub(n, "boot.art") ||
	    mh_has_sub(n, "boot.oat"))
		return 0;
	if (mh_has_suffix(n, ".oat"))
		return 1;
	if (mh_has_suffix(n, ".odex") || mh_has_suffix(n, ".art") ||
	    mh_has_suffix(n, ".vdex") || mh_has_suffix(n, ".dm"))
		return 2;
	if (mh_has_suffix(n, ".so"))
		return 3;
	return 4;
}

static const char *mh_vma_basename(struct vm_area_struct *v)
{
	if (!v->vm_file || !v->vm_file->f_path.dentry)
		return NULL;
	return v->vm_file->f_path.dentry->d_name.name;
}

static int mh_exec_ranges(int pid, struct mh_xr *out, int max)
{
	struct pid *p;
	struct task_struct *t;
	struct mm_struct *mm;
	struct vm_area_struct *v;
	int n = 0, i, j;

	p = find_get_pid(pid);
	if (!p)
		return -ESRCH;
	t = pid_task(p, PIDTYPE_PID);
	if (!t) { put_pid(p); return -ESRCH; }
	mm = get_task_mm(t);
	put_pid(p);
	if (!mm)
		return -ESRCH;          /* 内核线程没有 mm */

	if (!down_read_trylock(&mm->mmap_lock)) {
		mmput(mm);
		return -EAGAIN;         /* 稍后重试（不要线性退避到秒级） */
	}
	for (v = mm->mmap; v && n < max; v = v->vm_next) {
		if (!(v->vm_flags & VM_EXEC))
			continue;
		out[n].start = v->vm_start;
		out[n].end   = v->vm_end;
		out[n].flags = v->vm_flags;
		out[n].prio  = mh_xr_prio(mh_vma_basename(v));
		out[n].priv  = (v->vm_file && !(v->vm_flags & VM_SHARED)) ? 1 : 0;
		n++;
	}
	up_read(&mm->mmap_lock);
	mmput(mm);

	/* 插入排序：(prio, start) 升序。下一拍重排结果必须一致，续扫游标才不漂。 */
	for (i = 1; i < n; i++) {
		struct mh_xr key = out[i];

		for (j = i - 1; j >= 0; j--) {
			if (out[j].prio < key.prio ||
			    (out[j].prio == key.prio && out[j].start <= key.start))
				break;
			out[j + 1] = out[j];
		}
		out[j + 1] = key;
	}
	return n;
}

/* ============================ gadget / stub ============================ */

/* 把「常量返回」编码成 1~2 条指令。返回指令条数（不含 ret），负 = 不支持。 */
static int mh_encode_ret(const char *rec, u32 *insn)
{
	u16 tmpl = rd16(rec + R_TEMPLATE);
	u16 vkind = rd16(rec + R_VALUE_KIND);
	s64 val = (s64)rd64(rec + R_VALUE);
	u32 w;

	switch (tmpl) {
	case T_RET_TRUE:   insn[0] = INSN_MOVZ_W0(1); return 1;
	case T_RET_FALSE:
	case T_RET_ZERO:   insn[0] = INSN_MOVZ_W0(0); return 1;
	case T_RET_MINUS1: insn[0] = INSN_MOVN_W0(0); return 1;
	case T_RET_U32:
		if (vkind != VK_INT && vkind != VK_BOOL)
			return -EINVAL;
		w = (u32)val;
		if (val >= 0 && val <= 0xffff) {
			insn[0] = INSN_MOVZ_W0(w);
			return 1;
		}
		if (val < 0 && (w >> 16) == 0xffffu) {
			/* 高 16 位全 1：movn 一次到位（如 -7 → movn w0,#6） */
			insn[0] = INSN_MOVN_W0((~w) & 0xffffu);
			return 1;
		}
		/* 任意 u32：movz 低 16 位 + movk 高 16 位（12 字节，覆盖全 32 位） */
		insn[0] = INSN_MOVZ_W0(w & 0xffffu);
		insn[1] = INSN_MOVK_W0((w >> 16) & 0xffffu, 1);
		return 2;
	default:
		return -ENOSYS;         /* call_orig / log_args 还没实现 */
	}
}

static struct mh_ar_gc *mh_gc_get(int pid, u32 kind, const u32 *pw, u32 pn)
{
	int i, slot = -1;

	for (i = 0; i < MH_AR_MAX_GC; i++) {
		struct mh_ar_gc *g = &mh_ar_gc[i];

		/* 键必须是整条指令序列：stub 只看 pw[0] 时，0x10000 与 0x20000 会撞成同一个
		 * 缓存条目 → 第二条规则拿到第一条的值。*/ 
		if (g->used && g->pid == pid && g->kind == kind && g->pn == pn &&
		    !memcmp(g->pw, pw, pn * 4))
			return g;
		if (!g->used && slot < 0)
			slot = i;
	}
	if (slot < 0)
		return NULL;
	{
		struct mh_ar_gc *g = &mh_ar_gc[slot];

		memset(g, 0, sizeof(*g));
		g->used = 1;
		g->pid = pid;
		g->kind = kind;
		g->pn = pn;
		memcpy(g->pw, pw, pn * 4);
		return g;
	}
}

/* 记下「这个指令模式在这个 boot 里的地址」，供下一次 App 冷启直接用 */
static void mh_hint_put(const u32 *pw, u32 pn, u64 addr)
{
	int i, slot = -1;

	for (i = 0; i < MH_AR_MAX_HINT; i++) {
		if (mh_ar_hint[i].used && mh_ar_hint[i].pn == pn &&
		    !memcmp(mh_ar_hint[i].pw, pw, pn * 4)) {
			mh_ar_hint[i].addr = addr;
			return;
		}
		if (!mh_ar_hint[i].used && slot < 0)
			slot = i;
	}
	if (slot < 0)
		slot = 0;               /* 满了就覆盖第 0 条 */
	mh_ar_hint[slot].used = 1;
	mh_ar_hint[slot].pn = pn;
	mh_ar_hint[slot].addr = addr;
	memcpy(mh_ar_hint[slot].pw, pw, pn * 4);
}

/* 提示地址必须**现场回读校验**：不看就用的风险是往一个已经变义的地址写 entry */
static u64 mh_hint_get(int pid, const u32 *pw, u32 pn)
{
	u8 back[16];
	int i;

	for (i = 0; i < MH_AR_MAX_HINT; i++) {
		if (!mh_ar_hint[i].used || mh_ar_hint[i].pn != pn)
			continue;
		if (memcmp(mh_ar_hint[i].pw, pw, pn * 4))
			continue;
		if (mh_xmm(pid, (unsigned long)mh_ar_hint[i].addr, back, (int)(pn * 4), 0) !=
		    (int)(pn * 4))
			continue;
		if (memcmp(back, pw, pn * 4))
			continue;               /* 该地址在这个进程里不是这段代码 → 弃用 */
		return mh_ar_hint[i].addr;
	}
	return 0;
}

/* 跨 tick 续扫。返回 1 = 找到，0 = 还需要下一拍，2 = 扫完了（或到认命上限）没有 */
static int mh_gadget_step(struct mh_ar_gc *gc)
{
	struct mh_xr xr[MH_AR_MAX_XR];
	unsigned long budget = MH_GC_BUDGET;
	u32 plen = gc->pn * 4;
	u8 *buf;
	int n, rc = 0;

	buf = kmalloc(MH_GC_CHUNK, GFP_KERNEL);
	if (!buf)
		return 2;
	n = mh_exec_ranges(gc->pid, xr, MH_AR_MAX_XR);
	if (n == -EAGAIN) {
		kfree(buf);
		return 0;               /* mmap_lock 抢不到：下一拍再来，不算扫完 */
	}
	if (n <= 0) {
		kfree(buf);
		return 2;               /* 目标已死：这一条等新 pid 重新开始 */
	}

	for (;;) {
		u64 a;
		u32 len;
		int got, k;

		if (budget == 0)
			break;
		if (gc->rng >= (u32)n) { rc = 2; break; }
		if (!gc->pos)
			gc->pos = xr[gc->rng].start;
		if (gc->pos >= xr[gc->rng].end) {
			gc->rng++;
			gc->pos = 0;
			continue;
		}
		if (gc->scanned >= MH_GC_CAP) { rc = 2; break; }

		a = gc->pos;
		len = (u32)MH_GC_CHUNK;
		if (a + len > xr[gc->rng].end)
			len = (u32)(xr[gc->rng].end - a);
		if (len > budget)
			len = (u32)budget;
		got = mh_xmm(gc->pid, (unsigned long)a, buf, (int)len, 0);
		if (got <= 0) {
			gc->pos = xr[gc->rng].end;      /* 整段读不动：跳过这个 vma */
			continue;
		}
		gc->scanned += got;
		budget -= (unsigned long)got;

		for (k = 0; k + (int)plen <= got; k += 4) {
			if (!memcmp(buf + k, gc->pw, plen)) {
				gc->addr = a + k;
				gc->state = 1;
				pr_info("%s: AUTO gadget pat=%08x/%u addr=%llx scanned=%lluK\n",
					TAG, gc->pw[0], gc->pn, gc->addr, gc->scanned >> 10);
				mh_hint_put(gc->pw, gc->pn, gc->addr);
				kfree(buf);
				return 1;
			}
		}
		/* 前进时保留 plen-4 字节重叠：否则模式恰好跨块边界就漏了 */
		if (got > (int)plen)
			gc->pos += (u64)(got - (int)plen + 4);
		else
			gc->pos = xr[gc->rng].end;
	}
	kfree(buf);
	if (rc == 2)
		gc->state = 2;
	return rc;
}

/* 在目标私有 r-xp 段写代码并回读校验；写不进就换下一个候选 */
static int mh_try_code(int pid, u64 at, const u32 *insn, u32 nbytes)
{
	u8 back[16];
	u32 zb[4] = { 0, 0, 0, 0 };

	if (mh_xmm(pid, (unsigned long)at, (void *)insn, (int)nbytes, 1) != (int)nbytes)
		return -EIO;
	if (mh_xmm(pid, (unsigned long)at, back, (int)nbytes, 0) != (int)nbytes)
		return -EIO;
	if (memcmp(back, insn, nbytes)) {
		mh_xmm(pid, (unsigned long)at, zb, (int)nbytes, 1);     /* 校验不过就尽量恢复原样 */
		return -EIO;
	}
	mh_flush_icache(pid, (unsigned long)at, nbytes);
	return 0;
}

/*
 * 在目标自己的「私有 + file-backed + 可执行」段页尾 slack 里生成 stub（D4：不新增 vma）。
 * 两级搜索：① vma 末尾 16 字节全 0（最安全的段尾填充）
 *           ② 最后一页里任意 4 字节对齐的 16 字节全 0 跑（.text 尾部对齐填充）
 * 每处都先写后回读，写不进换下一个。全找不到返回 0 → MH_E_STUB_FAIL。
 */
static u64 mh_stub_place(int pid, const u32 *insn, u32 nbytes)
{
	struct mh_xr xr[MH_AR_MAX_XR];
	int n, i, tier;
	u8 buf[16];

	n = mh_exec_ranges(pid, xr, MH_AR_MAX_XR);
	if (n <= 0)
		return 0;

	for (tier = 0; tier < 2; tier++) {
		for (i = 0; i < n; i++) {
			u64 at;

			if (!xr[i].priv)
				continue;
			if (xr[i].end - xr[i].start < 0x2000)
				continue;
			if (tier == 0) {
				at = xr[i].end - 16;
				if (mh_xmm(pid, (unsigned long)at, buf, 16, 0) != 16)
					continue;
				if (!mh_all_zero(buf, 16))
					continue;
				if (!mh_try_code(pid, at, insn, nbytes))
					return at;
			} else {
				u64 base = xr[i].end - PAGE_SIZE;

				for (at = xr[i].end - 16;
				     at + 16 <= xr[i].end && at >= base; at -= 4) {
					if (mh_xmm(pid, (unsigned long)at, buf, 16, 0) != 16)
						break;
					if (!mh_all_zero(buf, 16))
						continue;
					if (!mh_try_code(pid, at, insn, nbytes))
						return at;
				}
			}
		}
	}
	return 0;
}

/*
 * 取「常量返回」目标地址：先现成 gadget（结构面零新增），再 stub。
 * 返回 0 并写 *out；-EAGAIN = gadget 扫描还没扫完（下一拍继续，**不算错误**）。
 */
static int mh_target_for(int pid, const u32 *pw, u32 pn, u64 *out)
{
	struct mh_ar_gc *gc;
	int rc;

	gc = mh_gc_get(pid, 0, pw, pn);
	if (!gc)
		return MH_E_NO_SLOT;    /* 缓存表满：按槽位不可用上报，不静默 */
	if (gc->state == 1) {
		*out = gc->addr;
		return 0;
	}
	/* N4：上一轮的扫描结果先试（同 boot 的 boot oat 地址对所有 app 进程相同），
	 * 回读校验通过就不用再扫 6 MB。 */
	{
		u64 hint = mh_hint_get(pid, pw, pn);

		if (hint) {
			gc->addr = hint;
			gc->state = 1;
			*out = hint;
			return 0;
		}
	}
	if (gc->state == 0) {
		rc = mh_gadget_step(gc);
		if (rc == 1) {
			*out = gc->addr;
			return 0;
		}
		if (rc == 0)
			return -EAGAIN;
	}

	/* 扫完（或到认命上限）没有现成 gadget → 生成 stub */
	gc = mh_gc_get(pid, 1, pw, pn);
	if (!gc)
		return MH_E_NO_SLOT;
	if (gc->state == 1) {
		*out = gc->addr;
		return 0;
	}
	{
		u64 at = mh_stub_place(pid, pw, pn);

		if (!at)
			return MH_E_STUB_FAIL;
		gc->addr = at;
		gc->state = 1;
		pr_info("%s: AUTO stub %llx insn=%u cmd=%08x %08x %08x\n",
			TAG, at, pn, pw[0], pw[1], pw[2]);
		*out = at;
		return 0;
	}
}

/* ============================ 槽位辅助 ============================ */
static void mh_slot_fill(int i, int pkgi, int pid, u32 idx, u32 kind, u32 state,
			 u64 addr, u64 old64, u32 old32)
{
	struct mh_ar_slot *s = &mh_ar_slot[i];

	s->used = 1;
	s->pkg = pkgi;
	s->pid = pid;
	s->idx = idx;
	s->kind = kind;
	s->state = state;
	s->target_addr = addr;
	s->old64 = old64;
	s->old32 = old32;
}

static int mh_slot_revert(struct mh_ar_slot *s)
{
	int w;

	if (!s->used || !s->state || s->pid <= 0)
		return 0;
	if (s->kind == 1) {             /* entry：写回旧 8 字节 */
		u8 nb[8];

		wr64(nb, s->old64);
		w = mh_xmm(s->pid, (unsigned long)s->target_addr, nb, 8, 1);
		if (w == 8) {
			mh_flush_icache(s->pid, (unsigned long)s->target_addr, 8);
			s->state = 0;
			return 1;
		}
		return 0;
	}
	{
		u32 ov = s->old32;

		w = mh_xmm(s->pid, (unsigned long)s->target_addr, &ov, 4, 1);
		if (w == 4) {
			s->state = 0;
			return 1;
		}
	}
	return 0;
}

/* 目标 pid 还活着吗（死了就丢槽位，不必还原：整个 mm 都没了） */
static int mh_pid_alive(int pid)
{
	struct pid *p = find_get_pid(pid);
	int ok;

	if (!p)
		return 0;
	ok = pid_task(p, PIDTYPE_PID) ? 1 : 0;
	put_pid(p);
	return ok;
}

/* ============================ 施加一条 ============================ */
/* N10：写前校验。没写 expect_orig 就放行（flags bit3 未置）。 */
static int mh_expect_ok(int pid, u64 addr, u32 avail, const char *rec, const char *what)
{
	u16 rflags = rd16(rec + R_FLAGS);
	u16 elen = rd16(rec + R_EXPECT_LEN);
	u8 cur[8];
	u32 len;
	int got;

	if (!(rflags & RFLAG_HAS_EXPECT) || elen == 0)
		return 0;
	if (elen > 8)
		elen = 8;
	len = (avail && avail < elen) ? avail : elen;
	got = mh_xmm(pid, (unsigned long)addr, cur, (int)len, 0);
	if (got != (int)len)
		return MH_E_SHORT_READ;
	if (!memcmp(cur, rec + R_EXPECT, len))
		return 0;
	pr_info("%s: AUTO E_ORIG_MISMATCH %s pid=%d addr=%llx expect=%02x%02x%02x%02x%02x%02x%02x%02x got=%02x%02x%02x%02x%02x%02x%02x%02x\n",
		TAG, what, pid, addr,
		((const u8 *)rec + R_EXPECT)[0], ((const u8 *)rec + R_EXPECT)[1],
		((const u8 *)rec + R_EXPECT)[2], ((const u8 *)rec + R_EXPECT)[3],
		((const u8 *)rec + R_EXPECT)[4], ((const u8 *)rec + R_EXPECT)[5],
		((const u8 *)rec + R_EXPECT)[6], ((const u8 *)rec + R_EXPECT)[7],
		cur[0], cur[1], cur[2], cur[3], cur[4], cur[5], cur[6], cur[7]);
	return MH_E_ORIG_MISMATCH;
}

static int mh_apply_one(int pid, int pkgi, u32 idx)
{
	struct mh_ar_pkg *pk = &mh_ar_pkg[pkgi];
	const char *rec = pk->blob + HDR_SIZE + (size_t)idx * REC_SIZE;
	u16 kind = rd16(rec + R_KIND);
	u16 action = rd16(rec + R_ACTION);
	char cls[80], mth[64], sig[40];
	struct mh_art_res res;
	int slot = -1, i, rc;

	/* 已经是「已施加」或「已拒绝」的 (pkg,pid,rule) 就跳过，绝不重复写 */
	for (i = 0; i < MH_AR_MAX_SLOT; i++) {
		struct mh_ar_slot *s = &mh_ar_slot[i];

		if (s->used && s->pkg == pkgi && s->idx == idx && s->pid == pid)
			return 0;
		if (!s->used && slot < 0)
			slot = i;
	}
	if (slot < 0) {
		pk->errors++;
		pk->last_err = MH_E_NO_SLOT;
		return MH_E_NO_SLOT;
	}

	fld(rec, R_CLASS, 64, cls, sizeof(cls));
	fld(rec, R_NAME, 64, mth, sizeof(mth));
	fld(rec, R_SIG, 32, sig, sizeof(sig));
	/* 规则表里存的是 `com/x/Y`（profile 原样写法）；解析层认 JNI 描述符 `Lcom/x/Y;`。
	 * 在这里补 L 和 ;，别指望解析层猜。 */
	if (cls[0] && cls[0] != 'L') {
		char d[72];
		int cl = strlen(cls);

		if (cl + 3 <= (int)sizeof(cls)) {
			d[0] = 'L';
			memcpy(d + 1, cls, cl);
			d[cl + 1] = ';';
			d[cl + 2] = '\0';
			memcpy(cls, d, cl + 3);
		}
	}

	rc = mh_art_resolve(pid, cls, mth, sig, &res);
	if (rc)
		goto fail;

	if (action == A_FORCE_RETURN && kind == K_METHOD) {
		u32 pw[3];
		u64 target;
		int nw;

		if (res.entry == 0) {
			rc = MH_E_SHORT_READ;   /* 解析层没读到有效 entry：别往 0 上写 */
			goto fail;
		}
		nw = mh_encode_ret(rec, pw);
		if (nw < 0) {
			rc = nw;
			goto fail;
		}
		pw[nw] = INSN_RET;              /* 结尾统一 ret */
		nw++;

		rc = mh_expect_ok(pid, res.am + MH_AM_ENTRY, 8, rec, "entry");
		if (rc)
			goto refuse;

		rc = mh_target_for(pid, pw, (u32)nw, &target);
		if (rc)
			goto fail;              /* -EAGAIN 也在 fail 里被静默放过 */

		if (res.entry == target) {      /* 已经是目标值 */
			mh_slot_fill(slot, pkgi, pid, idx, 1, 1, res.am + MH_AM_ENTRY,
				     res.entry, 0);
			pk->skipped++;
			mh_ar_stat.skipped++;
			return 0;
		}
		{
			u8 nb[8];
			int w;

			wr64(nb, target);
			w = mh_xmm(pid, (unsigned long)(res.am + MH_AM_ENTRY), nb, 8, 1);
			if (w != 8) {
				rc = (w < 0) ? w : -EIO;
				goto fail;
			}
			mh_flush_icache(pid, (unsigned long)(res.am + MH_AM_ENTRY), 8);
		}
		mh_slot_fill(slot, pkgi, pid, idx, 1, 1, res.am + MH_AM_ENTRY,
			     res.entry, 0);
	} else if (action == A_SET_FIELD && kind == K_FIELD) {
		u32 off = rd32(rec + R_OFFSET);
		u64 val = rd64(rec + R_VALUE);
		u32 nv = (u32)val;
		u8 cur[4];
		int got;

		if (off == 0xffffffffu) {
			rc = -EINVAL;
			goto fail;
		}
		rc = mh_expect_ok(pid, res.klass + off, 4, rec, "field");
		if (rc)
			goto refuse;

		got = mh_xmm(pid, (unsigned long)(res.klass + off), cur, 4, 0);
		if (got != 4) {
			rc = (got < 0) ? got : MH_E_SHORT_READ;
			goto fail;
		}
		if (rd32(cur) == nv) {
			mh_slot_fill(slot, pkgi, pid, idx, 0, 1, res.klass + off,
				     0, rd32(cur));
			pk->skipped++;
			mh_ar_stat.skipped++;
			return 0;
		}
		got = mh_xmm(pid, (unsigned long)(res.klass + off), &nv, 4, 1);
		if (got != 4) {
			rc = (got < 0) ? got : -EIO;
			goto fail;
		}
		mh_slot_fill(slot, pkgi, pid, idx, 0, 1, res.klass + off, 0, rd32(cur));
	} else {
		rc = -ENOSYS;                   /* kind/action 组合未实现 */
		goto fail;
	}

	pk->applied++;
	pk->last_rule = idx;
	mh_ar_stat.applied++;
	mh_ar_stat.last_pid = pid;
	mh_ar_stat.last_rule = idx;
	pr_info("%s: AUTO pkg=%s rule=%u pid=%d %s.%s%s applied=%u pkg_applied=%u\n",
		TAG, pk->name, idx, pid, cls, mth, sig,
		mh_ar_stat.applied, pk->applied);
	return 0;

refuse:
	/* expect_orig 不符：拒写，并把这个 (pkg,pid,rule) 标成拒绝态不再重试（D28） */
	mh_slot_fill(slot, pkgi, pid, idx,
		     (action == A_FORCE_RETURN) ? 1 : 0, 2, 0, 0, 0);
	pk->errors++;
	pk->last_err = rc;
	mh_ar_stat.errors++;
	mh_ar_stat.err = rc;
	pr_info("%s: AUTO pkg=%s rule=%u pid=%d FAIL rc=%d %s (refused)\n",
		TAG, pk->name, idx, pid, rc, mh_errname(rc));
	return rc;

fail:
	if (rc == -EAGAIN)
		return rc;                      /* 「还在扫」不是错误，别计数别刷日志 */
	pk->errors++;
	pk->last_err = rc;
	mh_ar_stat.errors++;
	mh_ar_stat.err = rc;
	if (mh_ar_stat.errors <= 8 || (mh_ar_stat.errors % 200) == 0)
		pr_info("%s: AUTO pkg=%s rule=%u pid=%d FAIL rc=%d %s\n",
			TAG, pk->name, idx, pid, rc, mh_errname(rc));
	return rc;
}

/* ============================ 轮询扫描 ============================ */
static int mh_comm_eq(const struct task_struct *t, const char *want)
{
	int n = strlen(want), i;

	if (n <= 0 || n > 15)
		return 0;
	for (i = 0; i < n; i++)
		if (t->comm[i] != want[i])
			return 0;
	return t->comm[n] == '\0';
}

static int mh_find_pid(const char *pkg)
{
	struct task_struct *t;
	int pid = 0;

	rcu_read_lock();
	for_each_process(t) {
		if (t->flags & PF_KTHREAD)
			continue;
		if (!mh_comm_eq(t, pkg))
			continue;
		pid = task_pid_nr(t);
		if (pid)
			break;
	}
	rcu_read_unlock();
	return pid;
}

static void mh_ar_sweep(void)
{
	int i;

	/* 进程换了 / 退出了：旧槽位作废（mm 已消失，没什么可还原的）*/
	mutex_lock(&mh_ar_lock);
	for (i = 0; i < MH_AR_MAX_SLOT; i++) {
		if (mh_ar_slot[i].used && mh_ar_slot[i].pid > 0 &&
		    !mh_pid_alive(mh_ar_slot[i].pid)) {
			mh_ar_slot[i].used = 0;
			mh_ar_slot[i].state = 0;
		}
	}
	mutex_unlock(&mh_ar_lock);
}

static void mh_ar_scan(void)
{
	int p;
	u32 i;

	/* 整趟扫描持锁（阻塞等，不用 trylock）：blob 可能正被 ruleload 换掉，
	 * 不持锁读到一半就是 use-after-free。代价是 CLI 下发时最多等一拍（≤ 百毫秒级）。 */
	mutex_lock(&mh_ar_lock);
	for (p = 0; p < MH_AR_MAX_PKG; p++) {
		struct mh_ar_pkg *pk = &mh_ar_pkg[p];

		if (!pk->used || !pk->blob)
			continue;

		for (i = 0; i < pk->nrules; i++) {
			const char *rec = pk->blob + HDR_SIZE + (size_t)i * REC_SIZE;
			char pkg[64];
			int pid;

			if (!(rd16(rec + R_FLAGS) & RFLAG_ENABLED))
				continue;
			fld(rec, R_PROCESS, 64, pkg, sizeof(pkg));
			if (!pkg[0])
				memcpy(pkg, pk->name, sizeof(pkg));
			if (!pkg[0])
				continue;

			pid = mh_find_pid(pkg);
			if (!pid)
				continue;
			mh_ar_stat.scanned++;
			mh_apply_one(pid, p, i);
		}
	}
	mutex_unlock(&mh_ar_lock);
}

/*
 * 为什么是 kthread 不是 timer：
 * 定时器回调跑在**软中断上下文**，而施加路径会 kmalloc(GFP_KERNEL)、拿 mutex、
 * 走 access_process_vm（可能拿 mmap_lock 并触发页回收）。实测代价：软中断里触发
 * zram 换入 → kernel BUG at mm/zsmalloc.c:1265（zs_map_object 的 BUG_ON(in_interrupt())）
 * → 整机重启。所以重活必须在进程上下文，只有内核线程能满足。
 */
static int mh_ar_thread(void *unused)
{
	u32 n = 0;

	(void)unused;
	while (!kthread_should_stop()) {
		msleep(MH_AR_POLL_MS);
		if (kthread_should_stop())
			break;
		mh_ar_stat.ticks++;
		if ((++n % 50) == 0)
			mh_ar_sweep();
		mh_ar_scan();
	}
	return 0;
}

/* ============================ 槽位装载/卸载（N9） ============================ */
static int mh_pkg_index(const char *pkg)
{
	int i;

	for (i = 0; i < MH_AR_MAX_PKG; i++)
		if (mh_ar_pkg[i].used && !strcmp(mh_ar_pkg[i].name, pkg))
			return i;
	return -1;
}

static int mh_pkg_revert_items(int pkgi)
{
	int i, done = 0;

	for (i = 0; i < MH_AR_MAX_SLOT; i++) {
		struct mh_ar_slot *s = &mh_ar_slot[i];

		if (!s->used || s->pkg != pkgi)
			continue;
		if (mh_slot_revert(s))
			done++;
		s->used = 0;
	}
	if (pkgi >= 0 && pkgi < MH_AR_MAX_PKG)
		mh_ar_pkg[pkgi].reverts += done;
	mh_ar_stat.reverts += done;
	return done;
}

/* 按 pkg 卸载一个槽位（ioctl 36 / 空表加载都走这里）。返回还原条数，负 = 错误。 */
int mh_auto_unload_pkg(const char *pkg)
{
	int pkgi, done, i;
	u32 nrules = 0;
	char name[64];

	if (!pkg || !pkg[0])
		return -EINVAL;

	mutex_lock(&mh_ar_lock);
	pkgi = mh_pkg_index(pkg);
	if (pkgi < 0) {
		mutex_unlock(&mh_ar_lock);
		return MH_E_PKG_NOT_FOUND;
	}
	nrules = mh_ar_pkg[pkgi].nrules;
	memcpy(name, mh_ar_pkg[pkgi].name, sizeof(name));
	done = mh_pkg_revert_items(pkgi);
	kfree(mh_ar_pkg[pkgi].blob);
	memset(&mh_ar_pkg[pkgi], 0, sizeof(mh_ar_pkg[pkgi]));
	for (i = 0; i < MH_AR_MAX_GC; i++)
		mh_ar_gc[i].used = 0;           /* 缓存跟着表走，避免串到别的表 */
	{
		u32 tot = 0;

		for (i = 0; i < MH_AR_MAX_PKG; i++)
			tot += mh_ar_pkg[i].nrules;
		mh_ar_stat.nrules = tot;
	}
	mutex_unlock(&mh_ar_lock);

	pr_info("%s: AUTO unload pkg=%s rules=%u reverted=%d\n",
		TAG, name, nrules, done);
	return done;
}

/* 用户态把整段 blob 交进来。返回装入的规则条数（>=0），负 = 错误码。 */
int mh_auto_load(const void __user *ubuf, u32 len)
{
	u8 hdr[HDR_SIZE];
	char pkg[64];
	char *blob;
	u32 nrules, rbytes, total, crc_expect, crc_got;
	int pkgi, i;

	if (!ubuf || len < HDR_SIZE || len > 1024 * 1024)
		return -EINVAL;
	if (copy_from_user(hdr, ubuf, HDR_SIZE))
		return -EFAULT;
	if (memcmp(hdr, "MHRT", 4) != 0)
		return -71;                     /* E_BAD_MAGIC */
	if (rd16(hdr + 4) != REC_VERSION)
		return -72;                     /* E_BAD_VERSION */
	if (rd16(hdr + 6) != HDR_SIZE || rd32(hdr + 0x10) != REC_SIZE)
		return -74;                     /* E_BAD_SIZE：header/rule_size 不自洽 */
	nrules = rd32(hdr + REC_COUNT_OFF);
	total = rd32(hdr + REC_TOTAL_OFF);
	rbytes = rd32(hdr + REC_RULES_BYTES);
	if (nrules > (u32)MH_AR_MAX_RULES || rbytes != HDR_SIZE + nrules * REC_SIZE ||
	    total < nrules || HDR_SIZE + total * REC_SIZE > len)
		return -74;                 /* E_INCONSISTENT */
	fld((const char *)hdr, HDR_PKG_OFF, 64, pkg, sizeof(pkg));
	if (!pkg[0])
		return -74;                 /* N9：没有 pkg 名就区分不了槽位 */

	blob = kmalloc(len, GFP_KERNEL);
	if (!blob)
		return -ENOMEM;
	if (copy_from_user(blob, ubuf, len)) {
		kfree(blob);
		return -EFAULT;
	}
	crc_expect = rd32(hdr + REC_CRC32);
	/* CRC32 覆盖整个 records 区（包括 disabled 记录），不只看生效的那几条 */
	crc_got = mh_crc32((const u8 *)blob + HDR_SIZE, total * REC_SIZE);
	if (crc_expect != crc_got) {
		kfree(blob);
		return -75;                 /* E_BAD_CRC */
	}
	for (i = 0; i < (int)nrules; i++) {
		if (!(rd16(blob + HDR_SIZE + (size_t)i * REC_SIZE + R_FLAGS) & RFLAG_ENABLED)) {
			kfree(blob);
			return -76;         /* E_NOT_ENABLED */
		}
	}

	/* N9：nrules == 0 的空表 = 「卸载这个 pkg」的同义动作（还原 + 清槽），
	 * 这样不改 main.c 的 ioctl 路由、不改 mhctl，也能把某个 pkg 单独撤掉。 */
	if (nrules == 0) {
		int done;

		kfree(blob);
		done = mh_auto_unload_pkg(pkg);
		if (done == MH_E_PKG_NOT_FOUND)
			return 0;           /* 本来就没有：幂等成功 */
		if (done < 0)
			return done;
		pr_info("%s: auto unload by empty table pkg=%s reverted=%d\n", TAG, pkg, done);
		return 0;
	}

	mutex_lock(&mh_ar_lock);
	pkgi = mh_pkg_index(pkg);
	if (pkgi < 0) {
		int k;

		for (k = 0; k < MH_AR_MAX_PKG; k++) {
			if (!mh_ar_pkg[k].used) {
				pkgi = k;
				break;
			}
		}
		if (pkgi < 0) {
			mutex_unlock(&mh_ar_lock);
			kfree(blob);
			return MH_E_NO_SLOT;
		}
	} else {
		/* 同名表整槽替换：先还原旧表施加过的项，再换 blob */
		mh_pkg_revert_items(pkgi);
		kfree(mh_ar_pkg[pkgi].blob);
		memset(&mh_ar_pkg[pkgi], 0, sizeof(mh_ar_pkg[pkgi]));
	}
	{
		struct mh_ar_pkg *pk = &mh_ar_pkg[pkgi];

		pk->used = 1;
		strscpy(pk->name, pkg, sizeof(pk->name));
		pk->blob = blob;
		pk->len = len;
		pk->nrules = nrules;
		pk->total = total;
	}
	for (i = 0; i < MH_AR_MAX_GC; i++)
		mh_ar_gc[i].used = 0;           /* 新表的 gadget 缓存从头来 */
	{
		u32 tot = 0;

		for (i = 0; i < MH_AR_MAX_PKG; i++)
			tot += mh_ar_pkg[i].nrules;
		mh_ar_stat.nrules = tot;
	}
	mutex_unlock(&mh_ar_lock);

	pr_info("%s: auto load pkg=%s rules=%u (%u bytes, crc32=%08x)\n",
		TAG, pkg, nrules, rbytes, crc_got);
	return (int)nrules;
}

/* ============================ 启停 ============================ */
int mh_auto_start(void)
{
	if (mh_ar_task)
		return 0;
	mh_ar_task = kthread_run(mh_ar_thread, NULL, "mh_poller");
	if (IS_ERR(mh_ar_task)) {
		int rc = PTR_ERR(mh_ar_task);

		mh_ar_task = NULL;
		mh_ar_stat.err = rc;
		return rc;
	}
	mh_ar_armed = 1;
	mh_ar_stat.armed = 1;
	pr_info("%s: auto engine started (kthread pid=%d poll=%dms)\n",
		TAG, mh_ar_task->pid, MH_AR_POLL_MS);
	return 0;
}

void mh_auto_stop(void)
{
	struct task_struct *t = mh_ar_task;

	if (!t)
		return;
	mh_ar_task = NULL;
	mh_ar_armed = 0;
	mh_ar_stat.armed = 0;
	kthread_stop(t);        /* 只能在别的上下文里调，不能从自己线程里调 */
}

/* 还原全部已施加项（对应 mhctl revert，跨所有 pkg 槽） */
int mh_auto_revert(void)
{
	int i, done = 0;

	mh_auto_stop();
	mutex_lock(&mh_ar_lock);
	for (i = 0; i < MH_AR_MAX_SLOT; i++) {
		if (mh_slot_revert(&mh_ar_slot[i]))
			done++;
		mh_ar_slot[i].used = 0;
	}
	mh_ar_stat.reverts += done;
	mutex_unlock(&mh_ar_lock);
	mh_auto_start();
	return done;
}

void mh_auto_stat(struct mh_astat *out)
{
	if (!out)
		return;
	memcpy(out, &mh_ar_stat, sizeof(*out));
}

int mh_auto_armed(void) { return mh_ar_armed; }

void mh_auto_exit(void)
{
	int i;

	mh_auto_stop();
	mutex_lock(&mh_ar_lock);
	memset(mh_ar_slot, 0, sizeof(mh_ar_slot));
	memset(mh_ar_gc, 0, sizeof(mh_ar_gc));
	for (i = 0; i < MH_AR_MAX_PKG; i++) {
		kfree(mh_ar_pkg[i].blob);
		memset(&mh_ar_pkg[i], 0, sizeof(mh_ar_pkg[i]));
	}
	mh_ar_stat.nrules = 0;
	mutex_unlock(&mh_ar_lock);
}

/* ============================ ioctl 分发 ============================ */
int mh_auto_cmd(unsigned int nr, unsigned long arg)
{
	switch (nr) {
	case MH_IOCTL_AUTOLOAD: {
		struct mh_blob_req req;
		int n;

		if (copy_from_user(&req, (const void __user *)arg, sizeof(req)))
			return -EFAULT;
		if (req.len < HDR_SIZE || req.len > 1024 * 1024)
			return -EINVAL;
		n = mh_auto_load((const void __user *)req.ptr, req.len);
		if (n < 0)
			return n;
		mh_auto_start();
		return n;
	}
	case MH_IOCTL_AUTOSTART:
		return mh_auto_start();
	case MH_IOCTL_AUTOREVERT:
		return mh_auto_revert();      /* 内部自己拿 mh_ar_lock，这里不要再拿 */
	case MH_IOCTL_AUTOSTAT: {
		struct mh_astat st;

		mh_auto_stat(&st);
		/* 只拷 CLI 侧那 44 字节：结构体往后加字段不会把 CLI 的栈打穿 */
		if (copy_to_user((void __user *)arg, &st, MH_ASTAT_USER_LEN))
			return -EFAULT;
		return 0;
	}
	case MH_IOCTL_UNLOAD_PKG: {          /* N9：arg = pkg C 字符串（用户态指针） */
		char pkg[64];
		long got;

		if (!arg)
			return -EINVAL;
		memset(pkg, 0, sizeof(pkg));
		got = strncpy_from_user(pkg, (const char __user *)arg, sizeof(pkg) - 1);
		if (got < 0)
			return -EFAULT;
		return mh_auto_unload_pkg(pkg);
	}
	default:
		return -EINVAL;
	}
}
