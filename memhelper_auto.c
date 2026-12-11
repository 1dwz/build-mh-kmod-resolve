/*
 * memhelper_auto.c — 重启后无人干预自动施加（T3 的执行侧）
 *
 * 设计约束（全部来自 AGENTS.md，不许违反）：
 *   D15/D22：内核不读盘、不解 JSON。规则表由用户态一次性进程（mhctl）通过 ioctl 交进来，
 *            内核只拿到一段字节 blob（header 256 B + records N*512 B，格式见 docs/rule-table.md），
 *            校验 magic/version/crc32 后整段留在内核内存里，不持有任何用户态指针。
 *   D29    ：不开任何端口、不建 socket。
 *   D14    ：不用 execve、不挂 exec 事件。这里用「定时器 + for_each_process 认 comm」，
 *            所需符号 init_task / init_timer_key / mod_timer / del_timer_sync 全部实测已导出。
 *   零用户态常驻：施加完全发生在内核定时器里；用户态只在开机跑一次 load 就退出。
 *
 * 施加动作（D16 优先级）：
 *   action=1 force_return → A2：把 ArtMethod.entry_point_ 指向目标自身 r-xp 段里**现成的**
 *                            `movz w0,#imm16 ; ret` gadget（不新增可执行映射，结构面无痕迹）。
 *                            没有这样的 gadget 就报 E_NO_GADGET，不退回 mmap。
 *   action=0 set_field    → A1：字段直写（Class 基址 + offset，4 字节）。
 *
 * 依赖 src/memhelper_resolve.c（按名字解析）：
 *   mh_art_resolve(pid, cls, mth, sig, &res)
 * 依赖 src/memhelper_main.c：
 *   mh_xmm(pid, addr, buf, len, write)   —— access_process_vm 包装
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/timer.h>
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
#include <linux/pid.h>

#include "memhelper_auto.h"
#include "memhelper_resolve.h"

/* ============================ blob 布局（docs/rule-table.md） ============================ */
#define HDR_SIZE        256
#define REC_SIZE        512
#define REC_COUNT_OFF   0x08
#define REC_TOTAL_OFF   0x18
#define REC_RULES_BYTES 0x14
#define REC_CRC32       0x28
#define REC_MAGIC_STR   "MHRT"          /* 头 4 字节原样比较，不走端序 */
#define REC_VERSION     1

/* header 0x50 起 64 字节 pkg */
#define HDR_PKG_OFF     0x50

/* record 字段偏移 */
#define R_KIND      0x014
#define R_ACTION    0x016
#define R_TEMPLATE  0x01c
#define R_FLAGS     0x01e
#define R_VALUE_LEN 0x020
#define R_VALUE_KIND 0x024
#define R_OFFSET    0x028
#define R_RULE_INDEX 0x030
#define R_VALUE     0x038
#define R_EXPECT    0x040
#define R_CLASS     0x050
#define R_NAME      0x090
#define R_SIG       0x0d0
#define R_PROCESS   0x170

#define RFLAG_ENABLED 0x0001

#define K_FIELD  0
#define K_METHOD 1
#define A_SET_FIELD    0
#define A_FORCE_RETURN 1
#define T_RET_TRUE   0
#define T_RET_FALSE  1
#define T_RET_ZERO   2
#define T_RET_MINUS1 3
#define T_RET_U32    4
#define VK_INT 2

/* 我们识别的 gadget 编码：movz/movn w0,#imm16 ; ret  */
#define INSN_MOVZ_W0(i) (0x52800000u | (((u32)(i) & 0xffff) << 5))
#define INSN_MOVN_W0(i) (0x12800000u | (((u32)(i) & 0xffff) << 5))
#define INSN_RET        0xd65f03c0u

#define MH_AR_MAX_RULES 16

/* ============================== 内部状态 ============================== */
struct mh_ar_slot {
	int  used;
	u32  idx;                 /* 规则下标 */
	u32  kind;                /* 0=field 1=force_return */
	int  pid;                 /* 施加到哪个 pid */
	u64  target_addr;         /* field: Class+off；fr: entry 字段地址 */
	u64  new_val;             /* fr: gadget 地址 */
	u32  old32;               /* field: 旧 4 字节 */
	u64  old64;               /* fr: 旧 entry */
	u32  state;               /* 0=idle 1=applied */
};

static char            *mh_ar_blob;
static u32              mh_ar_nrules;
static int              mh_ar_armed;
static struct task_struct *mh_ar_task;
static struct mh_astat  mh_ar_stat;
static DEFINE_MUTEX(mh_ar_lock);
static struct mh_ar_slot mh_ar_slot[MH_AR_MAX_RULES];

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

static const char *rec_at(u32 i) { return mh_ar_blob + HDR_SIZE + (size_t)i * REC_SIZE; }

/* ============================ r-xp 区段快照 ============================
 * down_read / mmap_read_lock 在本机不可用（rwsem_down_read_slowpath 未导出），
 * 只有 down_read_trylock 导出的。所以：拿锁 -> 抄一份可执行区段 -> 放锁 -> 再去读内存。
 * 扫的时候绝不再持 mmap_lock，避免与 access_process_vm 内的 mmap_lock 互等。
 */
#define MH_MAX_XRANGES 24
struct mh_xr { u64 start, end; };

static int mh_exec_ranges(int pid, struct mh_xr *out, int max)
{
	struct pid *p;
	struct task_struct *t;
	struct mm_struct *mm;
	struct vm_area_struct *v;
	int n = 0;

	p = find_get_pid(pid);
	if (!p)
		return -3;              /* ESRCH */
	t = pid_task(p, PIDTYPE_PID);
	if (!t) { put_pid(p); return -3; }
	mm = get_task_mm(t);
	put_pid(p);
	if (!mm)
		return -2;              /* 内核线程没有 mm */

	if (!down_read_trylock(&mm->mmap_lock)) {
		mmput(mm);
		return -11;             /* EAGAIN：稍后重试 */
	}
	for (v = mm->mmap; v && n < max; v = v->vm_next) {
		if (!(v->vm_flags & VM_EXEC))
			continue;
		out[n].start = v->vm_start;
		out[n].end   = v->vm_end;
		n++;
	}
	up_read(&mm->mmap_lock);
	mmput(mm);
	return n;
}

/* 在目标全部 r-xp 区段里找 8 字节模式（movz/movn w0,#imm ; ret），返回首个命中地址 */
static u64 mh_scan_gadget(int pid, u64 pat, unsigned long cap_bytes)
{
	struct mh_xr xr[MH_MAX_XRANGES];
	u8 *buf;
	int n, i;
	unsigned long scanned = 0;
	u64 hit = 0;

	buf = kmalloc(PAGE_SIZE, GFP_KERNEL);
	if (!buf)
		return 0;

	n = mh_exec_ranges(pid, xr, MH_MAX_XRANGES);
	if (n <= 0)
		goto out;

	for (i = 0; i < n && !hit; i++) {
		u64 a;

		for (a = xr[i].start; a + 8 <= xr[i].end && scanned < cap_bytes; a += PAGE_SIZE) {
			u32 len = PAGE_SIZE;
			int got;

			if (a + len > xr[i].end)
				len = (u32)(xr[i].end - a);
			if (a + len > xr[i].end)
				break;
			got = mh_xmm(pid, a, buf, len, 0);
			if (got <= 0)
				continue;
			scanned += got;
			{
				int k;
				for (k = 0; k + 8 <= got; k += 4) {
					u64 vv = rd64(buf + k);
					if (vv == pat) {
						hit = a + k;
						break;
					}
				}
			}
		}
	}
out:
	kfree(buf);
	return hit;
}

/* 由 template+value 算出要用的 gadget 编码（8 字节小端：movz/movn w0 ; ret） */
static int mh_pat_for_rule(const char *rec, u64 *out_pat)
{
	u16 tmpl = rd16(rec + R_TEMPLATE);
	u16 vkind = rd16(rec + R_VALUE_KIND);
	s64 val = (s64)rd64(rec + R_VALUE);
	u32 insn;

	switch (tmpl) {
	case T_RET_TRUE:  insn = INSN_MOVZ_W0(1); break;
	case T_RET_FALSE:
	case T_RET_ZERO:  insn = INSN_MOVZ_W0(0); break;
	case T_RET_MINUS1: insn = INSN_MOVN_W0(0); break;
	case T_RET_U32:
		if (vkind != VK_INT)
			return -22;
		if (val < 0)
			insn = INSN_MOVN_W0((u32)(~val) & 0xffff);
		else if (val <= 0xffff)
			insn = INSN_MOVZ_W0((u32)val);
		else
			return -34;     /* ERANGE：>16 位常量需要多条指令，本版本不支持 */
		break;
	default:
		return -38;             /* ENOSYS：其它模板未实现 */
	}
	*out_pat = (u64)insn | ((u64)INSN_RET << 32);
	return 0;
}

/* ============================ 施加一条 ============================ */
static int mh_apply_one(int pid, u32 idx)
{
	const char *rec = rec_at(idx);
	u16 kind = rd16(rec + R_KIND);
	u16 action = rd16(rec + R_ACTION);
	char cls[64], mth[64], sig[40];
	struct mh_art_res res;
	int slot = -1, i, rc;

	for (i = 0; i < MH_AR_MAX_RULES; i++) {
		if (mh_ar_slot[i].used && mh_ar_slot[i].idx == idx && mh_ar_slot[i].pid == pid)
			return 0;               /* 已对这个 pid 施加过 */
		if (!mh_ar_slot[i].used && slot < 0)
			slot = i;
	}
	if (slot < 0)
		return -28;                     /* ENOSPC */

	fld(rec, R_CLASS, 64, cls, sizeof(cls));
	fld(rec, R_NAME, 64, mth, sizeof(mth));
	fld(rec, R_SIG, 32, sig, sizeof(sig));
	/* 规则表里存的是 `com/x/Y`（profile 的原样写法）；
	 * 解析层认的是 JNI 描述符 `Lcom/x/Y;`。在这里补上 L 和 ;，别指望解析层猜。 */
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
	if (rc) {
		mh_ar_stat.err = rc;
		mh_ar_stat.errors++;
		return rc;
	}

	if (action == A_FORCE_RETURN && kind == K_METHOD) {
		u64 pat, gadget;

		rc = mh_pat_for_rule(rec, &pat);
		if (rc) {
			mh_ar_stat.err = rc;
			mh_ar_stat.errors++;
			return rc;
		}
		if (res.entry == 0) {
			/* 防御：解析层没读到有效 entry 时不要往 0 上写 */
			mh_ar_stat.err = -5;
			mh_ar_stat.errors++;
			return -5;
		}
		gadget = mh_scan_gadget(pid, pat, 192UL * 1024 * 1024);
		if (!gadget) {
			mh_ar_stat.err = -42;   /* E_NO_GADGET */
			mh_ar_stat.errors++;
			return -42;
		}
		if (res.entry == gadget) {
			mh_ar_slot[slot].used = 1;
			mh_ar_slot[slot].idx = idx;
			mh_ar_slot[slot].pid = pid;
			mh_ar_slot[slot].state = 1;
			mh_ar_stat.skipped++;
			return 0;
		}
		mh_ar_slot[slot].target_addr = res.am + 0x18;
		mh_ar_slot[slot].old64 = res.entry;
		mh_ar_slot[slot].new_val = gadget;
		{
			u8 nb[8];
			int w;
			wr64(nb, gadget);
			w = mh_xmm(pid, res.am + 0x18, nb, 8, 1);
			if (w != 8) {
				rc = w < 0 ? w : -5;
				mh_ar_stat.err = rc;
				mh_ar_stat.errors++;
				return rc;
			}
		}
	} else if (action == A_SET_FIELD && kind == K_FIELD) {
		u32 off = rd32(rec + R_OFFSET);
		s64 val = (s64)rd64(rec + R_VALUE);
		u8 cur[4];
		u32 nv = (u32)val;
		int got;

		if (off == 0xffffffffu)
			return -22;
		got = mh_xmm(pid, res.klass + off, cur, 4, 0);
		if (got != 4) {
			rc = got < 0 ? got : -5;
			mh_ar_stat.err = rc;
			mh_ar_stat.errors++;
			return rc;
		}
		mh_ar_slot[slot].target_addr = res.klass + off;
		mh_ar_slot[slot].old32 = rd32(cur);
		if (mh_ar_slot[slot].old32 == nv) {
			mh_ar_slot[slot].used = 1;
			mh_ar_slot[slot].idx = idx;
			mh_ar_slot[slot].pid = pid;
			mh_ar_slot[slot].state = 1;
			mh_ar_stat.skipped++;
			return 0;
		}
		got = mh_xmm(pid, res.klass + off, &nv, 4, 1);
		if (got != 4) {
			rc = got < 0 ? got : -5;
			mh_ar_stat.err = rc;
			mh_ar_stat.errors++;
			return rc;
		}
	} else {
		mh_ar_stat.err = -38;
		mh_ar_stat.errors++;
		return -38;
	}

	mh_ar_slot[slot].used = 1;
	mh_ar_slot[slot].idx = idx;
	mh_ar_slot[slot].pid = pid;
	mh_ar_slot[slot].state = 1;
	mh_ar_stat.applied++;
	mh_ar_stat.last_pid = pid;
	mh_ar_stat.last_rule = idx;
	pr_info("memhelper: AUTO   rule=%u pid=%d %s.%s%s applied=%u\n",
		idx, pid, cls, mth, sig, mh_ar_stat.applied);
	return 0;
}

/* ============================ 定时扫描 ============================ */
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

static void mh_ar_scan(void)
{
	u32 i;

	for (i = 0; i < mh_ar_nrules; i++) {
		const char *rec = rec_at(i);
		char pkg[64];
		struct task_struct *t;

		if (!(rd16(rec + R_FLAGS) & RFLAG_ENABLED))
			continue;
		fld(rec, R_PROCESS, 64, pkg, sizeof(pkg));
		if (!pkg[0])
			fld(mh_ar_blob, HDR_PKG_OFF, 64, pkg, sizeof(pkg));
		if (!pkg[0])
			continue;

		rcu_read_lock();
		for_each_process(t) {
			int pid;

			if (!mh_comm_eq(t, pkg))
				continue;
			pid = task_pid_nr(t);
			if (!pid)
				continue;
			mh_ar_stat.scanned++;
			rcu_read_unlock();

			if (mutex_trylock(&mh_ar_lock)) {
				int arc = mh_apply_one(pid, i);
				if (arc && mh_ar_stat.errors <= 3)
					pr_info("memhelper: AUTO   rule=%u pid=%d FAIL rc=%d\n",
						i, pid, arc);
				mutex_unlock(&mh_ar_lock);
			}
			rcu_read_lock();
			break;          /* 一条规则一轮只处理一个 pid */
		}
		rcu_read_unlock();
	}
}

/*
 * 为什么是 kthread 不是 timer：
 * 定时器回调跑在**软中断上下文**，而施加路径会 kmalloc(GFP_KERNEL)、
 * 拿 mutex、走 access_process_vm（可能拿 mmap_lock 并触发页回收）。
 * 实测代价：软中断里触发 zram 换入 → 内核 BUG at mm/zsmalloc.c:1265
 * （zs_map_object 里 `BUG_ON(in_interrupt())`）→ 整机重启。
 * 所以定时器只负责“该干活了”，真正干活必须在进程上下文 —— 用内核线程。
 */
static int mh_ar_thread(void *unused)
{
	(void)unused;
	while (!kthread_should_stop()) {
		msleep(1000);
		if (kthread_should_stop())
			break;
		mh_ar_stat.ticks++;
		mh_ar_scan();
	}
	return 0;
}

/* ============================ 对外接口 ============================ */

/* 用户态把整段 blob 交进来。返回装入的规则条数，负 = 错误码。 */
int mh_auto_load(const void __user *ubuf, u32 len)
{
	u8 hdr[HDR_SIZE];
	char *blob;
	u32 nrules, rbytes, total, crc_expect, crc_got;
	int rc = 0;

	if (!ubuf || len < HDR_SIZE || len > 1024 * 1024)
		return -22;
	if (copy_from_user(hdr, ubuf, HDR_SIZE))
		return -14;
	if (memcmp(hdr, "MHRT", 4) != 0)
		return -71;                     /* E_BAD_MAGIC */
	if (rd16(hdr + 4) != REC_VERSION)
		return -72;                     /* E_BAD_VERSION */
	nrules = rd32(hdr + REC_COUNT_OFF);
	total = rd32(hdr + REC_TOTAL_OFF);
	rbytes = rd32(hdr + REC_RULES_BYTES);
	if (nrules == 0 || nrules > MH_AR_MAX_RULES || rbytes != HDR_SIZE + nrules * REC_SIZE ||
	    total < nrules || HDR_SIZE + total * REC_SIZE > len)
		return -74;                     /* E_INCONSISTENT */

	blob = kmalloc(len, GFP_KERNEL);
	if (!blob)
		return -12;
	if (copy_from_user(blob, ubuf, len)) {
		kfree(blob);
		return -14;
	}
	crc_expect = rd32(hdr + REC_CRC32);
	/* CRC32 覆盖整个 records 区（包括 disabled 记录），不只看生效的那几条 */
	crc_got = mh_crc32((const u8 *)blob + HDR_SIZE, total * REC_SIZE);
	if (crc_expect != crc_got) {
		kfree(blob);
		return -75;                     /* E_BAD_CRC */
	}

	mutex_lock(&mh_ar_lock);
	kfree(mh_ar_blob);
	mh_ar_blob = blob;
	mh_ar_nrules = nrules;
	memset(mh_ar_slot, 0, sizeof(mh_ar_slot));
	{
		u32 i;
		for (i = 0; i < nrules; i++) {
			if (!(rd16(blob + HDR_SIZE + (size_t)i * REC_SIZE + R_FLAGS) & RFLAG_ENABLED)) {
				rc = -76;       /* E_NOT_ENABLED */
				break;
			}
		}
	}
	mh_ar_stat.nrules = rc ? 0 : nrules;
	mh_ar_stat.err = rc;
	mutex_unlock(&mh_ar_lock);
	if (rc)
		return rc;
	pr_info("memhelper: auto load %u rules (%u bytes, crc32=%08x)\n", nrules, rbytes, crc_got);
	return (int)nrules;
}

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
	pr_info("memhelper: auto engine started (kthread pid=%d)\n", mh_ar_task->pid);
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

/* 还原全部已施加项（对应 mhctl revert） */
int mh_auto_revert(void)
{
	int i, done = 0;

	mh_auto_stop();
	mutex_lock(&mh_ar_lock);
	for (i = 0; i < MH_AR_MAX_RULES; i++) {
		struct mh_ar_slot *s = &mh_ar_slot[i];
		if (!s->used || !s->state || !s->pid)
			continue;
		if (s->new_val) {               /* force_return：写回旧 entry */
			u8 nb[8];
			int w;
			wr64(nb, s->old64);
			w = mh_xmm(s->pid, s->target_addr, nb, 8, 1);
			if (w == 8) done++;
		} else {                        /* set_field：写回旧 4 字节 */
			u32 ov = s->old32;
			int w = mh_xmm(s->pid, s->target_addr, &ov, 4, 1);
			if (w == 4) done++;
		}
		s->state = 0;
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
	mh_auto_stop();
	memset(mh_ar_slot, 0, sizeof(mh_ar_slot));
	kfree(mh_ar_blob);
	mh_ar_blob = NULL;
	mh_ar_nrules = 0;
}

/* ============================ ioctl 分发 ============================ */
int mh_auto_cmd(unsigned int nr, unsigned long arg)
{
	switch (nr) {
	case MH_IOCTL_AUTOLOAD: {
		struct mh_blob_req req;
		int n;

		if (copy_from_user(&req, (const void __user *)arg, sizeof(req)))
			return -14;
		if (req.len < 256 || req.len > 1024 * 1024)
			return -22;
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
		if (copy_to_user((void __user *)arg, &st, sizeof(st)))
			return -14;
		return 0;
	}
	default:
		return -22;
	}
}
