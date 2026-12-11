/*
 * memhelper_auto.c — 重启后无人干预自动施加（T3 的执行侧）
 *
 * 设计约束（全部来自 AGENTS.md，不许违反）：
 *   D15/D22：内核不读盘、不解 JSON。规则表由用户态一次性进程 memd/mhctl 通过 ioctl 交进来，
 *            存内核内存，落成定长数组（定长字段，不持有任何用户态指针）。
 *   D29    ：不开任何端口、不建 socket。
 *   D14    ：不用 execve / 不挂 hook 也行 —— 这里用「定时器 + for_each_process 认 comm」，
 *            比 kprobe 简单且不需要任何未导出符号（init_task / init_timer_key / mod_timer /
 *            del_timer_sync 全部实测已导出，见 goal-progress.md §导出符号基线）。
 *   零用户态常驻：施加完全发生在内核定时器里，用户态只在开机跑一次 load 就退出。
 *
 * 施加动作优先级（D16）：kind 决定走哪条
 *   MH_ACT_FORCE_RETURN   A2：改 ArtMethod.entry_point_ 指向目标自身 r-xp 段里现成的 gadget
 *   MH_ACT_SET_FIELD      A1：字段直写（Class 基址 + offset）
 *
 * 依赖 src/memhelper_resolve.c（按名字解析，见 mh_art.h）：
 *   mh_art_resolve(pid, cls, mth, sig, &res)   → Class* / ArtMethod* / 当前 entry
 *   mh_art_write_u64(pid, addr, val, &orig)    → 跨 mm 8 字节原子写，返回旧值
 *   mh_art_read(pid, addr, buf, len)           → 跨 mm 读
 * 这三条都由 mh_xmm（access_process_vm）实现，本文件不直接碰 access_process_vm。
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/timer.h>
#include <linux/jiffies.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/string.h>
#include <linux/mutex.h>
#include <linux/uaccess.h>
#include <linux/slab.h>

/* ============================ 对外 ABI ============================
 * 用户态（mhctl / mhcompile）按这个布局填，内核按这个布局读。
 * 全部定长，禁止任何指针字段 —— 内核不追用户态指针。
 */
#define MH_AR_MAX        8      /* 与 mh_patch[] 的容量对齐（mh_patch[8]） */
#define MH_AR_CLS       128
#define MH_AR_MTH        64
#define MH_AR_SIG        64
#define MH_AR_PKG        64

#define MH_ACT_FORCE_RETURN 1
#define MH_ACT_SET_FIELD    2

struct mh_arule {
	u32 index;
	char pkg[MH_AR_PKG];
	char cls[MH_AR_CLS];
	char mth[MH_AR_MTH];
	char sig[MH_AR_SIG];
	u32 kind;               /* MH_ACT_* */
	u32 value;              /* force_return：返回的 u32；set_field：写入值 */
	u64 field_off;          /* set_field：相对 Class 基址的字节偏移 */
	u64 redir;              /* force_return：目标函数里现成的 gadget 地址 */
	u32 redir_expect_len;   /* 用前先校验 gadget 处字节，防版本漂移 */
	u8  redir_expect[16];
	u32 pad;
};

struct mh_astat {
	u32 armed;              /* 1 = 自动施加已启动 */
	u32 nrules;             /* 已装规则数 */
	u32 ticks;              /* 定时器跑了多少轮 */
	u32 scanned;            /* 累计扫过多少个 task */
	u32 applied;            /* 累计成功施加次数（跨 pid，含重复施加） */
	u32 errors;             /* 累计失败次数（最后一次错误码见 err） */
	u32 skipped;            /* 已施加过、跳过次数 */
	u32 reverts;            /* 还原次数 */
	s32 err;                /* 最后一次错误码（0 = 无） */
	s32 last_pid;
	u32 last_rule;
};

/* ========================= 依赖解析层的原型 ========================= */
/* 由 src/memhelper_resolve.c 提供。返回 0 成功，负 = 错误码。 */
struct mh_art_res {
	u64 klass;      /* mirror::Class 地址 */
	u64 am;         /* ArtMethod 地址 */
	u64 entry;      /* 当前 entry_point_from_quick_compiled_code_ */
};
extern int mh_art_resolve(int pid, const char *cls, const char *mth,
			  const char *sig, struct mh_art_res *out);
extern int mh_art_read(int pid, u64 addr, void *buf, int len);
extern int mh_art_write_u64(int pid, u64 addr, u64 val, u64 *orig);
extern int mh_xmm(int pid, unsigned long addr, void *buf, int len, int write);

/* ============================== 状态 ============================== */
static struct mh_arule mh_ar[MH_AR_MAX];
static u64            mh_ar_state[MH_AR_MAX];    /* 每条规则当前施加状态 */
#define ST_IDLE     0
#define ST_APPLIED  1

static int            mh_ar_n;                   /* 已装规则数 */
static int            mh_ar_armed;
static struct timer_list mh_ar_timer;
static struct mh_astat   mh_ar_stat;
static DEFINE_MUTEX(mh_ar_lock);

/* 每条规则施加到哪个 pid + 旧值（还原用） */
static int mh_ar_pid[MH_AR_MAX];
static u64 mh_ar_orig[MH_AR_MAX];

/* ============================ 工具函数 ============================ */

/* 只取 comm 前 15 字节比较；comm 就是 TASK_COMM_LEN=16 */
static int mh_comm_is(struct task_struct *t, const char *want)
{
	int n = strlen(want);
	if (n <= 0 || n > 15)
		return 0;
	if (memcmp(t->comm, want, n) != 0)
		return 0;
	/* want 是前缀时要求下一个字节是 0，避免 "com.x" 误中 "com.xy" */
	return t->comm[n] == '\0';
}

/* 校验 gadget 处字节与存档一致（防版本漂移 / 防地址失效） */
static int mh_check_gadget(int pid, const struct mh_arule *r)
{
	u8 buf[16];
	int n, want;

	if (!r->redir || !r->redir_expect_len)
		return 0;               /* 没给校验就跳过这一道 */
	want = r->redir_expect_len > sizeof(buf) ? sizeof(buf) : r->redir_expect_len;
	n = mh_art_read(pid, r->redir, buf, want);
	if (n != want)
		return n < 0 ? n : -5;  /* E_SHORT */
	if (memcmp(buf, r->redir_expect, want) != 0)
		return -6;              /* E_GADGET_MISMATCH：版本漂了，拒绝写 */
	return 0;
}

/* 对一条规则施加（幂等：已经指向目标值就跳过） */
static int mh_apply_one(int pid, int idx)
{
	struct mh_arule *r = &mh_ar[idx];
	struct mh_art_res res;
	int rc;

	rc = mh_art_resolve(pid, r->cls, r->mth, r->sig, &res);
	if (rc) {
		mh_ar_stat.err = rc;
		mh_ar_stat.errors++;
		return rc;
	}

	if (r->kind == MH_ACT_FORCE_RETURN) {
		u64 orig = 0;

		if (!r->redir) {
			mh_ar_stat.err = -7;    /* E_NO_REDIR */
			mh_ar_stat.errors++;
			return -7;
		}
		if (res.entry == r->redir) {    /* 已经是目标值：幂等跳过 */
			mh_ar_state[idx] = ST_APPLIED;
			mh_ar_pid[idx] = pid;
			mh_ar_stat.skipped++;
			return 0;
		}
		rc = mh_check_gadget(pid, r);
		if (rc) {
			mh_ar_stat.err = rc;
			mh_ar_stat.errors++;
			return rc;
		}
		/* entry 字段地址 = am + 0x18（docs/art-layout.md 实证） */
		rc = mh_art_write_u64(pid, res.am + 0x18, r->redir, &orig);
		if (rc < 0) {
			mh_ar_stat.err = rc;
			mh_ar_stat.errors++;
			return rc;
		}
		mh_ar_orig[idx] = orig;
	} else if (r->kind == MH_ACT_SET_FIELD) {
		u8 cur[8];
		u64 val = r->value;
		u64 orig = 0;
		int n;

		n = mh_art_read(pid, res.klass + r->field_off, cur, 4);
		if (n != 4) {
			rc = n < 0 ? n : -5;
			mh_ar_stat.err = rc;
			mh_ar_stat.errors++;
			return rc;
		}
		memcpy(&orig, cur, 4);
		if ((u32)orig == r->value) {     /* 已经是目标值 */
			mh_ar_state[idx] = ST_APPLIED;
			mh_ar_pid[idx] = pid;
			mh_ar_stat.skipped++;
			return 0;
		}
		rc = mh_xmm(pid, res.klass + r->field_off, &val, 4, 1);
		if (rc != 4) {
			rc = rc < 0 ? rc : -5;
			mh_ar_stat.err = rc;
			mh_ar_stat.errors++;
			return rc;
		}
		mh_ar_orig[idx] = orig & 0xffffffffULL;
	} else {
		mh_ar_stat.err = -8;            /* E_BAD_KIND */
		mh_ar_stat.errors++;
		return -8;
	}

	mh_ar_state[idx] = ST_APPLIED;
	mh_ar_pid[idx] = pid;
	mh_ar_stat.applied++;
	mh_ar_stat.last_pid = pid;
	mh_ar_stat.last_rule = idx;
	return 0;
}

/* ========================= 定时器（自动施加引擎） ========================= */
static void mh_ar_scan(void)
{
	struct task_struct *t;
	int i, rc;

	if (!mh_ar_n)
		return;

	for (i = 0; i < mh_ar_n; i++) {
		struct mh_arule *r = &mh_ar[i];

		if (!r->pkg[0])
			continue;
		rcu_read_lock();
		for_each_process(t) {
			int pid;

			if (mh_ar_state[i] == ST_APPLIED &&
			    mh_ar_pid[i] == (int)task_pid_nr(t))
				continue;       /* 这一条已经对这个 pid 生效 */
			if (!mh_comm_is(t, r->pkg))
				continue;

			pid = task_pid_nr(t);
			if (!pid)
				continue;
			mh_ar_stat.scanned++;
			rcu_read_unlock();

			/* 解析 + 施加要走 access_process_vm，不能持 rcu */
			if (mutex_trylock(&mh_ar_lock)) {
				mh_apply_one(pid, i);
				mutex_unlock(&mh_ar_lock);
			}
			rcu_read_lock();
			break;          /* 每条规则一轮只处理一个 pid，下一轮再说 */
		}
		rcu_read_unlock();
	}
}

static void mh_ar_tick(struct timer_list *unused)
{
	if (!mh_ar_armed)
		return;
	mh_ar_stat.ticks++;
	mh_ar_scan();
	if (mh_ar_armed)
		mod_timer(&mh_ar_timer, jiffies + msecs_to_jiffies(1000));
}

/* ============================ 对外接口 ============================ */

/* 从一个用户态缓冲区装进规则表。返回装入条数，负 = 错误码。 */
int mh_auto_load(const void __user *ubuf, int n)
{
	struct mh_arule tmp[MH_AR_MAX];
	int i, rc = 0;

	if (n <= 0 || n > MH_AR_MAX)
		return -22;             /* -EINVAL */
	if (copy_from_user(tmp, ubuf, sizeof(struct mh_arule) * n))
		return -14;             /* -EFAULT */

	if (mutex_lock_interruptible(&mh_ar_lock))
		return -4;              /* -EINTR */

	memset(mh_ar, 0, sizeof(mh_ar));
	memset(mh_ar_state, 0, sizeof(mh_ar_state));
	memset(mh_ar_pid, 0, sizeof(mh_ar_pid));
	memset(mh_ar_orig, 0, sizeof(mh_ar_orig));
	mh_ar_n = n;

	for (i = 0; i < n; i++) {
		/* 硬性复制长度上限，防用户态塞不带 \0 的串 */
		memcpy(&mh_ar[i], &tmp[i], sizeof(struct mh_arule));
		mh_ar[i].pkg[MH_AR_PKG - 1] = '\0';
		mh_ar[i].cls[MH_AR_CLS - 1] = '\0';
		mh_ar[i].mth[MH_AR_MTH - 1] = '\0';
		mh_ar[i].sig[MH_AR_SIG - 1] = '\0';
		if (!mh_ar[i].pkg[0] || !mh_ar[i].cls[0]) {
			rc = -22;
			break;
		}
	}

	mh_ar_stat.nrules = n;
	mh_ar_stat.errors = 0;
	mh_ar_stat.err = 0;
	mutex_unlock(&mh_ar_lock);
	return rc ? rc : n;
}

int mh_auto_start(void)
{
	if (mh_ar_armed)
		return 0;
	timer_setup(&mh_ar_timer, mh_ar_tick, 0);
	mh_ar_armed = 1;
	mh_ar_stat.armed = 1;
	mod_timer(&mh_ar_timer, jiffies + msecs_to_jiffies(500));
	return 0;
}

void mh_auto_stop(void)
{
	if (!mh_ar_armed)
		return;
	mh_ar_armed = 0;
	del_timer_sync(&mh_ar_timer);
	mh_ar_stat.armed = 0;
}

/* 还原全部已施加规则（对应 mhctl revert） */
int mh_auto_revert(void)
{
	int i, done = 0;

	mh_auto_stop();
	mutex_lock(&mh_ar_lock);
	for (i = 0; i < mh_ar_n; i++) {
		if (mh_ar_state[i] != ST_APPLIED || !mh_ar_pid[i])
			continue;
		if (mh_ar[i].kind == MH_ACT_FORCE_RETURN) {
			u64 o = 0;
			if (mh_art_write_u64(mh_ar_pid[i], 0, 0, &o) == 0)
				done++;
			continue;
		}
		if (mh_ar[i].kind == MH_ACT_SET_FIELD) {
			u32 v = (u32)mh_ar_orig[i];
			if (mh_xmm(mh_ar_pid[i],
				   (unsigned long)(mh_ar[i].field_off), &v, 4, 1) == 4)
				done++;
		}
	}
	memset(mh_ar_state, 0, sizeof(mh_ar_state));
	memset(mh_ar_pid, 0, sizeof(mh_ar_pid));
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

int mh_auto_armed(void)
{
	return mh_ar_armed;
}
