/* memhelper_auto.h — 规则表自动施加引擎（T3 执行侧）的对外接口与共享类型
 *
 * 2026-12-12 晚：打磨 N4/N5/N9/N10 之后的契约
 *   N4  轮询 100 ms（kthread，绝不用 timer —— 软中断上下文会触发 zsmalloc BUG）
 *   N5  返回值不再受 16 位限制：先找现成的「常量返回」gadget，找不到再在目标自己的
 *       私有 r-xp 段尾 slack 生成 `movz/movk w0 ; ret`（8 或 12 字节，覆盖任意 u32）
 *   N9  4 个 pkg 槽位，按 header 里的 pkg 名区分；同名表整槽替换（先还原旧表施加项）
 *   N10 写前用 expect_orig 校验当前值，不符就拒写并报 MH_E_ORIG_MISMATCH(-4015)
 */
#ifndef MEMHELPER_AUTO_H
#define MEMHELPER_AUTO_H

#include <linux/types.h>

/* 自动施加运行统计。mhctl stat 直接把它摊成一行 JSON。
 * **字段顺序与大小被 CLI 硬编码**（src/mhctl/mhctl.c 的 struct mh_astat_u，44 字节）：
 * 只许往后加字段，并且 ioctl 29 只拷 44 字节；改布局等于让 CLI 的 copy_to_user 报 EFAULT。 */
struct mh_astat {
	u32 armed;      /* 1 = 内核线程在跑 */
	u32 nrules;     /* 已装规则数（所有 pkg 槽位合计） */
	u32 ticks;      /* 轮询轮次 */
	u32 scanned;    /* 累计扫过的 matching task 次数 */
	u32 applied;    /* 累计成功施加次数（跨 pid） */
	u32 errors;     /* 累计失败次数 */
	u32 skipped;    /* 已是目标值而跳过的次数 */
	u32 reverts;    /* 还原成功条数 */
	s32 err;        /* 最后一次错误码（0 = 无） */
	s32 last_pid;
	u32 last_rule;
};

/* ioctl 29 的拷贝长度：CLI 侧 struct 的大小，改了就是坏接口 */
#define MH_ASTAT_USER_LEN 44

/* 按名字解析的结果（src/memhelper_resolve.c 填） */
struct mh_art_res {
	u64 klass;      /* mirror::Class 地址 */
	u64 am;         /* ArtMethod 地址 */
	u64 entry;      /* 当前 entry_point_from_quick_compiled_code_ */
};

/* 自动施加引擎的 ioctl（接在按名字定位 25/26/27 之后） */
#define MH_IOCTL_AUTOLOAD    28      /* arg = struct mh_blob_req*，交一遍完整规则表（按 pkg 落槽） */
#define MH_IOCTL_AUTOSTAT    29      /* arg = struct mh_astat*，取统计 */
#define MH_IOCTL_AUTOREVERT  30      /* arg = 0，还原全部已施加项（返回还原条数） */
#define MH_IOCTL_AUTOSTART   31      /* arg = 0，确保内核线程在跑 */
/*
 * N9：按 pkg 卸载一个槽位（并还原它施加过的项）。
 * arg = 用户态 NUL 结尾的 pkg 字符串。
 * 返回 >=0：还原条数；<0：MH_E_PKG_NOT_FOUND / -EFAULT 等。
 *
 * 注意：编号 36 不在 memhelper_main.c 现在那条
 *   `_IOC_NR(cmd) >= MH_IOCTL_AUTOLOAD && _IOC_NR(cmd) <= MH_IOCTL_AUTOSTART`
 * 的路由区间里 —— 那一行不改成 `|| _IOC_NR(cmd) == MH_IOCTL_UNLOAD_PKG`，本 ioctl
 * 就会落到 switch 的 default 返回 -ENOTTY。内核侧已经实现并在 mh_auto_cmd 里分发。
 *
 * 无需改 main.c 也能验证槽位隔离的办法（已实测）：把某 pkg 的规则表换成 rule_count=0
 * 的空表 —— 语义等价于「卸载这个 pkg」（还原 + 清槽）。见 mh_auto_load()。
 */
#define MH_IOCTL_UNLOAD_PKG  36

/* 引擎独立错误码（-4015 起，接在 memhelper_resolve.h 的 -4014 之后）。
 * 要求：每个「为什么没生效」都能被单独归因，不许笼统 -EIO。 */
#define MH_E_ORIG_MISMATCH  (-4015)   /* expect_orig 与目标当前值不符 → 拒写（N10） */
#define MH_E_NO_SLOT        (-4016)   /* 施加项槽位表满 */
#define MH_E_PKG_NOT_FOUND  (-4017)   /* UNLOAD_PKG：这个 pkg 没有槽位 */
#define MH_E_STUB_FAIL      (-4018)   /* 目标没有可写的私有 r-xp slack，生成不了 stub */

/* 规则表 blob 的传输请求：内核不追用户态指针，copy 进来就完事 */
struct mh_blob_req {
	__u64 ptr;      /* 用户态 blob 首地址（header 256B + records） */
	__u32 len;      /* blob 总字节数（至少 header，最大 1 MiB） */
	__u32 pad;
};

int  mh_auto_load(const void __user *ubuf, u32 len);
int  mh_auto_start(void);
void mh_auto_stop(void);
int  mh_auto_revert(void);
int  mh_auto_unload_pkg(const char *pkg);
void mh_auto_stat(struct mh_astat *out);
int  mh_auto_armed(void);
void mh_auto_exit(void);

/* ioctl 分发入口（memhelper_main.c 的 mh_ioctl 里一行调用） */
int  mh_auto_cmd(unsigned int nr, unsigned long arg);

#endif /* MEMHELPER_AUTO_H */
