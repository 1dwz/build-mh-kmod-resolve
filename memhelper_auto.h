/* memhelper_auto.h — 规则表自动施加引擎（T3 执行侧）的对外接口与共享类型 */
#ifndef MEMHELPER_AUTO_H
#define MEMHELPER_AUTO_H

#include <linux/types.h>

/* 自动施加运行统计。mhctl stat <pkg> 直接把它摊成一行 JSON。 */
struct mh_astat {
	u32 armed;      /* 1 = 定时器在跑 */
	u32 nrules;     /* 已装规则数（来自 blob header） */
	u32 ticks;      /* 定时器轮次 */
	u32 scanned;    /* 累计扫过的 matching task 次数 */
	u32 applied;    /* 累计成功施加次数（跨 pid） */
	u32 errors;     /* 累计失败次数 */
	u32 skipped;    /* 已是目标值而跳过的次数 */
	u32 reverts;    /* 还原成功条数 */
	s32 err;        /* 最后一次错误码（0 = 无） */
	s32 last_pid;
	u32 last_rule;
};

/* 按名字解析的结果（src/memhelper_resolve.c 填） */
struct mh_art_res {
	u64 klass;      /* mirror::Class 地址 */
	u64 am;         /* ArtMethod 地址 */
	u64 entry;      /* 当前 entry_point_from_quick_compiled_code_ */
};

/* 自动施加引擎的 ioctl（接在按名字定位 25/26/27 之后） */
#define MH_IOCTL_AUTOLOAD    28      /* arg = struct mh_blob_req*，交一遍完整规则表 */
#define MH_IOCTL_AUTOSTAT    29      /* arg = struct mh_astat*，取统计 */
#define MH_IOCTL_AUTOREVERT  30      /* arg = 0，还原全部已施加项（返回还原条数） */
#define MH_IOCTL_AUTOSTART   31      /* arg = 0，确保定时器在跑 */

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
void mh_auto_stat(struct mh_astat *out);
int  mh_auto_armed(void);
void mh_auto_exit(void);

/* ioctl 分发入口（memhelper_main.c 的 mh_ioctl 里一行调用） */
int  mh_auto_cmd(unsigned int nr, unsigned long arg);

#endif /* MEMHELPER_AUTO_H */
