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

int  mh_auto_load(const void __user *ubuf, u32 len);
int  mh_auto_start(void);
void mh_auto_stop(void);
int  mh_auto_revert(void);
void mh_auto_stat(struct mh_astat *out);
int  mh_auto_armed(void);
void mh_auto_exit(void);

#endif /* MEMHELPER_AUTO_H */
