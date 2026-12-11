// SPDX-License-Identifier: GPL-2.0
/*
 * memhelper_resolve.c —— 内核侧「按名字定位并施加」（ioctl 25 / 26 / 27）
 *
 * 目标：`mhctl resolve <pid> Lcom/x/Y; d ()I` 只给名字，内核自己算出
 *       Class* / ArtMethod* / entry_point_ 当前值；`applybyname` 直接把 entry 换掉。
 * 这样调用方（AI / agent）不需要事先在任何用户态工具里算地址（AGENTS.md D24）。
 *
 * ======================= 与 src/artwalk/artwalk.c 的关系 =======================
 * 逻辑是**搬过来的**，不是重写的：class_roots 链、mirror::String 解码、dex 名字解析、
 * heap 扫描判据、kRetired 跳过，逐条与 artwalk 一致（artwalk 已真机验证通过）。
 * 只换了两件事：
 *   1) 读目标内存：pread(/proc/<pid>/mem) → mh_xmm()（access_process_vm，唯一入口）
 *   2) 读目标映射：read(/proc/<pid>/maps) → 持有 mmap_lock 时遍历 mm->mmap，
 *      把 (start,end,prot,file 名) 拷进内核侧小表，**放锁之后**再做内存读取
 *      （access_process_vm 内部要 take mmap_lock，持锁嵌套会自锁）。
 *
 * ======================= 偏移出处（与 artwalk 注释块同源） =======================
 * ArtMethod（sizeof 0x20；AOSP android15-release art::ArtMethod）
 *   +0x00 declaring_class_ (GcRoot<Class>, 4B)      art_method.h:1093
 *   +0x04 access_flags_                             art_method.h:1099
 *   +0x08 dex_method_index_                         art_method.h:1104
 *   +0x0c method_index_ (u16)                       art_method.h:1111
 *   +0x10 ptr_sized_fields_.data_                   art_method.h:1136
 *   +0x18 ptr_sized_fields_.entry_point_from_quick_compiled_code_  art_method.h:1140
 * Class（sizeof 0x78）
 *   +0x00 klass_ +0x04 monitor_ +0x08 class_loader_ +0x10 dex_cache_
 *   +0x1c name_ +0x20 super_class_ +0x30 methods_ +0x40 access_flags_
 *   +0x48 class_size_ +0x54 dex_type_idx_ +0x70 status_
 *   （runtime/mirror/class.h:1449-1598 成员声明顺序）
 * mirror::String: count_ int32 @+0x08（低 1 位 = 0 → 8bit 紧凑），utf @+0x10
 * LengthPrefixedArray<ArtMethod>: size_ u32 @+0x00，元素 @+0x08，步长 0x20
 * art::Runtime::instance_   = libart 基址 + 0xC0D5B8（.dynsym 导出的 _ZN3art7Runtime9instance_E）
 * Runtime::class_linker_    = Runtime + 0x258
 * ClassLinker::class_roots_ = ClassLinker + 0xB4（4B 压缩引用；元素 @+0xC+idx*4，共 51 项）
 * 压缩引用：低 32 位零扩展，不加 heap base；TBI 顶字节必须先剥（否则 pread 的 off_t 溢出）
 * dex 解析：Class+0x10 dex_cache_ → DexCache+0x10 dex_file_(u64) → DexFile+0x08 begin_
 *           dex header: string_ids@0x38/0x3c、type_ids@0x40/0x44、proto_ids@0x48/0x4c、
 *                       method_ids@0x58/0x5c；method_id_item = 8B{u16 cls, u16 proto, u32 name_idx}
 *
 * ======================= 纪律 =======================
 * 零文件 API、零网络 API、零 kmalloc（大表用静态 BSS，模块本身就落在 vmalloc 区）：
 * 这样 verify_ko.py 的 UND 符号表不会因为本文件多出任何一个新符号。
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/types.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/pid.h>
#include <linux/mm.h>
#include <linux/fs.h>
#include <linux/dcache.h>
#include <linux/mutex.h>
#include <linux/uaccess.h>
#include <linux/processor.h>	/* cpu_relax */
#include <linux/string.h>

#include "memhelper_resolve.h"
#include "memhelper_hooks.h"	/* N7/N8：25 的 mux 转发目标 */

#define TAG "memhelper"

/* ---- ART 偏移（与 artwalk 第 313-332 行逐条对应） ---- */
#define MH_RT_INSTANCE_OFF	0x0C0D5B8UL
#define MH_RT_CLASS_LINKER	0x258UL
#define MH_CLN_CLASS_ROOTS	0xB4UL
#define MH_ROOTS_MAX		51
#define MH_CL_CLASS_LOADER	0x08
#define MH_CL_DEX_CACHE		0x10
#define MH_CL_NAME		0x1C
#define MH_CL_METHODS		0x30
#define MH_CL_SFIELDS		0x38	/* LengthPrefixedArray<ArtField>，静态字段描述符 */
#define MH_CL_IFIELDS		0x28	/* 同上，实例字段 */
#define MH_CL_ACCESS_FLAGS	0x40
#define MH_CL_SIZE		0x48
#define MH_CL_DEX_TYPE_IDX	0x54
#define MH_CL_STATUS		0x70
#define MH_AM_FLAGS		0x04
#define MH_AM_DEX_METHOD_IDX	0x08
#define MH_AM_METHOD_INDEX	0x0C
#define MH_AM_DATA		0x10
#define MH_AM_ENTRY		0x18
#define MH_AM_SIZE		0x20
#define MH_CLS_SIZE		0x78

#define MH_TBI			0x00FFFFFFFFFFFFFFULL

/* ---- vma 筛选表 ----
 * 目标进程实测有 6916 条 vma（每个线程 2~3 条 [anon:stack_and_tls]），全量表既浪费内存
 * 又会被截断（第一次上机就是这样：表满 2048 → libart 在 3952 行 → E_NO_LIBART）。
 * 所以一次遍历只留两类候选，各自有硬上界：
 *   heap：匿名 + 可读可写 + >= 2 MiB（ART 各个 heap space 一定是进程里最大的几块）
 *   exec：file-backed + 可执行（给 stub 找页尾 slack）
 * 而且**放锁之后**才读目标内存：access_process_vm 内部要 take mmap_lock，持锁嵌套会自锁。
 */
#define MH_MAX_HEAPV	16
#define MH_MAX_EXECV	16
#define MH_HEAPV_MIN	(2UL << 20)

struct mh_vma_ent {
	u64 start;
	u64 end;
	u32 prot;		/* 1=r 2=w 4=x */
	u8 has_file;
	u8 shared;		/* VM_SHARED：这种映射 FOLL_FORCE 写不进去，直接排除 */
	char name[40];		/* vm_file 的 d_name.name 前 39 字节 */
};

static struct mh_vma_ent mh_heapv[MH_MAX_HEAPV];
static int mh_heapv_cnt;
static struct mh_vma_ent mh_execv[MH_MAX_EXECV];
static int mh_execv_cnt;
static u64 mh_libart_base;
static u32 mh_vma_total;
static bool mh_vma_trunc;

/* ---- 扫描/字符串缓冲（凭 mutex 串行，所以可以安全复用） ---- */
#define MH_SCAN_CHUNK	262144
#define MH_SCAN_CAP	(768UL << 20)	/* 单次 resolve 的 heap 扫描上限（超了报 scanned_mb 供归因） */

static u8 mh_scanbuf[MH_SCAN_CHUNK];
static u8 mh_strbuf[640];
static u32 mh_dxw[28];

/* ---- 锚点缓存（每个 pid 一次 resolve 时重算） ---- */
struct mh_anchor {
	int pid;
	u64 libart;
	u64 runtime;
	u64 cl;
	u64 roots;
	u32 class_class;
};

static struct mh_anchor g;

/* ---- 已施加补丁的存档（RESTORE 用） ---- */
#define MH_MAX_ARCHIVE 8

#define MH_FKIND_ENTRY	0	/* am = ArtMethod，存 8 字节 entry */
#define MH_FKIND_FIELD	1	/* am = 字段值地址，存 4 字节 */

struct mh_arch {
	int pid;
	u64 am;
	u64 orig;
	u32 kind;
	u32 old32;
	u8 used;
};

static struct mh_arch mh_archives[MH_MAX_ARCHIVE];
static DEFINE_MUTEX(mh_res_lock);

/* ========================= 字符串工具（不引 str*，避免新增 UND 符号） ========================= */
static int mh_slen(const char *s)
{
	int n = 0;

	while (s[n])
		n++;
	return n;
}

static bool mh_same(const char *a, const char *b)
{
	while (*a && *a == *b) {
		a++;
		b++;
	}
	return *a == 0 && *b == 0;
}

static void mh_scpy(char *d, const char *s, int cap)
{
	int i = 0;

	if (cap <= 0)
		return;
	while (s[i] && i < cap - 1) {
		d[i] = s[i];
		i++;
	}
	d[i] = 0;
}

/* "Lcom/foo/Bar;" → "com.foo.Bar"（原地改写；不是 descriptor 就原样保留） */
static void mh_desc_to_dot(char *s)
{
	int i, n = 0;
	char t[MH_NM_CLS_MAX + 8];

	if (s[0] != 'L')
		return;
	for (i = 1; s[i] && s[i] != ';' && n < (int)sizeof(t) - 1; i++)
		t[n++] = (s[i] == '/') ? '.' : s[i];
	t[n] = 0;
	for (i = 0; i <= n; i++)
		s[i] = t[i];
}

/*
 * 宽松匹配：want = "com.qihoo.magic.Membership"，cand = "com.qihoo.magic.account.Membership"
 * 判据 = 包名前缀逐字相同 且 简单类名（最后一段）相同。
 * 用途：同一个类在不同加固版本里被挪进子包时不必让调用方猜；命中会在回执里标 loose=1。
 */
static bool mh_loose_match(const char *cand, const char *want)
{
	int wl = mh_slen(want), cl = mh_slen(cand), k, dot = -1, sl;

	for (k = wl - 1; k >= 0; k--) {
		if (want[k] == '.') {
			dot = k;
			break;
		}
	}
	if (dot <= 0 || cl < dot + 1)
		return false;
	for (k = 0; k < dot; k++)
		if (cand[k] != want[k])
			return false;
	if (cand[dot] != '.')
		return false;
	sl = wl - dot - 1;
	if (sl <= 0 || cl < sl)
		return false;
	for (k = 0; k < sl; k++)
		if (cand[cl - sl + k] != want[dot + 1 + k])
			return false;
	return true;
}

/* ========================= 读目标内存（唯一入口 mh_xmm） ========================= */
static int mh_rd(int pid, u64 a, void *b, u32 n)
{
	a &= MH_TBI;
	return mh_xmm(pid, (unsigned long)a, b, (int)n, 0);
}

static int mh_wr(int pid, u64 a, void *b, u32 n)
{
	a &= MH_TBI;
	return mh_xmm(pid, (unsigned long)a, b, (int)n, 1);
}

static u32 mh_r32(int pid, u64 a)
{
	u32 v = 0;

	if (mh_rd(pid, a, &v, 4) != 4)
		return 0;
	return v;
}

static u64 mh_r64(int pid, u64 a)
{
	u64 v = 0;

	if (mh_rd(pid, a, &v, 8) != 8)
		return 0;
	return v;
}

static u16 mh_r16(int pid, u64 a)
{
	u16 v = 0;

	if (mh_rd(pid, a, &v, 2) != 2)
		return 0;
	return v;
}

/* ========================= vma 表 ========================= */
static bool mh_name_has(const char *hay, const char *needle);

/* 降序插值，表满就丢掉最小的（heap space 一定是最大的那几块，所以这条规则够用） */
static void mh_keep_largest(struct mh_vma_ent *arr, int *cnt, int cap,
			    const struct mh_vma_ent *e)
{
	int i, n = *cnt, k;
	u64 sz = e->end - e->start;

	for (i = 0; i < n; i++) {
		if (sz > arr[i].end - arr[i].start)
			break;
	}
	if (i >= cap)
		return;
	if (n < cap)
		n++;
	for (k = n - 1; k > i; k--)
		arr[k] = arr[k - 1];
	arr[i] = *e;
	*cnt = n;
}

static void mh_sort_by_start(struct mh_vma_ent *arr, int n)
{
	int i, j;

	for (i = 1; i < n; i++) {
		struct mh_vma_ent t = arr[i];

		for (j = i - 1; j >= 0 && arr[j].start > t.start; j--)
			arr[j + 1] = arr[j];
		arr[j + 1] = t;
	}
}

static int mh_scan_vmas(int pid)
{
	struct pid *p;
	struct task_struct *t;
	struct mm_struct *mm;
	struct vm_area_struct *v;
	int i;

	mh_heapv_cnt = 0;
	mh_execv_cnt = 0;
	mh_libart_base = 0;
	mh_vma_total = 0;
	mh_vma_trunc = false;

	p = find_get_pid(pid);
	if (!p)
		return MH_E_NO_TASK;
	t = pid_task(p, PIDTYPE_PID);
	if (!t) {
		put_pid(p);
		return MH_E_NO_TASK;
	}
	mm = get_task_mm(t);
	put_pid(p);
	if (!mm)
		return MH_E_NO_TASK;

	for (i = 0; i < 200; i++) {
		if (down_read_trylock(&mm->mmap_lock))
			break;
		cpu_relax();
	}
	if (i == 200) {
		mmput(mm);
		return -EAGAIN;
	}

	for (v = mm->mmap; v; v = v->vm_next) {
		struct mh_vma_ent e;
		u64 size;

		if (++mh_vma_total > 200000) {	/* 硬上界，防止病态进程拖死 ioctl */
			mh_vma_trunc = true;
			break;
		}
		e.start = v->vm_start;
		e.end = v->vm_end;
		e.prot = 0;
		if (v->vm_flags & VM_READ)
			e.prot |= 1;
		if (v->vm_flags & VM_WRITE)
			e.prot |= 2;
		if (v->vm_flags & VM_EXEC)
			e.prot |= 4;
		e.has_file = v->vm_file ? 1 : 0;
		e.shared = (v->vm_flags & VM_SHARED) ? 1 : 0;
		e.name[0] = 0;
		if (v->vm_file) {
			const unsigned char *nm =
				v->vm_file->f_path.dentry->d_name.name;

			if (nm) {
				int k = 0;

				while (nm[k] && k < (int)sizeof(e.name) - 1) {
					e.name[k] = (char)nm[k];
					k++;
				}
				e.name[k] = 0;
			}
		}
		if (e.end <= e.start)
			continue;
		size = e.end - e.start;

		/* libart 基址 = 地址最低的那条 libart.so 映射（= artwalk find_libart 的第一个命中） */
		if (e.has_file && !mh_libart_base && mh_name_has(e.name, "libart.so"))
			mh_libart_base = e.start;

		/* stub slack 候选：file-backed、私有、可执行段 */
		if (e.has_file && !e.shared && (e.prot & 4) && size >= 0x2000)
			mh_keep_largest(mh_execv, &mh_execv_cnt, MH_MAX_EXECV, &e);

		/* heap 候选：匿名 + 可读可写 + 大块 */
		if (!e.has_file && (e.prot & 3) == 3 && size >= MH_HEAPV_MIN)
			mh_keep_largest(mh_heapv, &mh_heapv_cnt, MH_MAX_HEAPV, &e);
	}
	up_read(&mm->mmap_lock);
	mmput(mm);

	/* 按地址升序扫，与 artwalk（按 maps 顺序）一致 */
	mh_sort_by_start(mh_heapv, mh_heapv_cnt);
	return (int)mh_vma_total;
}

static bool mh_name_has(const char *hay, const char *needle)
{
	int hl = mh_slen(hay), nl = mh_slen(needle), i, k;

	if (!nl || hl < nl)
		return false;
	for (i = 0; i + nl <= hl; i++) {
		for (k = 0; k < nl; k++)
			if (hay[i + k] != needle[k])
				break;
		if (k == nl)
			return true;
	}
	return false;
}

/* ========================= 锚点链 ========================= */
static int mh_chain_init(int pid)
{
	memset(&g, 0, sizeof(g));
	g.pid = pid;

	g.libart = mh_libart_base;
	if (!g.libart)
		return MH_E_NO_LIBART;
	g.runtime = mh_r64(pid, g.libart + MH_RT_INSTANCE_OFF);
	if (!g.runtime)
		return MH_E_NO_RUNTIME;
	g.cl = mh_r64(pid, g.runtime + MH_RT_CLASS_LINKER);
	if (!g.cl)
		return MH_E_NO_RUNTIME;
	g.roots = (u64)mh_r32(pid, g.cl + MH_CLN_CLASS_ROOTS);	/* 压缩引用：零扩展 */
	if (!g.roots)
		return MH_E_NO_CLASSROOTS;
	g.class_class = mh_r32(pid, g.roots + 12);		/* [0] = java.lang.Class */
	if (!g.class_class)
		return MH_E_NO_CLASSROOTS;
	return 0;
}

/* ========================= mirror::String → char* ========================= */
static int mh_read_string(int pid, u64 sref, char *buf, int cap)
{
	u32 count;
	int n, i, need;

	if (!sref)
		return 0;
	count = mh_r32(pid, sref + 8);
	n = (int)(count >> 1);
	if (n <= 0 || n > 240)
		return 0;
	need = ((count & 1) == 0) ? n : n * 2;
	if (need > (int)sizeof(mh_strbuf))
		return 0;
	if (mh_rd(pid, sref + 16, mh_strbuf, (u32)need) != need)
		return 0;
	if (cap < n + 1)
		return 0;
	if ((count & 1) == 0) {
		for (i = 0; i < n; i++)
			buf[i] = (char)mh_strbuf[i];
	} else {
		for (i = 0; i < n; i++) {
			u16 c = (u16)(mh_strbuf[i * 2] | (mh_strbuf[i * 2 + 1] << 8));

			buf[i] = (c < 128) ? (char)c : '?';
		}
	}
	buf[n] = 0;
	return n;
}

/* ========================= dex 名字解析 ========================= */
struct mh_dexhdr {
	u32 string_ids_size, string_ids_off;
	u32 type_ids_size, type_ids_off;
	u32 proto_ids_size, proto_ids_off;
	u32 field_ids_size, field_ids_off;	/* N6：字段名解析用（dex header 0x50/0x54） */
	u32 method_ids_size, method_ids_off;
};

static u64 mh_dex_base_of_class(int pid, u64 c)
{
	u32 dc = mh_r32(pid, c + MH_CL_DEX_CACHE);
	u64 df, base;
	u8 magic[4];

	if (!dc)
		return 0;
	df = mh_r64(pid, (u64)dc + 0x10);	/* DexCache::dex_file_ */
	if (!df)
		return 0;
	base = mh_r64(pid, df + 0x08);		/* DexFile::begin_ */
	if (mh_rd(pid, base, magic, 4) == 4 && magic[0] == 'd' && magic[1] == 'e' &&
	    magic[2] == 'x')
		return base;
	base = mh_r64(pid, df + 0x18);		/* 兜底：同一块数据的第二个手指 */
	if (mh_rd(pid, base, magic, 4) == 4 && magic[0] == 'd' && magic[1] == 'e' &&
	    magic[2] == 'x')
		return base;
	return 0;
}

static int mh_dex_hdr(int pid, u64 base, struct mh_dexhdr *h)
{
	if (mh_rd(pid, base, mh_dxw, 0x70) != 0x70)
		return 0;
	h->string_ids_size = mh_dxw[0x38 / 4];
	h->string_ids_off = mh_dxw[0x3c / 4];
	h->type_ids_size = mh_dxw[0x40 / 4];
	h->type_ids_off = mh_dxw[0x44 / 4];
	h->proto_ids_size = mh_dxw[0x48 / 4];
	h->proto_ids_off = mh_dxw[0x4c / 4];
	h->field_ids_size = mh_dxw[0x50 / 4];
	h->field_ids_off = mh_dxw[0x54 / 4];
	h->method_ids_size = mh_dxw[0x58 / 4];
	h->method_ids_off = mh_dxw[0x5c / 4];
	return h->method_ids_size > 0 && h->method_ids_off != 0;
}

/* MUTF-8：uleb128 长度前缀 + 字节序列 */
static int mh_dex_string(int pid, u64 base, const struct mh_dexhdr *h, u32 idx,
			 char *buf, int cap)
{
	u32 off;
	int i = 0, n = 0;

	if (idx >= h->string_ids_size)
		return 0;
	off = mh_r32(pid, base + h->string_ids_off + idx * 4);
	if (!off)
		return 0;
	for (;;) {					/* uleb128 */
		u8 b;

		if (mh_rd(pid, base + off + i, &b, 1) != 1)
			return 0;
		i++;
		if (!(b & 0x80))
			break;
		if (i > 5)
			return 0;
	}
	for (;;) {
		u8 b;

		if (mh_rd(pid, base + off + i, &b, 1) != 1)
			break;
		i++;
		if (!b)
			break;
		if (b == 0xC0) {			/* MUTF-8 的 \0 */
			u8 b2;

			if (mh_rd(pid, base + off + i, &b2, 1) == 1 && b2 == 0x80)
				i++;
			if (n < cap - 1)
				buf[n++] = '@';
			continue;
		}
		if (n < cap - 1)
			buf[n++] = (char)b;
		if (i > 300)
			break;
	}
	buf[n] = 0;
	return n;
}

static int mh_dex_type_desc(int pid, u64 base, const struct mh_dexhdr *h,
			    u32 type_idx, char *buf, int cap)
{
	u32 didx;

	if (type_idx >= h->type_ids_size)
		return 0;
	didx = mh_r32(pid, base + h->type_ids_off + type_idx * 4);
	return mh_dex_string(pid, base, h, didx, buf, cap);
}

/* 组装 "(params)ret" */
static int mh_dex_sig(int pid, u64 base, const struct mh_dexhdr *h, u32 proto_idx,
		      char *buf, int cap)
{
	u32 ret, params_off, cnt;
	int n = 0, i;

	if (proto_idx >= h->proto_ids_size)
		return 0;
	ret = mh_r32(pid, base + h->proto_ids_off + proto_idx * 12 + 4);
	params_off = mh_r32(pid, base + h->proto_ids_off + proto_idx * 12 + 8);
	if (n < cap - 1)
		buf[n++] = '(';
	if (params_off) {
		char t[96];

		cnt = mh_r32(pid, base + params_off);
		if (cnt > 16)
			cnt = 16;
		for (i = 0; i < (int)cnt; i++) {
			u32 ti = mh_r16(pid, base + params_off + 4 + i * 2);

			if (mh_dex_type_desc(pid, base, h, ti, t, (int)sizeof(t))) {
				int k = 0;

				while (t[k] && n < cap - 1)
					buf[n++] = t[k++];
			}
		}
	}
	if (n < cap - 1)
		buf[n++] = ')';
	{
		char t[96];

		if (mh_dex_type_desc(pid, base, h, ret, t, (int)sizeof(t))) {
			int k = 0;

			while (t[k] && n < cap - 1)
				buf[n++] = t[k++];
		}
	}
	buf[n] = 0;
	return n;
}

static int mh_dex_method_at(int pid, u64 base, const struct mh_dexhdr *h, u32 idx,
			    char *name, int ncap, char *sig, int scap)
{
	u32 name_idx, proto_idx;

	if (idx >= h->method_ids_size)
		return 0;
	proto_idx = mh_r16(pid, base + h->method_ids_off + idx * 8 + 2);
	name_idx = mh_r32(pid, base + h->method_ids_off + idx * 8 + 4);
	if (!mh_dex_string(pid, base, h, name_idx, name, ncap))
		return 0;
	if (sig)
		mh_dex_sig(pid, base, h, proto_idx, sig, scap);
	return 1;
}

/* ========================= 类 ========================= */
static bool mh_class_ok(int pid, u64 c)
{
	u32 cs = mh_r32(pid, c + MH_CL_SIZE);
	u32 fl;

	if (cs < MH_CLS_SIZE || cs > 0x10000)
		return false;
	/* 防误命中：类 access_flags_ 的高 4 位不该出现（实测正常值远低于此） */
	fl = mh_r32(pid, c + MH_CL_ACCESS_FLAGS);
	if (fl & 0xF0000000u)
		return false;
	return true;
}

/* 类名：优先 name_（已 materialize），否则用 dex_cache_ + dex_type_idx 反查描述符 */
static int mh_class_name(int pid, u64 c, char *buf, int cap)
{
	u32 nref = mh_r32(pid, c + MH_CL_NAME);

	if (nref && mh_read_string(pid, (u64)nref, buf, cap))
		return 1;
	{
		u64 base = mh_dex_base_of_class(pid, c);
		struct mh_dexhdr h;

		if (!base || !mh_dex_hdr(pid, base, &h))
			return 0;
		if (!mh_dex_type_desc(pid, base, &h,
				      mh_r32(pid, c + MH_CL_DEX_TYPE_IDX), buf, cap))
			return 0;
		mh_desc_to_dot(buf);
		return 1;
	}
}

static u64 mh_find_in_roots(int pid, const char *want)
{
	int i;
	char nm[MH_NM_CLS_MAX + 16];

	for (i = 0; i < MH_ROOTS_MAX; i++) {
		u64 c = (u64)mh_r32(pid, g.roots + 12 + i * 4);

		if (!c || !mh_class_ok(pid, c))
			continue;
		if (!mh_class_name(pid, c, nm, (int)sizeof(nm)))
			continue;
		if (mh_same(nm, want))
			return c;
	}
	return 0;
}

struct mh_find_res {
	u64 exact;
	u64 loose;
	u32 scanned_mb;
	u32 hits;
};

/*
 * heap 扫描：Class 实体分配在 ART 的匿名 RW 堆里（region / non-moving / zygote space），
 * 不是 file-backed 映射 —— 所以只扫 (r+w 且无 vm_file) 的 vma，避免把 .so 的 .data 也读一遍。
 * 命中判据（缺一不可）：klass_ 低 32 位 == Class 的 Class*  → class_size 合理 →
 * access_flags 合理 → name_ 解析后等于目标名。
 */
static void mh_scan_heap(int pid, const char *want, struct mh_find_res *r)
{
	int i;
	u64 scanned = 0;

	for (i = 0; i < mh_heapv_cnt; i++) {
		struct mh_vma_ent *e = &mh_heapv[i];
		u64 size, off;

		size = e->end - e->start;

		for (off = 0; off < size; off += MH_SCAN_CHUNK) {
			u64 want_n = size - off;
			int n, k;

			if (want_n > MH_SCAN_CHUNK)
				want_n = MH_SCAN_CHUNK;
			if (scanned + want_n > MH_SCAN_CAP)
				want_n = MH_SCAN_CAP - scanned;
			if (!want_n) {
				r->scanned_mb = (u32)(scanned >> 20);
				return;
			}
			n = mh_rd(pid, e->start + off, mh_scanbuf, (u32)want_n);
			if (n <= 0)
				break;			/* 这一页读不到 → 换下一个 vma */
			scanned += (u64)n;
			for (k = 0; k + MH_AM_SIZE <= n; k += 8) {
				u32 v;
				u64 c;
				char nm[MH_NM_CLS_MAX + 16];

				__builtin_memcpy(&v, mh_scanbuf + k, 4);
				if (v != g.class_class)
					continue;
				r->hits++;
				c = e->start + off + (u64)k;
				if (!mh_class_ok(pid, c))
					continue;
				if (!mh_class_name(pid, c, nm, (int)sizeof(nm)))
					continue;
				if (mh_same(nm, want)) {
					r->exact = c;
					r->scanned_mb = (u32)(scanned >> 20);
					return;
				}
				if (!r->loose && mh_loose_match(nm, want))
					r->loose = c;
			}
			r->scanned_mb = (u32)(scanned >> 20);
		}
	}
	r->scanned_mb = (u32)(scanned >> 20);
}

/* ========================= 方法 ========================= */
static int mh_find_method(int pid, u64 cls, const char *meth, const char *sig,
			  struct mh_name_rep *rep)
{
	u64 mp = mh_r64(pid, cls + MH_CL_METHODS);
	u64 dexbase;
	struct mh_dexhdr h;
	char nm[MH_NM_METH_MAX + 32];
	char sg[MH_NM_SIG_MAX + 64];
	u32 n, k;
	bool want_sig = sig && sig[0] && sig[0] != '-';
	int sig_seen = 0;

	if (!mp)
		return MH_E_NO_METHODS;	/* 类还没 link 完（或 retired 占位） */
	n = mh_r32(pid, mp);
	rep->methods = n;
	if (n == 0 || n > 100000)
		return MH_E_NO_METHODS;

	dexbase = mh_dex_base_of_class(pid, cls);
	if (!dexbase || !mh_dex_hdr(pid, dexbase, &h))
		return MH_E_NO_DEX;

	for (k = 0; k < n; k++) {
		u64 am = mp + 8 + (u64)k * MH_AM_SIZE;
		u32 dm = mh_r32(pid, am + MH_AM_DEX_METHOD_IDX);

		if (dm >= h.method_ids_size)
			continue;
		if (!mh_dex_method_at(pid, dexbase, &h, dm, nm, (int)sizeof(nm),
				      sg, (int)sizeof(sg)))
			continue;
		if (!mh_same(nm, meth))
			continue;
		if (want_sig && !mh_same(sg, sig)) {
			sig_seen = 1;
			continue;
		}
		rep->am = am;
		rep->entry = mh_r64(pid, am + MH_AM_ENTRY);
		rep->sig_matched = want_sig ? 1 : 0;
		return 0;
	}
	return sig_seen ? MH_E_NO_SIG : MH_E_NO_METHOD;
}

/* ========================= 施加 / 还原 ========================= */
/*
 * stub：在内核里生成 `mov w0,#imm; ret`（8 字节），写到目标某个 r-xp 文件映射的
 * **页尾 slack**（vma 末尾 8 字节全 0）—— 不新增 vma，maps 行数不变（D4）。
 * 找不到 slack 就返回 MH_E_NO_SLACK，调用方可以改走 gadget 地址（flags = GADGET）。
 */
/* 在候选地址写 8 字节并回读校验；成功返回 0 */
static int mh_try_write_code(int pid, u64 addr, const u32 *insn)
{
	u8 back[8];

	if (mh_wr(pid, addr, (void *)insn, 8) != 8)
		return -EIO;
	if (mh_rd(pid, addr, back, 8) != 8)
		return -EIO;
	if (__builtin_memcmp(back, insn, 8)) {
		u8 z[8] = { 0 };

		mh_wr(pid, addr, z, 8);		/* 校验不过就尽量恢复原样 */
		return -EIO;
	}
	mh_flush_icache(pid, (unsigned long)addr, 8);
	return 0;
}

/*
 * stub：在内核里生成 `mov w0,#imm; ret`（8 字节），落到目标某个「私有 + file-backed +
 * 可执行」段的页尾 slack —— 不新增 vma，maps 行数不变（D4）。
 * 两级搜索：① vma 末尾 16 字节全 0（最安全的段尾填充）② 最后一页里任意 16 字节对齐的
 * 全 0 跑（.text 的尾部对齐填充）。每一处都**先写后回读**，写不进就换下一个候选。
 * 都找不到返回 0，调用方可以改走 gadget（flags = GADGET）。
 */
static u64 mh_place_stub(int pid, const u32 *insn)
{
	int i, tier;
	u64 size;

	for (tier = 0; tier < 2; tier++) {
		for (i = 0; i < mh_execv_cnt; i++) {
			struct mh_vma_ent *e = &mh_execv[i];
			u8 buf[64];
			u64 at;

			size = e->end - e->start;
			if (size < 0x2000)
				continue;

			if (tier == 0) {
				at = e->end - 16;
				if (mh_rd(pid, at, buf, 16) != 16)
					continue;
				if (buf[0] || buf[1] || buf[2] || buf[3] ||
				    buf[4] || buf[5] || buf[6] || buf[7] ||
				    buf[8] || buf[9] || buf[10] || buf[11] ||
				    buf[12] || buf[13] || buf[14] || buf[15])
					continue;
				if (!mh_try_write_code(pid, at, insn))
					return at;
			} else {
				/* 最后一页，从高地址往低找一处 16 字节全 0 的 4 字节对齐位 */
				u64 base = e->end - 0x1000;

				for (at = e->end - 16; at + 16 <= e->end && at >= base;
				     at -= 4) {
					if (mh_rd(pid, at, buf, 16) != 16)
						break;
					if (buf[0] || buf[1] || buf[2] || buf[3] ||
					    buf[4] || buf[5] || buf[6] || buf[7] ||
					    buf[8] || buf[9] || buf[10] || buf[11] ||
					    buf[12] || buf[13] || buf[14] || buf[15])
						continue;
					if (!mh_try_write_code(pid, at, insn))
						return at;
				}
			}
		}
	}
	return 0;
}

static int mh_apply_entry(int pid, u64 am, u64 value, u32 flags,
			  struct mh_name_rep *rep)
{
	u64 orig = 0;
	u64 newval;
	int n;

	if (flags & MH_APPLY_F_STUB) {
		u32 imm = (u32)value;
		u32 insn[2];
		u64 stub;

		if (value > 0xffff)
			return -EINVAL;
		insn[0] = 0x52800000u | ((imm & 0xffff) << 5);	/* mov w0, #imm */
		insn[1] = 0xD65F03C0u;				/* ret */
		stub = mh_place_stub(pid, insn);
		if (!stub)
			return MH_E_NO_SLACK;
		rep->stub = stub;
		newval = stub;
	} else if (flags & MH_APPLY_F_GADGET) {
		if (!value)
			return -EINVAL;
		newval = value;
	} else {
		return -EINVAL;
	}

	n = mh_rd(pid, am + MH_AM_ENTRY, &orig, 8);
	if (n != 8)
		return MH_E_SHORT_READ;
	rep->entry = orig;	/* 写前原值 */
	rep->orig = orig;

	if (mh_wr(pid, am + MH_AM_ENTRY, &newval, 8) != 8)
		return MH_E_SHORT_READ;
	mh_flush_icache(pid, (unsigned long)(am + MH_AM_ENTRY), 8);

	/* 存档（RESTORE 用） */
	{
		int i, slot = -1;

		for (i = 0; i < MH_MAX_ARCHIVE; i++) {
			if (mh_archives[i].used && mh_archives[i].pid == pid &&
			    mh_archives[i].am == am) {
				slot = i;
				break;
			}
		}
		if (slot < 0) {
			for (i = 0; i < MH_MAX_ARCHIVE; i++) {
				if (!mh_archives[i].used) {
					slot = i;
					break;
				}
			}
		}
		if (slot >= 0) {
			mh_archives[slot].used = 1;
			mh_archives[slot].pid = pid;
			mh_archives[slot].am = am;
			mh_archives[slot].orig = orig;
			mh_archives[slot].kind = MH_FKIND_ENTRY;
		}
	}

	pr_info("%s: APPLY pid=%d am=%llx entry %llx -> %llx stub=%llx\n", TAG,
		pid, am, orig, newval, rep->stub);
	return 0;
}

static int mh_restore_entry(int pid, u64 am, u64 explicit_orig,
			    struct mh_name_rep *rep)
{
	u64 orig = 0;
	int i;

	for (i = 0; i < MH_MAX_ARCHIVE; i++) {
		if (mh_archives[i].used && mh_archives[i].pid == pid &&
		    mh_archives[i].am == am && mh_archives[i].kind == MH_FKIND_ENTRY) {
			orig = mh_archives[i].orig;
			mh_archives[i].used = 0;
			break;
		}
	}
	if (!orig && explicit_orig)
		orig = explicit_orig;
	if (!orig)
		return MH_E_NO_ARCHIVE;

	rep->entry = mh_r64(pid, am + MH_AM_ENTRY);	/* 写前现值 */
	rep->orig = orig;
	if (mh_wr(pid, am + MH_AM_ENTRY, &orig, 8) != 8)
		return MH_E_SHORT_READ;
	mh_flush_icache(pid, (unsigned long)(am + MH_AM_ENTRY), 8);
	pr_info("%s: RESTORE pid=%d am=%llx entry %llx -> %llx\n", TAG, pid, am,
		rep->entry, orig);
	return 0;
}

/* ========================= 顶层：resolve ========================= */
/* 把类名规范成 dotted 并找到 Class*（class_roots 优先，否则扫 heap）。成功时 *out 有效 */
static int mh_locate_class(int pid, const char *cls, struct mh_name_rep *rep, u64 *out)
{
	char want[MH_NM_CLS_MAX + 8];
	struct mh_find_res fr;
	u64 c;
	int rc;

	mh_scpy(want, cls, (int)sizeof(want));
	mh_desc_to_dot(want);
	if (!want[0])
		return MH_E_BAD_NAME;

	rc = mh_scan_vmas(pid);
	if (rc < 0)
		return rc;
	rep->vmas = mh_vma_total;

	rc = mh_chain_init(pid);
	if (rc)
		return rc;

	/* 1) class_roots 的 51 项（系统类走这条，最快） */
	c = mh_find_in_roots(pid, want);
	rep->zone = 0;

	/* 2) 不在 roots 里 → 扫 ART 匿名堆 */
	if (!c) {
		memset(&fr, 0, sizeof(fr));
		mh_scan_heap(pid, want, &fr);
		rep->scanned_mb = fr.scanned_mb;
		rep->zone = 1;
		c = fr.exact;
		if (!c && fr.loose) {
			c = fr.loose;
			rep->loose = 1;
		}
	}
	if (!c)
		return mh_vma_trunc ? MH_E_VMA_TRUNC : MH_E_NO_CLASS;

	rep->klass = c;
	*out = c;
	return 0;
}

static int mh_resolve_locked(int pid, const char *cls, const char *meth,
			     const char *sig, struct mh_name_rep *rep)
{
	u64 c;
	int rc;

	if (!meth[0])
		return MH_E_BAD_NAME;
	rc = mh_locate_class(pid, cls, rep, &c);
	if (rc)
		return rc;
	return mh_find_method(pid, c, meth, sig, rep);
}

/*
 * N6：按字段名定位（不给 offset）。
 * ArtField 布局是本轮真机取证的（lab/artfix.c）：
 *   LengthPrefixedArray<ArtField>: size_ u32 @+0，元素 @+4，步长 0x10
 *   ArtField: +0x00 declaring_class_(4)  +0x04 access_flags_(4)
 *             +0x08 field_idx_(4)        +0x0c offset_(4)
 *   名字 = dex field_ids[field_idx_].name_idx → string_ids
 *   字段值地址 = Class + offset_（实测 Membership.au=576/av=580/aw=584/ax=588）
 */
#define MH_AF_HDR	4		/* LengthPrefixedArray 头（alignof(ArtField)=4） */
#define MH_AF_STRIDE	0x10
#define MH_AF_FLAGS	0x04
#define MH_AF_IDX	0x08
#define MH_AF_OFFSET	0x0c
#define MH_AF_MAX	4096		/* 单类字段数上限 */

static int mh_field_scan(int pid, u64 cls, u64 arr, const char *want,
			 u64 dexbase, const struct mh_dexhdr *h, int zone,
			 struct mh_name_rep *rep)
{
	u32 n, i;

	if (!arr)
		return MH_E_NO_FIELDS;
	n = mh_r32(pid, arr);
	if (n == 0 || n > MH_AF_MAX)
		return MH_E_NO_FIELDS;

	for (i = 0; i < n; i++) {
		u64 e = arr + MH_AF_HDR + (u64)i * MH_AF_STRIDE;
		u32 idx = mh_r32(pid, e + MH_AF_IDX);
		u32 off = mh_r32(pid, e + MH_AF_OFFSET);
		char nm[MH_NM_METH_MAX + 32];
		u32 name_idx;

		if (idx >= h->field_ids_size)
			continue;
		memset(nm, 0, sizeof(nm));
		name_idx = mh_r32(pid, dexbase + h->field_ids_off + idx * 8 + 4);
		if (!mh_dex_string(pid, dexbase, h, name_idx, nm, (int)sizeof(nm)))
			continue;
		if (!mh_same(nm, want))
			continue;

		rep->am = e;					/* ArtField* */
		rep->orig = (u64)mh_r32(pid, e + MH_AF_FLAGS);	/* type_flags */
		rep->methods = off;				/* offset */
		rep->entry = cls + (u64)off;			/* 字段值地址 */
		rep->zone = (u32)zone;				/* 10=static 11=inst */
		rep->sig_matched = 1;
		return 0;
	}
	return MH_E_NO_FIELD;
}

static int mh_resolve_field_locked(int pid, const char *cls, const char *fname,
				   u32 flags, struct mh_name_rep *rep)
{
	u64 c, dexbase;
	struct mh_dexhdr h;
	int rc, want_static, want_inst, r1, r2;

	if (!fname[0])
		return MH_E_BAD_NAME;
	rc = mh_locate_class(pid, cls, rep, &c);
	if (rc)
		return rc;

	dexbase = mh_dex_base_of_class(pid, c);
	if (!dexbase || !mh_dex_hdr(pid, dexbase, &h))
		return MH_E_NO_DEX;

	want_static = (flags & MH_NM_F_STATIC) != 0;
	want_inst = (flags & MH_NM_F_INST) != 0;

	r1 = r2 = MH_E_NO_FIELD;
	if (!want_inst) {
		r1 = mh_field_scan(pid, c, mh_r64(pid, c + MH_CL_SFIELDS), fname,
				   dexbase, &h, 10, rep);
		if (!r1)
			return 0;
	}
	if (!want_static) {
		r2 = mh_field_scan(pid, c, mh_r64(pid, c + MH_CL_IFIELDS), fname,
				   dexbase, &h, 11, rep);
		if (!r2)
			return 0;
	}
	if (r1 == MH_E_NO_DEX || r2 == MH_E_NO_DEX)
		return MH_E_NO_DEX;
	return MH_E_NO_FIELD;
}


/* N6 的写半边：A1 字段直写（4 字节）。restore=0 写 val 并存档，restore=1 写回存档
 * （没存档时允许调用方用 val 给显式原值）。不做 icache 刷新：字段是数据，不是代码。 */
static int mh_field_write(int pid, u64 addr, u32 val, int restore,
			  struct mh_name_rep *rep)
{
	u32 old = 0, nv;
	int i, slot = -1;

	if (!addr)
		return MH_E_BAD_NAME;

	for (i = 0; i < MH_MAX_ARCHIVE; i++) {
		if (mh_archives[i].used && mh_archives[i].pid == pid &&
		    mh_archives[i].am == addr && mh_archives[i].kind == MH_FKIND_FIELD) {
			slot = i;
			break;
		}
	}

	if (restore) {
		if (slot >= 0) {
			nv = mh_archives[slot].old32;
			mh_archives[slot].used = 0;
		} else if (val) {
			nv = val;
		} else {
			return MH_E_NO_ARCHIVE;
		}
		if (mh_rd(pid, addr, &old, 4) != 4)
			return MH_E_SHORT_READ;
		rep->entry = addr;
		rep->orig = (u64)nv;
		if (mh_wr(pid, addr, &nv, 4) != 4)
			return MH_E_SHORT_READ;
		pr_info("%s: FIELD restore pid=%d addr=%llx %x -> %x\n", TAG, pid, addr,
			old, nv);
		return 0;
	}

	if (mh_rd(pid, addr, &old, 4) != 4)
		return MH_E_SHORT_READ;
	rep->entry = addr;
	rep->orig = (u64)old;
	if (mh_wr(pid, addr, &val, 4) != 4)
		return MH_E_SHORT_READ;

	if (slot < 0) {
		for (i = 0; i < MH_MAX_ARCHIVE; i++) {
			if (!mh_archives[i].used) {
				slot = i;
				break;
			}
		}
	}
	if (slot >= 0) {
		mh_archives[slot].used = 1;
		mh_archives[slot].pid = pid;
		mh_archives[slot].am = addr;
		mh_archives[slot].orig = (u64)old;
		mh_archives[slot].kind = MH_FKIND_FIELD;
		mh_archives[slot].old32 = old;
	}
	pr_info("%s: FIELD write pid=%d addr=%llx %x -> %x\n", TAG, pid, addr, old, val);
	return 0;
}

/* ========================= ioctl 分发 ========================= */
/*
 * 给 memhelper_auto.c（T3 规则表引擎）用的入口：只解析，不施加。
 * out = 3×u64 {klass, am, entry}。返回 0 或负的 MH_E_*。
 */
int mh_art_resolve(int pid, const char *cls, const char *meth, const char *sig,
		   void *out)
{
	struct mh_name_rep rep;
	u64 *o = (u64 *)out;
	int rc;

	if (!cls || !meth || !out || pid <= 0)
		return -EINVAL;

	mutex_lock(&mh_res_lock);
	memset(&rep, 0, sizeof(rep));
	rc = mh_resolve_locked(pid, cls, meth, sig ? sig : "", &rep);
	mutex_unlock(&mh_res_lock);
	if (rc)
		return rc;
	o[0] = rep.klass;
	o[1] = rep.am;
	o[2] = rep.entry;
	return 0;
}

/* 只解析类地址（VHOOK 用） */
int mh_art_class(int pid, const char *cls, __u64 *klass_out)
{
	struct mh_name_rep rep;
	int rc;

	if (!cls || !klass_out || pid <= 0)
		return -EINVAL;

	mutex_lock(&mh_res_lock);
	memset(&rep, 0, sizeof(rep));
	rc = mh_locate_class(pid, cls, &rep, klass_out);
	mutex_unlock(&mh_res_lock);
	return rc;
}

static void mh_fill_out_copy(unsigned long out_ptr, struct mh_name_rep *rep, int rc)
{
	rep->err = (rc < 0) ? rc : 0;
	if (out_ptr)
		copy_to_user((void __user *)out_ptr, rep, sizeof(*rep));
}

int mh_resolve_cmd(unsigned int nr, unsigned long arg)
{
	struct mh_name_req req;
	struct mh_name_rep rep;
	char cls[MH_NM_CLS_MAX];
	char meth[MH_NM_METH_MAX];
	char sig[MH_NM_SIG_MAX];
	long got;
	int rc = 0;

	if (!arg)
		return -EINVAL;
	if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
		return -EFAULT;

	/*
	 * 多路复用：main.c 目前只把 25..27 转给这里，32..35（VHOOK/VRESTORE/GOTHOOK/
	 * GOTRESTORE）还没接。为了让新原语现在就能上机验收，25 兼一个转发口：
	 *   flags = MH_NM_F_MUX | (子操作号 << 8) | 子操作自己的低 8 位选项
	 * arg 原样转发（hooks 有自己的结构）。等 main.c 加上 32..35 的 range check 后，
	 * 两条入口走的是同一个 mh_hooks_cmd()，行为完全一致。
	 */
	if (req.flags & MH_NM_F_MUX) {
		if (!mh_hooks_cmd)
			return -ENOTTY;   /* 本次构建没链 memhelper_hooks.o */
		return mh_hooks_cmd((req.flags >> MH_NM_F_MUX_SHIFT) & 0xff, arg);
	}

	if (!req.pid || !req.cls || !req.meth)
		return -EINVAL;

	memset(cls, 0, sizeof(cls));
	memset(meth, 0, sizeof(meth));
	memset(sig, 0, sizeof(sig));
	got = strncpy_from_user(cls, (const char __user *)req.cls, sizeof(cls) - 1);
	if (got < 0)
		return -EFAULT;
	got = strncpy_from_user(meth, (const char __user *)req.meth, sizeof(meth) - 1);
	if (got < 0)
		return -EFAULT;
	if (req.sig) {
		got = strncpy_from_user(sig, (const char __user *)req.sig,
					sizeof(sig) - 1);
		if (got < 0)
			return -EFAULT;
	}

	mutex_lock(&mh_res_lock);
	memset(&rep, 0, sizeof(rep));

	if (req.flags & MH_NM_F_FIELD)
		rc = mh_resolve_field_locked((int)req.pid, cls, meth, req.flags, &rep);
	else
		rc = mh_resolve_locked((int)req.pid, cls, meth, sig, &rep);

	if (!rc && nr != MH_IOCTL_RESOLVE) {
		if (req.flags & MH_NM_F_FIELD) {
			rc = mh_field_write((int)req.pid, rep.entry, (u32)req.value,
					    nr == MH_IOCTL_RESTORE_BY_NAME, &rep);
		} else if (nr == MH_IOCTL_APPLY_BY_NAME) {
			rc = mh_apply_entry((int)req.pid, rep.am, req.value,
					    req.flags, &rep);
		} else if (nr == MH_IOCTL_RESTORE_BY_NAME) {
			rc = mh_restore_entry((int)req.pid, rep.am, req.value, &rep);
		}
	}

	mh_fill_out_copy(req.out, &rep, rc);
	mutex_unlock(&mh_res_lock);

	if (rc)
		pr_info("%s: resolve nr=%u pid=%u err=%d\n", TAG, nr, req.pid, rc);
	return rc;
}

/* ========================= 映射探测（给 memhelper_hooks.c 复用） =========================
 *
 * which == 0 ：主可执行（用 mm->exe_file 指针相等，精确；不靠路径字符串）
 * which == 1 ：文件名子串匹配（模块名）
 * which == 2 ：所有可执行映射（gadget 扫描）
 * name 存的是路径**尾部 47 字节**（长路径前面被砍，basename 一定在）。
 */
static int mh_maps_filter(int pid, struct mh_map *out, int cap, int which,
			  const char *needle)
{
	struct pid *p;
	struct task_struct *t;
	struct mm_struct *mm;
	struct vm_area_struct *v;
	struct file *exe;
	int n = 0, i;

	if (!out || cap <= 0)
		return -EINVAL;

	p = find_get_pid(pid);
	if (!p)
		return MH_E_NO_TASK;
	t = pid_task(p, PIDTYPE_PID);
	if (!t) {
		put_pid(p);
		return MH_E_NO_TASK;
	}
	mm = get_task_mm(t);
	put_pid(p);
	if (!mm)
		return MH_E_NO_TASK;

	for (i = 0; i < 200; i++) {
		if (down_read_trylock(&mm->mmap_lock))
			break;
		cpu_relax();
	}
	if (i == 200) {
		mmput(mm);
		return -EAGAIN;
	}

	exe = mm->exe_file;
	for (v = mm->mmap; v; v = v->vm_next) {
		const unsigned char *nm;
		char full[64];
		int k = 0, fl;

		if (n >= cap)
			break;
		if (v->vm_end <= v->vm_start)
			continue;
		if (which == 0) {
			if (!exe || v->vm_file != exe)
				continue;
		} else if (which == 2) {
			if (!(v->vm_flags & VM_EXEC))
				continue;
		} else {
			if (!v->vm_file)
				continue;
		}

		full[0] = 0;
		if (v->vm_file) {
			nm = v->vm_file->f_path.dentry->d_name.name;
			if (nm) {
				while (nm[k] && k < (int)sizeof(full) - 1) {
					full[k] = (char)nm[k];
					k++;
				}
				full[k] = 0;
			}
		}
		if (which == 1 && !mh_name_has(full, needle))
			continue;

		out[n].start = v->vm_start;
		out[n].end = v->vm_end;
		fl = 0;
		if (v->vm_flags & VM_READ)
			fl |= 1;
		if (v->vm_flags & VM_WRITE)
			fl |= 2;
		if (v->vm_flags & VM_EXEC)
			fl |= 4;
		out[n].prot = (u32)fl;
		out[n].shared = (v->vm_flags & VM_SHARED) ? 1 : 0;
		/* 只留尾部 47 字节（长路径的 basename 不会丢） */
		mh_scpy(out[n].name, full, (int)sizeof(out[n].name));
		n++;
	}
	up_read(&mm->mmap_lock);
	mmput(mm);
	return n;
}

int mh_maps_of_exe(int pid, struct mh_map *out, int cap)
{
	return mh_maps_filter(pid, out, cap, 0, NULL);
}

int mh_maps_by_name(int pid, const char *needle, struct mh_map *out, int cap)
{
	if (!needle || !needle[0])
		return -EINVAL;
	return mh_maps_filter(pid, out, cap, 1, needle);
}

int mh_maps_exec(int pid, struct mh_map *out, int cap)
{
	return mh_maps_filter(pid, out, cap, 2, NULL);
}
