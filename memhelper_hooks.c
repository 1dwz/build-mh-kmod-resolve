// SPDX-License-Identifier: GPL-2.0
/*
 * memhelper_hooks.c —— A3（ART 内嵌 vtable）/ A4（GOT·PLT）两条 hook 形态
 *
 * 为什么是这两条：AGENTS.md D2 的形态优先级是 数据面（GOT）→ 语义面（ArtMethod/vtable）
 * → 代码面（inline）。这两条都**只写数据**，不改任何 r-xp 字节，所以天然躲开
 * demoprobe 的 D 类入口快照（D10 已证「读时还原」不可能，只能靠形态选择）。
 *
 * =================== 布局出处（本轮真机取证，见 lab/artfix.c 与 evidence/） ===================
 * 内嵌 vtable（runtime/mirror/class.h:841-854 / class-inl.h:313-341）：
 *   Class + 0x78  = vtable 长度（int32）
 *   Class + 0x80  = ImTable*（LinearAlloc）
 *   Class + 0x88 + i*8 = 第 i 个 vtable 槽（ArtMethod*）
 *   instantiable 类的 Class+0x24（vtable_）恒为 0 —— 别按 PointerArray 找
 *   实测：java.lang.Object 的 vtable[0..3] = clone / equals / finalize / getClass；
 *        Membership 的 vtable[0..5] 的 declaring_class 全是 Object（继承槽）
 *
 * GOT·PLT：ELF64 头 / PT_DYNAMIC / DT_JMPREL / DT_PLTRELSZ / DT_SYMTAB / DT_STRTAB
 *   全部从目标**已映射内存**读（内核不读盘，D22）。
 *   Elf64_Ehdr: e_phoff@0x20(u64) e_phentsize@0x36(u16) e_phnum@0x38(u16)
 *   Elf64_Phdr: p_type@0x00 p_offset@0x08 p_vaddr@0x10 p_memsz@0x28  （每条 56 字节）
 *   Elf64_Dyn : d_tag@0x00(u64) d_val@0x08(u64)                   （每条 16 字节）
 *   Elf64_Rela: r_offset@0x00 r_info@0x08 r_addend@0x10           （每条 24 字节）
 *   Elf64_Sym : st_name@0x00(u32) …                               （每条 24 字节）
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/types.h>
#include <linux/mutex.h>
#include <linux/uaccess.h>
#include <linux/string.h>

#include "memhelper_resolve.h"
#include "memhelper_hooks.h"

#define TAG "memhelper"
#define MH_TBI_MASK 0x00FFFFFFFFFFFFFFULL

/* Class 偏移（与 resolve.c 同源） */
#define MH_HK_CL_VTABLE		0x24
#define MH_HK_CL_VLEN		0x78
#define MH_HK_CL_IMT		0x80
#define MH_HK_CL_VENT		0x88
#define MH_HK_AM_METHOD_INDEX	0x0C

/* ELF / dynamic 常量 */
#define MH_PT_DYNAMIC	2
#define MH_DT_NULL	0
#define MH_DT_PLTRELSZ	2
#define MH_DT_STRTAB	5
#define MH_DT_SYMTAB	6
#define MH_DT_SYMENT	11
#define MH_DT_JMPREL	23
#define MH_DT_PLTREL	20
#define MH_DT_RELA	7

#define MH_MAX_MAPS	24	/* 单个模块的映射条数上限（段数不会超过这个量级） */
#define MH_GADGET_CAP	(192UL << 20)
#define MH_HOOK_MAX_STASH 16

struct mh_hook_stash {
	int pid;
	u32 kind;		/* 0 = vtable 槽，1 = GOT 槽 */
	u64 slot;
	u64 old;
	u8 used;
};

static struct mh_hook_stash mh_hook_stash[MH_HOOK_MAX_STASH];
static DEFINE_MUTEX(mh_hook_lock);

static u8 mh_hk_buf[64 * 1024];

/* ========================= 小工具（不引 str*，保持 UND 表干净） ========================= */
static int mh_hk_rd(int pid, u64 a, void *b, u32 n)
{
	a &= MH_TBI_MASK;
	return mh_xmm(pid, (unsigned long)a, b, (int)n, 0);
}

static int mh_hk_wr(int pid, u64 a, void *b, u32 n)
{
	a &= MH_TBI_MASK;
	return mh_xmm(pid, (unsigned long)a, b, (int)n, 1);
}

static u32 mh_hk_r32(int pid, u64 a)
{
	u32 v = 0;

	if (mh_hk_rd(pid, a, &v, 4) != 4)
		return 0;
	return v;
}

static u64 mh_hk_r64(int pid, u64 a)
{
	u64 v = 0;

	if (mh_hk_rd(pid, a, &v, 8) != 8)
		return 0;
	return v;
}

static int mh_hk_slen(const char *s)
{
	int n = 0;

	while (s[n])
		n++;
	return n;
}

static bool mh_hk_same(const char *a, const char *b)
{
	while (*a && *a == *b) {
		a++;
		b++;
	}
	return *a == 0 && *b == 0;
}

static void mh_hk_scpy(char *d, const char *s, int cap)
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

static bool mh_hk_memeq(const u8 *a, const u8 *b, int n)
{
	int i;

	for (i = 0; i < n; i++)
		if (a[i] != b[i])
			return false;
	return true;
}

/* ========================= 存档 ========================= */
static int mh_hk_stash_add(int pid, u32 kind, u64 slot, u64 old)
{
	int i, free_slot = -1;

	for (i = 0; i < MH_HOOK_MAX_STASH; i++) {
		if (mh_hook_stash[i].used && mh_hook_stash[i].pid == pid &&
		    mh_hook_stash[i].kind == kind && mh_hook_stash[i].slot == slot) {
			mh_hook_stash[i].old = old;	/* 同一槽重复 hook：只更新原值 */
			return 0;
		}
		if (!mh_hook_stash[i].used && free_slot < 0)
			free_slot = i;
	}
	if (free_slot < 0)
		return MH_E_STASH_FULL;
	mh_hook_stash[free_slot].used = 1;
	mh_hook_stash[free_slot].pid = pid;
	mh_hook_stash[free_slot].kind = kind;
	mh_hook_stash[free_slot].slot = slot;
	mh_hook_stash[free_slot].old = old;
	return 0;
}

/* restore：把该 pid 的某一类槽全部写回。返回还原条数（负 = 错误码） */
static int mh_hk_restore_kind(int pid, u32 kind)
{
	u64 old;
	int i, n = 0, w;

	for (i = 0; i < MH_HOOK_MAX_STASH; i++) {
		struct mh_hook_stash *s = &mh_hook_stash[i];

		if (!s->used || s->pid != pid || s->kind != kind)
			continue;
		old = s->old;
		if (!old) {			/* 原值是 0 的槽不还（会写坏） */
			s->used = 0;
			continue;
		}
		w = mh_hk_wr(pid, s->slot, &old, 8);
		if (w == 8) {
			s->used = 0;
			n++;
		}
	}
	pr_info("%s: hook restore pid=%d kind=%u done=%d\n", TAG, pid, kind, n);
	return n;
}

/* ========================= gadget：目标里现成的 `movz w0,#imm; ret` ========================= */
/*
 * 不生成新代码、不写代码页：只在目标已有的 r-xp 段里找 8 字节序列
 *   0x52800000 | (imm16 << 5)   → movz w0, #imm16
 *   0xD65F03C0                  → ret
 * 找到就可以把 entry/vtable/GOT 指向它，全程零代码写入（D2 的数据面原则）。
 */
static u64 mh_hk_gadget(int pid, u32 imm)
{
	struct mh_map maps[MH_MAX_MAPS];
	u8 pat[8];
	u32 i0 = 0x52800000u | ((imm & 0xffff) << 5);
	u32 i1 = 0xD65F03C0u;
	u64 scanned = 0;
	int n, i;

	memcpy(pat, &i0, 4);
	memcpy(pat + 4, &i1, 4);

	n = mh_maps_exec(pid, maps, MH_MAX_MAPS);
	if (n <= 0)
		return 0;

	for (i = 0; i < n; i++) {
		u64 off, size = maps[i].end - maps[i].start;

		for (off = 0; off + 8 <= size; off += sizeof(mh_hk_buf)) {
			u64 want = size - off;
			int got, k;

			if (want > sizeof(mh_hk_buf))
				want = sizeof(mh_hk_buf);
			if (scanned + want > MH_GADGET_CAP)
				return 0;
			got = mh_hk_rd(pid, maps[i].start + off, mh_hk_buf, (u32)want);
			if (got <= 0)
				break;		/* 这一页读不到，换下一个 vma */
			scanned += (u64)got;
			for (k = 0; k + 8 <= got; k += 4) {
				if (mh_hk_memeq(mh_hk_buf + k, pat, 8))
					return maps[i].start + off + (u64)k;
			}
		}
	}
	return 0;
}

/* ========================= A3：写 vtable 槽 ========================= */
static int mh_hk_write_slot(int pid, u32 kind, u64 slot, u64 newv,
			    struct mh_hook_rep *rep)
{
	u64 old = 0;
	int rc;

	if (slot & 7)
		return -EINVAL;			/* 8 字节原子写的前提 */
	old = mh_hk_r64(pid, slot);
	rep->slot = slot;
	rep->old = old;
	rep->newv = newv;
	if (mh_hk_wr(pid, slot, &newv, 8) != 8)
		return MH_E_SHORT_READ;
	rc = mh_hk_stash_add(pid, kind, slot, old);
	if (rc)
		return rc;
	pr_info("%s: HOOK kind=%u slot=%llx %llx -> %llx pid=%d\n", TAG, kind,
		slot, old, newv, pid);
	return 0;
}

static int mh_hk_vhook(int pid, struct mh_hook_req *rq, struct mh_hook_rep *rep)
{
	u64 newv, slot, klass = 0;
	u32 vlen = 0;
	int rc;

	if (rq->flags & MH_HOOK_F_RAW) {
		/* raw：cls 字段直接是函数指针数组基址（给 native 靶标用） */
		slot = rq->cls + rq->index * 8;
		rep->mode = 1;
		rep->index = (u32)rq->index;
		rep->aux = rq->cls;
	} else {
		char cls[128];
		long got;

		if (!rq->cls)
			return -EINVAL;
		memset(cls, 0, sizeof(cls));
		got = strncpy_from_user(cls, (const char __user *)rq->cls,
					sizeof(cls) - 1);
		if (got < 0)
			return -EFAULT;

		if (rq->flags & MH_HOOK_F_BYSIG) {
			char mname[MH_NM_METH_MAX];
			char sig[MH_NM_SIG_MAX];
			u64 o[3];

			if (!rq->symbol)
				return -EINVAL;
			memset(mname, 0, sizeof(mname));
			memset(sig, 0, sizeof(sig));
			got = strncpy_from_user(mname, (const char __user *)rq->symbol,
						sizeof(mname) - 1);
			if (got < 0)
				return -EFAULT;
			if (rq->sig) {
				got = strncpy_from_user(sig, (const char __user *)rq->sig,
							sizeof(sig) - 1);
				if (got < 0)
					return -EFAULT;
			}
			rc = mh_art_resolve(pid, cls, mname, sig, o);
			if (rc)
				return rc;
			klass = o[0];
			/* 在 vtable 里找这个 ArtMethod*，得到槽号 */
			vlen = mh_hk_r32(pid, klass + MH_HK_CL_VLEN);
			if (!vlen)
				return MH_E_NO_VTABLE;
			{
				u32 i;
				u64 found = 0;

				for (i = 0; i < vlen; i++) {
					if (mh_hk_r64(pid, klass + MH_HK_CL_VENT + (u64)i * 8)
					    == o[1]) {
						found = i;
						break;
					}
				}
				if (!found && mh_hk_r64(pid, klass + MH_HK_CL_VENT) != o[1])
					return MH_E_NO_SYM;	/* 不是虚方法分派点 */
				rq->index = found;
			}
		} else {
			rc = mh_art_class(pid, cls, &klass);
			if (rc)
				return rc;
			vlen = mh_hk_r32(pid, klass + MH_HK_CL_VLEN);
			if (!vlen)
				return MH_E_NO_VTABLE;
		}

		if (rq->index >= vlen)
			return MH_E_IDX_OOR;
		slot = klass + MH_HK_CL_VENT + rq->index * 8;
		rep->mode = 0;
		rep->index = (u32)rq->index;
		rep->aux = (u64)vlen;
		rep->klass_hint = klass;
		rep->vtable_ptr = (u64)mh_hk_r32(pid, klass + MH_HK_CL_VTABLE);
	}

	if (rq->flags & MH_HOOK_F_STUB) {
		newv = mh_hk_gadget(pid, (u32)rq->new_target);
		if (!newv)
			return MH_E_NO_GADGET;
	} else {
		if (!rq->new_target)
			return -EINVAL;
		newv = rq->new_target;
	}

	return mh_hk_write_slot(pid, 0, slot, newv, rep);
}

/* ========================= A4：GOT·PLT ========================= */
static u64 mh_hk_xlate(u64 base, u64 v, const struct mh_map *m, int n)
{
	int i;

	if (!v)
		return 0;
	/* 动态段里的指针在 bionic 里多数已被加上 load bias；两种都试 */
	for (i = 0; i < n; i++)
		if (v >= m[i].start && v < m[i].end)
			return v;
	v += base;
	for (i = 0; i < n; i++)
		if (v >= m[i].start && v < m[i].end)
			return v;
	return 0;
}

static int mh_hk_elf(int pid, const struct mh_map *m, int n, u64 *base_out,
		     u64 *dyn_out)
{
	u8 eh[64];
	u16 phentsize, phnum;
	u64 phoff, base;
	int i, which = -1;

	/* 头部在最低地址的那条映射里 */
	base = 0;
	for (i = 0; i < n; i++) {
		if (!base || m[i].start < base)
			base = m[i].start;
	}
	*base_out = base;

	if (mh_hk_rd(pid, base, eh, 64) != 64)
		return MH_E_NO_ELF;
	if (eh[0] != 0x7f || eh[1] != 'E' || eh[2] != 'L' || eh[3] != 'F')
		return MH_E_NO_ELF;
	if (eh[4] != 2)			/* ELFCLASS64 */
		return MH_E_BAD_ELF;

	memcpy(&phoff, eh + 0x20, 8);
	memcpy(&phentsize, eh + 0x36, 2);
	memcpy(&phnum, eh + 0x38, 2);
	if (!phoff || phentsize < 56 || !phnum || phnum > 64)
		return MH_E_BAD_ELF;

	for (i = 0; i < (int)phnum; i++) {
		u8 ph[56];
		u32 p_type;

		if (mh_hk_rd(pid, base + phoff + (u64)i * phentsize, ph, 56) != 56)
			break;
		memcpy(&p_type, ph, 4);
		if (p_type == MH_PT_DYNAMIC) {
			u64 vaddr;

			memcpy(&vaddr, ph + 0x10, 8);
			*dyn_out = mh_hk_xlate(base, vaddr, m, n);
			which = i;
			break;
		}
	}
	if (which < 0 || !*dyn_out)
		return MH_E_NO_ELF;
	return 0;
}

static int mh_hk_gothook(int pid, struct mh_hook_req *rq, struct mh_hook_rep *rep)
{
	struct mh_map maps[MH_MAX_MAPS];
	char sym[96];
	char mod[96];
	u64 base = 0, dyn = 0, strtab = 0, symtab = 0, jmprel = 0;
	u64 pltrelsz = 0, syment = 0;
	u64 newv, slot;
	u32 pltrel = 0;
	int n, i, rc, ents;

	if (!rq->symbol)
		return -EINVAL;
	memset(sym, 0, sizeof(sym));
	memset(mod, 0, sizeof(mod));
	if (strncpy_from_user(sym, (const char __user *)rq->symbol, sizeof(sym) - 1) < 0)
		return -EFAULT;

	if (rq->module) {
		if (strncpy_from_user(mod, (const char __user *)rq->module,
				      sizeof(mod) - 1) < 0)
			return -EFAULT;
		n = mh_maps_by_name(pid, mod, maps, MH_MAX_MAPS);
	} else {
		n = mh_maps_of_exe(pid, maps, MH_MAX_MAPS);
	}
	if (n <= 0)
		return n < 0 ? n : MH_E_NO_ELF;

	rc = mh_hk_elf(pid, maps, n, &base, &dyn);
	if (rc)
		return rc;
	rep->aux = base;

	/* 读 .dynamic */
	for (i = 0; i < 256; i++) {
		u8 de[16];
		u64 tag, val;

		if (mh_hk_rd(pid, dyn + (u64)i * 16, de, 16) != 16)
			return MH_E_BAD_ELF;
		memcpy(&tag, de, 8);
		memcpy(&val, de + 8, 8);
		if (tag == MH_DT_NULL)
			break;
		switch (tag) {
		case MH_DT_STRTAB:   strtab = val; break;
		case MH_DT_SYMTAB:   symtab = val; break;
		case MH_DT_JMPREL:   jmprel = val; break;
		case MH_DT_PLTRELSZ: pltrelsz = val; break;
		case MH_DT_SYMENT:   syment = val; break;
		case MH_DT_PLTREL:   pltrel = (u32)val; break;
		default: break;
		}
	}
	if (pltrel != MH_DT_RELA)	/* arm64 恒为 RELA；REL 不支持（不可归因 → 明报） */
		return MH_E_BAD_ELF;
	if (!strtab || !symtab || !jmprel || !pltrelsz || !syment)
		return MH_E_BAD_ELF;

	strtab = mh_hk_xlate(base, strtab, maps, n);
	symtab = mh_hk_xlate(base, symtab, maps, n);
	jmprel = mh_hk_xlate(base, jmprel, maps, n);
	if (!strtab || !symtab || !jmprel)
		return MH_E_BAD_ELF;

	if (syment < 24 || syment > 64)
		return MH_E_BAD_ELF;
	ents = (int)(pltrelsz / 24);
	if (ents <= 0 || ents > 20000)
		return MH_E_BAD_ELF;
	rep->index = (u32)ents;

	for (i = 0; i < ents; i++) {
		u8 re[24];
		u64 r_offset, r_info;
		u32 symidx, st_name;
		char nm[96];

		if (mh_hk_rd(pid, jmprel + (u64)i * 24, re, 24) != 24)
			return MH_E_BAD_ELF;
		memcpy(&r_offset, re, 8);
		memcpy(&r_info, re + 8, 8);
		symidx = (u32)(r_info >> 32);
		if (!symidx)
			continue;
		if (mh_hk_rd(pid, symtab + (u64)symidx * syment, &st_name, 4) != 4)
			continue;
		memset(nm, 0, sizeof(nm));
		if (mh_hk_rd(pid, strtab + st_name, nm, (u32)sizeof(nm) - 1) <= 0)
			continue;
		nm[sizeof(nm) - 1] = 0;
		if (!mh_hk_same(nm, sym))
			continue;

		slot = mh_hk_xlate(base, r_offset, maps, n);
		if (!slot)
			return MH_E_BAD_ELF;
		rep->mode = 2;
		rep->index = (u32)i;
		if (rq->flags & MH_HOOK_F_STUB) {
			newv = mh_hk_gadget(pid, (u32)rq->new_target);
			if (!newv)
				return MH_E_NO_GADGET;
		} else {
			if (!rq->new_target)
				return -EINVAL;
			newv = rq->new_target;
		}
		pr_info("%s: GOT sym=%s slot=%llx\n", TAG, nm, slot);
		return mh_hk_write_slot(pid, 1, slot, newv, rep);
	}
	return MH_E_NO_SYM;
}

/* ========================= 分发 ========================= */
static void mh_hk_out(unsigned long out_ptr, struct mh_hook_rep *rep, int rc)
{
	rep->err = (rc < 0) ? rc : 0;
	if (out_ptr)
		copy_to_user((void __user *)out_ptr, rep, sizeof(*rep));
}

int mh_hooks_cmd(unsigned int nr, unsigned long arg)
{
	struct mh_hook_req rq;
	struct mh_hook_rep rep;
	int rc = 0;

	if (!arg)
		return -EINVAL;
	if (copy_from_user(&rq, (void __user *)arg, sizeof(rq)))
		return -EFAULT;
	if (!rq.pid)
		return -EINVAL;

	mutex_lock(&mh_hook_lock);
	memset(&rep, 0, sizeof(rep));

	switch (nr) {
	case MH_IOCTL_VHOOK:
		rc = mh_hk_vhook((int)rq.pid, &rq, &rep);
		break;
	case MH_IOCTL_VRESTORE:
		rc = mh_hk_restore_kind((int)rq.pid, 0);
		if (rc >= 0)
			rep.entries = (u32)rc;
		break;
	case MH_IOCTL_GOTHOOK:
		rc = mh_hk_gothook((int)rq.pid, &rq, &rep);
		break;
	case MH_IOCTL_GOTRESTORE:
		rc = mh_hk_restore_kind((int)rq.pid, 1);
		if (rc >= 0)
			rep.entries = (u32)rc;
		break;
	default:
		rc = -ENOTTY;
		break;
	}

	mh_hk_out(rq.out, &rep, rc);
	mutex_unlock(&mh_hook_lock);

	if (rc)
		pr_info("%s: hooks nr=%u pid=%u err=%d\n", TAG, nr, rq.pid, rc);
	return rc;
}
