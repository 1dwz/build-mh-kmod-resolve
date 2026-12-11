/*
 * artwalk - process-external ART walker (read-only), static aarch64, no libc.
 *
 * 只读约束：本程序只做
 *     openat("/proc/<pid>/mem", O_RDONLY) + pread64  +  read /proc/<pid>/maps
 * 不写目标进程一个字节、不 ptrace、不注入、不 dlopen。
 *
 * ======================= 偏移出处（每条都能复核） =======================
 * ArtMethod（sizeof 0x20，AOSP android15-release 里是 art::ArtMethod，不是 mirror::）
 *   +0x00 declaring_class_   GcRoot<Class>（4B 压缩引用）  runtime/art_method.h:1093
 *   +0x04 access_flags_      std::atomic<uint32_t>         runtime/art_method.h:1099
 *   +0x08 dex_method_index_  uint32_t                      runtime/art_method.h:1104
 *   +0x0c method_index_      uint16_t                      runtime/art_method.h:1111
 *   +0x0e hotness_count_     uint16_t（union imt_index_）   runtime/art_method.h:1113-1119
 *   +0x10 ptr_sized_fields_.data_                          runtime/art_method.h:1136
 *   +0x18 ptr_sized_fields_.entry_point_from_quick_compiled_code_
 *                                                          runtime/art_method.h:1140
 *   sizeof 0x20 由 runtime/art_method.cc:827-834 的 static_assert + 本次真机实测步长 0x20 双证
 *
 * Class（sizeof 0x78）  runtime/mirror/class.h:1449-1598（成员声明顺序）
 *   +0x00 klass_ +0x04 monitor_            runtime/mirror/object.h:805/807
 *   +0x08 class_loader_ +0x0c component_type_ +0x10 dex_cache_ +0x14 ext_data_
 *   +0x18 iftable_ +0x1c name_ +0x20 super_class_ +0x24 vtable_
 *   +0x28 ifields_ +0x30 methods_ +0x38 sfields_            （三者是 uint64 指针）
 *   +0x40 access_flags_ +0x44 class_flags_ +0x48 class_size_
 *   +0x4c clinit_thread_id_ +0x50 dex_class_def_idx_ +0x54 dex_type_idx_
 *   +0x58 num_reference_instance_fields_ +0x5c num_reference_static_fields_
 *   +0x60 object_size_ +0x64 object_size_alloc_fast_path_ +0x68 primitive_type_
 *   +0x6c reference_instance_offsets_ +0x70 status_ +0x74 copied_methods_offset_
 *   +0x76 virtual_methods_offset_
 *   sizeof(Class)=0x78；instantiable 类的 vtable 内嵌在 +0x88+i*8
 *   （runtime/mirror/class.h:841-854 + class-inl.h:313 ShouldHaveEmbeddedVTable()=IsInstantiable()）
 *
 * 容器
 *   ObjectArray: length_ int32 @+0x08，元素区 @+0x0c（4 字节元素）   runtime/mirror/array.h:144 / 82-94
 *   mirror::String: count_ int32 @+0x08（低 1 位=0 表示 8bit 紧凑），utf 数据 @+0x10
 *                                                          runtime/mirror/string.h:313-321
 *   LengthPrefixedArray<ArtMethod>: size_ u32 @+0x00，元素 @+0x08，步长 0x20
 *                                                          libartbase/base/length_prefixed_array.h:64-69,106
 *
 * 全局锚点
 *   art::Runtime::instance_  = libart+0xc0d5b8   （.dynsym 导出 _ZN3art7Runtime9instance_E）
 *   Runtime::class_linker_   = Runtime+0x258      （无符号；扫 libart .text 2,067,111 条指令，
 *                                                  只有这一处「取 instance_ → 取成员 → 再读 +0xb4」）
 *   ClassLinker::class_roots_= ClassLinker+0xb4   （4 字节 GcRoot；反汇编 ClassLinker::SetClassRoot
 *                                                  `ldr w21,[x0,#0xb4]` / 元素 `+0xc+idx*4`）
 *   kClassRootsMax = 51（runtime/class_root.h 的 M(...) 条数；实测 class_roots_ 数组 length_=51）
 *   class_roots_[0] = java.lang.Class 的 Class*（实测）
 *
 * 压缩引用：低 32 位零扩展，不加 heap base（libartbase/base/casts.h:158-167 +
 *           反汇编 `ldr w8,[x8,#0xb4]` 后直接 `ldr w8,[x8,w10,sxtw]`）
 * TBI：0xb4.. 这类顶字节 tag 必须剥掉再当 pread 偏移，否则有符号 off_t 溢出 → EIO。
 *
 * dex 名字解析（method 子命令用）
 *   Class+0x10 dex_cache_（压缩引用）→ mirror::DexCache
 *   DexCache+0x10 dex_file_（uint64 → const DexFile*）        runtime/mirror/dex_cache.h:577-579
 *   DexFile+0x08 begin_（dex 数据基址）                        libdexfile/dex/dex_file.h:941
 *   dex header 是公开格式：string_ids_size@0x38/off@0x3c、type_ids@0x40/0x44、
 *   proto_ids@0x48/0x4c、method_ids@0x58/0x5c；method_id_item=8B{u16 cls,u16 proto,u32 name_idx}
 *   （本机实测：DexCache+0x10 → DexFile，DexFile+0x08 指向 magic 'dex\n039'，file_size 5819720）
 *
 * ======================= 用法 =======================
 *   artwalk <pid> chain                          只打错点：libart / Runtime / ClassLinker / class_roots / Class.class
 *   artwalk <pid> class <点分隔类名>             先查 class_roots 的 51 项，再扫 heap 各 space（找到即停）
 *   artwalk <pid> method <点分隔类名> <方法名>   定位类 → 遍历 methods_（LengthPrefixedArray）→ 按名匹配，同名重载全打
 *   artwalk <pid> dumpam <ArtMethod 地址hex>     只按地址读一条 ArtMethod（不查类）
 *   artwalk <pid> scan <类名前缀> [--all]        按前缀列全部命中
 *
 * 输出一行一条，前缀可 grep：
 *   CLASS / METHOD / AM_RAW / CLASS_NOT_FOUND / METHOD_NONE / METHOD_NOT_FOUND /
 *   METHOD_NOT_RESOLVABLE / ERR（错） / # （注释、进度、扫描范围）
 *
 * 退出码：0 成功 / 2 参数错/pid 非法/地址非法 / 3 打不开 /proc/<pid>/mem 或 maps（需 root） /
 *         4 锚点链断（libart / Runtime::instance_ / class_linker_ / class_roots_ 取不到） /
 *         5 类未找到（已扫范围在 CLASS_NOT_FOUND 行里）/ 7 类找到但不可用（methods_=NULL 或 dex 不可解析） /
 *         8 类里没有同名方法（METHOD_NOT_FOUND 行给出 methods_total 与 dex_method_ids）
 *
 * 三条被实测逼出来的实现约定：
 *   1) TBI：0xb4.. 这类顶字节 tag 必须先 & 0x00FFFFFFFFFFFFFF，否则 pread 的有符号 off_t 溢出 → EIO
 *   2) 压缩引用：低 32 位零扩展，**不**加 heap base
 *   3) Class 对象不只在 region space（non moving / zygote space 也有），且同名的 kRetired 占位副本
 *      （status=0x10000000、methods_=NULL）必须跳过，取 status 更高的那份实体
 *   4) 懒解析类的 name_ 可能为 0，此时用 dex_cache_ + dex_type_idx 反查描述符得到类名
 */
typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long u64;

#define SYS_openat 56
#define SYS_pread64 67
#define SYS_read 63
#define SYS_write 64
#define SYS_close 57
#define AT_FDCWD (-100)
#define O_RDONLY 0

/* ---------------- syscalls ---------------- */
static long sc4(long n, long a, long b, long c, long d)
{
	register long x0 asm("x0") = a;
	register long x1 asm("x1") = b;
	register long x2 asm("x2") = c;
	register long x3 asm("x3") = d;
	register long x8 asm("x8") = n;

	asm volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x3), "r"(x8) : "memory");
	return x0;
}

static long sys_write(int fd, const void *b, u64 n) { return sc4(SYS_write, fd, (long)b, (long)n, 0); }
static long sys_openat(int at, const char *p, long f) { return sc4(SYS_openat, at, (long)p, f, 0); }
static long sys_pread(int fd, void *b, u64 n, u64 off) { return sc4(SYS_pread64, fd, (long)b, (long)n, (long)off); }
static long sys_read(int fd, void *b, u64 n) { return sc4(SYS_read, fd, (long)b, (long)n, 0); }
static long sys_close(int fd) { return sc4(SYS_close, fd, 0, 0, 0); }

/* ---------------- tiny libc ---------------- */
static u64 slen(const char *s) { u64 n = 0; while (s[n]) n++; return n; }

static void puts_(const char *s) { sys_write(1, s, slen(s)); }

static int seq(const char *a, const char *b)
{
	while (*a && *a == *b) { a++; b++; }
	return (int)(u8)*a - (int)(u8)*b;
}

/* seq 返回 0 表示相等，这个别名避免把"相等"写成 "!seq" 读反 */
static int same(const char *a, const char *b) { return seq(a, b) == 0; }

static int seqn(const char *a, const char *b, int n)
{
	int i;
	for (i = 0; i < n; i++) {
		if (a[i] != b[i]) return 0;
		if (!a[i]) return 1;
	}
	return 1;
}

static int scontains(const char *hay, const char *needle)
{
	u64 nl = slen(needle);
	if (!nl) return 1;
	while (*hay) {
		if (seqn(hay, needle, (int)nl)) return 1;
		hay++;
	}
	return 0;
}

static void *memcpy_(void *d, const void *s, u64 n)
{
	u8 *dd = d; const u8 *ss = s;
	while (n--) *dd++ = *ss++;
	return d;
}

static void memzero(void *d, u64 n) { u8 *dd = d; while (n--) *dd++ = 0; }

/* ---------------- line builder ---------------- */
struct out { char b[960]; int n; };

static void o_reset(struct out *o) { o->n = 0; }
static void o_ch(struct out *o, char c) { if (o->n < (int)sizeof(o->b) - 1) o->b[o->n++] = c; }
static void o_str(struct out *o, const char *s) { while (*s) o_ch(o, *s++); }
static void o_dec(struct out *o, long v)
{
	char t[24]; int i = 0, neg = 0;
	if (v < 0) { neg = 1; v = -v; }
	if (!v) { o_ch(o, '0'); return; }
	while (v && i < 23) { t[i++] = '0' + (v % 10); v /= 10; }
	if (neg) o_ch(o, '-');
	while (i) o_ch(o, t[--i]);
}
static void o_hex(struct out *o, u64 v)
{
	char t[18]; int i = 0;
	o_str(o, "0x");
	if (!v) { o_ch(o, '0'); return; }
	while (v && i < 17) {
		int d = (int)(v & 0xf);
		t[i++] = (char)(d < 10 ? '0' + d : 'a' + d - 10);
		v >>= 4;
	}
	while (i) o_ch(o, t[--i]);
}
static void o_flush(struct out *o) { if (o->n) sys_write(1, o->b, (u64)o->n); o->n = 0; }

/* ---------------- maps ---------------- */
#define MAXREG 8192
struct region { u64 start, end; u32 x; char name[76]; };

static struct region regs[MAXREG];
static int nregs;
static char mapsbuf[2 * 1024 * 1024];

static u64 hexv(const char **pp)
{
	u64 v = 0; const char *p = *pp;
	for (;;) {
		char c = *p;
		int d;
		if (c >= '0' && c <= '9') d = c - '0';
		else if (c >= 'a' && c <= 'f') d = c - 'a' + 10;
		else break;
		v = (v << 4) | (u64)d; p++;
	}
	*pp = p;
	return v;
}

static void skip_to_space(const char **pp) { while (**pp && **pp != ' ' && **pp != '\n') (*pp)++; }
static void skip_spaces(const char **pp) { while (**pp == ' ') (*pp)++; }

static int load_maps(long pid)
{
	char path[40];
	int n = 0, fd;
	long r;
	char *p;

	/* "/proc/<pid>/maps" */
	n = 0;
	path[n++] = '/'; path[n++] = 'p'; path[n++] = 'r'; path[n++] = 'o'; path[n++] = 'c'; path[n++] = '/';
	{
		char t[20]; int i = 0, k;
		long v = pid;
		if (!v) { t[i++] = '0'; }
		while (v) { t[i++] = '0' + (v % 10); v /= 10; }
		for (k = i - 1; k >= 0; k--) path[n++] = t[k];
	}
	path[n++] = '/'; path[n++] = 'm'; path[n++] = 'a'; path[n++] = 'p'; path[n++] = 's'; path[n] = 0;

	fd = (int)sys_openat(AT_FDCWD, path, O_RDONLY);
	if (fd < 0) return fd;
	{
		long tot = 0;
		while (tot < (long)sizeof(mapsbuf) - 1) {
			r = sys_read(fd, mapsbuf + tot, (u64)(sizeof(mapsbuf) - 1 - tot));
			if (r <= 0) break;
			tot += r;
		}
		mapsbuf[tot] = 0;
	}
	sys_close(fd);

	nregs = 0;
	p = mapsbuf;
	while (*p && nregs < MAXREG) {
		struct region *g = &regs[nregs];
		const char *q = p;
		int i;

		g->start = hexv(&q);
		if (*q != '-') break;
		q++;
		g->end = hexv(&q);
		skip_spaces(&q);
		if ((q[0] && q[0] != ' ' && q[0] != '\n') && (q[1] && q[1] != ' ' && q[1] != '\n') && q[2] && q[3]) {
			g->x = (u32)((q[0] == 'r' ? 1u : 0u) | (q[1] == 'w' ? 2u : 0u) | (q[2] == 'x' ? 4u : 0u));
			q += 4;
		} else {
			g->x = 0;
		}
		/* offset, dev, inode */
		skip_spaces(&q); skip_to_space(&q);
		skip_spaces(&q); skip_to_space(&q);
		skip_spaces(&q); skip_to_space(&q);
		skip_spaces(&q);
		i = 0;
		while (*q && *q != '\n' && i < (int)sizeof(g->name) - 1) g->name[i++] = *q++;
		g->name[i] = 0;
		nregs++;
		while (*q && *q != '\n') q++;
		if (*q == '\n') q++;
		p = (char *)(void *)q;
	}
	return nregs;
}

static struct region *region_of(u64 a)
{
	int i;
	for (i = 0; i < nregs; i++)
		if (a >= regs[i].start && a < regs[i].end) return &regs[i];
	return 0;
}

static const char *region_short(u64 a)
{
	struct region *g = region_of(a);
	if (!g) return "unmapped";
	if (!g->name[0]) return "anon";
	return g->name;
}

/* ---------------- /proc/<pid>/mem ---------------- */
#define TBI_MASK 0x00FFFFFFFFFFFFFFUL
static int memfd = -1;

static long rd(u64 addr, void *buf, u64 n)
{
	addr &= TBI_MASK;
	return sys_pread(memfd, buf, n, addr);
}

static u32 r32(u64 a) { u32 v = 0; if (rd(a, &v, 4) != 4) return 0; return v; }
static u64 r64(u64 a) { u64 v = 0; if (rd(a, &v, 8) != 8) return 0; return v; }
static u16 r16(u64 a) { u16 v = 0; if (rd(a, &v, 2) != 2) return 0; return v; }

/* ---------------- ART chain ---------------- */
#define RT_INSTANCE_OFF   0xC0D5B8UL
#define RT_CLASS_LINKER   0x258
#define CLN_CLASS_ROOTS_  0xB4
#define CL_METHODS        0x30
#define CL_NAME_          0x1C
#define CL_SIZE_          0x48
#define CL_ACCESS_FLAGS   0x40
#define CL_STATUS_        0x70
#define CL_SUPER_         0x20
#define CL_DEX_CACHE_     0x10
#define CL_DEX_TYPE_IDX_  0x54
#define CL_CLASS_LOADER_  0x08
#define AM_FLAGS          0x04
#define AM_DEX_METHOD_IDX 0x08
#define AM_METHOD_INDEX   0x0C
#define AM_HOTNESS        0x0E
#define AM_DATA           0x10
#define AM_ENTRY          0x18
#define AM_SIZE           0x20
#define CLS_SIZE          0x78

static u64 g_libart, g_runtime, g_cl, g_roots;
static u32 g_class_class;

static u64 find_libart(void)
{
	int i;
	for (i = 0; i < nregs; i++)
		if (scontains(regs[i].name, "libart.so")) return regs[i].start;
	return 0;
}

static int chain_init(void)
{
	g_libart = find_libart();
	if (!g_libart) { puts_("ERR no libart.so in maps\n"); return 0; }
	g_runtime = r64(g_libart + RT_INSTANCE_OFF);
	if (!g_runtime) { puts_("ERR Runtime::instance_ is NULL (wrong libart base?)\n"); return 0; }
	g_cl = r64(g_runtime + RT_CLASS_LINKER);
	if (!g_cl) { puts_("ERR class_linker_ is NULL\n"); return 0; }
	g_roots = (u64)r32(g_cl + CLN_CLASS_ROOTS_);          /* 压缩引用：零扩展 */
	if (!g_roots) { puts_("ERR class_roots_ is NULL\n"); return 0; }
	g_class_class = r32(g_roots + 12);                     /* [0] = java.lang.Class */
	return g_class_class != 0;
}

/* mirror::String -> buf（返回长度，0=失败） */
static int read_string(u64 sref, char *buf, int cap)
{
	u32 count;
	int n, i;
	u8 raw[520];
	int need;

	if (!sref) return 0;
	count = r32(sref + 8);
	n = (int)(count >> 1);
	if (n <= 0 || n > 240) return 0;
	need = ((count & 1) == 0) ? n : n * 2;
	if (need > (int)sizeof(raw)) return 0;
	if (rd(sref + 16, raw, (u64)need) != need) return 0;
	if (cap < n + 1) return 0;
	if ((count & 1) == 0) {
		for (i = 0; i < n; i++) buf[i] = (char)raw[i];
	} else {
		for (i = 0; i < n; i++) {
			u16 c = (u16)(raw[i * 2] | (raw[i * 2 + 1] << 8));
			buf[i] = (c < 128) ? (char)c : '?';
		}
	}
	buf[n] = 0;
	return n;
}

/* dex 名字解析（实现在本文件稍后，这里先声明） */
struct dexhdr {
	u32 string_ids_size, string_ids_off;
	u32 type_ids_size, type_ids_off;
	u32 proto_ids_size, proto_ids_off;
	u32 method_ids_size, method_ids_off;
};
static int dex_hdr(u64 base, struct dexhdr *h);
static int dex_type_desc(u64 base, const struct dexhdr *h, u32 type_idx, char *buf, int cap);
static u64 dex_base_of_class(u64 c);

/* "Lcom/foo/Bar;" -> "com.foo.Bar"（原地改写） */
static void desc_to_dot(char *s)
{
	int i, n = 0;
	char t[248];
	if (s[0] != 'L') return;
	for (i = 1; s[i] && s[i] != ';' && n < (int)sizeof(t) - 1; i++)
		t[n++] = (s[i] == '/') ? '.' : s[i];
	t[n] = 0;
	for (i = 0; i <= n; i++) s[i] = t[i];
}

/* 类名：优先 name_（已 materialize）；否则用 dex_cache + dex_type_idx 反查描述符
   懒解析类的 name_ 常为 0，没有这条兜底就会“类存在但按名找不到” */
static int class_name(u64 c, char *buf, int cap)
{
	u32 nref = r32(c + CL_NAME_);
	if (nref && read_string((u64)nref, buf, cap)) return 1;
	{
		u64 base = dex_base_of_class(c);
		struct dexhdr h;
		if (!base || !dex_hdr(base, &h)) return 0;
		if (!dex_type_desc(base, &h, r32(c + CL_DEX_TYPE_IDX_), buf, cap)) return 0;
		desc_to_dot(buf);
		return 1;
	}
}

static int class_ok(u64 c)
{
	u32 cs = r32(c + CL_SIZE_);
	return cs >= CLS_SIZE && cs <= 0x10000;
}

/* ---------------- dex 名字解析 ---------------- */

static u64 dex_base_of_class(u64 c)
{
	u32 dc = r32(c + CL_DEX_CACHE_);
	u64 df, base;
	u8 magic[4];

	if (!dc) return 0;
	df = r64((u64)dc + 0x10);          /* DexCache::dex_file_ */
	if (!df) return 0;
	base = r64(df + 0x08);             /* DexFile::begin_ */
	if (rd(base, magic, 4) == 4 && magic[0] == 'd' && magic[1] == 'e' && magic[2] == 'x')
		return base;
	base = r64(df + 0x18);             /* 兜底：第二个指向同一块数据的手指 */
	if (rd(base, magic, 4) == 4 && magic[0] == 'd' && magic[1] == 'e' && magic[2] == 'x')
		return base;
	return 0;
}

static int dex_hdr(u64 base, struct dexhdr *h)
{
	u32 w[28];
	if (rd(base, w, 0x70) != 0x70) return 0;
	h->string_ids_size = w[0x38 / 4]; h->string_ids_off = w[0x3c / 4];
	h->type_ids_size = w[0x40 / 4];   h->type_ids_off = w[0x44 / 4];
	h->proto_ids_size = w[0x48 / 4];  h->proto_ids_off = w[0x4c / 4];
	h->method_ids_size = w[0x58 / 4]; h->method_ids_off = w[0x5c / 4];
	return h->method_ids_size > 0 && h->method_ids_off != 0;
}

/* MUTF-8 字符串：uleb128 长度前缀 + 字节序列 */
static int dex_string(u64 base, const struct dexhdr *h, u32 idx, char *buf, int cap)
{
	u32 off;
	u8 tmp[4];
	int i = 0, n = 0;

	if (idx >= h->string_ids_size) return 0;
	off = r32(base + h->string_ids_off + idx * 4);
	if (!off) return 0;
	for (;;) {                                   /* uleb128 */
		u8 b;
		if (rd(base + off + i, &b, 1) != 1) return 0;
		i++;
		if (!(b & 0x80)) break;
		if (i > 5) return 0;
	}
	for (;;) {
		u8 b;
		if (rd(base + off + i, &b, 1) != 1) break;
		i++;
		if (!b) break;
		if (b == 0xC0) {                     /* MUTF-8 的 \0 */
			u8 b2;
			if (rd(base + off + i, &b2, 1) == 1 && b2 == 0x80) { i++; }
			if (n < cap - 1) buf[n++] = '@';
			continue;
		}
		if (n < cap - 1) buf[n++] = (char)b;
		if (i > 300) break;
	}
	buf[n] = 0;
	(void)tmp;
	return n;
}

static int dex_type_desc(u64 base, const struct dexhdr *h, u32 type_idx, char *buf, int cap)
{
	u32 didx;
	if (type_idx >= h->type_ids_size) return 0;
	didx = r32(base + h->type_ids_off + type_idx * 4);
	return dex_string(base, h, didx, buf, cap);
}

/* 组装 "(params)ret" */
static int dex_sig(u64 base, const struct dexhdr *h, u32 proto_idx, char *buf, int cap)
{
	u32 shorty, ret, params_off, cnt;
	int n = 0, i;

	if (proto_idx >= h->proto_ids_size) return 0;
	shorty = r32(base + h->proto_ids_off + proto_idx * 12 + 0);
	ret = r32(base + h->proto_ids_off + proto_idx * 12 + 4);
	params_off = r32(base + h->proto_ids_off + proto_idx * 12 + 8);
	(void)shorty;
	if (n < cap - 1) buf[n++] = '(';
	if (params_off) {
		char t[96];
		cnt = r32(base + params_off);
		if (cnt > 16) cnt = 16;
		for (i = 0; i < (int)cnt; i++) {
			u32 ti = r16(base + params_off + 4 + i * 2);
			if (dex_type_desc(base, h, ti, t, (int)sizeof(t))) {
				int k = 0;
				while (t[k] && n < cap - 1) buf[n++] = t[k++];
			}
		}
	}
	if (n < cap - 1) buf[n++] = ')';
	{
		char t[96];
		if (dex_type_desc(base, h, ret, t, (int)sizeof(t))) {
			int k = 0;
			while (t[k] && n < cap - 1) buf[n++] = t[k++];
		}
	}
	buf[n] = 0;
	return n;
}

/* dex method_ids[idx] -> name + sig */
static int dex_method_at(u64 base, const struct dexhdr *h, u32 idx, char *name, int ncap,
			 char *sig, int scap)
{
	u32 name_idx, proto_idx;
	if (idx >= h->method_ids_size) return 0;
	proto_idx = r16(base + h->method_ids_off + idx * 8 + 2);
	name_idx = r32(base + h->method_ids_off + idx * 8 + 4);
	if (!dex_string(base, h, name_idx, name, ncap)) return 0;
	if (sig) dex_sig(base, h, proto_idx, sig, scap);
	return 1;
}

/* ---------------- class 查找 ---------------- */
static u64 find_in_roots(const char *want, int *idx_out)
{
	int i;
	char nm[248];
	for (i = 0; i < 51; i++) {
		u64 c = (u64)r32(g_roots + 12 + i * 4);
		if (!c || !class_ok(c)) continue;
		if (!class_name(c, nm, (int)sizeof(nm))) continue;
		if (!same(nm, want)) continue;
		if (idx_out) *idx_out = i;
		return c;
	}
	return 0;
}

static u8 scanbuf[1024 * 1024];

/* Class 对象分配在 non moving space / zygote space，不在 region space；
   只扫 region space 会得到 hits=0（实测过），所以按空间逐个扫 */
static const char *SPACES[] = {
	"dalvik-non moving space",
	"dalvik-zygote space",
	"dalvik-main space (region space)",
	"dalvik-large object space",
	"dalvik-app image space",
	0
};

struct hit { u64 addr; };

static const char *status_name(u32 st);

static u64 scan_region_space(const char *want, const char *prefix, int list_all,
			     int *scanned_mb, int *nhits)
{
	int i, s;
	int mb = 0;
	u64 retired_hit = 0;

	*scanned_mb = 0;
	*nhits = 0;
	for (s = 0; SPACES[s]; s++) {
		for (i = 0; i < nregs; i++) {
			struct region *g = &regs[i];
			u64 off, size;

			if (!scontains(g->name, SPACES[s])) continue;
			if (!(g->x & 1u)) continue;              /* 只要可读的 */
			size = g->end - g->start;
			{
				struct out o;
				o_reset(&o);
				o_str(&o, "# space ");
				o_str(&o, SPACES[s]);
				o_ch(&o, ' ');
				o_hex(&o, g->start);
				o_ch(&o, '-');
				o_hex(&o, g->end);
				o_str(&o, " (");
				o_dec(&o, (long)(size >> 20));
				o_str(&o, " MiB)");
				o_ch(&o, '\n');
				o_flush(&o);
			}
			for (off = 0; off < size; off += sizeof(scanbuf)) {
				long got = rd(g->start + off, scanbuf, (u64)sizeof(scanbuf));
				u64 i2;

				if (got <= 0) break;
				for (i2 = 0; i2 + 0x20 <= (u64)got; i2 += 4) {
					u32 v;
					u64 c;
					char nm[248];

					memcpy_(&v, scanbuf + i2, 4);
					if (v != g_class_class) continue;
					c = g->start + off + i2;
					if (!class_ok(c)) continue;
					if (!class_name(c, nm, (int)sizeof(nm))) continue;
					if (want && !same(nm, want)) continue;
					if (prefix && !seqn(nm, prefix, (int)slen(prefix))) continue;
					(*nhits)++;
					{
						struct out o;
						o_reset(&o);
						o_str(&o, "CLASS name=");
						o_str(&o, nm);
						o_str(&o, " addr=");
						o_hex(&o, c);
						o_str(&o, " status=");
						o_hex(&o, r32(c + CL_STATUS_));
						o_str(&o, "/");
						o_str(&o, status_name(r32(c + CL_STATUS_)));
						o_str(&o, " zone=");
						o_str(&o, SPACES[s]);
						o_ch(&o, '\n');
						o_flush(&o);
					}
					/* kRetired(1<<28) 是链接期留下的临时占位类（methods_ 必为 NULL），
					   真正的类实体是同名的另一份，所以先记下、继续找，找不到才回退 */
					if (((r32(c + CL_STATUS_) >> 28) & 0xf) == 1) {
						if (!retired_hit) retired_hit = c;
						continue;
					}
					if (want && !list_all) {
						*scanned_mb = mb;
						return c;
					}
				}
				mb++;
				if ((mb & 63) == 0) {
					struct out o;
					o_reset(&o);
					o_str(&o, "# scan ");
					o_dec(&o, mb);
					o_str(&o, " MiB, hits=");
					o_dec(&o, *nhits);
					o_ch(&o, '\n');
					o_flush(&o);
				}
				*scanned_mb = mb;
			}
		}
	}
	if (retired_hit) {
		struct out o;
		o_reset(&o);
		o_str(&o, "# note: only a retired placeholder class was found (methods_ 必为 NULL)\n");
		o_flush(&o);
	}
	return retired_hit;
}


static u64 find_class(const char *want, int *scanned_mb, int *nhits, int *zone)
{
	u64 c = find_in_roots(want, 0);
	if (c) { if (zone) *zone = 0; return c; }
	c = scan_region_space(want, 0, 0, scanned_mb, nhits);
	if (c && zone) *zone = 1;
	return c;
}

/* status_ 的高 4 位才是 ClassStatus（runtime/mirror/class.h:106），
   枚举值见 runtime/class_status.h：0 not_ready / 1 retired / 5 loaded / 7 resolved /
   11 verified / 14 initialized / 15 visibly_initialized */
static const char *status_name(u32 st)
{
	switch ((st >> 28) & 0xf) {
	case 0: return "not_ready";
	case 1: return "retired";
	case 2: return "error_resolved";
	case 3: return "error_unresolved";
	case 4: return "idx";
	case 5: return "loaded";
	case 6: return "resolving";
	case 7: return "resolved";
	case 8: return "verifying";
	case 9: return "retry_verification_at_runtime";
	case 10: return "verified_needs_access_checks";
	case 11: return "verified";
	case 12: return "superclass_validated";
	case 13: return "initializing";
	case 14: return "initialized";
	case 15: return "visibly_initialized";
	default: return "?";
	}
}

static void print_class(u64 c, const char *name)
{
	struct out o;
	char sup[248];
	u64 supc = (u64)r32(c + CL_SUPER_);

	o_reset(&o);
	o_str(&o, "CLASS name=");
	o_str(&o, name);
	o_str(&o, " addr=");
	o_hex(&o, c);
	o_str(&o, " status=");
	o_hex(&o, r32(c + CL_STATUS_));
	o_str(&o, "/");
	o_str(&o, status_name(r32(c + CL_STATUS_)));
	o_str(&o, " methods=");
	o_hex(&o, r64(c + CL_METHODS));
	o_str(&o, " methods_count=");
	{
		u64 mp = r64(c + CL_METHODS);
		o_dec(&o, mp ? (long)r32(mp) : -1);
	}
	o_str(&o, " access_flags=");
	o_hex(&o, r32(c + CL_ACCESS_FLAGS));
	o_str(&o, " class_size=");
	o_dec(&o, (long)r32(c + CL_SIZE_));
	o_str(&o, " super=");
	o_str(&o, supc ? (class_name(supc, sup, (int)sizeof(sup)) ? sup : "?") : "<none>");
	o_str(&o, " dex_cache=");
	o_hex(&o, (u64)r32(c + CL_DEX_CACHE_));
	o_str(&o, " dex_type_idx=");
	o_dec(&o, (long)(int)r32(c + CL_DEX_TYPE_IDX_));
	o_str(&o, " class_loader=");
	o_hex(&o, (u64)r32(c + CL_CLASS_LOADER_));
	o_ch(&o, '\n');
	o_flush(&o);
}

static void print_am(u64 am, const char *cls, const char *mname, const char *sig)
{
	struct out o;
	u32 decl = r32(am);
	u64 entry = r64(am + AM_ENTRY);
	u64 data = r64(am + AM_DATA);
	char dname[248];
	int dcap = 0;

	if (decl) dcap = class_name((u64)decl, dname, (int)sizeof(dname));

	o_reset(&o);
	o_str(&o, "METHOD class=");
	o_str(&o, cls);
	o_str(&o, " name=");
	o_str(&o, mname);
	o_str(&o, " sig_hint=");
	o_str(&o, sig ? sig : "?");
	o_str(&o, " am=");
	o_hex(&o, am);
	o_str(&o, " flags=");
	o_hex(&o, r32(am + AM_FLAGS));
	o_str(&o, " entry=");
	o_hex(&o, entry);
	o_str(&o, " data=");
	o_hex(&o, data);
	o_str(&o, " method_index=");
	o_dec(&o, (long)r16(am + AM_METHOD_INDEX));
	o_str(&o, " dex_method_index=");
	o_dec(&o, (long)r32(am + AM_DEX_METHOD_IDX));
	o_str(&o, " hotness=");
	o_dec(&o, (long)r16(am + AM_HOTNESS));
	o_str(&o, " declaring=");
	o_str(&o, dcap ? dname : "?");
	o_str(&o, " entry_region=");
	o_str(&o, entry ? region_short(entry) : "-");
	o_str(&o, " data_region=");
	o_str(&o, data ? region_short(data) : "-");
	o_ch(&o, '\n');
	o_flush(&o);
}

/* ---------------- main ---------------- */
static int open_mem(long pid)
{
	char path[40];
	int n = 0, i, k;
	char t[20];
	long v = pid;

	path[n++] = '/'; path[n++] = 'p'; path[n++] = 'r'; path[n++] = 'o'; path[n++] = 'c'; path[n++] = '/';
	if (!v) { t[0] = '0'; i = 1; }
	else { i = 0; while (v) { t[i++] = (char)('0' + (v % 10)); v /= 10; } }
	for (k = i - 1; k >= 0; k--) path[n++] = t[k];
	path[n++] = '/'; path[n++] = 'm'; path[n++] = 'e'; path[n++] = 'm'; path[n] = 0;
	return (int)sys_openat(AT_FDCWD, path, O_RDONLY);
}

static long parsedec(const char *s)
{
	long v = 0;
	while (*s >= '0' && *s <= '9') v = v * 10 + (*s++ - '0');
	return v;
}

static u64 parsehex(const char *s)
{
	u64 v = 0;
	if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) s += 2;
	for (;;) {
		char c = *s;
		int d;
		if (c >= '0' && c <= '9') d = c - '0';
		else if (c >= 'a' && c <= 'f') d = c - 'a' + 10;
		else if (c >= 'A' && c <= 'F') d = c - 'A' + 10;
		else break;
		v = (v << 4) | (u64)d; s++;
	}
	return v;
}

static void usage(void)
{
	puts_("usage:\n"
	      "  artwalk <pid> class  <dotted.ClassName>\n"
	      "  artwalk <pid> method <dotted.ClassName> <methodName>\n"
	      "  artwalk <pid> dumpam <ArtMethod addr hex>\n"
	      "  artwalk <pid> scan   <namePrefix> [--all]\n"
	      "  artwalk <pid> chain                       (print anchors only)\n");
}

int cmain(long *sp)
{
	long argc = sp[0];
	char **argv = (char **)&sp[1];
	long pid;
	int all = 0, i;

	if (argc < 3) { usage(); return 2; }
	for (i = 1; i < argc; i++) if (!seq(argv[i], "--all")) all = 1;

	pid = parsedec(argv[1]);
	if (pid <= 0) { puts_("ERR bad pid\n"); return 2; }

	memfd = open_mem(pid);
	if (memfd < 0) { puts_("ERR open /proc/<pid>/mem failed (need root?)\n"); return 3; }
	if (load_maps(pid) <= 0) { puts_("ERR /proc/<pid>/maps empty\n"); return 3; }

	if (!chain_init()) return 4;

	{
		struct out o;
		o_reset(&o);
		o_str(&o, "# pid=");
		o_dec(&o, pid);
		o_str(&o, " libart=");
		o_hex(&o, g_libart);
		o_str(&o, " runtime=");
		o_hex(&o, g_runtime);
		o_str(&o, " class_linker=");
		o_hex(&o, g_cl);
		o_str(&o, " class_roots=");
		o_hex(&o, g_roots);
		o_str(&o, " roots_len=");
		o_dec(&o, (long)r32(g_roots + 8));
		o_str(&o, " Class.class=");
		o_hex(&o, (u64)g_class_class);
		o_ch(&o, '\n');
		o_flush(&o);
	}

	if (!seq(argv[2], "chain")) {
		/* chain: 只打印锚点，上面已经打过，直接成功退出 */
		return 0;
	}

	if (!seq(argv[2], "class")) {
		int mb = 0, hits = 0, zone = 0;
		u64 c;
		char nm[248];
		if (argc < 4) { usage(); return 2; }
		c = find_in_roots(argv[3], 0);
		if (c) {
			zone = 0;
		} else {
			c = scan_region_space(argv[3], 0, 0, &mb, &hits);
			zone = 1;
		}
		if (!c) {
			struct out o;
			o_reset(&o);
			o_str(&o, "CLASS_NOT_FOUND name=");
			o_str(&o, argv[3]);
			o_str(&o, " scanned_mb=");
			o_dec(&o, mb);
			o_str(&o, " space_hits=");
			o_dec(&o, hits);
			o_str(&o, " spaces=non_moving,zygote,region,large_object,app_image");
			o_str(&o, " reason=not_in_class_roots_and_not_in_any_scanned_space\n");
			o_flush(&o);
			return 5;
		}
		if (class_name(c, nm, (int)sizeof(nm))) print_class(c, nm);
		else print_class(c, argv[3]);
		return 0;
	}

	if (!seq(argv[2], "method")) {
		int mb = 0, hits = 0;
		u64 c, mp, dexbase;
		u32 n, k;
		struct dexhdr h;
		int found = 0;
		char nm[248], sig[160];

		if (argc < 5) { usage(); return 2; }
		c = find_in_roots(argv[3], 0);
		if (!c) c = scan_region_space(argv[3], 0, 0, &mb, &hits);
		if (!c) {
			struct out o;
			o_reset(&o);
			o_str(&o, "CLASS_NOT_FOUND name=");
			o_str(&o, argv[3]);
			o_str(&o, " scanned_mb=");
			o_dec(&o, mb);
			o_str(&o, "\n");
			o_flush(&o);
			return 5;
		}
		mp = r64(c + CL_METHODS);
		if (!mp) {
			/* 类已找到但 methods_ 还没分配：status 未到 Linked/Resolved，dex 方法表不可读 */
			struct out o;
			o_reset(&o);
			o_str(&o, "METHOD_NONE class=");
			o_str(&o, argv[3]);
			o_str(&o, " name=");
			o_str(&o, argv[4]);
			o_str(&o, " class_addr=");
			o_hex(&o, c);
			o_str(&o, " status=");
			o_hex(&o, (u64)r32(c + CL_STATUS_));
			o_str(&o, "/");
			o_str(&o, status_name(r32(c + CL_STATUS_)));
			o_str(&o, " methods_count=-1");
			o_str(&o, " reason=class_not_linked_methods_null\n");
			o_flush(&o);
			return 7;
		}
		n = r32(mp);
		dexbase = dex_base_of_class(c);
		if (!dexbase || !dex_hdr(dexbase, &h)) {
			struct out o;
			o_reset(&o);
			o_str(&o, "METHOD_NOT_RESOLVABLE class=");
			o_str(&o, argv[3]);
			o_str(&o, " methods_total=");
			o_dec(&o, (long)n);
			o_str(&o, " reason=no_dex_file_for_name_lookup\n");
			o_flush(&o);
			/* 仍然把方法表列出来（名字未知），便于人工比对 */
			for (k = 0; k < n && k < 400; k++) {
				u64 am = mp + 8 + (u64)k * AM_SIZE;
				char unk[8];
				unk[0] = '?'; unk[1] = 0;
				print_am(am, argv[3], "<unresolved>", unk);
			}
			return 7;
		}
		for (k = 0; k < n; k++) {
			u64 am = mp + 8 + (u64)k * AM_SIZE;
			u32 dm = r32(am + AM_DEX_METHOD_IDX);
			if (dm >= h.method_ids_size) continue;
			if (!dex_method_at(dexbase, &h, dm, nm, (int)sizeof(nm), sig, (int)sizeof(sig)))
				continue;
			if (same(nm, argv[4])) {
				print_am(am, argv[3], nm, sig);
				found++;
			}
		}
		if (!found) {
			struct out o;
			o_reset(&o);
			o_str(&o, "METHOD_NOT_FOUND class=");
			o_str(&o, argv[3]);
			o_str(&o, " name=");
			o_str(&o, argv[4]);
			o_str(&o, " methods_total=");
			o_dec(&o, (long)n);
			o_str(&o, " dex_method_ids=");
			o_dec(&o, (long)h.method_ids_size);
			o_ch(&o, '\n');
			o_flush(&o);
			return 8;
		}
		return 0;
	}

	if (!seq(argv[2], "dumpam")) {
		u64 am;
		if (argc < 4) { usage(); return 2; }
		am = parsehex(argv[3]);
		if (!am) { puts_("ERR bad addr\n"); return 2; }
		print_am(am, "<by-addr>", "<by-addr>", "?");
		{
			struct out o;
			o_reset(&o);
			o_str(&o, "AM_RAW am=");
			o_hex(&o, am);
			o_str(&o, " w0_decl=");
			o_hex(&o, (u64)r32(am));
			o_str(&o, " flags=");
			o_hex(&o, r32(am + AM_FLAGS));
			o_str(&o, " dexidx=");
			o_dec(&o, (long)r32(am + AM_DEX_METHOD_IDX));
			o_str(&o, " midx=");
			o_dec(&o, (long)r16(am + AM_METHOD_INDEX));
			o_str(&o, " hotness=");
			o_dec(&o, (long)r16(am + AM_HOTNESS));
			o_str(&o, " data=");
			o_hex(&o, r64(am + AM_DATA));
			o_str(&o, " entry=");
			o_hex(&o, r64(am + AM_ENTRY));
			o_ch(&o, '\n');
			o_flush(&o);
		}
		return 0;
	}

	if (!seq(argv[2], "scan")) {
		int mb = 0, hits = 0;
		if (argc < 4) { usage(); return 2; }
		/* 先扫 class_roots_，再扫 region space */
		{
			int i;
			char nm[248];
			for (i = 0; i < 51; i++) {
				u64 c = (u64)r32(g_roots + 12 + i * 4);
				if (!c || !class_ok(c)) continue;
				if (!class_name(c, nm, (int)sizeof(nm))) continue;
				if (!seqn(nm, argv[3], (int)slen(argv[3]))) continue;
				{
					struct out o;
					o_reset(&o);
					o_str(&o, "CLASS name=");
					o_str(&o, nm);
					o_str(&o, " addr=");
					o_hex(&o, c);
					o_str(&o, " zone=class_roots");
					o_ch(&o, '\n');
					o_flush(&o);
				}
			}
		}
		scan_region_space(0, argv[3], 1, &mb, &hits);
		{
			struct out o;
			o_reset(&o);
			o_str(&o, "# scan done scanned_mb=");
			o_dec(&o, mb);
			o_str(&o, " hits=");
			o_dec(&o, hits);
			o_ch(&o, '\n');
			o_flush(&o);
		}
		return 0;
	}

	if (!seq(argv[2], "chain")) return 0;
	usage();
	return 2;
}
