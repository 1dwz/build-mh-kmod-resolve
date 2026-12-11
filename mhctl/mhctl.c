/*
 * mhctl —— 设备侧一次性 CLI（纯 syscall，静态 aarch64，无 libc）
 *
 * ===================== 为什么是「一次性进程」而不是常驻 daemon =====================
 * 产品形态要求「稳态零用户态常驻」：`ps -A | grep -Ei 'memd|mhctl'` 必须是空的。
 * 而内核模块是**单例**：只有调 finit_module 的那个进程持有那张 anon fd；进程一退，
 * fd 随之销毁，之后谁都 ioctl 不了（再 finit_module 只会 -EEXIST）。
 * 所以本工具的生命周期被硬性规定成一条流水线：
 *
 *     open(ko) → finit_module → 找 anon fd → 跑完命令文件 → unstealth(20) → 关 fd → [delete_module]
 *
 * 换句话说：**一次调用一个事实**，跑完即净身退出，不为下一轮留任何进程状态。
 * 所有需要「先写后观测」的编排放进同一个命令文件里（`sleep` 用来等目标跑一轮）。
 *
 * ===================== 输出契约 =====================
 * 每条命令**恰好一行 JSON** 打到 stdout；调试信息一律走 stderr（fd 2）。
 * 失败不吞：`{"cmd":..,"ok":false,"err":"E_XXX","rc":<负 errno 或自定义>}`。
 * 主机侧按行 JSON.parse 就能拿到结构化回执；退出码是另一层汇总：
 *   0 = 全部命令 ok    1 = 有命令 ok:false    2 = 加载/找 fd 失败    3 = 用法错
 *
 * ===================== 内核接口（照抄 src/memhelper_main.c，不猜） =====================
 *   _IOC_NR(cmd) 即命令号，memd/mhctl 传 0x4600|nr
 *   0=PING(返回 "KMOD"=0x4b4d4f44)  20=UNSTEALTH  21=PATCHSET  22=PATCHRESTORE
 *   23=PATCHSTAT(=(cnt<<24)|(applied<<16)|(hits&0xffff))  24=ICACHEHITS
 *   struct mh_patch_req { __u32 pid; __u32 len; __u64 addr; __u64 buf; }   // 24 字节
 *   mh_MAX_PATCH=8, mh_PATCH_LEN=32
 *
 * **PATCHSET 的返回值是「本次成功写入的条数」，不是错误码**（mh_patch_set → mh_patch_apply）。
 * 所以 pid 不存在时它会返回 0 而不是 -ESRCH：0 必须被当作失败（E_PATCH_NOT_APPLIED）上报，
 * 否则「什么都没写」会被静默当成成功 —— 这是本工具最容易写错的一处。
 */
typedef unsigned long u64;
typedef long          i64;
typedef unsigned int  u32;
typedef unsigned char u8;

/* ---------------- syscall 门 ---------------- */
#define SYS_openat        56
#define SYS_close         57
#define SYS_read          63
#define SYS_write         64
#define SYS_pread64       67
#define SYS_nanosleep     101
#define SYS_delete_module 106        /* 注意：105 是 init_module；delete_module=106（asm-generic） */
#define SYS_getpid        172
#define SYS_ioctl         29
#define SYS_finit_module  273
#define SYS_exit_group    94
#define SYS_readlinkat    78

#define AT_FDCWD    (-100)
#define O_RDONLY    0
#define O_WRONLY    1
#define O_CREAT     0100        /* arm64 八进制 0100 = 0x40 */
#define O_NONBLOCK  04000       /* delete_module 的 flags：0x800 */

static long sc4(long n, long a, long b, long c, long d)
{
    register long x0 asm("x0") = a;
    register long x1 asm("x1") = b;
    register long x2 asm("x2") = c;
    register long x3 asm("x3") = d;
    register long x8 asm("x8") = n;

    asm volatile("svc #0" : "+r"(x0)
                 : "r"(x1), "r"(x2), "r"(x3), "r"(x8) : "memory");
    return x0;
}

static long sys_openat(long at, const char *p, long flags) { return sc4(SYS_openat, at, (long)p, flags, 0); }
static long sys_close(long fd) { return sc4(SYS_close, fd, 0, 0, 0); }
static long sys_read(long fd, void *b, u64 n) { return sc4(SYS_read, fd, (long)b, n, 0); }
static long sys_write(long fd, const void *b, u64 n) { return sc4(SYS_write, fd, (long)b, n, 0); }
static long sys_pread(long fd, void *b, u64 n, u64 off) { return sc4(SYS_pread64, fd, (long)b, (long)n, (long)off); }
static long sys_ioctl(long fd, u64 cmd, u64 arg) { return sc4(SYS_ioctl, fd, (long)cmd, (long)arg, 0); }
static long sys_finit(long fd, const char *p, int flags) { return sc4(SYS_finit_module, fd, (long)p, flags, 0); }
static long sys_delmod(const char *name, unsigned int flags) { return sc4(SYS_delete_module, (long)name, (long)flags, 0, 0); }
static long sys_getpid(void) { return sc4(SYS_getpid, 0, 0, 0, 0); }
static long sys_readlinkat(const char *p, char *b, u64 n) { return sc4(SYS_readlinkat, AT_FDCWD, (long)p, (long)b, (long)n); }
static long sys_nanosleep(u64 sec, u64 nsec)
{
    long t[2];

    t[0] = (long)sec;
    t[1] = (long)nsec;
    return sc4(SYS_nanosleep, (long)t, 0, 0, 0);
}
static void sys_exit(int rc) { sc4(SYS_exit_group, rc, 0, 0, 0); for (;;) { } }

/* ---------------- 字符串 / 数字 ---------------- */
static u64 slen_(const char *s) { u64 n = 0; while (s[n]) n++; return n; }
static void out_(int fd, const char *s) { sys_write(fd, s, slen_(s)); }
static void err_(const char *s) { out_(2, s); }

static int streq_(const char *a, const char *b)
{
    while (*a && *a == *b) { a++; b++; }
    return *a == 0 && *b == 0;
}

static void puthex_(int fd, u64 v)
{
    char b[19];
    int i = 18;

    b[18] = 0;
    if (!v) b[--i] = '0';
    while (v && i > 0) {
        int d = (int)(v & 0xf);
        b[--i] = (char)(d < 10 ? '0' + d : 'a' + d - 10);
        v >>= 4;
    }
    out_(fd, &b[i]);
}

static void putdec_(int fd, long v)
{
    char b[24];
    int i = 23;
    u64 u;

    b[23] = 0;
    if (v < 0) { out_(fd, "-"); u = (u64)(-(v + 1)) + 1u; }
    else u = (u64)v;
    if (!u) b[--i] = '0';
    while (u) { b[--i] = (char)('0' + (int)(u % 10u)); u /= 10u; }
    out_(fd, &b[i]);
}

static long atoi_(const char *s)
{
    long v = 0;

    while (*s >= '0' && *s <= '9') v = v * 10 + (*s++ - '0');
    return v;
}

static int hexval_(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static u64 strhex_(const char *s)
{
    u64 v = 0;
    int d;

    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) s += 2;
    while ((d = hexval_(*s)) >= 0) { v = (v << 4) | (u64)d; s++; }
    return v;
}

/* hex 字符串 → 字节（两字符一字节）；返回写入字节数 */
static int hexbytes_(const char *s, u8 *buf, int cap)
{
    int n = 0;

    while (n < cap) {
        int hi = hexval_(s[0]);
        int lo;

        if (hi < 0) break;
        lo = hexval_(s[1]);
        if (lo < 0) break;
        buf[n++] = (u8)((hi << 4) | lo);
        s += 2;
    }
    return n;
}

/* 行内切词（原地写 0 分隔）；返回词数 */
#define MAXTOK 10
static int tokenize_(char *line, char **tok)
{
    int n = 0;
    char *p = line;

    for (;;) {
        while (*p == ' ' || *p == '\t' || *p == '\r') p++;
        if (!*p) break;
        if (n < MAXTOK) tok[n++] = p;
        while (*p && *p != ' ' && *p != '\t' && *p != '\r') p++;
        if (!*p) break;
        *p++ = 0;
    }
    return n;
}

/* ---------------- 字节序 ---------------- */
static u32 le32_(const u8 *p) { return (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24); }
static u64 le64_(const u8 *p)
{
    u64 v = 0;
    int i;

    for (i = 7; i >= 0; i--) v = (v << 8) | (u64)p[i];
    return v;
}

/* ---------------- JSON 拼装（每条命令一行） ---------------- */
static void j_begin(const char *cmd)
{
    out_(1, "{\"cmd\":\"");
    out_(1, cmd);
    out_(1, "\"");
}
static void j_s(const char *k, const char *v)
{
    char t[2];

    out_(1, ",\"");
    out_(1, k);
    out_(1, "\":\"");
    for (; *v; v++) {
        unsigned char c = (unsigned char)*v;
        if (c == '"' || c == '\\') { out_(1, "\\"); t[0] = (char)c; t[1] = 0; out_(1, t); }
        else if (c < 0x20) { out_(1, "?"); }
        else { t[0] = (char)c; t[1] = 0; out_(1, t); }
    }
    out_(1, "\"");
}
static void j_k(const char *k) { out_(1, ",\""); out_(1, k); out_(1, "\":"); }
static void j_n(const char *k, long v) { j_k(k); putdec_(1, v); }
static void j_h(const char *k, u64 v) { j_k(k); out_(1, "\"0x"); puthex_(1, v); out_(1, "\""); }
static void j_b(const char *k, int v) { j_k(k); out_(1, v ? "true" : "false"); }
static void j_hexbytes_(const char *k, const u8 *b, int n)
{
    static const char hx[] = "0123456789abcdef";
    char tmp[3];
    int i;

    j_k(k);
    out_(1, "\"");
    for (i = 0; i < n; i++) {
        tmp[0] = hx[b[i] >> 4];
        tmp[1] = hx[b[i] & 0xf];
        tmp[2] = 0;
        out_(1, tmp);
    }
    out_(1, "\"");
}
static void j_end_ok(void) { out_(1, ",\"ok\":true}\n"); }
static void j_end_err(const char *err, long rc)
{
    out_(1, ",\"ok\":false,\"err\":\"");
    out_(1, err);
    out_(1, "\",\"rc\":");
    putdec_(1, rc);
    out_(1, "}\n");
}

/* errno → 稳定符号名（agent 侧按名字分支，不按数字） */
static const char *errname_(long rc)
{
    switch (-rc) {
    case 1:   return "E_EPERM";
    case 2:   return "E_ENOENT";
    case 3:   return "E_ESRCH";
    case 5:   return "E_EIO";
    case 12:  return "E_ENOMEM";
    case 13:  return "E_EACCES";
    case 14:  return "E_EFAULT";
    case 16:  return "E_EBUSY";
    case 17:  return "E_EEXIST";
    case 19:  return "E_ENODEV";
    case 22:  return "E_EINVAL";
    case 25:  return "E_ENOTTY";
    case 28:  return "E_ENOSPC";
    case 38:  return "E_ENOSYS";
    default:  return "E_UNKNOWN";
    }
}

/* ---------------- 内核 ioctl ---------------- */
#define MH_IO(nr)        (0x4600UL | (unsigned long)(nr))
#define MH_PING          MH_IO(0)
#define MH_UNSTEALTH     MH_IO(20)
#define MH_PATCHSET      MH_IO(21)
#define MH_PATCHRESTORE  MH_IO(22)
#define MH_PATCHSTAT     MH_IO(23)
#define MH_ICACHEHITS    MH_IO(24)
/* 按名字定位并施加（内核侧 memhelper_resolve.c） */
#define MH_RESOLVE       MH_IO(25)
#define MH_APPLYNAME     MH_IO(26)
#define MH_RESTORENAME   MH_IO(27)
#define MH_PING_MAGIC    0x4b4d4f44L        /* "KMOD" */
#define MH_MAX_PATCH     8
#define MH_PATCH_LEN     32

/* APPLY 的 flags（与 src/memhelper_resolve.h 对齐） */
#define MH_APPLY_F_STUB   1u
#define MH_APPLY_F_GADGET 2u

/* 内核侧独立错误码（与 src/memhelper_resolve.h 逐条对齐，按值映射名字） */
#define MH_E_NO_TASK        (-4001)
#define MH_E_NO_LIBART      (-4002)
#define MH_E_NO_RUNTIME     (-4003)
#define MH_E_NO_CLASSROOTS  (-4004)
#define MH_E_NO_CLASS       (-4005)
#define MH_E_NO_METHOD      (-4006)
#define MH_E_NO_DEX         (-4007)
#define MH_E_NO_METHODS     (-4008)
#define MH_E_NO_SLACK       (-4009)
#define MH_E_NO_ARCHIVE     (-4010)
#define MH_E_BAD_NAME       (-4011)
#define MH_E_SHORT_READ     (-4012)
#define MH_E_NO_SIG         (-4013)
#define MH_E_VMA_TRUNC      (-4014)

#define MH_NM_CLS_MAX   128
#define MH_NM_METH_MAX  64
#define MH_NM_SIG_MAX   64

struct mh_patch_req {
    u32 pid;
    u32 len;
    u64 addr;
    u64 buf;
};

/* ioctl 25/26/27 的请求/回执（字段顺序必须与内核头文件一模一样） */
struct mh_name_req {
    u32 pid;
    u32 flags;
    u64 cls;
    u64 meth;
    u64 sig;
    u64 value;
    u64 out;
};

struct mh_name_rep {
    u64 klass;
    u64 am;
    u64 entry;
    u64 orig;
    u64 stub;
    u32 err;
    u32 methods;
    u32 scanned_mb;
    u32 zone;
    u32 sig_matched;
    u32 loose;
    u32 vmas;
};

/* 内核独立错误码 → 稳定名字（agent 按名字分支；不认识就退回 errno 表） */
static const char *nm_errname_(long rc)
{
    switch (rc) {
    case 0:                  return "E_OK";
    case MH_E_NO_TASK:       return "E_NO_TASK";
    case MH_E_NO_LIBART:     return "E_NO_LIBART";
    case MH_E_NO_RUNTIME:    return "E_NO_RUNTIME";
    case MH_E_NO_CLASSROOTS: return "E_NO_CLASSROOTS";
    case MH_E_NO_CLASS:      return "E_NO_CLASS";
    case MH_E_NO_METHOD:     return "E_NO_METHOD";
    case MH_E_NO_DEX:        return "E_NO_DEX";
    case MH_E_NO_METHODS:    return "E_NO_METHODS";
    case MH_E_NO_SLACK:      return "E_NO_SLACK";
    case MH_E_NO_ARCHIVE:    return "E_NO_ARCHIVE";
    case MH_E_BAD_NAME:      return "E_BAD_NAME";
    case MH_E_SHORT_READ:    return "E_SHORT_READ";
    case MH_E_NO_SIG:        return "E_NO_SIG";
    case MH_E_VMA_TRUNC:     return "E_VMA_TRUNC";
    default:                 return errname_(rc);
    }
}

/* ---------------- 全局 ---------------- */
static int  g_mfd = -1;
static int  g_fail;
static const char *g_ko = "/data/local/tmp/memhelper.ko";
/* 命令文件与 /proc 读取必须各用各的缓冲：cmd_maps/cmd_find 会在 on_cmd_line 回调里
 * 再读一遍 /proc/<pid>/maps，共用一块静态缓冲会把外层还没跑完的命令行冲掉
 * （实测症状：maps 之后的下一条命令变成 garbage，只剩半行）。 */
static char g_cmdbuf[4096],  g_cmdcarry[512];
static char g_mapbuf[4096],  g_mapcarry[512];

/* ---------------- 找自己的 anon fd ----------------
 * 不看 anon inode 的名字（tag 一换就会撞到别人的 fd），只认 ping 回执。
 */
static int find_anon_fd(void)
{
    char path[32];
    char link[96];
    int fd;

    for (fd = 3; fd < 256; fd++) {
        int n = 0;
        u64 v = (u64)fd;
        long r;

        path[n++] = '/'; path[n++] = 'p'; path[n++] = 'r'; path[n++] = 'o';
        path[n++] = 'c'; path[n++] = '/'; path[n++] = 's'; path[n++] = 'e';
        path[n++] = 'l'; path[n++] = 'f'; path[n++] = '/'; path[n++] = 'f';
        path[n++] = 'd'; path[n++] = '/';
        if (v >= 100) { path[n++] = (char)('0' + (int)(v / 100)); v %= 100; }
        if (v >= 10 || n > 14) { path[n++] = (char)('0' + (int)(v / 10)); v %= 10; }
        path[n++] = (char)('0' + (int)v);
        path[n] = 0;

        r = sys_readlinkat(path, link, sizeof(link) - 1);
        if (r <= 0) continue;
        link[r] = 0;
        if (link[0] != 'a' || link[1] != 'n') continue;         /* anon_inode:... */
        if (sys_ioctl(fd, MH_PING, 0) == MH_PING_MAGIC)
            return fd;
    }
    return -1;
}

/* ---------------- /proc 读取 ---------------- */
static int open_proc(int pid, const char *suffix)
{
    char p[64];
    char *q = p;
    const char *s;
    char dig[12];
    int n = 0;
    long v = pid;

    if (v <= 0) return -2;                 /* 非法 pid 与 ENOENT 区分开 */
    *q++ = '/'; *q++ = 'p'; *q++ = 'r'; *q++ = 'o'; *q++ = 'c'; *q++ = '/';
    while (v) { dig[n++] = (char)('0' + (int)(v % 10)); v /= 10; }
    while (n) *q++ = dig[--n];
    for (s = suffix; *s; s++) *q++ = *s;
    *q = 0;
    return (int)sys_openat(AT_FDCWD, p, O_RDONLY);
}

static long read_mem(int pid, u64 addr, void *buf, u64 len)
{
    int fd = open_proc(pid, "/mem");
    long n;

    if (fd < 0) return fd;
    n = sys_pread(fd, buf, len, addr);
    sys_close(fd);
    return n;
}

/* /proc 相关的错误名：pid 目录不存在（ENOENT）要单独成码，不能与「文件不存在」混为一谈 */
static const char *proc_errname_(long rc)
{
    if (rc == -2) return "E_NO_SUCH_PID";
    return errname_(rc);
}

/* 通用逐行读（调用方给缓冲，**不许共用**：maps 会在命令回调里嵌套读）。
 * on_line 返回非 0 表示要求停止。返回 0=正常结束 1=被停止 负=读错误。
 */
static int read_lines(int fd, char *buf, u64 cap, char *carry, int carrycap,
                      int (*on_line)(void *, char *), void *ctx)
{
    long n;
    int carrylen = 0;

    for (;;) {
        long i = 0;

        n = sys_read(fd, buf, cap - 1);
        if (n < 0) return (int)n;
        if (n == 0) break;
        while (i < n) {
            long s = i;

            while (i < n && buf[i] != '\n') i++;
            if (i >= n) {
                /* 本块没有行尾：整段接到 carry 后面 */
                long k;
                for (k = s; k < n && carrylen < carrycap - 1; k++)
                    carry[carrylen++] = buf[k];
                break;
            }
            buf[i] = 0;
            i++;
            /* 容错 Windows 换行：行末的 '\r' 必须剁掉，不然它会粘在最后一个参数里
             * （实测：CRLF 命令文件会让最后一条命令变成 "patchstat\r" → E_UNKNOWN_CMD + 非法 JSON） */
            {
                u64 ln = 0;
                while (buf[s + ln]) ln++;
                if (ln && buf[s + ln - 1] == '\r') buf[s + ln - 1] = 0;
            }
            if (carrylen) {
                /* 上一块留下的半行 + 本块剩余，拼成完整一行 */
                long k;
                for (k = s; buf[k] && carrylen < carrycap - 1; k++)
                    carry[carrylen++] = buf[k];
                carry[carrylen] = 0;
                carrylen = 0;
                if (on_line(ctx, carry)) return 1;
            } else {
                if (on_line(ctx, (char *)&buf[s])) return 1;
            }
        }
    }
    if (carrylen) {
        carry[carrylen] = 0;
        if (on_line(ctx, carry)) return 1;
    }
    return 0;
}

/* ---- maps 行解析 ---- */
struct mapline {
    u64 start, end;
    char perms[5];
    const char *path;
};

static int parse_mapline(char *line, struct mapline *m)
{
    char *p = line;
    u64 v;
    int i;

    v = 0;
    while (hexval_(*p) >= 0) { v = (v << 4) | (u64)hexval_(*p); p++; }
    if (*p != '-') return 0;
    m->start = v;
    p++;
    v = 0;
    while (hexval_(*p) >= 0) { v = (v << 4) | (u64)hexval_(*p); p++; }
    m->end = v;
    if (!m->start || m->end <= m->start) return 0;
    if (*p != ' ') return 0;
    while (*p == ' ') p++;
    for (i = 0; i < 4; i++) {
        char c = p[i];
        if (!c || c == ' ') return 0;
        m->perms[i] = c;
    }
    m->perms[4] = 0;
    p += 4;
    for (i = 0; i < 3; i++) {                   /* 跳过 offset / dev / inode */
        while (*p == ' ') p++;
        while (*p && *p != ' ') p++;
    }
    while (*p == ' ') p++;
    m->path = p;
    return 1;
}

/* ======================= 命令实现 ======================= */

static void cmd_ping(int argc, char **argv)
{
    long rc;

    (void)argc; (void)argv;
    j_begin("ping");
    if (g_mfd < 0) { g_fail = 1; j_end_err("E_NO_MODULE_FD", -1); return; }
    rc = sys_ioctl(g_mfd, MH_PING, 0);
    j_h("val", (u64)rc);
    if (rc == MH_PING_MAGIC) j_end_ok();
    else { g_fail = 1; j_end_err("E_PING_MISMATCH", rc); }
}

/* patch <pid> <addr> <len> <hexbytes> */
static void cmd_patch(int argc, char **argv)
{
    static u8 bytes[MH_PATCH_LEN];
    struct mh_patch_req req;
    long pid, len, rc;
    u64 addr;
    int nb;

    j_begin("patch");
    if (argc < 5) { g_fail = 1; j_end_err("E_BADARGS", -1); return; }
    pid  = atoi_(argv[1]);
    addr = strhex_(argv[2]);
    len  = atoi_(argv[3]);
    nb   = hexbytes_(argv[4], bytes, (int)sizeof(bytes));

    j_n("pid", pid);
    j_h("addr", addr);
    j_n("len", len);
    j_n("bytes", nb);

    if (pid <= 0 || !addr || len <= 0) { g_fail = 1; j_end_err("E_BADARGS", -1); return; }
    if (len > MH_PATCH_LEN) { g_fail = 1; j_end_err("E_LEN_TOO_BIG", MH_PATCH_LEN); return; }
    if (nb != (int)len) { g_fail = 1; j_end_err("E_HEX_LEN_MISMATCH", nb); return; }
    if (g_mfd < 0) { g_fail = 1; j_end_err("E_NO_MODULE_FD", -1); return; }

    req.pid  = (u32)pid;
    req.len  = (u32)len;
    req.addr = addr;
    req.buf  = (u64)(unsigned long)bytes;

    /* 返回值是「本次成功写入条数」，0 = 登记了但一条都没写进去（pid 不存在 / 地址不可写） */
    rc = sys_ioctl(g_mfd, MH_PATCHSET, (u64)(unsigned long)&req);
    if (rc > 0) { j_n("rc", rc); j_end_ok(); }
    else if (rc == 0) { g_fail = 1; j_end_err("E_PATCH_NOT_APPLIED", 0); }
    else { g_fail = 1; j_end_err(errname_(rc), rc); }
}

static void cmd_restore(int argc, char **argv)
{
    long rc;

    (void)argc; (void)argv;
    j_begin("restore");
    if (g_mfd < 0) { g_fail = 1; j_end_err("E_NO_MODULE_FD", -1); return; }
    rc = sys_ioctl(g_mfd, MH_PATCHRESTORE, 0);
    if (rc >= 0) { j_n("rc", rc); j_end_ok(); }   /* rc = 写回条数，0 合法 */
    else { g_fail = 1; j_end_err(errname_(rc), rc); }
}

static void cmd_patchstat(int argc, char **argv)
{
    long rc;

    (void)argc; (void)argv;
    j_begin("patchstat");
    if (g_mfd < 0) { g_fail = 1; j_end_err("E_NO_MODULE_FD", -1); return; }
    rc = sys_ioctl(g_mfd, MH_PATCHSTAT, 0);
    if (rc < 0) { g_fail = 1; j_end_err(errname_(rc), rc); return; }
    j_n("cnt", (rc >> 24) & 0xff);
    j_n("applied", (rc >> 16) & 0xff);
    j_n("hits", rc & 0xffff);
    j_h("raw", (u64)rc);
    j_end_ok();
}

static void cmd_icachestat(int argc, char **argv)
{
    long rc;

    (void)argc; (void)argv;
    j_begin("icachestat");
    if (g_mfd < 0) { g_fail = 1; j_end_err("E_NO_MODULE_FD", -1); return; }
    rc = sys_ioctl(g_mfd, MH_ICACHEHITS, 0);
    if (rc < 0) { g_fail = 1; j_end_err(errname_(rc), rc); return; }
    j_n("hits", rc);
    j_end_ok();
}

static void cmd_unstealth(int argc, char **argv)
{
    long rc;

    (void)argc; (void)argv;
    j_begin("unstealth");
    if (g_mfd < 0) { g_fail = 1; j_end_err("E_NO_MODULE_FD", -1); return; }
    rc = sys_ioctl(g_mfd, MH_UNSTEALTH, 0);
    j_n("rc", rc);
    j_b("was_unlinked", rc != 0);
    j_end_ok();                 /* rc = 摘链状态（0=本来就没摘），本身不判失败 */
}

/* touch <path>：创建空文件（给 lab 靶标发"跑一次"信号） */
static void cmd_touch(int argc, char **argv)
{
    long fd, rc;

    j_begin("touch");
    if (argc < 2) { g_fail = 1; j_end_err("E_BADARGS", -1); return; }
    j_s("path", argv[1]);
    fd = sys_openat(AT_FDCWD, argv[1], O_WRONLY | O_CREAT);
    if (fd < 0) { g_fail = 1; j_end_err(errname_(fd), fd); return; }
    rc = sys_close(fd);
    if (rc == 0) { j_n("rc", rc); j_end_ok(); }
    else { g_fail = 1; j_end_err(errname_(rc), rc); }
}

static void cmd_sleep(int argc, char **argv)
{
    long s = argc >= 2 ? atoi_(argv[1]) : 1;

    j_begin("sleep");
    if (s <= 0) s = 1;
    j_n("sec", s);
    while (s-- > 0) sys_nanosleep(1, 0);
    j_end_ok();
}

/* ---- maps ---- */
struct mapctx {
    int exec_only;
    int cnt;
    int (*cb)(struct mapline *, void *);
    void *ctx;
};

static int on_map_line(void *v, char *line)
{
    struct mapctx *c = (struct mapctx *)v;
    struct mapline m;

    if (!parse_mapline(line, &m)) return 0;
    if (c->exec_only && m.perms[2] != 'x') return 0;
    c->cnt++;
    return c->cb ? c->cb(&m, c->ctx) : 0;
}

static int cb_map_json(struct mapline *m, void *ctx)
{
    (void)ctx;
    j_begin("map");
    j_h("start", m->start);
    j_h("end", m->end);
    j_h("size", m->end - m->start);
    j_s("perms", m->perms);
    j_s("path", m->path);
    j_end_ok();
    return 0;
}

static void cmd_maps(int argc, char **argv)
{
    struct mapctx c;
    long pid;
    int fd, rc;

    j_begin("maps");
    if (argc < 2) { g_fail = 1; j_end_err("E_BADARGS", -1); return; }
    pid = atoi_(argv[1]);
    c.exec_only = (argc >= 3 && streq_(argv[2], "--exec")) ? 1 : 0;
    c.cnt = 0;
    c.cb = cb_map_json;
    c.ctx = 0;
    j_n("pid", pid);
    j_b("exec_only", c.exec_only);
    j_end_ok();

    fd = open_proc((int)pid, "/maps");
    if (fd < 0) {
        j_begin("maps");
        j_n("pid", pid);
        g_fail = 1;
        j_end_err(proc_errname_(fd), fd);
        return;
    }
    rc = read_lines(fd, g_mapbuf, sizeof(g_mapbuf), g_mapcarry, (int)sizeof(g_mapcarry),
                    on_map_line, &c);
    sys_close(fd);

    j_begin("maps");
    j_n("pid", pid);
    j_n("lines", c.cnt);
    if (rc < 0) { g_fail = 1; j_end_err(errname_(rc), rc); return; }
    j_end_ok();
}

/* dump <pid> <addr> <len> */
static void cmd_dump(int argc, char **argv)
{
    static u8 bytes[256];
    long pid, len, n;
    u64 addr;

    j_begin("dump");
    if (argc < 4) { g_fail = 1; j_end_err("E_BADARGS", -1); return; }
    pid  = atoi_(argv[1]);
    addr = strhex_(argv[2]);
    len  = atoi_(argv[3]);
    j_n("pid", pid);
    j_h("addr", addr);
    j_n("len", len);
    if (len <= 0) { g_fail = 1; j_end_err("E_BADARGS", -1); return; }
    if (len > (long)sizeof(bytes)) { g_fail = 1; j_end_err("E_LEN_TOO_BIG", (long)sizeof(bytes)); return; }

    n = read_mem((int)pid, addr, bytes, (u64)len);
    if (n < 0) { g_fail = 1; j_end_err(proc_errname_(n), n); return; }
    j_n("got", n);
    j_hexbytes_("hex", bytes, (int)n);
    if (n != len) { g_fail = 1; j_end_err("E_SHORT_READ", n); return; }
    j_end_ok();
}

/* readu32 / readu64 */
static void cmd_readword(int argc, char **argv, int wide)
{
    u8 bytes[8];
    long pid, n;
    u64 addr;

    j_begin(wide ? "readu64" : "readu32");
    if (argc < 3) { g_fail = 1; j_end_err("E_BADARGS", -1); return; }
    pid  = atoi_(argv[1]);
    addr = strhex_(argv[2]);
    j_n("pid", pid);
    j_h("addr", addr);
    n = read_mem((int)pid, addr, bytes, wide ? 8u : 4u);
    if (n < 0) { g_fail = 1; j_end_err(proc_errname_(n), n); return; }
    if (n != (wide ? 8 : 4)) { g_fail = 1; j_end_err("E_SHORT_READ", n); return; }
    j_h("val", wide ? le64_(bytes) : (u64)le32_(bytes));
    j_end_ok();
}

/* am <pid> <ArtMethod_addr>：偏移来自 docs/art-layout.md §1（实测值，照抄）
 *   0x00 declaring_class_ (u32)  0x04 access_flags_ (u32)
 *   0x08 dex_method_index_ (u32) 0x0c method_index_ (u16)
 *   0x0e hotness_count_ (u16)    0x10 data_ (u64)
 *   0x18 entry_point_from_quick_compiled_code_ (u64)
 */
static void cmd_am(int argc, char **argv)
{
    u8 b[32];
    long pid, n;
    u64 addr;

    j_begin("am");
    if (argc < 3) { g_fail = 1; j_end_err("E_BADARGS", -1); return; }
    pid  = atoi_(argv[1]);
    addr = strhex_(argv[2]);
    j_n("pid", pid);
    j_h("addr", addr);
    n = read_mem((int)pid, addr, b, sizeof(b));
    if (n < 0) { g_fail = 1; j_end_err(proc_errname_(n), n); return; }
    if (n != (long)sizeof(b)) { g_fail = 1; j_end_err("E_SHORT_READ", n); return; }

    j_h("declaring_class", (u64)le32_(b + 0x00));
    j_h("access_flags", (u64)le32_(b + 0x04));
    j_n("dex_method_index", (long)le32_(b + 0x08));
    j_n("method_index", (long)(le32_(b + 0x0c) & 0xffff));
    j_n("hotness", (long)(le32_(b + 0x0e) >> 16));
    j_h("data", le64_(b + 0x10));
    j_h("entry_point", le64_(b + 0x18));
    j_end_ok();
}

/* find <pid> <hexpattern> [maxhits]：只在可执行映射里搜，扫描量有硬上限 */
#define FIND_CAP_DEFAULT (8UL * 1024 * 1024)
#define FIND_CHUNK       4096

struct findctx {
    int  mfd;
    u8   pat[64];
    int  patlen;
    int  maxhits;
    int  hits;
    u64  scanned;
    u64  cap;
    int  stop;
};

static int on_find_line(void *v, char *line)
{
    static u8 chunk[FIND_CHUNK];
    struct findctx *f = (struct findctx *)v;
    struct mapline m;
    u64 a;

    if (!parse_mapline(line, &m)) return 0;
    if (m.perms[2] != 'x') return 0;

    for (a = m.start; a < m.end; a += FIND_CHUNK) {
        u64 want = m.end - a;
        long got, k;

        if (f->scanned >= f->cap) { f->stop = 1; return 1; }
        if (want > FIND_CHUNK) want = FIND_CHUNK;
        /* 上限硬约束：最后一次读也不许越过 cap（不然后报的 scanned 会比 cap 大，
         * 让「有界」变成一句空话） */
        if (f->cap - f->scanned < want) want = f->cap - f->scanned;
        if (!want) { f->stop = 1; return 1; }
        got = sys_pread(f->mfd, chunk, want, a);
        if (got <= 0) break;
        f->scanned += (u64)got;
        for (k = 0; k + f->patlen <= got; k++) {
            int j = 0;

            while (j < f->patlen && chunk[k + j] == f->pat[j]) j++;
            if (j == f->patlen) {
                j_begin("findhit");
                j_h("addr", a + (u64)k);
                j_s("perms", m.perms);
                j_s("path", m.path);
                j_end_ok();
                if (++f->hits >= f->maxhits) { f->stop = 1; return 1; }
            }
        }
    }
    return 0;
}

static void cmd_find(int argc, char **argv)
{
    struct findctx f;
    long pid;
    int mfd, mfd_maps, rc;

    j_begin("find");
    if (argc < 3) { g_fail = 1; j_end_err("E_BADARGS", -1); return; }
    pid = atoi_(argv[1]);
    f.patlen  = hexbytes_(argv[2], f.pat, (int)sizeof(f.pat));
    f.maxhits = argc >= 4 ? (int)atoi_(argv[3]) : 4;
    if (f.maxhits <= 0) f.maxhits = 4;
    f.hits = 0;
    f.scanned = 0;
    /* 扫描上限可由调用方调小（第 5 个参数，字节数）；默认 8MB。
     * 给小它是为了让「有界」这件事本身可以被测试/被 agent 控制。 */
    f.cap = argc >= 5 ? (u64)atoi_(argv[4]) : FIND_CAP_DEFAULT;
    if (argc >= 5 && (i64)f.cap <= 0) f.cap = FIND_CAP_DEFAULT;
    f.stop = 0;
    f.mfd = -1;
    j_n("pid", pid);
    j_n("patlen", f.patlen);
    j_n("maxhits", f.maxhits);
    j_n("cap", (long)f.cap);
    if (f.patlen <= 0) { g_fail = 1; j_end_err("E_BADPATTERN", -1); return; }
    j_end_ok();

    mfd = open_proc((int)pid, "/mem");
    if (mfd < 0) {
        j_begin("find");
        g_fail = 1;
        j_end_err(proc_errname_(mfd), mfd);
        return;
    }
    mfd_maps = open_proc((int)pid, "/maps");
    if (mfd_maps < 0) {
        sys_close(mfd);
        j_begin("find");
        g_fail = 1;
        j_end_err(proc_errname_(mfd_maps), mfd_maps);
        return;
    }
    f.mfd = mfd;
    rc = read_lines(mfd_maps, g_mapbuf, sizeof(g_mapbuf), g_mapcarry, (int)sizeof(g_mapcarry),
                    on_find_line, &f);
    sys_close(mfd_maps);
    sys_close(mfd);

    j_begin("find");
    j_n("pid", pid);
    j_n("hits", f.hits);
    j_n("scanned", (long)f.scanned);
    j_n("cap", (long)f.cap);
    j_b("truncated", f.scanned >= f.cap);
    if (rc < 0) { g_fail = 1; j_end_err(errname_(rc), rc); return; }
    j_end_ok();
}

/* ------------------------------------------------------------------
 * 按名字定位并施加（ioctl 25/26/27）
 *   resolve       <pid> <class> <meth> [sig]                 只读定位
 *   applybyname   <pid> <class> <meth> <sig> <#imm|addr>      定位 + 写 entry
 *   restorebyname <pid> <class> <meth> <sig> [orig]           定位 + 写回存档
 *
 * class 收两种写法：descriptor（Lcom/x/Y;）与 dotted（com.x.Y），内核侧统一成 dotted。
 * value 前缀 '#' = 立即数（内核自己生成 mov w0,#imm; ret stub）；
 * 否则按十六进制地址当成 entry（调用方自备 gadget）。
 * ------------------------------------------------------------------ */
static void nm_copy_(char *d, const char *s, int cap)
{
    int i = 0;

    while (s[i] && i < cap - 1) { d[i] = s[i]; i++; }
    d[i] = 0;
}

static int nm_starts_(const char *s, char c) { return s[0] == c; }

static void cmd_nameop(int argc, char **argv, int kind)
{
    static char cls[MH_NM_CLS_MAX], meth[MH_NM_METH_MAX], sig[MH_NM_SIG_MAX];
    struct mh_name_req req;
    struct mh_name_rep rep;
    const char *cn = (kind == 0) ? "resolve" : ((kind == 1) ? "applybyname" : "restorebyname");
    long pid, rc;
    u64 val = 0;
    u32 flags = 0;
    int need = (kind == 0) ? 4 : ((kind == 1) ? 6 : 5);
    u8 *p = (u8 *)&rep;
    int i;

    j_begin(cn);
    if (argc < need) { g_fail = 1; j_end_err("E_BADARGS", -1); return; }

    pid = atoi_(argv[1]);
    nm_copy_(cls, argv[2], (int)sizeof(cls));
    nm_copy_(meth, argv[3], (int)sizeof(meth));
    sig[0] = 0;
    if (argc >= 5 && argv[4])
        nm_copy_(sig, argv[4], (int)sizeof(sig));

    if (kind == 1) {
        if (nm_starts_(argv[5], '#')) {
            flags = MH_APPLY_F_STUB;
            val = (u64)atoi_(argv[5] + 1);
        } else {
            flags = MH_APPLY_F_GADGET;
            val = strhex_(argv[5]);
        }
        if (!val && flags == MH_APPLY_F_GADGET) { g_fail = 1; j_end_err("E_BADARGS", -1); return; }
    } else if (kind == 2 && argc >= 6) {
        val = strhex_(argv[5]);
    }

    j_n("pid", pid);
    j_s("class", cls);
    j_s("method", meth);
    j_s("sig", sig);

    if (pid <= 0 || !cls[0] || !meth[0]) { g_fail = 1; j_end_err("E_BADARGS", -1); return; }
    if (g_mfd < 0) { g_fail = 1; j_end_err("E_NO_MODULE_FD", -1); return; }

    for (i = 0; i < (int)sizeof(rep); i++) p[i] = 0;

    req.pid   = (u32)pid;
    req.flags = flags;
    req.cls   = (u64)(unsigned long)cls;
    req.meth  = (u64)(unsigned long)meth;
    req.sig   = sig[0] ? (u64)(unsigned long)sig : 0;
    req.value = val;
    req.out   = (u64)(unsigned long)&rep;

    rc = sys_ioctl(g_mfd, MH_IO(kind == 0 ? 25 : (kind == 1 ? 26 : 27)),
                   (u64)(unsigned long)&req);

    j_h("klass", rep.klass);
    j_h("am", rep.am);
    j_h("entry", rep.entry);
    j_h("orig", rep.orig);
    j_h("stub", rep.stub);
    j_n("methods", (long)rep.methods);
    j_n("scanned_mb", (long)rep.scanned_mb);
    j_n("zone", (long)rep.zone);
    j_n("sig_matched", (long)rep.sig_matched);
    j_n("loose", (long)rep.loose);
    j_n("vmas", (long)rep.vmas);
    j_n("rc", rc);

    if (rc == 0) { j_end_ok(); return; }
    g_fail = 1;
    j_end_err(nm_errname_(rc), rc);
}

static void cmd_unknown(char **argv)
{
    j_begin(argv[0] ? argv[0] : "?");
    g_fail = 1;
    j_end_err("E_UNKNOWN_CMD", -1);
}

/* ==================== T3：规则表自动施加引擎 ==================== */
/*
 * 内核侧（src/memhelper_auto.c）看到的是 docs/rule-table.md 定义的 blob：
 *   header 256 B + records N*512 B，rules_bytes = 256 + rule_count*512。
 * 内核只校验 magic/version/crc32 然后把整段留在内存里按定时器重放，
 * 不读盘、不解 JSON、不开端口 —— 读文件、解析 JSON 全在客户端这一侧。
 */
#define MH_NR_AUTOLOAD   28
#define MH_NR_AUTOSTAT   29
#define MH_NR_AUTOREVERT 30
#define MH_NR_AUTOSTART  31

struct mh_blob_req_u { u64 ptr; u32 len; u32 pad; };
struct mh_astat_u {
    u32 armed, nrules, ticks, scanned, applied, errors, skipped, reverts;
    int err;            /* s32 */
    int last_pid;       /* s32 */
    u32 last_rule;
};

static char g_blob[1024 * 1024];

static void cmd_autoload(int argc, char **argv)
{
    struct mh_blob_req_u req;
    long fd, n, rc;

    j_begin("load");
    if (argc < 2) { g_fail = 1; j_end_err("E_BADARGS", -1); return; }
    if (g_mfd < 0) { g_fail = 1; j_end_err("E_NO_MODULE_FD", -1); return; }

    fd = sys_openat(AT_FDCWD, argv[1], 0 /* O_RDONLY */);
    if (fd < 0) { g_fail = 1; j_end_err("E_OPEN", fd); return; }
    n = 0;
    for (;;) {
        long got = sys_read(fd, g_blob + n, (u64)(sizeof(g_blob) - n));
        if (got < 0) { sys_close(fd); g_fail = 1; j_end_err("E_READ", got); return; }
        if (got == 0) break;
        n += got;
        if (n >= (long)sizeof(g_blob)) break;
    }
    sys_close(fd);

    j_s("file", argv[1]);
    j_n("bytes", n);
    if (n < 256) { g_fail = 1; j_end_err("E_SHORT_FILE", n); return; }

    req.ptr = (u64)(unsigned long)g_blob;
    req.len = (u32)n;
    req.pad = 0;
    rc = sys_ioctl(g_mfd, MH_IO(MH_NR_AUTOLOAD), (u64)(unsigned long)&req);
    j_n("rules", rc);
    j_n("rc", rc);
    if (rc > 0) { j_end_ok(); return; }
    g_fail = 1;
    j_end_err(rc == -71 ? "E_BAD_MAGIC" : rc == -72 ? "E_BAD_VERSION"
             : rc == -74 ? "E_INCONSISTENT" : rc == -75 ? "E_BAD_CRC"
             : rc == -76 ? "E_NOT_ENABLED" : errname_(rc), rc);
}

static void cmd_autostat(int argc, char **argv)
{
    struct mh_astat_u st;
    long rc, st2;
    int i;

    j_begin("stat");
    (void)argc; (void)argv;
    if (g_mfd < 0) { g_fail = 1; j_end_err("E_NO_MODULE_FD", -1); return; }
    for (i = 0; i < (int)sizeof(st); i++) ((u8 *)&st)[i] = 0;
    rc = sys_ioctl(g_mfd, MH_IO(MH_NR_AUTOSTAT), (u64)(unsigned long)&st);
    j_n("armed", (long)st.armed);
    j_n("nrules", (long)st.nrules);
    j_n("ticks", (long)st.ticks);
    j_n("scanned", (long)st.scanned);
    j_n("applied", (long)st.applied);
    j_n("errors", (long)st.errors);
    j_n("skipped", (long)st.skipped);
    j_n("reverts", (long)st.reverts);
    j_n("last_err", (long)st.err);
    j_n("last_pid", (long)st.last_pid);
    j_n("last_rule", (long)st.last_rule);
    j_n("rc", rc);
    st2 = rc;
    if (st2 == 0) { j_end_ok(); return; }
    g_fail = 1;
    j_end_err(errname_(rc), rc);
}

static void cmd_autorevert(int argc, char **argv)
{
    long rc;

    j_begin("revert");
    (void)argc; (void)argv;
    if (g_mfd < 0) { g_fail = 1; j_end_err("E_NO_MODULE_FD", -1); return; }
    rc = sys_ioctl(g_mfd, MH_IO(MH_NR_AUTOREVERT), 0);
    j_n("reverted", rc);
    j_n("rc", rc);
    if (rc >= 0) { j_end_ok(); return; }
    g_fail = 1;
    j_end_err(errname_(rc), rc);
}

/* 五面痕迹。两种挡位：
 *   stealth strict（默认，开机用）：摘链 + sysfs + modules 行过滤 + kallsyms + maps 行隐藏
 *       → /proc/modules、/sys/module、/proc/kallsyms 三处全干净，代价是**摘链后 rmmod 找不到模块**，
 *         一旦加载就再也没人能 ioctl，改配置只能重启。
 *   stealth soft：不摘链，只 sysfs + modules 行过滤 + kallsyms + maps 行隐藏
 *       → 若三处依然干净，则 rmmod 仍可用 ⇒ 改 bin + rmmod + 重跑即可热更新，不用重启。
 * 用哪一档取决于实测：摘链到底是不是让 /proc/kallsyms 干净的必要条件 —— 本命令把选择权交给调用方，
 * 由 tools\stealth_probe.ps1 用真机读数决定。 */
static void cmd_stealth(int argc, char **argv)
{
    static const unsigned long seq_strict[] = { 1, 15, 16, 12, 7 };
    /* soft **不碰 sysfs**：移掉 /sys/module 后 delete_module 会在
     * kernfs_remove_by_name_ns 里崩机（本轮实测栈已验证）。保留 sysfs
     * 则 rmmod 安全，代价是 /sys/module/<name> 可见。 */
    static const unsigned long seq_soft[]   = { 16, 12, 7 };
    static const char *names_strict[] = { "unlink", "sysfs", "modfilter", "ksym", "maphide" };
    static const char *names_soft[]   = { "modfilter", "ksym", "maphide" };
    const unsigned long *seq;
    const char **names;
    long rc[5];
    int n, i, bad = 0;
    const char *mode = "strict";

    if (argc >= 2 && streq_(argv[1], "soft")) mode = "soft";
    if (argc >= 2 && !streq_(argv[1], "soft") && !streq_(argv[1], "strict")) {
        j_begin("stealth");
        g_fail = 1;
        j_end_err("E_BADARGS", -1);
        return;
    }
    seq   = streq_(mode, "soft") ? seq_soft   : seq_strict;
    names = streq_(mode, "soft") ? names_soft : names_strict;
    n     = streq_(mode, "soft") ? 3          : 5;

    j_begin("stealth");
    if (g_mfd < 0) { g_fail = 1; j_end_err("E_NO_MODULE_FD", -1); return; }
    j_s("mode", mode);
    for (i = 0; i < n; i++) {
        long arg = (seq[i] == 1) ? 1 : (seq[i] == 15 ? 1 : 0);
        rc[i] = sys_ioctl(g_mfd, MH_IO(seq[i]), (u64)arg);
        /* 15(sysfs)= -2 表示目录已不在；12(ksym) 在 kptr_restrict=2 下可能拿不到符号表，
         * 这两条不计为失败（modules 行过滤 16 已经独立生效） */
        if (rc[i] < 0 && seq[i] != 15 && seq[i] != 12) bad = 1;
    }
    out_(1, ",\"steps\":[");
    for (i = 0; i < n; i++) {
        if (i) out_(1, ",");
        out_(1, "{\"name\":\"");
        out_(1, names[i]);
        out_(1, "\",\"rc\":");
        putdec_(1, rc[i]);
        out_(1, "}");
    }
    out_(1, "]");
    if (!bad) { j_end_ok(); return; }
    g_fail = 1;
    j_end_err("E_STEALTH_PARTIAL", -1);
}

static void dispatch(int argc, char **argv)
{
    const char *c = argv[0];

    if (streq_(c, "ping"))            cmd_ping(argc, argv);
    else if (streq_(c, "patch"))      cmd_patch(argc, argv);
    else if (streq_(c, "restore"))    cmd_restore(argc, argv);
    else if (streq_(c, "patchstat"))  cmd_patchstat(argc, argv);
    else if (streq_(c, "icachestat")) cmd_icachestat(argc, argv);
    else if (streq_(c, "unstealth"))  cmd_unstealth(argc, argv);
    else if (streq_(c, "maps"))       cmd_maps(argc, argv);
    else if (streq_(c, "dump"))       cmd_dump(argc, argv);
    else if (streq_(c, "readu32"))    cmd_readword(argc, argv, 0);
    else if (streq_(c, "readu64"))    cmd_readword(argc, argv, 1);
    else if (streq_(c, "am"))         cmd_am(argc, argv);
    else if (streq_(c, "resolve"))       cmd_nameop(argc, argv, 0);
    else if (streq_(c, "applybyname"))   cmd_nameop(argc, argv, 1);
    else if (streq_(c, "restorebyname")) cmd_nameop(argc, argv, 2);
    else if (streq_(c, "load"))         cmd_autoload(argc, argv);
    else if (streq_(c, "ruleload"))     cmd_autoload(argc, argv);
    else if (streq_(c, "stat"))         cmd_autostat(argc, argv);
    else if (streq_(c, "revert"))       cmd_autorevert(argc, argv);
    else if (streq_(c, "stealth"))      cmd_stealth(argc, argv);
    else if (streq_(c, "find"))       cmd_find(argc, argv);
    else if (streq_(c, "sleep"))      cmd_sleep(argc, argv);
    else if (streq_(c, "touch"))      cmd_touch(argc, argv);
    else                              cmd_unknown(argv);
}

static int on_cmd_line(void *v, char *line)
{
    char *tok[MAXTOK];
    int n;

    (void)v;
    n = tokenize_(line, tok);
    if (!n || tok[0][0] == '#') return 0;
    dispatch(n, tok);
    return 0;
}

static void run_cmdfile(const char *path)
{
    int fd = (int)sys_openat(AT_FDCWD, path, O_RDONLY);
    int rc;

    if (fd < 0) {
        j_begin("cmdfile");
        j_s("path", path);
        g_fail = 1;
        j_end_err("E_OPEN_CMDFILE", fd);
        return;
    }
    rc = read_lines(fd, g_cmdbuf, sizeof(g_cmdbuf), g_cmdcarry, (int)sizeof(g_cmdcarry),
                    on_cmd_line, 0);
    sys_close(fd);
    if (rc < 0) {
        j_begin("cmdfile");
        j_s("path", path);
        g_fail = 1;
        j_end_err(errname_(rc), rc);
    }
}

static void usage(void)
{
    err_("usage:\n");
    err_("  mhctl run <cmdfile> [--ko <path>] [--unload]\n");
    err_("  mhctl version\n");
    err_("\ncommands (one line each; '#' starts a comment):\n");
    err_("  ping\n");
    err_("  patch <pid> <addr_hex> <len> <hexbytes>    ioctl 21, len<=32, 最多 8 条\n");
    err_("  restore                                   ioctl 22\n");
    err_("  patchstat                                 ioctl 23 -> cnt/applied/hits\n");
    err_("  icachestat                                ioctl 24\n");
    err_("  unstealth                                 ioctl 20\n");
    err_("  maps <pid> [--exec]\n");
    err_("  dump <pid> <addr_hex> <len>               len<=256\n");
    err_("  readu32|readu64 <pid> <addr_hex>\n");
    err_("  find <pid> <hexpattern> [maxhits]         只在 r-x 映射里搜，扫描上限 8MB\n");
    err_("  am <pid> <ArtMethod_hex>\n");
    err_("  resolve       <pid> <class> <meth> [sig]         ioctl 25（Lcom/x/Y; 或 com.x.Y）\n");
    err_("  applybyname   <pid> <class> <meth> <sig> <#imm|addr>  ioctl 26（#5 = 内核生成 stub）\n");
    err_("  restorebyname <pid> <class> <meth> <sig> [orig]        ioctl 27\n");
    err_("  sleep <sec>\n");
    err_("  touch <path>\n");
    err_("\nexit: 0=all ok 1=some command failed 2=load/env failed 3=usage\n");
}

int cmain(long *sp)
{
    long argc = sp[0];
    char **argv = (char **)&sp[1];
    const char *cmdfile = 0;
    int unload = 0;
    int keep = 0;          /* --keep：开机持久化，收尾不回滚隐身、不卸载 */
    int attach = 0;        /* --attach：模块已加载，不 finit_module，直接接管 fd（N1 热投递） */
    long i;
    long rc;

    if (argc < 2) { usage(); sys_exit(3); }

    if (streq_(argv[1], "version")) {
        j_begin("version");
        j_s("tool", "mhctl");
        j_s("abi", "aarch64-static-nolibc");
        j_s("kernel_if", "0x4600|nr");
        j_n("max_patch", MH_MAX_PATCH);
        j_n("max_patch_len", MH_PATCH_LEN);
        j_n("pid", sys_getpid());
        j_end_ok();
        sys_exit(0);
    }
    if (!streq_(argv[1], "run")) { usage(); sys_exit(3); }

    for (i = 2; i < argc; i++) {
        if (streq_(argv[i], "--ko") && i + 1 < argc) { g_ko = argv[++i]; continue; }
        if (streq_(argv[i], "--unload")) { unload = 1; continue; }
        if (streq_(argv[i], "--keep")) { keep = 1; continue; }
        if (streq_(argv[i], "--attach")) { attach = 1; continue; }
        if (argv[i][0] == '-') { usage(); sys_exit(3); }
        if (!cmdfile) { cmdfile = argv[i]; continue; }
        usage();
        sys_exit(3);
    }
    if (!cmdfile) { usage(); sys_exit(3); }

    /* 1) 加载。--attach 时模块已经在内核里（由上一个进程或开机脚本加载），
     *    跳过 finit_module 直接找 fd —— fd 由模块的热投递 kprobe 塞进来。 */
    if (!attach) {
    j_begin("load");
    j_s("ko", g_ko);
    {
        int kfd = (int)sys_openat(AT_FDCWD, g_ko, O_RDONLY);

        if (kfd < 0) { j_end_err("E_OPEN_KO", kfd); sys_exit(2); }
        rc = sys_finit(kfd, "", 0);
        sys_close(kfd);
        j_n("rc", rc);
        if (rc != 0) {
            /* -17：已经加载过。旧 fd 已随上一个进程销毁 ⇒ 谁都接不上，必须先 rmmod。
             * 有了 N1 热投递后，用 --attach 就能接管，不用 rmmod。 */
            j_end_err(rc == -17 ? "E_ALREADY_LOADED_RMMOD_FIRST" : errname_(rc), rc);
            sys_exit(2);
        }
        j_end_ok();
    }
    } else {
        j_begin("attach");
        j_s("ko", g_ko);
        /* 热投递的 kprobe 挂在 __arm64_sys_openat 上：必须真的做一次 openat 才会被投 fd。
         * 只 readlinkat 找 fd 是不够的。 */
        {
            int tfd = (int)sys_openat(AT_FDCWD, g_ko, O_RDONLY);

            if (tfd >= 0) sys_close(tfd);
        }
        j_end_ok();
    }

    /* 2) 找 anon fd（只能是自己这张） */
    j_begin("fd");
    g_mfd = find_anon_fd();
    j_n("fd", g_mfd);
    if (g_mfd < 0) { j_end_err("E_NO_ANON_FD", -1); sys_exit(2); }
    j_end_ok();

    /* 3) 跑命令文件 */
    run_cmdfile(cmdfile);

    /* 4) 收尾：先恢复痕迹（卸载前必须），再关 fd，再按需 delete_module
     *    --keep：开机持久化路径用。保持隐身不回滚、不卸载，进程退出后由内核定时器继续施加。 */
    if (!keep) {
        cmd_unstealth(0, 0);
    } else {
        j_begin("keep");
        j_n("unstealth_skipped", 1);
        j_end_ok();
    }
    sys_close(g_mfd);
    g_mfd = -1;

    if (unload) {
        j_begin("unload");
        rc = sys_delmod("memhelper", O_NONBLOCK);
        if (rc == 0) { j_n("rc", rc); j_end_ok(); }
        else { g_fail = 1; j_end_err(errname_(rc), rc); }
    }

    sys_exit(g_fail ? 1 : 0);
    return 0;
}
