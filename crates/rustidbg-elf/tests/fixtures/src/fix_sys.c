/* Raw syscall sweep: calls handled syscalls that Bionic's wrappers do not
 * reach (legacy ARM32 entries, *_time64 variants, rarely used calls) through
 * Bionic's syscall(), with real arguments, and checks the results the way
 * a device's kernel would give them. Each s_* function returns 0 on success
 * or a negative step number on failure. Run in /data/local/tmp. */

#include "sysnr.h"

typedef unsigned long size_t;
typedef unsigned int u32;
typedef unsigned long long u64;

long syscall(long nr, ...);
int* __errno(void);
int sigprocmask(int how, const void* set, void* old);
int getpid(void);
int gettid(void);

/* syscall() result, or -errno. */
#define S(...) sys_ret(syscall(__VA_ARGS__))
static long sys_ret(long r) { return r == -1 ? -*__errno() : r; }
#define CHECK(step, cond) do { if (!(cond)) return -(step); } while (0)

static int eq(const char* a, const char* b, long n) {
    for (long i = 0; i < n; i++) if (a[i] != b[i]) return 0;
    return 1;
}

#define AT_FDCWD (-100)
#define O_RDONLY 0
#define O_RDWR 2
#define O_CREAT 0100
#define O_TRUNC 01000
#if defined(__aarch64__)
#define O_DIRECTORY 040000
#else
#define O_DIRECTORY 040000
#endif
#define ENOENT 2
#define EBADF 9
#define ECHILD 10
#define EAGAIN 11
#define EEXIST 17
#define ENOSYS 38

struct iovec { void* base; size_t len; };
struct ts64 { long long sec; long long nsec; };
struct timespec { long sec; long nsec; };
struct timeval { long sec; long usec; };
struct itimerspec { struct timespec interval, value; };
struct itimerspec64 { struct ts64 interval, value; };

/* --- ids, scheduling, process ------------------------------------------- */

long s_ids(void) {
    long uid = S(SYS_getuid), gid = S(SYS_getgid);
    CHECK(1, uid >= 10000 || uid == 0);
    CHECK(2, S(SYS_geteuid) == uid && S(SYS_getegid) == gid);
#ifndef __aarch64__
    CHECK(3, S(SYS_getuid32) == uid && S(SYS_geteuid32) == uid);
    CHECK(4, S(SYS_getgid32) == gid && S(SYS_getegid32) == gid);
#endif
    CHECK(5, S(SYS_gettid) == getpid());
    CHECK(6, S(SYS_getppid) > 0);
    unsigned char buf[16] = {0};
    CHECK(7, S(SYS_getrandom, buf, 16, 0) == 16);
    int nonzero = 0;
    for (int i = 0; i < 16; i++) nonzero |= buf[i];
    CHECK(8, nonzero);
    return 0;
}

long s_sched(void) {
    CHECK(1, S(SYS_sched_get_priority_max, 1) == 99);
    CHECK(2, S(SYS_sched_get_priority_min, 1) == 1);
    CHECK(3, S(SYS_sched_get_priority_max, 0) == 0);
    CHECK(4, S(SYS_sched_get_priority_min, 42) == -22);
    CHECK(5, S(SYS_sched_getscheduler, 0) == 0);
    int prio = 7;
    CHECK(6, S(SYS_sched_getparam, 0, &prio) == 0 && prio == 0);
    CHECK(7, S(SYS_sched_setscheduler, 0, 0, &prio) == 0);
    CHECK(8, S(SYS_sched_setparam, 0, &prio) == 0);
    CHECK(9, S(SYS_sched_getparam, 99999, &prio) == -3); /* ESRCH */
    unsigned long mask[16] = {0};
    long n = S(SYS_sched_getaffinity, 0, sizeof mask, mask);
    CHECK(10, n > 0 && (mask[0] & 1));
    CHECK(11, S(SYS_sched_setaffinity, 0, sizeof mask, mask) == 0);
    CHECK(12, S(SYS_getpriority, 0, 0) == 20);
    CHECK(13, S(SYS_setpriority, 0, 0, 0) == 0);
    CHECK(14, S(SYS_membarrier, 0, 0) & 1);
    CHECK(15, S(SYS_rseq, 0, 0, 0, 0) == -ENOSYS);
    void* head = 0;
    size_t len = 0;
    CHECK(16, S(SYS_get_robust_list, 0, &head, &len) == 0 && len > 0);
    CHECK(17, S(SYS_set_robust_list, head, len) == 0);
    struct itimerspec it = {{1, 1}, {1, 1}};
    CHECK(18, S(SYS_getitimer, 0, &it) == 0 && it.value.sec == 0 && it.value.nsec == 0);
    return 0;
}

long s_process(void) {
    int status;
    CHECK(1, S(SYS_wait4, -1, &status, 0, 0) == -ECHILD);
    char info[128];
    CHECK(2, S(SYS_waitid, 0, 0, info, 4, 0) == -ECHILD);
    CHECK(3, S(SYS_clone3, 0, 0) == -ENOSYS);
#ifndef __aarch64__
    CHECK(4, S(SYS_fork) == -EAGAIN);
    CHECK(5, S(SYS_vfork) == -EAGAIN);
    unsigned long tls;
    __asm__ volatile("mrc p15, 0, %0, c13, c0, 3" : "=r"(tls));
    CHECK(6, S(SYS_arm_set_tls, tls) == 0);
    CHECK(7, S(SYS_arm_cacheflush, (long)s_process, (long)s_process + 64, 0) == 0);
#endif
    return 0;
}

long s_exit_group(int code) {
    S(SYS_exit_group, code);
    return -1;
}

/* --- time --------------------------------------------------------------- */

long s_time(void) {
    struct timespec d = {0, 2000000};
    CHECK(1, S(SYS_clock_nanosleep, 1, 0, &d, 0) == 0);
#ifndef __aarch64__
    struct ts64 t = {0, 0};
    CHECK(2, S(SYS_clock_gettime64, 0, &t) == 0 && t.sec > 1000000000);
    struct ts64 d64 = {0, 2000000};
    CHECK(3, S(SYS_clock_nanosleep_time64, 1, 0, &d64, 0) == 0);
    int word = 0;
    CHECK(4, S(SYS_futex_time64, &word, 1 /* WAKE */ | 128, 1, 0) == 0);
#endif
    return 0;
}

/* --- files -------------------------------------------------------------- */

static long open_(const char* p, int flags, int mode) {
#ifdef __aarch64__
    return S(SYS_openat, AT_FDCWD, p, flags, mode);
#else
    return S(SYS_open, p, flags, mode);
#endif
}

static long size_of(int fd) {
#ifdef __aarch64__
    return S(SYS_lseek, fd, 0, 2);
#else
    long long r = -1;
    long e = S(SYS__llseek, fd, 0, 0, &r, 2);
    return e < 0 ? e : (long)r;
#endif
}

/* statx size (offset 40) and mode (offset 28) of a path. */
static long statx_(const char* p, int flags, u64* size, unsigned* mode) {
    unsigned char b[256];
    long r = S(SYS_statx, AT_FDCWD, p, flags, 0x7ff, b);
    if (r == 0) {
        *size = *(u64*)(b + 40);
        *mode = *(unsigned short*)(b + 28);
    }
    return r;
}

long s_files(void) {
    const char* f = "/data/local/tmp/sys_f";
#ifdef __aarch64__
    long fd = open_(f, O_CREAT | O_RDWR | O_TRUNC, 0644);
#else
    long fd = S(SYS_creat, f, 0644);
    CHECK(1, fd >= 0);
    S(SYS_close, fd);
    fd = open_(f, O_RDWR, 0);
#endif
    CHECK(2, fd >= 0);
    struct iovec w[2] = {{"hello ", 6}, {"world", 5}};
    CHECK(3, S(SYS_pwritev, fd, w, 2, 0, 0) == 11);
    char a[5], b[6];
    struct iovec r[2] = {{a, 5}, {b, 6}};
    CHECK(4, S(SYS_preadv, fd, r, 2, 0, 0) == 11);
    CHECK(5, eq(a, "hello", 5) && eq(b, " world", 6));
    /* preadv2/pwritev2 with offset -1 use and move the file position. */
    CHECK(6, S(SYS_pwritev2, fd, w, 1, -1L, -1L, 0) == 6); /* at 0 */
    struct iovec r1 = {a, 5};
    CHECK(7, S(SYS_preadv2, fd, &r1, 1, -1L, -1L, 0) == 5 && eq(a, "world", 5));
    CHECK(8, S(SYS_lseek, fd, 0, 0) == 0);
    CHECK(9, S(SYS_readv, fd, r, 2) == 11 && eq(a, "hello", 5));
    CHECK(10, size_of(fd) == 11);

    CHECK(11, S(SYS_fsync, fd) == 0 && S(SYS_fdatasync, fd) == 0);
    CHECK(12, S(SYS_syncfs, fd) == 0 && S(SYS_sync) == 0);
    CHECK(13, S(SYS_flock, fd, 2) == 0 && S(SYS_flock, 999, 2) == -EBADF);
#ifdef __aarch64__
    CHECK(14, S(SYS_fadvise64, fd, 0, 0, 0) == 0);
    CHECK(15, S(SYS_ftruncate, fd, 4) == 0 && size_of(fd) == 4);
    CHECK(16, S(SYS_truncate, f, 3) == 0 && size_of(fd) == 3);
#else
    CHECK(14, S(SYS_arm_fadvise64_64, fd, 0, 0, 0, 0, 0) == 0);
    CHECK(15, S(SYS_ftruncate, fd, 4) == 0 && size_of(fd) == 4);
    CHECK(16, S(SYS_truncate64, f, 0, 3, 0) == 0 && size_of(fd) == 3);
    CHECK(17, S(SYS_truncate, f, 2) == 0 && size_of(fd) == 2);
    S(SYS_truncate, f, 3);
#endif
    u64 sz;
    unsigned mode;
    /* Apps run with umask 077 (set by the zygote). */
    CHECK(18, statx_(f, 0, &sz, &mode) == 0 && sz == 3 && (mode & 0777) == 0600);
    CHECK(50, S(SYS_fchmod, fd, 0644) == 0);
    CHECK(51, statx_(f, 0, &sz, &mode) == 0 && (mode & 0777) == 0644);
    CHECK(19, S(SYS_fchmod, fd, 0600) == 0);
    CHECK(20, statx_(f, 0, &sz, &mode) == 0 && (mode & 0777) == 0600);
    CHECK(21, S(SYS_fchmodat, AT_FDCWD, f, 0640) == 0);
    CHECK(22, S(SYS_fchmodat2, AT_FDCWD, f, 0644, 0) == 0);
    CHECK(23, statx_(f, 0, &sz, &mode) == 0 && (mode & 0777) == 0644);
    CHECK(24, S(SYS_fchown, fd, -1, -1) == 0);
    CHECK(25, S(SYS_fchownat, AT_FDCWD, f, -1, -1, 0) == 0);
    CHECK(26, S(SYS_fchownat, AT_FDCWD, "/data/local/tmp/nope", -1, -1, 0) == -ENOENT);
    CHECK(27, S(SYS_faccessat2, AT_FDCWD, f, 4, 0) == 0);
    CHECK(28, S(SYS_utimensat, AT_FDCWD, f, 0, 0) == 0);
    CHECK(29, S(SYS_utimensat, fd, 0, 0, 0) == 0);
    long old = S(SYS_umask, 027);
    CHECK(30, S(SYS_umask, old) == 027);
    unsigned char fs[128];
    CHECK(31, S(SYS_statfs, "/data", fs) == 0 && *(u32*)fs != 0);
    CHECK(32, S(SYS_statfs, "/data/local/tmp/nope", fs) == -ENOENT);
#ifndef __aarch64__
    CHECK(33, S(SYS_fstatfs, fd, fs) == 0 && *(u32*)fs != 0);
    CHECK(34, S(SYS_statfs64, "/data", 84, fs) == 0 && *(u32*)fs != 0);
    CHECK(35, S(SYS_access, f, 4) == 0 && S(SYS_access, "/nope", 0) == -ENOENT);
    CHECK(36, S(SYS_chmod, f, 0644) == 0);
    CHECK(37, S(SYS_chown, f, -1, -1) == 0 && S(SYS_chown32, f, -1, -1) == 0);
    CHECK(38, S(SYS_lchown, f, -1, -1) == 0 && S(SYS_lchown32, f, -1, -1) == 0);
    CHECK(39, S(SYS_fchown32, fd, -1, -1) == 0);
    struct ts64 times[2] = {{0, 0}, {0, 0}};
    CHECK(40, S(SYS_utimensat_time64, AT_FDCWD, f, times, 0) == 0);
    unsigned char st[104];
    CHECK(41, S(SYS_stat64, f, st) == 0 && *(long long*)(st + 48) == 3);
    CHECK(42, S(SYS_fcntl, fd, 1 /* F_GETFD */) == 0);
#endif
    S(SYS_close, fd);
    return 0;
}

long s_links(void) {
    const char* f = "/data/local/tmp/sys_l";
    const char* g = "/data/local/tmp/sys_l2";
    const char* l = "/data/local/tmp/sys_ln";
    long fd = open_(f, O_CREAT | O_RDWR | O_TRUNC, 0644);
    CHECK(1, fd >= 0);
    S(SYS_write, fd, "abc", 3);
    S(SYS_close, fd);
    CHECK(2, S(SYS_linkat, AT_FDCWD, f, AT_FDCWD, g, 0) == 0);
    u64 sz;
    unsigned mode;
    CHECK(3, statx_(g, 0, &sz, &mode) == 0 && sz == 3);
    CHECK(4, S(SYS_linkat, AT_FDCWD, f, AT_FDCWD, g, 0) == -EEXIST);
    CHECK(5, S(SYS_renameat2, AT_FDCWD, g, AT_FDCWD, f, 1 /* NOREPLACE */) == -EEXIST);
    CHECK(6, S(SYS_renameat2, AT_FDCWD, g, AT_FDCWD, l, 0) == 0);
    CHECK(7, statx_(g, 0, &sz, &mode) == -ENOENT);
    S(SYS_unlinkat, AT_FDCWD, l, 0);
#ifndef __aarch64__
    CHECK(8, S(SYS_link, f, g) == 0);
    CHECK(9, S(SYS_rename, g, l) == 0);
    CHECK(10, S(SYS_unlink, l) == 0 && S(SYS_unlink, l) == -ENOENT);
    CHECK(11, S(SYS_symlink, "sys_l", l) == 0);
    char buf[32];
    CHECK(12, S(SYS_readlink, l, buf, sizeof buf) == 5 && eq(buf, "sys_l", 5));
    unsigned char st[104];
    CHECK(13, S(SYS_lstat64, l, st) == 0 && (*(u32*)(st + 16) & 0170000) == 0120000);
    CHECK(14, S(SYS_stat64, l, st) == 0 && (*(u32*)(st + 16) & 0170000) == 0100000);
    S(SYS_unlink, l);
    CHECK(15, S(SYS_mkdir, "/data/local/tmp/sys_d", 0755) == 0);
    CHECK(16, S(SYS_mkdir, "/data/local/tmp/sys_d", 0755) == -EEXIST);
    CHECK(17, S(SYS_rmdir, "/data/local/tmp/sys_d") == 0);
#endif
    /* fchdir into a directory, then a relative path resolves from there. */
    long d = open_("/data/local/tmp", O_RDONLY | O_DIRECTORY, 0);
    CHECK(18, d >= 0 && S(SYS_fchdir, d) == 0);
    CHECK(19, statx_("sys_l", 0, &sz, &mode) == 0 && sz == 3);
    CHECK(20, S(SYS_fchdir, 999) == -EBADF);
    S(SYS_chdir, "/");
    S(SYS_close, d);
    return 0;
}

long s_fds(void) {
    int p[2];
#ifdef __aarch64__
    CHECK(1, S(SYS_pipe2, p, 0) == 0);
    CHECK(2, S(SYS_dup3, p[0], 100, 0) == 100);
#else
    CHECK(1, S(SYS_pipe, p) == 0);
    CHECK(2, S(SYS_dup2, p[0], 100) == 100);
    CHECK(3, S(SYS_dup2, 100, 100) == 100); /* same fd: no-op */
#endif
    CHECK(4, S(SYS_dup3, p[0], 101, 0) == 101);
    CHECK(5, S(SYS_close_range, 100, 101, 0) == 0);
    CHECK(6, S(SYS_close, 100) == -EBADF && S(SYS_close, 101) == -EBADF);
#ifndef __aarch64__
    /* sendfile64 from a file into the pipe, with an offset. */
    long fd = open_("/data/local/tmp/sys_sf", O_CREAT | O_RDWR | O_TRUNC, 0644);
    S(SYS_write, fd, "0123456789", 10);
    long long off = 4;
    CHECK(7, S(SYS_sendfile64, p[1], fd, &off, 3) == 3 && off == 7);
    char buf[4];
    CHECK(8, S(SYS_read, p[0], buf, 4) == 3 && eq(buf, "456", 3));
    S(SYS_close, fd);
#endif
    S(SYS_close, p[0]);
    S(SYS_close, p[1]);
    return 0;
}

/* --- readiness ---------------------------------------------------------- */

struct pollfd { int fd; short events; short revents; };
struct epoll_event { u32 events; u64 data; }; /* packed only on x86-64 */

long s_io(void) {
    int p[2];
    CHECK(1, S(SYS_pipe2, p, 0) == 0);
    struct ts64 zero64 = {0, 0};
    int ep = (int)S(SYS_epoll_create1, 0);
    struct epoll_event ev = {1, 77}, out[2];
    S(SYS_epoll_ctl, ep, 1, p[0], &ev);
    CHECK(2, S(SYS_epoll_pwait2, ep, out, 2, &zero64, 0, 8) == 0);
    S(SYS_write, p[1], "x", 1);
    CHECK(3, S(SYS_epoll_pwait2, ep, out, 2, &zero64, 0, 8) == 1 && out[0].data == 77);
    /* timerfd_gettime reports the time left. */
    int tf = (int)S(SYS_timerfd_create, 1, 0);
    struct itimerspec its = {{0, 0}, {5, 0}}, cur;
    CHECK(4, S(SYS_timerfd_settime, tf, 0, &its, 0) == 0);
    CHECK(5, S(SYS_timerfd_gettime, tf, &cur) == 0 && cur.value.sec >= 4 && cur.value.sec <= 5);
#ifndef __aarch64__
    struct pollfd pf = {p[0], 1, 0};
    CHECK(10, S(SYS_poll, &pf, 1, 0) == 1 && pf.revents == 1);
    int ep2 = (int)S(SYS_epoll_create, 1);
    CHECK(11, ep2 >= 0 && S(SYS_epoll_create, 0) == -22);
    S(SYS_epoll_ctl, ep2, 1, p[0], &ev);
    CHECK(12, S(SYS_epoll_wait, ep2, out, 2, 0) == 1);
    int efd = (int)S(SYS_eventfd, 3);
    u64 v = 0;
    CHECK(13, S(SYS_read, efd, &v, 8) == 8 && v == 3);
    struct itimerspec64 its64 = {{0, 0}, {3, 0}}, cur64;
    CHECK(14, S(SYS_timerfd_settime64, tf, 0, &its64, 0) == 0);
    CHECK(15, S(SYS_timerfd_gettime64, tf, &cur64) == 0 && cur64.value.sec >= 2 && cur64.value.sec <= 3);
    CHECK(16, S(SYS_ppoll_time64, &pf, 1, &zero64, 0, 8) == 1);
    unsigned long rd[32] = {0};
    rd[0] = 1ul << p[0];
    CHECK(17, S(SYS_pselect6_time64, p[0] + 1, rd, 0, 0, &zero64, 0) == 1);
    rd[0] = 1ul << p[0];
    struct timeval tv = {0, 0};
    CHECK(18, S(SYS__newselect, p[0] + 1, rd, 0, 0, &tv) == 1 && rd[0] == 1ul << p[0]);
    S(SYS_close, ep2);
    S(SYS_close, efd);
#endif
    S(SYS_close, tf);
    S(SYS_close, ep);
    S(SYS_close, p[0]);
    S(SYS_close, p[1]);
    return 0;
}

/* --- signals ------------------------------------------------------------ */

#define SIGUSR1 10
#define SIGUSR2 12

/* siginfo: signo, errno, code, then the union, 8-aligned on ARM64. */
#ifdef __aarch64__
#define SI_VALUE 24
#else
#define SI_VALUE 20
#endif

long s_signals(void) {
    unsigned long set = (1ul << (SIGUSR1 - 1)) | (1ul << (SIGUSR2 - 1));
    u64 set64 = set; /* the kernel's sigset_t is 64 bits on both ABIs */
    unsigned long old;
    sigprocmask(0 /* BLOCK */, &set, &old);
    int si[32];
    struct timespec zero = {0, 0};
    CHECK(1, S(SYS_rt_sigtimedwait, &set64, si, &zero, 8) == -EAGAIN);
    CHECK(2, S(SYS_tkill, gettid(), SIGUSR1) == 0);
    CHECK(3, S(SYS_rt_sigtimedwait, &set64, si, &zero, 8) == SIGUSR1 && si[0] == SIGUSR1);
    int q[32] = {0};
    q[2] = -1; /* SI_QUEUE */
    q[SI_VALUE / 4] = 1234;
    CHECK(4, S(SYS_rt_sigqueueinfo, getpid(), SIGUSR2, q) == 0);
    CHECK(5, S(SYS_rt_sigtimedwait, &set64, si, &zero, 8) == SIGUSR2);
    CHECK(6, si[0] == SIGUSR2 && si[2] == -1 && si[SI_VALUE / 4] == 1234);
    CHECK(7, S(SYS_rt_tgsigqueueinfo, getpid(), gettid(), SIGUSR1, q) == 0);
#ifdef __aarch64__
    CHECK(8, S(SYS_rt_sigtimedwait, &set64, si, &zero, 8) == SIGUSR1);
#else
    struct ts64 zero64 = {0, 0};
    CHECK(8, S(SYS_rt_sigtimedwait_time64, &set64, si, &zero64, 8) == SIGUSR1);
    /* The rt entry directly, and the old signalfd. */
    void* act[4];
    CHECK(9, S(SYS_rt_sigaction, SIGUSR2, 0, act, 8) == 0 && act[0] == 0);
    int sfd = (int)S(SYS_signalfd, -1, &set64, 8);
    CHECK(10, sfd >= 0);
    S(SYS_tkill, gettid(), SIGUSR2);
    unsigned char buf[128];
    CHECK(11, S(SYS_read, sfd, buf, 128) == 128 && *(u32*)buf == SIGUSR2);
    S(SYS_close, sfd);
#endif
    CHECK(12, S(SYS_tkill, 99999, SIGUSR1) == -3); /* ESRCH */
    sigprocmask(2 /* SETMASK */, &old, 0);
    return 0;
}

/* --- sockets ------------------------------------------------------------ */

struct sockaddr_un { unsigned short family; char path[108]; };
struct msghdr { void* name; u32 namelen; struct iovec* iov; size_t iovlen; void* control; size_t controllen; int flags; };
struct mmsghdr { struct msghdr hdr; u32 len; };

long s_sockets(void) {
    int sv[2];
    CHECK(1, S(SYS_socketpair, 1, 2 /* DGRAM */, 0, sv) == 0);
    struct iovec i1 = {"one", 3}, i2 = {"three", 5};
    struct mmsghdr m[2] = {{{0, 0, &i1, 1, 0, 0, 0}, 0}, {{0, 0, &i2, 1, 0, 0, 0}, 0}};
    CHECK(2, S(SYS_sendmmsg, sv[0], m, 2, 0) == 2 && m[0].len == 3 && m[1].len == 5);
    char a[8], b[8];
    struct iovec r1 = {a, 8}, r2 = {b, 8};
    struct mmsghdr rm[2] = {{{0, 0, &r1, 1, 0, 0, 0}, 0}, {{0, 0, &r2, 1, 0, 0, 0}, 0}};
#ifdef __aarch64__
    CHECK(3, S(SYS_recvmmsg, sv[1], rm, 2, 0, 0) == 2);
#else
    CHECK(3, S(SYS_recvmmsg_time64, sv[1], rm, 2, 0, 0) == 2);
#endif
    CHECK(4, rm[0].len == 3 && rm[1].len == 5 && eq(a, "one", 3) && eq(b, "three", 5));
    int sz = 4096;
    CHECK(5, S(SYS_setsockopt, sv[0], 1, 8 /* SO_RCVBUF */, &sz, 4) == 0);
    u32 got = 0, gl = 4;
    CHECK(6, S(SYS_getsockopt, sv[0], 1, 8, &got, &gl) == 0 && got == 8192);
#ifndef __aarch64__
    CHECK(7, S(SYS_send, sv[0], "hi", 2, 0) == 2);
    CHECK(8, S(SYS_recv, sv[1], a, 8, 0) == 2 && eq(a, "hi", 2));
    CHECK(9, S(SYS_recvmmsg, sv[1], rm, 2, 0x40 /* DONTWAIT */, 0) == -EAGAIN);
#endif
    S(SYS_close, sv[0]);
    S(SYS_close, sv[1]);

    /* accept (no flags) on an abstract unix listener. */
    struct sockaddr_un addr = {1, "\0rustidbg-sys"};
    int l = (int)S(SYS_socket, 1, 1, 0), c = (int)S(SYS_socket, 1, 1, 0);
    CHECK(10, S(SYS_bind, l, &addr, 2 + 13) == 0 && S(SYS_listen, l, 1) == 0);
    CHECK(11, S(SYS_connect, c, &addr, 2 + 13) == 0);
    long s = S(SYS_accept, l, 0, 0);
    CHECK(12, s >= 0);
    CHECK(13, S(SYS_write, c, "ok", 2) == 2 && S(SYS_read, s, a, 8) == 2 && eq(a, "ok", 2));
    S(SYS_close, s);
    S(SYS_close, c);
    S(SYS_close, l);
    return 0;
}
