/* Sockets and I/O multiplexing fixture. Freestanding: everything comes from
 * Bionic's libc.so, resolved when the library is loaded. Each n_* function
 * returns 0 (or a value the test checks) on success and a negative step
 * number on failure. */

typedef long pthread_t;
typedef unsigned long sigset_t;
typedef unsigned long size_t;
typedef unsigned int socklen_t;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long long u64;

struct timespec { long tv_sec; long tv_nsec; };
struct timeval { long tv_sec; long tv_usec; };
struct itimerspec { struct timespec it_interval, it_value; };
struct sockaddr { u16 sa_family; char sa_data[14]; };
struct sockaddr_in { u16 sin_family; u16 sin_port; u32 sin_addr; char zero[8]; };
struct sockaddr_in6 { u16 sin6_family; u16 sin6_port; u32 flow; unsigned char addr[16]; u32 scope; };
struct sockaddr_un { u16 sun_family; char sun_path[108]; };
struct iovec { void* base; size_t len; };
struct msghdr {
    void* name; socklen_t namelen; struct iovec* iov; size_t iovlen;
    void* control; size_t controllen; int flags;
};
struct cmsghdr { size_t len; int level; int type; };
struct pollfd { int fd; short events; short revents; };
struct epoll_event { u32 events; u64 data; };
typedef struct { unsigned long bits[1024 / (8 * sizeof(long))]; } fd_set;
struct signalfd_siginfo { u32 ssi_signo; int ssi_errno; int ssi_code; u32 ssi_pid; char pad[112]; };

#if defined(__aarch64__)
struct sigaction { int sa_flags; void* handler; sigset_t sa_mask; void* sa_restorer; };
#else
struct sigaction { void* handler; sigset_t sa_mask; unsigned long sa_flags; void* sa_restorer; };
#endif

#define AF_UNIX 1
#define AF_INET 2
#define AF_INET6 10
#define SOCK_STREAM 1
#define SOCK_DGRAM 2
#define SOCK_SEQPACKET 5
#define SOCK_NONBLOCK 04000
#define SOL_SOCKET 1
#define SO_ERROR 4
#define SO_TYPE 3
#define SO_RCVBUF 8
#define SCM_RIGHTS 1
#define MSG_PEEK 2
#define MSG_DONTWAIT 0x40
#define MSG_NOSIGNAL 0x4000
#define SHUT_WR 1
#define POLLIN 1
#define POLLOUT 4
#define POLLHUP 0x10
#define EPOLLIN 1
#define EPOLLET (1u << 31)
#define EPOLL_CTL_ADD 1
#define EFD_SEMAPHORE 1
#define EFD_NONBLOCK 04000
#define CLOCK_MONOTONIC 1
#define SIG_BLOCK 0
#define SIGUSR1 10
#define SIGPIPE 13
#define O_RDONLY 0
#define EAGAIN 11
#define EPIPE 32
#define ENETUNREACH 101
#define EINPROGRESS 115
#define ECONNREFUSED 111
#define LOOPBACK 0x0100007f /* 127.0.0.1 in network order, read as a little-endian u32 */

int pthread_create(pthread_t*, const void*, void* (*)(void*), void*);
int pthread_join(pthread_t, void**);
int socket(int, int, int);
int socketpair(int, int, int, int*);
int bind(int, const void*, socklen_t);
int listen(int, int);
int accept(int, void*, socklen_t*);
int accept4(int, void*, socklen_t*, int);
int connect(int, const void*, socklen_t);
int getsockname(int, void*, socklen_t*);
int getpeername(int, void*, socklen_t*);
long sendto(int, const void*, size_t, int, const void*, socklen_t);
long recvfrom(int, void*, size_t, int, void*, socklen_t*);
long send(int, const void*, size_t, int);
long recv(int, void*, size_t, int);
long sendmsg(int, const struct msghdr*, int);
long recvmsg(int, struct msghdr*, int);
int shutdown(int, int);
int setsockopt(int, int, int, const void*, socklen_t);
int getsockopt(int, int, int, void*, socklen_t*);
int poll(struct pollfd*, unsigned long, int);
int select(int, fd_set*, fd_set*, fd_set*, struct timeval*);
int epoll_create1(int);
int epoll_ctl(int, int, int, struct epoll_event*);
int epoll_wait(int, struct epoll_event*, int, int);
int eventfd(unsigned, int);
int timerfd_create(int, int);
int timerfd_settime(int, int, const struct itimerspec*, struct itimerspec*);
int signalfd(int, const sigset_t*, int);
int sigprocmask(int, const sigset_t*, sigset_t*);
int sigaction(int, const struct sigaction*, struct sigaction*);
int raise(int);
int __system_property_set(const char*, const char*);
int __system_property_get(const char*, char*);
int clock_gettime(int, struct timespec*);
int usleep(unsigned long);
unsigned sleep(unsigned);
int pipe(int*);
int open(const char*, int, ...);
long read(int, void*, unsigned long);
long write(int, const void*, unsigned long);
long writev(int, const struct iovec*, int);
int close(int);
char* strstr(const char*, const char*);
int* __errno(void);

static u16 htons(u16 v) { return (u16)((v << 8) | (v >> 8)); }

static int eq(const char* a, const char* b, long n) {
    for (long i = 0; i < n; i++)
        if (a[i] != b[i]) return 0;
    return 1;
}

static long slen(const char* s) {
    long n = 0;
    while (s[n]) n++;
    return n;
}

static long now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static struct sockaddr_in loopback(u16 port) {
    struct sockaddr_in a = {0};
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    a.sin_addr = LOOPBACK;
    return a;
}

/* A listening TCP socket on 127.0.0.1 with an ephemeral port. */
static int tcp_listener(u16* port) {
    int s = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = loopback(0);
    if (s < 0 || bind(s, &a, sizeof a) != 0 || listen(s, 4) != 0) return -1;
    socklen_t len = sizeof a;
    if (getsockname(s, &a, &len) != 0 || len != sizeof a) return -1;
    *port = htons(a.sin_port);
    return s;
}

/* ------------------------------------------------------------- TCP echo */

static u16 echo_port;
static char client_reply[64];
static long client_got;
static u16 client_port;

static void* echo_client(void* arg) {
    (void)arg;
    int s = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = loopback(echo_port);
    if (connect(s, &a, sizeof a) != 0) { client_got = -100 - *__errno(); return 0; }
    struct sockaddr_in me;
    socklen_t len = sizeof me;
    getsockname(s, &me, &len);
    client_port = htons(me.sin_port);
    write(s, "hello ", 6);
    usleep(1000);
    write(s, "world", 5);
    shutdown(s, SHUT_WR);
    long n, total = 0;
    while ((n = read(s, client_reply + total, sizeof client_reply - total)) > 0) total += n;
    client_got = n < 0 ? -1 : total;
    close(s);
    return 0;
}

/* A server echoes upper-cased what a client thread sends, until the client
 * shuts down its side. Returns the bytes the client got back. */
long n_tcp_echo(void) {
    int l = tcp_listener(&echo_port);
    if (l < 0) return -1;
    pthread_t t;
    pthread_create(&t, 0, echo_client, 0);
    struct sockaddr_in peer;
    socklen_t plen = sizeof peer;
    int c = accept(l, &peer, &plen);
    if (c < 0) return -2;
    char buf[64];
    long n, total = 0, reads = 0;
    while ((n = read(c, buf + total, sizeof buf - total)) > 0) {
        total += n;
        reads++;
    }
    if (n != 0) return -3;
    for (long i = 0; i < total; i++)
        if (buf[i] >= 'a' && buf[i] <= 'z') buf[i] -= 32;
    write(c, buf, total);
    close(c);
    pthread_join(t, 0);
    close(l);
    if (client_got != 11 || !eq(client_reply, "HELLO WORLD", 11)) return -4;
    if (htons(peer.sin_port) != client_port || peer.sin_addr != LOOPBACK) return -5;
    if (reads < 2) return -6; /* the two writes arrived separately */
    return client_got;
}

/* A connection to a closed port is refused; a non-blocking connect to an
 * open one reports EINPROGRESS, then becomes writable with SO_ERROR 0. */
long n_tcp_connect_states(void) {
    u16 port;
    int l = tcp_listener(&port);
    int s = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = loopback((u16)(port + 1));
    if (connect(s, &a, sizeof a) != -1 || *__errno() != ECONNREFUSED) return -1;
    close(s);
    s = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    a = loopback(port);
    if (connect(s, &a, sizeof a) != -1 || *__errno() != EINPROGRESS) return -2;
    struct pollfd p = {s, POLLOUT, 0};
    if (poll(&p, 1, 1000) != 1 || !(p.revents & POLLOUT)) return -3;
    int err = -1;
    socklen_t len = sizeof err;
    if (getsockopt(s, SOL_SOCKET, SO_ERROR, &err, &len) != 0 || err != 0) return -4;
    int ty = 0;
    len = sizeof ty;
    if (getsockopt(s, SOL_SOCKET, SO_TYPE, &ty, &len) != 0 || ty != SOCK_STREAM) return -5;
    char b;
    if (recv(s, &b, 1, 0) != -1 || *__errno() != EAGAIN) return -6;
    int c = accept4(l, 0, 0, SOCK_NONBLOCK);
    if (c < 0) return -7;
    close(c);
    close(s);
    close(l);
    return 0;
}

/* --------------------------------------------------------------- UDP */

/* A datagram on loopback arrives with its source address; MSG_PEEK leaves it. */
long n_udp(void) {
    int a = socket(AF_INET, SOCK_DGRAM, 0), b = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in sa = loopback(0), sb = loopback(0);
    socklen_t len = sizeof sa;
    if (bind(a, &sa, sizeof sa) || bind(b, &sb, sizeof sb)) return -1;
    getsockname(a, &sa, &len);
    getsockname(b, &sb, &len);
    if (sendto(a, "ping", 4, 0, &sb, sizeof sb) != 4) return -2;
    if (sendto(a, "pong!", 5, 0, &sb, sizeof sb) != 5) return -3;
    char buf[16];
    struct sockaddr_in from;
    len = sizeof from;
    if (recvfrom(b, buf, sizeof buf, MSG_PEEK, &from, &len) != 4) return -4;
    if (recvfrom(b, buf, sizeof buf, 0, &from, &len) != 4 || !eq(buf, "ping", 4)) return -5;
    if (from.sin_port != sa.sin_port || from.sin_addr != LOOPBACK || len != sizeof from) return -6;
    /* A short buffer truncates the datagram; the rest is discarded. */
    if (recv(b, buf, 2, 0) != 2 || !eq(buf, "po", 2)) return -7;
    if (recv(b, buf, sizeof buf, MSG_DONTWAIT) != -1 || *__errno() != EAGAIN) return -8;
    close(a);
    close(b);
    return htons(sa.sin_port) >= 32768 ? 0 : -9;
}

/* ------------------------------------------------------------ AF_UNIX */

/* A pipe's read end travels over a socketpair with SCM_RIGHTS. */
long n_scm_rights(void) {
    int sv[2], p[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) || pipe(p)) return -1;
    union { struct cmsghdr h; char b[64]; } ctl = {0};
    ctl.h.len = sizeof(struct cmsghdr) + sizeof(int);
    ctl.h.level = SOL_SOCKET;
    ctl.h.type = SCM_RIGHTS;
    *(int*)(ctl.b + sizeof(struct cmsghdr)) = p[0];
    struct iovec io = {"x", 1};
    struct msghdr m = {0, 0, &io, 1, ctl.b, sizeof(struct cmsghdr) + sizeof(int), 0};
    if (sendmsg(sv[0], &m, 0) != 1) return -2;
    close(p[0]);

    union { struct cmsghdr h; char b[64]; } in = {0};
    char c = 0;
    struct iovec io2 = {&c, 1};
    struct msghdr r = {0, 0, &io2, 1, in.b, sizeof in.b, 0};
    if (recvmsg(sv[1], &r, 0) != 1 || c != 'x') return -3;
    if (in.h.level != SOL_SOCKET || in.h.type != SCM_RIGHTS) return -4;
    if (in.h.len != sizeof(struct cmsghdr) + sizeof(int)) return -5;
    int fd = *(int*)(in.b + sizeof(struct cmsghdr));
    write(p[1], "abc", 3);
    char buf[4];
    if (read(fd, buf, 3) != 3 || !eq(buf, "abc", 3)) return -6;
    close(fd);
    close(p[1]);
    close(sv[0]);
    close(sv[1]);
    return 0;
}

/* Abstract-namespace stream server; seqpacket keeps message boundaries. */
long n_unix_kinds(void) {
    struct sockaddr_un a = {AF_UNIX, {0}};
    const char* name = "rustidbg.test";
    for (int i = 0; name[i]; i++) a.sun_path[1 + i] = name[i];
    socklen_t alen = 2 + 1 + slen(name);
    int l = socket(AF_UNIX, SOCK_STREAM, 0);
    if (bind(l, &a, alen) || listen(l, 1)) return -1;
    int dup = socket(AF_UNIX, SOCK_STREAM, 0);
    if (bind(dup, &a, alen) != -1) return -2; /* EADDRINUSE */
    int c = socket(AF_UNIX, SOCK_STREAM, 0);
    if (connect(c, &a, alen)) return -3;
    int s = accept(l, 0, 0);
    if (s < 0) return -4;
    struct sockaddr_un peer;
    socklen_t plen = sizeof peer;
    if (getpeername(c, &peer, &plen) || plen != alen || peer.sun_path[0] != 0) return -5;
    send(c, "abc", 3, 0);
    char buf[8];
    if (recv(s, buf, sizeof buf, 0) != 3) return -6;

    int sp[2];
    if (socketpair(AF_UNIX, SOCK_SEQPACKET, 0, sp)) return -7;
    send(sp[0], "ab", 2, 0);
    send(sp[0], "cde", 3, 0);
    if (recv(sp[1], buf, sizeof buf, 0) != 2) return -8;
    if (recv(sp[1], buf, sizeof buf, 0) != 3 || !eq(buf, "cde", 3)) return -9;
    close(sp[0]);
    if (recv(sp[1], buf, sizeof buf, 0) != 0) return -10; /* end of file */

    /* A path socket is a file. */
    struct sockaddr_un pa = {AF_UNIX, "/data/local/tmp/test.sock"};
    int ps = socket(AF_UNIX, SOCK_DGRAM, 0);
    if (bind(ps, &pa, sizeof pa)) return -11;
    int pc = socket(AF_UNIX, SOCK_DGRAM, 0);
    if (sendto(pc, "dg", 2, 0, &pa, sizeof pa) != 2) return -12;
    if (recv(ps, buf, sizeof buf, 0) != 2) return -13;
    struct sockaddr_un missing = {AF_UNIX, "/data/local/tmp/none.sock"};
    if (connect(pc, &missing, sizeof missing) != -1) return -14;
    close(ps);
    close(pc);
    close(c);
    close(s);
    close(l);
    close(dup);
    return 0;
}

/* ------------------------------------------------------- poll and select */

/* poll on an empty pipe times out in virtual time. Returns the elapsed ms. */
long n_poll_timeout(void) {
    int p[2];
    pipe(p);
    struct pollfd f = {p[0], POLLIN, 0};
    long t0 = now_ms();
    int r = poll(&f, 1, 1500);
    long dt = now_ms() - t0;
    if (r != 0 || f.revents != 0) return -1;
    write(p[1], "z", 1);
    if (poll(&f, 1, -1) != 1 || f.revents != POLLIN) return -2;
    close(p[1]);
    char c;
    read(p[0], &c, 1);
    if (poll(&f, 1, 0) != 1 || !(f.revents & POLLHUP)) return -3;
    close(p[0]);
    return dt;
}

static int wake_fd;

static void* late_writer(void* arg) {
    usleep((unsigned long)arg);
    write(wake_fd, "!", 1);
    return 0;
}

/* select waits for another thread's write. Returns the ready count. */
long n_select(void) {
    int p[2];
    pipe(p);
    wake_fd = p[1];
    pthread_t t;
    pthread_create(&t, 0, late_writer, (void*)20000);
    fd_set rd = {{0}};
    rd.bits[p[0] / (8 * sizeof(long))] |= 1UL << (p[0] % (8 * sizeof(long)));
    struct timeval tv = {5, 0};
    int r = select(p[0] + 1, &rd, 0, 0, &tv);
    pthread_join(t, 0);
    if (r != 1 || !(rd.bits[0] & (1UL << p[0]))) return -1;
    if (tv.tv_sec >= 5) return -2; /* the time left was written back */
    fd_set empty = {{0}};
    struct timeval zero = {0, 250000};
    char c;
    read(p[0], &c, 1);
    empty.bits[0] |= 1UL << p[0];
    if (select(p[0] + 1, &empty, 0, 0, &zero) != 0 || empty.bits[0] != 0) return -3;
    close(p[0]);
    close(p[1]);
    return r;
}

/* --------------------------------------------------------------- epoll */

/* Edge-triggered: reported once per write. Level-triggered: until drained. */
long n_epoll(void) {
    int p[2];
    pipe(p);
    int e = eventfd(0, 0);
    int ep = epoll_create1(0);
    struct epoll_event ev = {EPOLLIN | EPOLLET, 111};
    if (epoll_ctl(ep, EPOLL_CTL_ADD, p[0], &ev)) return -1;
    ev.events = EPOLLIN;
    ev.data = 222;
    if (epoll_ctl(ep, EPOLL_CTL_ADD, e, &ev)) return -2;
    if (epoll_ctl(ep, EPOLL_CTL_ADD, e, &ev) != -1) return -3; /* EEXIST */

    wake_fd = p[1];
    pthread_t t;
    pthread_create(&t, 0, late_writer, (void*)10000);
    struct epoll_event out[4];
    int n = epoll_wait(ep, out, 4, -1);
    pthread_join(t, 0);
    if (n != 1 || out[0].data != 111 || out[0].events != EPOLLIN) return -4;
    /* Still unread, but no new edge. */
    if (epoll_wait(ep, out, 4, 0) != 0) return -5;
    write(p[1], "?", 1);
    if (epoll_wait(ep, out, 4, 0) != 1) return -6;

    u64 one = 1;
    write(e, &one, 8);
    if (epoll_wait(ep, out, 4, 0) != 1 || out[0].data != 222) return -7;
    if (epoll_wait(ep, out, 4, 0) != 1) return -8; /* level-triggered again */
    u64 v;
    read(e, &v, 8);
    if (epoll_wait(ep, out, 4, 100) != 0) return -9;
    close(ep);
    close(e);
    close(p[0]);
    close(p[1]);
    return 0;
}

/* ------------------------------------------- eventfd, timerfd, signalfd */

long n_eventfd(void) {
    int e = eventfd(3, 0);
    u64 v = 4;
    write(e, &v, 8);
    if (read(e, &v, 8) != 8 || v != 7) return -1;
    int s = eventfd(2, EFD_SEMAPHORE | EFD_NONBLOCK);
    if (read(s, &v, 8) != 8 || v != 1) return -2;
    if (read(s, &v, 8) != 8 || v != 1) return -3;
    if (read(s, &v, 8) != -1 || *__errno() != EAGAIN) return -4;
    if (read(s, &v, 4) != -1) return -5; /* EINVAL: too short */
    close(e);
    close(s);
    return 0;
}

/* A 100 ms periodic timer read after one (virtual) second: ten expirations,
 * then a blocking read waits for the next one. Returns the first count. */
long n_timerfd(void) {
    int t = timerfd_create(CLOCK_MONOTONIC, 0);
    struct itimerspec its = {{0, 100000000}, {0, 100000000}};
    if (timerfd_settime(t, 0, &its, 0)) return -1;
    sleep(1);
    u64 ticks = 0;
    if (read(t, &ticks, 8) != 8) return -2;
    long t0 = now_ms();
    u64 next = 0;
    if (read(t, &next, 8) != 8 || next != 1) return -3;
    if (now_ms() - t0 > 100) return -4;
    close(t);
    return (long)ticks;
}

/* A blocked signal is read from a signalfd. Returns its number. */
long n_signalfd(void) {
    sigset_t set = 1UL << (SIGUSR1 - 1);
    sigprocmask(SIG_BLOCK, &set, 0);
    int fd = signalfd(-1, &set, 0);
    if (fd < 0) return -1;
    struct pollfd p = {fd, POLLIN, 0};
    if (poll(&p, 1, 0) != 0) return -2;
    raise(SIGUSR1);
    if (poll(&p, 1, 0) != 1) return -3;
    struct signalfd_siginfo si;
    if (read(fd, &si, sizeof si) != sizeof si) return -4;
    close(fd);
    return si.ssi_signo;
}

/* ---------------------------------------------------- beyond the device */

/* Returns errno of a connect to 8.8.8.8:53. */
long n_unreachable(void) {
    int s = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = {AF_INET, htons(53), 0x08080808, {0}};
    int r = connect(s, &a, sizeof a);
    int e = *__errno();
    close(s);
    return r == 0 ? 0 : e;
}

static char http_buf[256];

/* An HTTP request to 93.184.216.34:80. Returns the length of the reply,
 * which is left in http_buf. */
long n_http_get(void) {
    int s = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = {AF_INET, htons(80), 0x22d8b85d, {0}};
    if (connect(s, &a, sizeof a) != 0) return -*__errno();
    const char* req = "GET / HTTP/1.0\r\nHost: example.com\r\n\r\n";
    if (send(s, req, slen(req), 0) != slen(req)) return -1;
    long n, total = 0;
    while ((n = recv(s, http_buf + total, sizeof http_buf - 1 - total, 0)) > 0) total += n;
    close(s);
    return n < 0 ? -2 : total;
}

const char* n_http_reply(void) { return http_buf; }

/* UDP to a remote DNS server; the reply comes back from it. */
long n_udp_remote(void) {
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in a = {AF_INET, htons(53), 0x08080808, {0}};
    if (sendto(s, "query", 5, 0, &a, sizeof a) != 5) return -*__errno();
    char buf[32];
    struct sockaddr_in from;
    socklen_t len = sizeof from;
    long n = recvfrom(s, buf, sizeof buf, 0, &from, &len);
    close(s);
    if (from.sin_addr != 0x08080808 || from.sin_port != htons(53)) return -2;
    return n;
}

/* ------------------------------------------------------ device services */

/* __system_property_set goes to the property service; ro.* stays fixed. */
long n_properties(void) {
    char v[92];
    if (__system_property_set("debug.rustidbg.flag", "42") != 0) return -1;
    if (__system_property_get("debug.rustidbg.flag", v) != 2 || !eq(v, "42", 3)) return -2;
    __system_property_set("debug.rustidbg.flag", "on");
    if (__system_property_get("debug.rustidbg.flag", v) != 2 || !eq(v, "on", 3)) return -3;
    __system_property_set("ro.build.version.sdk", "99");
    if (__system_property_get("ro.build.version.sdk", v) != 2 || !eq(v, "23", 3)) return -4;
    return 0;
}

/* A record written straight to the log daemon's socket. */
long n_logdw(void) {
    int s = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    struct sockaddr_un a = {AF_UNIX, "/dev/socket/logdw"};
    if (connect(s, &a, sizeof a)) return -1;
    char header[11] = {0}; /* log_id main, tid, time */
    char prio = 4;         /* INFO */
    struct iovec io[4] = {{header, 11}, {&prio, 1}, {"rawtag", 7}, {"raw message", 12}};
    if (writev(s, io, 4) != 31) return -2;
    close(s);
    return 0;
}

static volatile int pipes;

static void on_pipe(int sig) {
    if (sig == SIGPIPE) pipes++;
}

/* A write to a closed peer raises SIGPIPE, unless MSG_NOSIGNAL. Returns
 * the handler count; SIGPIPE starts ignored, as in an app. */
long n_sigpipe(void) {
    int sv[2];
    socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
    close(sv[1]);
    if (write(sv[0], "x", 1) != -1 || *__errno() != EPIPE) return -1;
    if (pipes != 0) return -2;
    struct sigaction sa = {0};
    sa.handler = (void*)on_pipe;
    sigaction(SIGPIPE, &sa, 0);
    if (write(sv[0], "x", 1) != -1 || *__errno() != EPIPE) return -3;
    if (send(sv[0], "x", 1, MSG_NOSIGNAL) != -1 || *__errno() != EPIPE) return -4;
    close(sv[0]);
    return pipes;
}

/* /proc/net/tcp lists a listening socket. */
long n_proc_net(void) {
    u16 port;
    int l = tcp_listener(&port);
    char want[16] = "0100007F:";
    const char* hex = "0123456789ABCDEF";
    for (int i = 0; i < 4; i++) want[9 + i] = hex[(port >> (12 - 4 * i)) & 15];
    want[13] = ' ';
    char buf[2048];
    int f = open("/proc/net/tcp", O_RDONLY);
    long n = read(f, buf, sizeof buf - 1);
    close(f);
    close(l);
    if (n <= 0) return -1;
    buf[n] = 0;
    char* line = strstr(buf, want);
    if (!line) return -2;
    if (!strstr(line, " 0A ")) return -3;
    return 0;
}

/* ------------------------------------------------- interrupted syscalls */

int pthread_kill(pthread_t, int);
pthread_t pthread_self(void);
#define SA_RESTART 0x10000000

static volatile int usr1s;
static int intr_pipe[2];

static void on_usr1(int sig) {
    if (sig == SIGUSR1) usr1s++;
}

static void* kicker(void* target) {
    usleep(5000);
    pthread_kill((pthread_t)target, SIGUSR1);
    usleep(5000);
    write(intr_pipe[1], "k", 1);
    return 0;
}

/* A signal hits a thread blocked in read: without SA_RESTART the read
 * fails with EINTR (returns errno), with it the read resumes and gets the
 * data written later (returns 1000 + handler runs). */
long n_eintr(int restart) {
    struct sigaction sa = {0};
    sa.handler = (void*)on_usr1;
    sa.sa_flags = restart ? SA_RESTART : 0;
    sigaction(SIGUSR1, &sa, 0);
    pipe(intr_pipe);
    pthread_t t;
    pthread_create(&t, 0, kicker, (void*)pthread_self());
    char c;
    long r = read(intr_pipe[0], &c, 1);
    int e = *__errno();
    pthread_join(t, 0);
    close(intr_pipe[0]);
    close(intr_pipe[1]);
    return r == 1 && c == 'k' ? 1000 + usr1s : e;
}

/* For the CLI tests: the length of a string plus the sum of n bytes. */
long n_strsum(const char* s, const unsigned char* b, long n) {
    long r = 0;
    while (s[r]) r++;
    for (long i = 0; i < n; i++) r += b[i];
    return r;
}
