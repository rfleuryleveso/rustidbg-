/* Threads and signals fixture. Freestanding: the pthread and signal functions
 * come from Bionic's libc.so, resolved when the library is loaded. Opaque
 * Bionic types are declared with their sizes; zero-filled mutexes and
 * condition variables are valid (PTHREAD_*_INITIALIZER is all zeros). */
#include "jni.h"

typedef long pthread_t;
typedef unsigned long sigset_t;
typedef struct { long v[8]; } pthread_mutex_t; /* 4 bytes on arm32, 40 on arm64 */
typedef struct { long v[12]; } pthread_cond_t; /* 4 bytes on arm32, 48 on arm64 */
typedef int pthread_key_t;
typedef long sigjmp_buf[64];
struct timespec { long tv_sec; long tv_nsec; };
typedef struct { void* ss_sp; int ss_flags; unsigned long ss_size; } stack_t;

/* Bionic's struct sigaction: its own layout on LP64, the kernel's on LP32. */
#if defined(__aarch64__)
struct sigaction {
    int sa_flags;
    void* handler;
    sigset_t sa_mask;
    void* sa_restorer;
};
#else
struct sigaction {
    void* handler;
    sigset_t sa_mask;
    unsigned long sa_flags;
    void* sa_restorer;
};
#endif

#define SA_SIGINFO 4
#define SA_ONSTACK 0x08000000
#define SIG_BLOCK 0
#define SIG_UNBLOCK 1
#define SIG_SETMASK 2
#define SIGSEGV 11
#define SIGUSR1 10
#define SIGUSR2 12
#define SIGALRM 14
#define CLOCK_MONOTONIC 1
#define BIT(s) (1UL << ((s) - 1))

int pthread_create(pthread_t*, const void*, void* (*)(void*), void*);
int pthread_join(pthread_t, void**);
int pthread_detach(pthread_t);
pthread_t pthread_self(void);
int pthread_kill(pthread_t, int);
int pthread_mutex_lock(pthread_mutex_t*);
int pthread_mutex_unlock(pthread_mutex_t*);
int pthread_cond_wait(pthread_cond_t*, pthread_mutex_t*);
int pthread_cond_signal(pthread_cond_t*);
int pthread_key_create(pthread_key_t*, void (*)(void*));
int pthread_setspecific(pthread_key_t, const void*);
void* pthread_getspecific(pthread_key_t);
int gettid(void);
int getpid(void);
int sched_yield(void);
int usleep(unsigned long);
unsigned sleep(unsigned);
unsigned alarm(unsigned);
int clock_gettime(int, struct timespec*);
int sigaction(int, const struct sigaction*, struct sigaction*);
int sigprocmask(int, const sigset_t*, sigset_t*);
int sigpending(sigset_t*);
int sigsuspend(const sigset_t*);
int sigaltstack(const stack_t*, stack_t*);
int raise(int);
int kill(int, int);
int sigsetjmp(sigjmp_buf, int);
void siglongjmp(sigjmp_buf, int);
int pipe(int*);
long read(int, void*, unsigned long);
long write(int, const void*, unsigned long);
int close(int);
void* malloc(unsigned long);
int* __errno(void);

static long now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static int on_signal(int sig, void* handler, unsigned long flags) {
    struct sigaction sa = {0};
    sa.handler = handler;
    sa.sa_flags = flags;
    return sigaction(sig, &sa, 0);
}

/* siginfo_t fields: si_signo, si_errno, si_code, then a pointer-aligned union. */
static int si_code(void* info) { return ((int*)info)[2]; }
static void* si_addr(void* info) { return *(void**)((char*)info + (sizeof(long) == 8 ? 16 : 12)); }

/* ------------------------------------------------------------- threads */

static pthread_mutex_t mutex;
static volatile long counter;
static int iterations;

static void* add_loop(void* arg) {
    (void)arg;
    for (int i = 0; i < iterations; i++) {
        pthread_mutex_lock(&mutex);
        long v = counter;
        /* Widen the race window: preemption here would lose updates without the mutex. */
        for (volatile int j = 0; j < 5; j++) {}
        counter = v + 1;
        pthread_mutex_unlock(&mutex);
    }
    return 0;
}

/* n threads add `iters` each under a mutex. Returns the final count. */
long t_mutex_counter(int n, int iters) {
    pthread_t t[16];
    counter = 0;
    iterations = iters;
    for (int i = 0; i < n; i++) {
        if (pthread_create(&t[i], 0, add_loop, 0) != 0) return -1;
    }
    for (int i = 0; i < n; i++) pthread_join(t[i], 0);
    return counter;
}

static pthread_cond_t cv_full, cv_empty;
static pthread_mutex_t cv_mutex;
static int slot, slot_full;

static void* producer(void* arg) {
    (void)arg;
    for (int i = 1; i <= 100; i++) {
        pthread_mutex_lock(&cv_mutex);
        while (slot_full) pthread_cond_wait(&cv_empty, &cv_mutex);
        slot = i;
        slot_full = 1;
        pthread_cond_signal(&cv_full);
        pthread_mutex_unlock(&cv_mutex);
    }
    return 0;
}

/* Producer/consumer through a one-slot buffer. Returns the sum (5050). */
int t_cond(void) {
    pthread_t t;
    int sum = 0;
    if (pthread_create(&t, 0, producer, 0) != 0) return -1;
    for (int n = 0; n < 100; n++) {
        pthread_mutex_lock(&cv_mutex);
        while (!slot_full) pthread_cond_wait(&cv_full, &cv_mutex);
        sum += slot;
        slot_full = 0;
        pthread_cond_signal(&cv_empty);
        pthread_mutex_unlock(&cv_mutex);
    }
    pthread_join(t, 0);
    return sum;
}

static volatile int detached_ran;

static void* ret_arg(void* arg) { return (void*)((long)arg * 10 + 1); }
static void* detached(void* arg) {
    (void)arg;
    detached_ran = 1;
    return 0;
}

/* Join values 1 + 11 + 21, times 10, plus 1 if the detached thread ran: 331. */
long t_join(void) {
    pthread_t t[3], d;
    long sum = 0;
    for (long i = 0; i < 3; i++) pthread_create(&t[i], 0, ret_arg, (void*)i);
    pthread_create(&d, 0, detached, 0);
    pthread_detach(d);
    for (int i = 0; i < 3; i++) {
        void* r;
        pthread_join(t[i], &r);
        sum += (long)r;
    }
    while (!detached_ran) sched_yield();
    return sum * 10 + detached_ran;
}

static pthread_key_t key;
static int tids[8];
static volatile int key_ok;

static void* key_thread(void* arg) {
    long i = (long)arg;
    pthread_setspecific(key, arg);
    tids[i] = gettid();
    for (int n = 0; n < 3; n++) sched_yield();
    if (pthread_getspecific(key) == arg) __atomic_fetch_add(&key_ok, 1, __ATOMIC_SEQ_CST);
    return 0;
}

/* Thread-specific values and thread ids. Returns the number of distinct tids
 * (main included) if every thread saw its own key value, else -1. */
int t_keys(void) {
    pthread_t t[3];
    if (pthread_key_create(&key, 0) != 0) return -2;
    pthread_setspecific(key, (void*)100);
    tids[0] = gettid();
    for (long i = 1; i <= 3; i++) pthread_create(&t[i - 1], 0, key_thread, (void*)i);
    for (int i = 0; i < 3; i++) pthread_join(t[i], 0);
    if (key_ok != 3 || pthread_getspecific(key) != (void*)100) return -1;
    if (tids[0] != getpid()) return -3;
    int distinct = 0;
    for (int i = 0; i < 4; i++) {
        int seen = 0;
        for (int j = 0; j < i; j++) seen |= tids[j] == tids[i];
        distinct += !seen;
    }
    return distinct;
}

static volatile int spin_flag;

static void* set_flag(void* arg) {
    (void)arg;
    spin_flag = 1;
    return 0;
}

/* The main thread spins on a flag without any syscall: only preemption lets
 * the other thread run. */
int t_spin(void) {
    pthread_t t;
    spin_flag = 0;
    pthread_create(&t, 0, set_flag, 0);
    while (!spin_flag) {}
    pthread_join(t, 0);
    return 1;
}

static void* sleeper(void* arg) {
    (void)arg;
    for (int i = 0; i < 4; i++) usleep(250000);
    return 0;
}

/* A thread sleeps 4 x 250 ms. Returns the monotonic time the main thread saw pass, in ms. */
long t_sleep(void) {
    pthread_t t;
    long start = now_ms();
    pthread_create(&t, 0, sleeper, 0);
    pthread_join(t, 0);
    return now_ms() - start;
}

static int pipe_fds[2];

static void* pipe_writer(void* arg) {
    (void)arg;
    usleep(1000);
    write(pipe_fds[1], "hello", 5);
    close(pipe_fds[1]);
    return 0;
}

/* The main thread reads a pipe that another thread fills later. Returns the
 * bytes read before end of file (5). */
int t_pipe(void) {
    pthread_t t;
    char buf[16];
    int total = 0;
    if (pipe(pipe_fds) != 0) return -1;
    pthread_create(&t, 0, pipe_writer, 0);
    for (;;) {
        long n = read(pipe_fds[0], buf, sizeof buf);
        if (n <= 0) break;
        total += n;
    }
    pthread_join(t, 0);
    close(pipe_fds[0]);
    return total;
}

static pthread_mutex_t dl_mutex;

static void* lock_it(void* arg) {
    (void)arg;
    pthread_mutex_lock(&dl_mutex);
    return 0;
}

/* Deadlock: join a thread that waits for a mutex the joiner holds. Never returns. */
int t_deadlock(void) {
    pthread_t t;
    pthread_mutex_lock(&dl_mutex);
    pthread_create(&t, 0, lock_it, 0);
    pthread_join(t, 0);
    return 0;
}

/* Address of the deadlock mutex, for the error message check. */
void* t_deadlock_mutex(void) { return &dl_mutex; }

/* Starts a thread and returns at once; run_threads finishes it. */
static volatile int late_done;
static void* late(void* arg) {
    (void)arg;
    usleep(5000);
    late_done = 42;
    return 0;
}
int t_start_late(void) {
    pthread_t t;
    late_done = 0;
    return pthread_create(&t, 0, late, 0) == 0 ? pthread_detach(t) : -1;
}
int t_late_done(void) { return late_done; }

/* ------------------------------------------------------------- signals */

static volatile int sig_count, sig_last, sig_code, sig_tid;

static void counting(int sig, void* info, void* uc) {
    (void)uc;
    sig_count++;
    sig_last = sig;
    sig_code = si_code(info);
    sig_tid = gettid();
}

/* raise() runs an SA_SIGINFO handler. Returns
 * count * 1000 + sig * 10 + (si_code == SI_TKILL). Expect 1101. */
int t_raise(void) {
    sig_count = 0;
    on_signal(SIGUSR1, counting, SA_SIGINFO);
    raise(SIGUSR1);
    return sig_count * 1000 + sig_last * 10 + (sig_code == -6);
}

static volatile int target_tid;

static void* wait_for_signal(void* arg) {
    (void)arg;
    target_tid = gettid();
    while (!sig_count) usleep(1000);
    return 0;
}

/* pthread_kill: the handler runs on the target thread. Returns 1 if so. */
int t_pthread_kill(void) {
    pthread_t t;
    sig_count = 0;
    on_signal(SIGUSR2, counting, SA_SIGINFO);
    pthread_create(&t, 0, wait_for_signal, 0);
    while (!target_tid) sched_yield();
    pthread_kill(t, SIGUSR2);
    pthread_join(t, 0);
    return sig_count == 1 && sig_tid == target_tid && sig_tid != gettid();
}

/* A blocked signal stays pending until unblocked. Returns
 * 100 * (count while blocked) + 10 * (pending bit set) + count after. Expect 11. */
int t_blocked(void) {
    sigset_t set = BIT(SIGUSR1), pending = 0;
    sig_count = 0;
    on_signal(SIGUSR1, counting, SA_SIGINFO);
    sigprocmask(SIG_BLOCK, &set, 0);
    raise(SIGUSR1);
    int before = sig_count;
    sigpending(&pending);
    sigprocmask(SIG_UNBLOCK, &set, 0);
    return before * 100 + ((pending & BIT(SIGUSR1)) != 0) * 10 + sig_count;
}

static pthread_t main_thread;

static void* signal_main(void* arg) {
    (void)arg;
    usleep(10000);
    pthread_kill(main_thread, SIGUSR1);
    return 0;
}

/* sigsuspend waits for a signal another thread sends. Returns
 * count * 100 + (errno == EINTR) * 10 + (SIGUSR1 blocked again afterwards). Expect 111. */
int t_sigsuspend(void) {
    pthread_t t;
    sigset_t block = BIT(SIGUSR1), empty = 0, now = 0;
    sig_count = 0;
    on_signal(SIGUSR1, counting, SA_SIGINFO);
    sigprocmask(SIG_BLOCK, &block, 0);
    main_thread = pthread_self();
    pthread_create(&t, 0, signal_main, 0);
    int r = sigsuspend(&empty);
    int eintr = r == -1 && *__errno() == 4;
    sigprocmask(SIG_BLOCK, 0, &now);
    pthread_join(t, 0);
    sigprocmask(SIG_UNBLOCK, &block, 0);
    return sig_count * 100 + eintr * 10 + ((now & BIT(SIGUSR1)) != 0);
}

static sigjmp_buf jump;
static void* volatile fault_addr;
static volatile int fault_code;
static volatile long handler_sp;

static void segv(int sig, void* info, void* uc) {
    (void)sig;
    (void)uc;
    int local;
    handler_sp = (long)&local;
    fault_addr = si_addr(info);
    fault_code = si_code(info);
    siglongjmp(jump, 1);
}

/* A NULL-page write is caught by a SIGSEGV handler on an alternate stack,
 * which leaves with siglongjmp. Returns 1 when address, code and stack match.
 * Done twice, to check that the handler frame is unwound. */
int t_segv(void) {
    static char alt[32768];
    stack_t ss = {alt, 0, sizeof alt};
    if (sigaltstack(&ss, 0) != 0) return -1;
    on_signal(SIGSEGV, segv, SA_SIGINFO | SA_ONSTACK);
    int ok = 0;
    for (int round = 0; round < 2; round++) {
        fault_addr = 0;
        if (sigsetjmp(jump, 1) == 0) {
            *(volatile int*)0x10 = 1;
            return -2;
        }
        ok += fault_addr == (void*)0x10 && fault_code == 1 && handler_sp > (long)alt &&
              handler_sp < (long)alt + (long)sizeof alt;
    }
    /* The mask was restored by siglongjmp: a second fault would be fatal otherwise. */
    sigset_t now = 0;
    sigprocmask(SIG_BLOCK, 0, &now);
    return ok == 2 && !(now & BIT(SIGSEGV));
}

/* alarm(1) interrupts sleep(5): returns count * 100 + seconds left (4, or 5 rounded up). */
int t_alarm(void) {
    sig_count = 0;
    on_signal(SIGALRM, counting, SA_SIGINFO);
    alarm(1);
    unsigned left = sleep(5);
    return sig_count * 100 + (int)left;
}

/* kill(getpid(), sig) with the default action. Does not return. */
int t_kill_self(int sig) {
    kill(getpid(), sig);
    return -1;
}

/* ---------------------------------------------------------------- JNI */

static JavaVM* jvm;
static jobject callback;
static volatile jint thread_result;
static volatile int env_differs;
static JNIEnv* main_env;

static void* jni_thread(void* arg) {
    (void)arg;
    JNIEnv* env = 0;
    JNIEnv* probe = (JNIEnv*)1;
    /* Not attached yet. */
    int detached = (*jvm)->GetEnv(jvm, (void**)&probe, JNI_VERSION_1_6) == JNI_EDETACHED;
    if ((*jvm)->AttachCurrentThread(jvm, &env, 0) != JNI_OK) {
        thread_result = -1;
        return 0;
    }
    env_differs = env != main_env && detached;
    jclass c = (*env)->GetObjectClass(env, callback);
    jmethodID m = (*env)->GetMethodID(env, c, "compute", "(I)I");
    thread_result = (*env)->CallIntMethod(env, callback, m, 20);
    (*jvm)->DetachCurrentThread(jvm);
    return 0;
}

/* Native.fromThread(Callback cb): a new thread attaches and calls cb.compute(20).
 * Returns its result, or -100 + reason. */
JNIEXPORT jint JNICALL Java_com_example_Native_fromThread(JNIEnv* env, jclass cls, jobject cb) {
    (void)cls;
    pthread_t t;
    main_env = env;
    (*env)->GetJavaVM(env, &jvm);
    callback = (*env)->NewGlobalRef(env, cb);
    pthread_create(&t, 0, jni_thread, 0);
    pthread_join(t, 0);
    (*env)->DeleteGlobalRef(env, callback);
    return env_differs ? thread_result : -100;
}

static jobject leaked;

static void* misuse_thread(void* arg) {
    (void)arg;
    JNIEnv* env = 0;
    (*jvm)->AttachCurrentThread(jvm, &env, 0);
    /* A local reference of its own works... */
    jstring s = (*env)->NewStringUTF(env, "mine");
    thread_result = (*env)->GetStringUTFLength(env, s);
    /* ...one from the main thread does not. */
    (*env)->GetObjectClass(env, leaked);
    (*jvm)->DetachCurrentThread(jvm);
    return 0;
}

/* Native.leakLocal(Object o): hands the local reference o to another thread
 * (a bug ART reports as "use of invalid jobject"). */
JNIEXPORT jint JNICALL Java_com_example_Native_leakLocal(JNIEnv* env, jclass cls, jobject o) {
    (void)cls;
    pthread_t t;
    (*env)->GetJavaVM(env, &jvm);
    leaked = o;
    pthread_create(&t, 0, misuse_thread, 0);
    pthread_join(t, 0);
    return thread_result;
}
