/* Uses libdl (linked against Bionic's libdl.so stubs). */
typedef unsigned long size_t;
typedef struct {
    const char *dli_fname;
    void *dli_fbase;
    const char *dli_sname;
    void *dli_saddr;
} Dl_info;
struct dl_phdr_info {
    unsigned long dlpi_addr;
    const char *dlpi_name;
    const void *dlpi_phdr;
    unsigned short dlpi_phnum;
};

void *dlopen(const char *, int);
void *dlsym(void *, const char *);
char *dlerror(void);
int dlclose(void *);
int dladdr(const void *, Dl_info *);
int dl_iterate_phdr(int (*)(struct dl_phdr_info *, size_t, void *), void *);

#ifdef __LP64__
#define RTLD_NOW 2
#define RTLD_DEFAULT ((void *)0)
#else
#define RTLD_NOW 0
#define RTLD_DEFAULT ((void *)0xffffffff)
#endif
#define RTLD_NOLOAD 4

int dl_open_and_call(void) {
    void *h = dlopen("libfix_dep.so", RTLD_NOW);
    if (!h) return -1;
    int (*f)(int, int) = (int (*)(int, int))dlsym(h, "dep_mul");
    if (!f) return -2;
    return f(6, 7);
}

const char *dl_open_missing(void) {
    if (dlopen("libdoes_not_exist.so", RTLD_NOW)) return 0;
    return dlerror();
}

int dl_missing_symbol(void) {
    void *h = dlopen("libfix_dep.so", RTLD_NOW);
    if (dlsym(h, "no_such_symbol")) return 0;
    const char *e = dlerror();
    if (!e) return 0;
    /* A second dlerror() returns NULL. */
    return dlerror() == 0 ? 1 : 2;
}

int dl_noload(void) {
    return dlopen("libfix_never_loaded.so", RTLD_NOLOAD) == 0;
}

void *dl_default_lookup(void) { return dlsym(RTLD_DEFAULT, "dep_get_counter"); }

const char *dl_addr_name(void) {
    Dl_info info;
    if (!dladdr((const void *)&dl_open_and_call, &info)) return 0;
    return info.dli_sname;
}

const char *dl_addr_file(void) {
    Dl_info info;
    if (!dladdr((const void *)&dl_open_and_call, &info)) return 0;
    return info.dli_fname;
}

static int count_cb(struct dl_phdr_info *info, size_t size, void *data) {
    (void)size;
    if (info->dlpi_phnum == 0 || info->dlpi_phdr == 0) return -1;
    ++*(int *)data;
    return 0;
}

int dl_count_modules(void) {
    int n = 0;
    int r = dl_iterate_phdr(count_cb, &n);
    return r == 0 ? n : r;
}
