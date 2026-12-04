/* Exercises relocation kinds, imports, constructors, BSS and IFUNC. */
extern int dep_mul(int, int);                         /* JUMP_SLOT */
extern int dep_counter;                               /* GLOB_DAT / ABS */
extern int missing_weak(void) __attribute__((weak));  /* weak undefined: 0 */
extern int missing_strong(void);                      /* unresolved: traps */

int init_value = 0;

static int helper(int x) { return x + 1; }
static int helper2(int x) { return x * 3; }

int (*fn_table[])(int) = {helper, helper2}; /* RELATIVE */
int *counter_ptr = &dep_counter;            /* ABS to an import */
const char *greeting = "hello";             /* RELATIVE */
int bss_array[1000];

__attribute__((constructor(101))) static void ctor_first(void) { init_value = init_value * 10 + 1; }
__attribute__((constructor(102))) static void ctor_second(void) { init_value = init_value * 10 + 2; }

int get_init(void) { return init_value; }
int call_table(int i, int x) { return fn_table[i](x); }
int mul(int a, int b) { return dep_mul(a, b); }
int read_counter(void) { return *counter_ptr * 100 + dep_counter; }
int has_weak(void) { return missing_weak != 0; }
int call_missing(void) { return missing_strong(); }
const char *get_greeting(void) { return greeting; }
int touch_bss(int i) {
    int prev = bss_array[i];
    bss_array[i] = i;
    return prev * 1000 + bss_array[i];
}
int shared_name(void) { return 1; }

static int impl_fast(void) { return 1111; }
static void *resolve_picked(void) { return (void *)impl_fast; }
int picked(void) __attribute__((ifunc("resolve_picked")));
int call_picked(void) { return picked(); }

/* A hidden IFUNC is bound with R_*_IRELATIVE instead of a symbol lookup. */
static int impl_local(void) { return 2222; }
static void *resolve_local(void) { return (void *)impl_local; }
__attribute__((visibility("hidden"))) int picked_local(void) __attribute__((ifunc("resolve_local")));
int call_picked_local(void) { return picked_local(); }
