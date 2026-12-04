/* Dependency of libfix_main.so. Built with SysV hash only and in ARM state on ARM32. */
int dep_counter = 5;

int dep_mul(int a, int b) { return a * b; }

int dep_get_counter(void) { return dep_counter; }

/* Interposition check: libfix_main.so also defines this. */
int shared_name(void) { return 2; }
