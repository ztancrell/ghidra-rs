/* The source of mips32be-w1.elf and mips64le-w1.elf (tests/mips.rs), built with clang and lld
 * 23.1.5:
 *   clang --target=mips-linux-gnu -O1 -fPIC -shared -nostdlib -fuse-ld=lld \
 *     -Wl,--hash-style=sysv -o mips32be-w1.elf mips-w1.c
 *   clang --target=mips64el-linux-gnuabi64 -O1 -fPIC -shared -nostdlib -fuse-ld=lld \
 *     -Wl,--hash-style=sysv -o mips64le-w1.elf mips-w1.c
 */
extern int puts(const char *);
extern int ext_var;
int global_var = 7;
static int local_var = 3;
int *ptr_global = &global_var;
static int *ptr_local = &local_var;
int (*fptr)(const char *) = puts;
int *ext_ptr = &ext_var;
static __attribute__((noinline)) int helper(int x) { return x * local_var + *ptr_local; }
int api_add(int a, int b) { return helper(a) + b + global_var; }
int api_call(const char *s) { return puts(s) + fptr(s) + *ext_ptr; }
int api_switch(int x) {
    switch (x) {
    case 0: return api_call("zero");
    case 1: return 22;
    case 2: return api_add(x, 37);
    case 3: return 41;
    case 4: return helper(59);
    case 5: return 61;
    case 6: return api_add(6, 6);
    default: return api_add(x, 1);
    }
}
