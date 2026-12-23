/* The lld-linked files of the Mach-O loader check (docs/ports/macho.md): chained fixups with
   rebases, binds with and without an addend, a weak import, an array of pointers over more
   than one page, and a switch table. ADDEND is past the 8 bits a chain entry has for it, so it
   goes in the import table: 32 bits of it with -DADDEND=..., 64 with a wide one. */
extern int printf(const char *, ...);
extern int ext_counter;
extern long ext_table[];
extern int weak_fn(int) __attribute__((weak_import));
#define M(n) extern int miss_##n;
#define ALL(X) X(a0) X(a1) X(a2) X(a3) X(a4) X(a5) X(a6) X(a7) X(a8) X(a9) \
    X(b0) X(b1) X(b2) X(b3) X(b4) X(b5) X(b6) X(b7) X(b8) X(b9)
ALL(M)

static int twice(int x) { return 2 * x; }
static int thrice(int x) { return 3 * x; }

int counter = 7;
int *counter_ptr = &counter;
const char *message = "hello";
int (*handlers[2])(int) = {twice, thrice};
int (*const fixed[2])(int) = {thrice, twice};
long *ext_ptr = &ext_table[2];
int *ext_plain = &ext_counter;
#ifdef ADDEND
long *ext_far = (long *)((char *)ext_table + ADDEND);
#endif
#define P(n) &miss_##n,
int *missing[] = {ALL(P) ALL(P)};
/* 0x6000 bytes: a rebase on each of several pages, page after page */
#define R4(x) x, x, x, x
#define R64(x) R4(R4(R4(x)))
int *many[3072] = {R64(&counter), [600] = &counter, [1500] = &counter, [3071] = &counter};

__attribute__((noinline)) int pick(int k) {
    switch (k) {
    case 0: return printf("a");
    case 1: return counter + 5;
    case 2: return counter * 3;
    case 3: return ext_counter;
    case 4: return printf("b%d", k);
    case 5: return *many[k];
    default: return -1;
    }
}

int main(int argc, char **argv) {
    printf("%s %d\n", message, handlers[argc & 1](argc) + fixed[argc & 1](3) + pick(argc) + *counter_ptr);
    if (weak_fn) argc = weak_fn(argc);
    return (int)*ext_ptr + *ext_plain + *missing[argc];
}
