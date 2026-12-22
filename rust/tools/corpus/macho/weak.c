/* A weak definition, which lld binds by name though the file defines it (docs/ports/macho.md):
   from the GOT, and from data with and without an addend. */
extern int printf(const char *, ...);
__attribute__((weak)) int weak_table[4] = {1, 2, 3, 4};
__attribute__((weak)) int weak_fn(int x) { return x ^ 5; }
int (*weak_ptr)(int) = weak_fn;
int *weak_elem = &weak_table[2];
int main(int argc, char **argv) {
    printf("ab");
    return weak_fn(argc) + weak_ptr(argc) + *weak_elem + weak_table[argc];
}
