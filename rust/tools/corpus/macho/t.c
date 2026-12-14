/* The clang object of the Mach-O loader check (docs/ports/macho.md): relocations that name a
   defined symbol (applied), an undefined one (they fail in Java) and a section (skipped). */
extern int printf(const char *, ...);
extern int ext_counter;
extern long ext_table[];

static int twice(int x) { return 2 * x; }

int counter = 7;
static int hidden = 3;
const char *message = "hello";
int (*handler)(int) = twice;
int *counter_ptr = &counter;
long *ext_ptr = &ext_table[2];
long buffer[4];
char flag;
int wide;

/* a store of an immediate: x86-64's SIGNED_1 and SIGNED_4 */
void set(void) {
    flag = 1;
    wide = 0x12345678;
}

/* not inlined: the call from main is a BRANCH to a defined symbol */
__attribute__((noinline)) int pick(int k) {
    switch (k) {
    case 0: return 11;
    case 1: return hidden + 5;
    case 2: return counter * 3;
    case 3: return ext_counter;
    case 4: return twice(k);
    case 5: return (int)buffer[1];
    default: return -1;
    }
}

int main(int argc, char **argv) {
    printf("%s %d\n", message, handler(argc) + pick(argc) + *counter_ptr);
    return (int)*ext_ptr;
}

/* differences of two symbols: a SUBTRACTOR with the UNSIGNED after it, without and with an
   addend, 8 and 4 bytes */
__asm__(".data\n"
        ".globl _delta\n"
        ".p2align 3\n"
        "_delta: .quad _counter - _message\n"
        "_delta_plus: .quad _counter - _message + 5\n"
        "_delta32: .long _message - _counter\n");
