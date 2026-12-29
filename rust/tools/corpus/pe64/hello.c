/* A small program for the 64-bit PE check: calls, a switch, a function pointer table. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int twice(int x) { return 2 * x; }
static int square(int x) { return x * x; }
static int negate(int x) { return -x; }
static int (*const ops[])(int) = { twice, square, negate };

static const char *name(int k)
{
    switch (k) {
    case 0: return "zero";
    case 1: return "one";
    case 2: return "two";
    case 3: return "three";
    case 4: return "four";
    case 5: return "five";
    default: return "many";
    }
}

int main(int argc, char **argv)
{
    int total = 0;
    for (int i = 1; i < argc; i++) {
        int v = atoi(argv[i]);
        total += ops[(size_t)i % 3](v);
        printf("%s: %s (%zu)\n", argv[i], name(v), strlen(argv[i]));
    }
    printf("total %d\n", total);
    return total == 0;
}
