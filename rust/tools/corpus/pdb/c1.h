/* The types both modules of the C sample share (tools/pdb-samples.sh). */
typedef unsigned int u32;
typedef unsigned char byte_t;
typedef int (*binop)(int, int);
enum color { RED, GREEN = 5, BLUE = -2 };
struct point { int x; int y; };
struct flags { unsigned a : 3; unsigned b : 5; unsigned c : 24; int tail; };
union value { int i; float f; unsigned char raw[4]; struct point *p; };
struct node {
    struct node *next;
    struct point pos;
    union value v;
    enum color col;
    struct flags fl;
    binop op;
    char name[16];
    double weight;
    struct { short lo, hi; } inner;
    union { int u1; char u2; };
};
extern struct node g_nodes[4];
extern int g_count;
int sum_nodes(const struct node *first, int n);
int apply(binop f, int a, int b);
