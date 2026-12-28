#include "c1.h"
struct node g_nodes[4];
int g_count = 3;
const char *g_title = "pdb sample";
static u32 s_calls;
static const short s_table[6] = { 1, 1, 2, 3, 5, 8 };
double g_ratio = 0.5;
long long g_big = 0x123456789abcdefLL;
__WCHAR_TYPE__ g_wide[4] = L"abc";

static int add(int a, int b) { return a + b; }
static int mul(int a, int b) { return a * b; }

int first_arg(int n, ...) {
    __builtin_va_list ap;
    int total = 0, k;
    __builtin_va_start(ap, n);
    for (k = 0; k < n; k++)
        total += __builtin_va_arg(ap, int);
    __builtin_va_end(ap);
    return total;
}
struct point make_point(int x, int y) { struct point p; p.x = x; p.y = y; return p; }
void fill(struct node *nd, enum color c) {
    static int serial = 7;
    struct point p = make_point(serial, s_table[serial % 6]);
    nd->pos = p;
    nd->col = c;
    nd->fl.a = 3;
    nd->fl.b = c == GREEN ? 17 : 2;
    nd->op = c == RED ? add : mul;
    nd->name[0] = g_title[1];
    nd->weight = g_ratio * serial;
    nd->inner.hi = 4;
    serial++;
    s_calls++;
}
float __stdcall scale(float v, unsigned char k) { return v * k; }
int __fastcall fast(int a, int b, int c) { return a - b + c * s_calls; }
long long wide(long long a, unsigned long b) { return a * b + g_big; }
int start(void) {
    int i, r;
    for (i = 0; i < g_count; i++) {
        fill(&g_nodes[i], i ? GREEN : RED);
        if (i) g_nodes[i - 1].next = &g_nodes[i];
    }
    r = sum_nodes(g_nodes, 4) + first_arg(3, 1, 2, 3);
    r += apply(add, 2, 3) + (int)scale(2.5f, 3) + fast(1, 2, 3) + (int)wide(r, 4) + g_wide[1];
    return r;
}
int _fltused = 0;
