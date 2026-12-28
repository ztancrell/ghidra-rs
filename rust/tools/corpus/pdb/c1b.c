#include "c1.h"
static int s_calls = 9;
int sum_nodes(const struct node *first, int n) {
    int total = 0;
    while (first && n-- > 0) {
        struct point q = first->pos;
        total += q.x * q.y + first->v.i + first->op(first->fl.b, first->fl.tail);
        first = first->next;
    }
    s_calls--;
    return total;
}
int apply(binop f, int a, int b) {
    byte_t k = (byte_t)a;
    return f ? f(a, b) : k;
}
__declspec(noreturn) void die(int code) { for (;;) s_calls = code; }
