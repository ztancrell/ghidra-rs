// Types the order of a PDB's records makes hard: linked structures, a structure in one it points to, two of
// one name, functions of the same short name, a long chain of classes; and a function with a call fixup.
struct Node;
struct List { Node *head; int n; };
struct Node { Node *next; int v; };
struct B;
struct A { B *b; int x; };
struct B { char c; A a; };
namespace a { struct Item { int p, q; }; }
namespace b { struct Item { char z[8]; int w; }; }
enum Small : short { NONE = -1, ONE = 1 };
template <int N> struct Link { Link<N - 1> *next; int v; };
template <> struct Link<0> { int last; };

extern "C" {
int cookie = 5;
#define NOINLINE __declspec(noinline)
NOINLINE int walk(List *l) {
    int s = 0;
    for (Node *p = l->head; p; p = p->next) s += p->v;
    return s;
}
NOINLINE int geta(A *p) { return p->b->a.x + p->b->c; }
NOINLINE int small(Small s) { return s == NONE ? 3 : 4; }
Small gs = NONE;
NOINLINE int __stdcall nop() { return cookie; }
NOINLINE void __fastcall __security_check_cookie(unsigned c) {
    if (c != (unsigned)cookie) cookie = 9;
}
NOINLINE int guarded(int x) {
    int y = x + cookie;
    __security_check_cookie(5);
    return y;
}
}
NOINLINE void fa(a::Item *i) { i->q = 1; }
NOINLINE void fb(b::Item *i) { i->w = 2; }
NOINLINE int chain(Link<120> *d) { return d->next->next->v + d->v; }
int state2();
struct Opaque;
NOINLINE Opaque *same(Opaque *p) { return p; }
struct State { int a, b; };
struct Holder { State s; int n; };
Holder held;
extern "C" int start() {
    static List l;
    static A x;
    static a::Item i;
    static b::Item j;
    fa(&i);
    fb(&j);
    held.n = 4;
    held.s.b = 2;
    return walk(&l) + geta(&x) + small(gs) + nop() + guarded(1) + chain(nullptr) + state2() + (same(nullptr) != nullptr);
}
