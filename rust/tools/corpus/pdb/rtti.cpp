// Classes with RTTI and a PDB (docs/ports/pdb.md "With RTTI"). rtti.sed moves some of the symbols onto
// RTTI data, where Ghidra's PDB analyzer, RTTI analyzer and demangler each have a name or a type.
#pragma section(".rdata$a", read)
#pragma section(".rdata$y", read)
class type_info {
  public:
    virtual ~type_info();
    void *data;
    char name[1];
};
namespace std {
using ::type_info;
}
extern "C" int _fltused = 0;
#ifdef _WIN64
typedef long long word;
#define WORD ".quad "
#define NAME(name) name
#else
typedef int word;
#define WORD ".long "
#define NAME(name) "_" name
#endif

namespace shape {
struct Root {
    int a;
    virtual int area() { return a; }
};
struct Side {
    int b;
    virtual int side() { return b; }
};
struct Box : Root, Side {
    int area() override { return a + b; }
    int side() override { return a - b; }
};
} // namespace shape
struct Last {
    int c;
    virtual int last() { return c; }
};

extern "C" {
int typed = 1;  // its symbol: on the type descriptor of Last, which has a public symbol too
int ticked = 2; // on that of shape::Side, which has none, with the name MSVC gives it
int nested = 5; // on that of shape::Root, which has none: a name in the class, with the same ticks
int tabled = 6; // on the vftable of shape::Side, with the name MSVC gives it
// its second word is the meta pointer of shape::Root's vftable
__declspec(allocate(".rdata$a")) extern const volatile word before[2] = {3, 4};
// the zero word behind the vftable of Last, and the word after it
__declspec(allocate(".rdata$y")) extern const volatile word behind = 0;
__declspec(allocate(".rdata$y")) extern const volatile word after = 7;
// pointers that no symbol names
extern int *const volatile hidden[];
int start();
}
__asm__(".section .rdata$h,\"dr\"\n"
        WORD "0\n" NAME("hidden") ": " WORD "\"??_R0?AULast@@@8\", \"??_R0?AUSide@shape@@@8\", \"??_R4Box@shape@@6BRoot@1@@\"\n"
        WORD "\"??_R2Last@@8\", " NAME("behind") ", \"??_7Last@@6B@\", \"??_R0?AUBox@shape@@@8\"\n");
shape::Box box;
Last last;
const void *info = &typeid(shape::Box);

int start() {
    shape::Root *r = &box;
    shape::Side *s = &box;
    Last *l = &last;
    return r->area() + s->side() + l->last() + behind + after + typed + ticked + nested + tabled + before[0] + *hidden[0] +
           *hidden[1] + *hidden[2] + *hidden[3] + *hidden[4] + *hidden[5] + *hidden[6];
}

#ifdef _WIN64
// where the x86-64 convention puts parameters: by their position, on the stack, by a pointer to them
struct Three {
    char c[3];
};
struct Eight {
    int a, b;
};
struct Big {
    int v[6];
};
double six(float a, int b, double c, long long d, char e, float f) { return a + b + c + d + e + f; }
Big big(int a, Big b) {
    b.v[a] = a;
    return b;
}
Three three(Three t, int n) {
    t.c[n] = 1;
    return t;
}
Eight eight(char n, Eight e) {
    e.a = n;
    return e;
}
struct Caller {
    int k;
    Big get(Big b, float f);
    Three few(Three t, int n);
};
Big Caller::get(Big b, float f) {
    b.v[k] = f;
    return b;
}
Three Caller::few(Three t, int n) {
    t.c[n] = k;
    return t;
}
#endif
