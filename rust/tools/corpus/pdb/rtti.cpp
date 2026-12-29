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
__declspec(allocate(".rdata$a")) extern const volatile int before[2] = {3, 4};
// the zero word behind the vftable of Last, and the word after it
__declspec(allocate(".rdata$y")) extern const volatile int behind = 0;
__declspec(allocate(".rdata$y")) extern const volatile int after = 7;
// pointers that no symbol names
extern int *const volatile hidden[];
int start();
}
__asm__(".section .rdata$h,\"dr\"\n"
        "  .long 0\n_hidden: .long \"??_R0?AULast@@@8\", \"??_R0?AUSide@shape@@@8\", \"??_R4Box@shape@@6BRoot@1@@\"\n"
        ".long \"??_R2Last@@8\", _behind, \"??_7Last@@6B@\", \"??_R0?AUBox@shape@@@8\"\n");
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
