// A `State` and a `Holder` of its own, as two files of C can have them; the `Opaque` of the other file.
struct State { char pad[60]; int z; };
struct Holder { State *s; };
struct Opaque { int q; };
static State g2;
Holder other{&g2};
Opaque opaque{3};
int state2() {
    other.s->z = opaque.q;
    return g2.z;
}
