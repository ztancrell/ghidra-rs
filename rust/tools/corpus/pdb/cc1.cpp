// Classes with single, multiple and virtual inheritance, templates, namespaces and references.
namespace geo {
enum class kind : unsigned char { circle, square = 4 };
class shape {
  public:
    explicit shape(int id) : id_(id) {}
    virtual int area() const { return 0; }
    virtual void grow(int by) { id_ += by; }
    int id() const { return id_; }
    static int count;
  protected:
    int id_;
};
class circle : public shape {
  public:
    circle(int id, int r) : shape(id), r_(r) {}
    int area() const override { return 3 * r_ * r_; }
    void set(int r) { r_ = r; }
    void set(int r, kind k) { r_ = r; k_ = k; }
  private:
    int r_;
    kind k_ = kind::circle;
};
int shape::count = 2;
struct vec { float x, y; vec &operator+=(const vec &o) { x += o.x; y += o.y; return *this; } };
}
struct named { virtual const char *name() { return "named"; } char tag; };
struct both : geo::circle, named {
    both() : circle(1, 2) {}
    const char *name() override { return "both"; }
    int extra = 5;
};
struct vbase { int vb = 1; virtual int get() { return vb; } };
struct left : virtual vbase { int l = 2; };
struct right : virtual vbase { int r = 3; };
struct diamond : left, right { int d = 4; int get() override { return d + vb; } };
template <class T, int N> struct array_of {
    T items[N];
    T &at(int i) { return items[i]; }
    int size() const { return N; }
};
template <class T> T largest(T a, T b) { return a > b ? a : b; }
namespace { struct hidden { int h; int twice() { return h * 2; } }; hidden s_hidden = {21}; }
array_of<int, 3> g_ints;
array_of<geo::vec, 2> g_vecs;
geo::circle *g_circle;
const int &g_ref = geo::shape::count;
int (geo::circle::*g_pmf)() const = &geo::circle::area;
int geo::vec::*g_unused;
bool g_flag;
char16_t g_c16 = u'x';
int use(geo::shape &s, geo::vec &&v) { s.grow(2); return s.area() + (int)v.x; }
extern "C" int start() {
    geo::circle c(7, 3);
    both b;
    diamond d;
    geo::vec v = {1, 2};
    v += geo::vec{3, 4};
    g_circle = &c;
    c.set(4);
    c.set(5, geo::kind::square);
    g_ints.at(1) = largest(3, 4);
    g_vecs.at(0) = v;
    int total = use(c, geo::vec{5, 6}) + use(b, geo::vec{7, 8}) + d.get();
    vbase *vb = &d;
    named *n = &b;
    total += vb->get() + n->name()[0] + s_hidden.twice() + g_ints.size() + g_ref;
    g_flag = total > 10;
    return total + (c.*g_pmf)() + (int)largest(1.5f, 2.5f);
}
extern "C" int _fltused = 0;
extern "C" int _purecall() { return 0; }
