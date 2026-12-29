/* A small DLL for the 64-bit PE check: exports, imports, data pointers to code. */
#include <math.h>
#include <stdlib.h>

struct shape {
    double (*area)(const struct shape *);
    double a, b;
};

static double rect_area(const struct shape *s) { return s->a * s->b; }
static double circle_area(const struct shape *s) { return 3.14159265358979 * s->a * s->a; }
static double tri_area(const struct shape *s) { return 0.5 * s->a * s->b; }

__declspec(dllexport) struct shape *shape_new(int kind, double a, double b)
{
    struct shape *s = malloc(sizeof *s);
    if (!s)
        return 0;
    s->area = kind == 0 ? rect_area : kind == 1 ? circle_area : tri_area;
    s->a = a;
    s->b = b;
    return s;
}

__declspec(dllexport) double shape_area(const struct shape *s) { return s->area(s); }

__declspec(dllexport) double shape_side(const struct shape *s) { return sqrt(shape_area(s)); }

__declspec(dllexport) void shape_free(struct shape *s) { free(s); }
