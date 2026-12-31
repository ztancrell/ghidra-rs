// The vftable that every type descriptor of rtti.cpp points to; built without RTTI, as a C++ library has it.
class type_info {
  public:
    virtual ~type_info();
    void *data;
    char name[1];
};
type_info::~type_info() {}
void operator delete(void *, decltype(sizeof 0)) noexcept {}
void *operator new(decltype(sizeof 0)) { static type_info *none; return none; }
type_info *made() { return new type_info; }
