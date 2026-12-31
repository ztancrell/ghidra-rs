//! What a PDB says of a program, as Java's "PDB Universal" analyzer applies it with its default options
//! (`pdbapplicator/DefaultPdbApplicator`): the data types, into an archive as the `.gdt` reader's
//! (`gdt::Archive`), then the functions and the data, by address.
//!
//! The types are made in phases, as Java's `MultiphaseDataTypeResolver` has it, each one loop over the
//! records: `Records::read` takes what the records say; `Types::name_all` gives every class, structure,
//! union and enum its id and its name; `Types::make_all` makes the pointers, arrays and function
//! definitions, which need no more than those ids; `Types::fill_all` gives the structures their members,
//! each after those it has by value. Nothing here recurses by what the file holds.
use super::layout::{self, Member, Ty};
use super::symbols::{self, Symbol, NEVER_RETURNS};
use super::types::{Field, Numeric, Type, TypeIndex, Udt, UdtKind};
use super::Pdb;
use crate::gdt::{self, Archive, Component, DataType, Kind, Param};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::rc::Rc;

/// The namespaces of a symbol or a data type, and its name.
pub type Path = Vec<String>;

/// A function of the PDB, or an address one of its public symbols says is one.
#[derive(Debug, Clone, PartialEq)]
pub struct Function {
    /// the name of a function symbol; else the raw name of a thunk or a public symbol, which the
    /// demangler takes
    pub name: Result<Path, String>,
    /// the function definition with the `this` parameter, in `Program::archive`
    pub signature: Option<i64>,
    /// the calling convention the demangler takes from a public name (`_f@8`, `@f@8`)
    pub convention: Option<&'static str>,
    pub noreturn: bool,
    pub len: u32,
    /// where the symbol is: the module, the offset of its record
    pub symbol: Option<(usize, u32)>,
}

/// A name in the data, with its type where the PDB has one.
#[derive(Debug, Clone, PartialEq)]
pub struct Data {
    pub name: Result<Path, String>,
    pub ty: Option<i64>,
    /// the first mangled public symbol there, which `name` can be another symbol than
    pub mangled: Option<String>,
}

/// A PDB applied to a program at an image base.
pub struct Program {
    pub archive: Archive,
    /// the category of each data type that has a path, by its id in the archive
    pub categories: HashMap<i64, Rc<str>>,
    pub functions: BTreeMap<u64, Function>,
    pub data: BTreeMap<u64, Data>,
    /// the records of kinds that are not known, or damaged, and what a limit cut, by what it is
    pub skipped: BTreeMap<String, usize>,
    /// the size of the PDB, which bounds the text of its types (`applied`)
    pub file_size: usize,
}

/// Pointers and arrays in one another: the C++ standard has 256 declarators as what a compiler should
/// take, and programs have a few. A deeper one points to `undefined`.
const NEST: u16 = 64;

/// A name made of the names of other types is cut past this many bytes, with a hash for the rest.
const MADE_NAME: usize = 4096;

/// What is left of what a PDB may make. A record of a few bytes can name a long list or a long name, and
/// a small file many such records; a linker's PDB has each list and name once or a few times, so the
/// limits are the file's own size with much room over it.
struct Room {
    /// members, enumerators and the paddings of layouts
    members: usize,
    parameters: usize,
    /// bytes of made names and categories
    text: usize,
}

impl Room {
    fn new(types: usize) -> Room {
        // a member takes 12 bytes or more, a parameter 4
        Room { members: 1_000_000 + types / 4, parameters: 1_000_000 + types, text: (1 << 24) + 4 * types }
    }
}

/// Takes `n` of what is left, if there is that much.
fn take(left: &mut usize, n: usize) -> bool {
    let rest = left.checked_sub(n);
    *left = rest.unwrap_or(*left);
    rest.is_some()
}

fn hash(of: impl Hash) -> u64 {
    let mut h = DefaultHasher::new();
    of.hash(&mut h);
    h.finish()
}

/// `SymbolPathParser.parse`: the parts of a name, split at the `::` outside `<>` and `()`.
fn split(name: &str) -> Path {
    if name.starts_with('(') || !name.contains("::") {
        return vec![name.into()];
    }
    let parts = |templates: bool| -> Option<Path> {
        let (mut out, mut from, mut depth) = (Vec::new(), 0, 0i32);
        let b = name.as_bytes();
        let mut i = 0;
        while i < b.len() {
            match b[i] {
                // the operators with angles in their names
                _ if templates && depth == 0 && b[from..i] == *b"operator" && matches!(b[i], b'<' | b'>' | b'-') => {
                    while i < b.len() && matches!(b[i], b'<' | b'>' | b'-' | b'=') {
                        i += 1;
                    }
                    continue;
                }
                b'<' | b'(' if templates => depth += 1,
                b'>' | b')' if templates => depth -= 1,
                b':' if depth == 0 && b.get(i + 1) == Some(&b':') => {
                    out.push(name[from..i].to_string());
                    from = i + 2;
                    i += 1;
                }
                _ => {}
            }
            i += 1;
        }
        out.push(name[from..].to_string());
        (depth == 0).then_some(out)
    };
    parts(true).or_else(|| parts(false)).unwrap_or_else(|| vec![name.into()])
}

/// `SymbolPath.replaceInvalidChars`.
fn valid(path: Path) -> Path {
    path.into_iter().map(|p| p.replace(' ', "_")).collect()
}

/// A member of a class, structure or union.
struct Slot {
    ty: TypeIndex,
    offset: u64,
    name: Rc<str>,
}

/// A class, structure, union or enum: a definition, or a forward reference that has none.
struct Def {
    path: Path,
    kind: UdtKind,
    size: u64,
    /// the integer type of an enum
    base: TypeIndex,
    members: Rc<[Slot]>,
    values: Vec<(String, i64)>,
}

/// A type record, by the numbers of the records it is made of.
enum Rec {
    /// not a data type, not known or damaged
    None,
    /// a modifier or an alias
    Same(TypeIndex),
    /// the first bit, the number of bits
    Bits(TypeIndex, u8, u8),
    Pointer(TypeIndex, i8),
    /// a pointer to a member of a class: whether it is a function, its size
    ToMember(TypeIndex, bool, u8),
    Array(TypeIndex, u64),
    Def(Box<Def>),
    /// `class`: 0 for a function that is no member
    Function {
        ret: TypeIndex,
        model: &'static str,
        params: Rc<[TypeIndex]>,
        varargs: bool,
        class: TypeIndex,
    },
    Shape(Vec<u8>),
}

/// What of a record's parts a phase needs first.
#[derive(Clone, Copy, PartialEq)]
enum Parts {
    /// what its name and its id are made of: not the members of a structure
    Id,
    /// what is in it by value: not what a pointer points to
    Value,
    All,
}

/// The records of the types as they are, before any data type is made.
struct Records {
    first: TypeIndex,
    recs: Vec<Rec>,
    /// the definition of a forward reference, and the other way around (`ComplexTypeMapper`)
    mapped: HashMap<TypeIndex, TypeIndex>,
}

/// The lists that records share, of members and of arguments, each read once.
type Members = HashMap<TypeIndex, Rc<[Slot]>>;
type Arguments = HashMap<TypeIndex, Rc<[TypeIndex]>>;

/// Whether the program has 64-bit pointers.
fn wide(pdb: &Pdb) -> bool {
    matches!(pdb.machine, 0x8664 | 0xaa64)
}

fn count(skipped: &mut BTreeMap<String, usize>, what: &str) {
    *skipped.entry(what.to_string()).or_default() += 1;
}

const CUT: &str = "list of members over the limit";

impl Records {
    fn read(pdb: &Pdb, room: &mut Room, skipped: &mut BTreeMap<String, usize>) -> Records {
        let types = &pdb.types;
        let indices = types.indices();
        let mut all = Records { first: indices.start, recs: Vec::with_capacity(indices.len()), mapped: HashMap::new() };
        all.map(pdb);
        let (mut lists, mut arguments) = (Members::new(), Arguments::new());
        for ty in indices {
            let rec = match types.get(ty) {
                Ok(Some(t)) => all.rec(pdb, ty, t, (&mut lists, &mut arguments), room, skipped),
                Ok(None) => {
                    let kind = types.raw(ty).map_or(0, |r| r.0);
                    count(skipped, &format!("type record {kind:#06x}"));
                    Rec::None
                }
                Err(_) => {
                    count(skipped, "damaged type record");
                    Rec::None
                }
            };
            all.recs.push(rec);
        }
        all
    }

    /// `ComplexTypeMapper.mapTypes`: a forward reference and a definition of one name, each with the
    /// first of the other that is not taken yet.
    fn map(&mut self, pdb: &Pdb) {
        let mut open: HashMap<(bool, String), VecDeque<(TypeIndex, bool)>> = HashMap::new();
        for ty in pdb.types.indices() {
            let Ok(Some(Type::Udt(u))) = pdb.types.get(ty) else { continue };
            let forward = u.is_forward();
            let list = open.entry((u.kind == UdtKind::Enum, u.name)).or_default();
            match list.front().copied().filter(|f| f.1 != forward) {
                None => list.push_back((ty, forward)),
                Some((other, _)) => {
                    list.pop_front();
                    let (from, to) = if forward { (ty, other) } else { (other, ty) };
                    self.mapped.insert(from, to);
                }
            }
        }
    }

    fn rec(
        &self,
        pdb: &Pdb,
        ty: TypeIndex,
        t: Type,
        (lists, arguments): (&mut Members, &mut Arguments),
        room: &mut Room,
        skipped: &mut BTreeMap<String, usize>,
    ) -> Rec {
        match t {
            Type::Modifier { of, .. } | Type::Alias { of, .. } => Rec::Same(of),
            Type::Bitfield { of, len, pos } => Rec::Bits(of, pos, len),
            Type::Pointer { to, attrs, class } => {
                let size = (attrs >> 13 & 0x3f) as u8;
                let own = if wide(pdb) { 8 } else { 4 };
                match class {
                    Some((class, _)) => Rec::ToMember(class, attrs >> 5 & 7 == 3, size),
                    None => Rec::Pointer(to, if size == own || size == 0 { -1 } else { size as i8 }),
                }
            }
            Type::Array { element, size, .. } => Rec::Array(element, size),
            // its definition stands for it (`Records::at`)
            Type::Udt(_) if self.mapped.contains_key(&ty) => Rec::None,
            Type::Udt(u) => {
                let path = path_of(ty, &u);
                let (mut members, mut values) = (Rc::from([]), Vec::new());
                if !u.is_forward() {
                    let is_enum = u.kind == UdtKind::Enum;
                    match lists.get(&u.fields).filter(|_| !is_enum) {
                        Some(l) if take(&mut room.members, l.len()) => members = l.clone(),
                        Some(_) => count(skipped, CUT),
                        None => {
                            let (m, v) = fields(pdb, u.fields, room, skipped);
                            (members, values) = (m.into(), v);
                            if !is_enum {
                                lists.insert(u.fields, members.clone());
                            }
                        }
                    }
                }
                Rec::Def(Box::new(Def { path, kind: u.kind, size: u.size, base: u.derived, members, values }))
            }
            Type::Procedure { ret, convention, args, .. } => {
                self.function(pdb, (ret, convention, args), 0, false, arguments, room, skipped)
            }
            Type::MemberFunction { ret, class, this, convention, attrs, args, .. } => {
                // a constructor returns `this` (CppCompositeType, `isConstructor`)
                let ret = if attrs & 6 != 0 && this != 0 { this } else { ret };
                self.function(pdb, (ret, convention, args), class, this != 0, arguments, room, skipped)
            }
            Type::VtShape(slots) if take(&mut room.members, slots.len()) => Rec::Shape(slots),
            Type::VtShape(_) => {
                count(skipped, CUT);
                Rec::None
            }
            _ => Rec::None,
        }
    }

    /// A function (`AbstractFunctionTypeApplier`): `__thiscall` with a `this` pointer, else `__cdecl`,
    /// whatever the record says but for a vector call.
    #[allow(clippy::too_many_arguments)]
    fn function(
        &self,
        pdb: &Pdb,
        (ret, convention, args): (TypeIndex, u8, TypeIndex),
        class: TypeIndex,
        this: bool,
        arguments: &mut Arguments,
        room: &mut Room,
        skipped: &mut BTreeMap<String, usize>,
    ) -> Rec {
        const NEAR_FAST: u8 = 4;
        const NEAR_STD: u8 = 7;
        let model = match convention {
            _ if this => "__thiscall",
            0x0b => "__thiscall",
            0x18 => "__vectorcall",
            _ => "__cdecl",
        };
        let list = arguments.entry(args).or_insert_with(|| match pdb.types.get(args) {
            Ok(Some(Type::ArgList(v))) => v.into(),
            _ => Rc::from([]),
        });
        // `setArguments`: an argument without a type ends the list. It stands for a variable argument list,
        // but not alone in a near stdcall or fastcall
        let mut params = list.clone();
        let end = params.iter().position(|a| *a == 0);
        let varargs = end.is_some_and(|n| n > 0 || !matches!(convention, NEAR_STD | NEAR_FAST));
        if let Some(n) = end {
            params = params[..n].into();
        }
        if !take(&mut room.parameters, params.len()) {
            count(skipped, "function over the limit on parameters");
            return Rec::None;
        }
        Rec::Function { ret, model, params, varargs, class }
    }

    /// The place of a type's record: its definition's for a forward reference. None for a primitive type
    /// and a number of no record.
    fn at(&self, ty: TypeIndex) -> Option<usize> {
        if ty < 0x1000 {
            return None;
        }
        let ty = self.mapped.get(&ty).copied().unwrap_or(ty);
        ty.checked_sub(self.first).map(|i| i as usize).filter(|i| *i < self.recs.len())
    }

    fn def(&self, ty: TypeIndex) -> Option<&Def> {
        match &self.recs[self.at(ty)?] {
            Rec::Def(d) => Some(d),
            _ => None,
        }
    }

    /// The records a record is made of, after those in `out`.
    fn parts(&self, r: usize, which: Parts, out: &mut Vec<usize>) {
        let mut one = |ty: TypeIndex| out.extend(self.at(ty));
        match &self.recs[r] {
            Rec::Same(of) | Rec::Bits(of, ..) | Rec::Array(of, _) => one(*of),
            Rec::Pointer(to, _) if which != Parts::Value => one(*to),
            Rec::Def(d) if d.kind == UdtKind::Enum => one(d.base),
            Rec::Def(d) if which != Parts::Id => d.members.iter().for_each(|m| one(m.ty)),
            Rec::Function { ret, params, .. } => {
                one(*ret);
                params.iter().for_each(|p| one(*p));
            }
            _ => {}
        }
    }

    /// The records in an order that has each after its parts. Of records in one another, which only a
    /// damaged file has, one comes before its parts.
    fn order(&self, which: Parts) -> Vec<usize> {
        #[derive(Clone, Copy, PartialEq)]
        enum State {
            New,
            Open,
            Done,
        }
        let mut state = vec![State::New; self.recs.len()];
        let (mut out, mut stack, mut parts) = (Vec::with_capacity(state.len()), Vec::new(), Vec::new());
        for root in 0..state.len() {
            stack.push(root);
            while let Some(&r) = stack.last() {
                if state[r] == State::New {
                    state[r] = State::Open;
                    self.parts(r, which, &mut parts);
                    stack.extend(parts.drain(..).rev().filter(|p| state[*p] == State::New));
                    continue;
                }
                stack.pop();
                if state[r] == State::Open {
                    state[r] = State::Done;
                    out.push(r);
                }
            }
        }
        out
    }

    /// A number for the content of each class, structure, union and enum, the same for two that
    /// `StructureDB.isEquivalent` and its kin have as one: their members have the same names, places and types;
    /// a pointer in them leads to types of the same path that are the same but for the pointers in those,
    /// which need the same paths only (`PointerDB.isEquivalent`).
    fn contents(&self, wide: bool) -> Vec<u64> {
        // a pointer to a primitive type can have a number, and be a record of its own: the same type
        // (`Types::primitive`)
        type Pointer<'a> = &'a dyn Fn(i8, TypeIndex) -> u64;
        let get = |ty: TypeIndex, h: &[u64], pointer: Pointer| match (self.at(ty), ty >> 8 & 0xf) {
            (Some(r), _) => h[r],
            (None, 4) => pointer(if wide { 4 } else { -1 }, ty & 0xff),
            (None, 6) => pointer(if wide { -1 } else { 8 }, ty & 0xff),
            (None, _) => hash(ty),
        };
        let mut paths = vec![0; self.recs.len()];
        let of = |ty: TypeIndex, paths: &[u64]| get(ty, paths, &|len, to| hash(("*", len, hash(to))));
        for r in self.order(Parts::Id) {
            paths[r] = match &self.recs[r] {
                Rec::None => 0,
                Rec::Same(to) | Rec::Bits(to, ..) => of(*to, &paths),
                Rec::Pointer(to, len) => hash(("*", len, of(*to, &paths))),
                Rec::ToMember(..) | Rec::Shape(_) => hash(r),
                Rec::Array(to, size) => hash(("[]", size, of(*to, &paths))),
                Rec::Def(d) => hash(&d.path),
                Rec::Function { ret, model, params, varargs, .. } => {
                    let params: Vec<u64> = params.iter().map(|p| of(*p, &paths)).collect();
                    hash((model, of(*ret, &paths), params, varargs))
                }
            };
        }
        let values = self.order(Parts::Value);
        // `below`: what a pointer leads to
        let level = |below: &dyn Fn(TypeIndex) -> u64| {
            let of = |ty: TypeIndex, h: &[u64]| get(ty, h, &|len, to| hash((len, below(to))));
            let mut h = vec![0; self.recs.len()];
            for &r in &values {
                h[r] = match &self.recs[r] {
                    Rec::Same(to) => of(*to, &h),
                    Rec::Bits(to, first, n) => hash((of(*to, &h), first, n)),
                    Rec::Pointer(to, len) => hash((len, below(*to))),
                    Rec::Array(to, size) => hash((size, of(*to, &h))),
                    Rec::Def(d) => {
                        let mut s = DefaultHasher::new();
                        (d.kind == UdtKind::Union, d.kind == UdtKind::Enum, d.size, &d.values).hash(&mut s);
                        if d.kind == UdtKind::Enum {
                            of(d.base, &h).hash(&mut s);
                        }
                        d.members.iter().for_each(|m| (m.offset, &m.name, of(m.ty, &h)).hash(&mut s));
                        s.finish()
                    }
                    Rec::Function { ret, model, params, varargs, .. } => {
                        let params: Vec<u64> = params.iter().map(|p| of(*p, &h)).collect();
                        hash((model, of(*ret, &h), params, varargs))
                    }
                    Rec::None | Rec::ToMember(..) | Rec::Shape(_) => paths[r],
                };
            }
            h
        };
        let near = level(&|to| of(to, &paths));
        let near_of = |ty: TypeIndex| get(ty, &near, &|len, to| hash((len, hash(to))));
        level(&|to| hash((of(to, &paths), near_of(to))))
    }
}

/// The members, or the enumerators, of a field list, over the records it goes on in.
fn fields(
    pdb: &Pdb,
    list: TypeIndex,
    room: &mut Room,
    skipped: &mut BTreeMap<String, usize>,
) -> (Vec<Slot>, Vec<(String, i64)>) {
    let (mut members, mut values, mut next) = (Vec::new(), Vec::new(), Some(list).filter(|l| *l != 0));
    let mut seen = HashSet::new();
    while let Some(ty) = next.take() {
        let list = pdb.types.get(ty);
        // one that goes on in itself is damaged too
        let (true, Ok(Some(Type::FieldList(fields)))) = (seen.insert(ty), list) else {
            count(skipped, "damaged field list");
            break;
        };
        if !take(&mut room.members, fields.len().max(1)) {
            count(skipped, CUT);
            break;
        }
        for f in fields {
            match f {
                Field::More(ty) => next = Some(ty),
                Field::Member { ty, offset, name } => members.push(Slot { ty, offset, name: name.into() }),
                Field::Enumerate { value: Numeric::Int(v), name } => values.push((name, v as i64)),
                _ => {}
            }
        }
    }
    (members, values)
}

/// The path of a class, structure, union or enum: `PdbNamespaceUtils.fixUnnamed`, and the name an
/// anonymous namespace has in the mangled name.
fn path_of(ty: TypeIndex, u: &Udt) -> Path {
    let anonymous = u.unique.as_deref().and_then(|n| n.split("?A0x").nth(1)?.get(..8)).map(str::to_uppercase);
    let mut path = split(&u.name);
    for part in &mut path {
        if part == "`anonymous-namespace'" || part == "`anonymous namespace'" {
            *part = anonymous.as_ref().map_or("`anonymous namespace'".into(), |a| format!("_anon_{a}"));
        }
        for tag in ["<unnamed-tag>", "<anonymous-tag>", "<unnamed-type>"] {
            if part == tag {
                *part = format!("{}_{ty:08X}>", &tag[..tag.len() - 1]);
            }
        }
        if part == "__unnamed" {
            *part = format!("__unnamed_{ty:08X}");
        }
    }
    path
}

/// The data type of a record: what the types made of it need to know of it, whether or not a structure has
/// its members yet.
#[derive(Clone, Copy)]
struct Made {
    id: i64,
    len: u64,
    /// of a structure and of what has one by value: 1 until it has its members
    align: u32,
    /// the pointers and arrays in one another
    nest: u16,
}

impl Made {
    fn new(id: i64, len: u64) -> Made {
        Made { id, len, align: len.clamp(1, 8) as u32, nest: 0 }
    }
}

const UNDEFINED: Made = Made { id: gdt::DEFAULT_ID, len: 1, align: 1, nest: 0 };

struct Types {
    /// the category of the PDB's types: `/<file name>`
    root: Rc<str>,
    wide: bool,
    archive: Archive,
    categories: HashMap<i64, Rc<str>>,
    interned: HashMap<String, Rc<str>>,
    /// the types at a path by their contents, and how many a path has
    same: HashMap<(Rc<str>, Rc<str>, u64), i64>,
    taken: HashMap<(Rc<str>, Rc<str>), u32>,
    builtins: HashMap<String, i64>,
    pointers: HashMap<(i64, i8), i64>,
    arrays: HashMap<(i64, i32), i64>,
    signatures: HashMap<(i64, i64, Option<&'static str>), i64>,
    next: i64,
    /// by the places of the records
    made: Vec<Option<Made>>,
    room: Room,
    skipped: BTreeMap<String, usize>,
}

impl Types {
    fn skip(&mut self, what: &str) {
        count(&mut self.skipped, what);
    }

    fn add(&mut self, kind: i64, name: &str, make: Kind) -> i64 {
        self.next += 1;
        let id = kind << 56 | self.next;
        self.archive.types.insert(id, DataType { name: name.into(), category: 0, kind: make });
        id
    }

    fn category(&mut self, path: String) -> Rc<str> {
        self.interned.entry(path).or_insert_with_key(|p| p.as_str().into()).clone()
    }

    /// The category of the types in a namespace.
    fn category_of(&mut self, namespace: &[String]) -> Rc<str> {
        let mut c = self.root.to_string();
        namespace.iter().for_each(|p| {
            c.push('/');
            c.push_str(p);
        });
        self.category(c)
    }

    /// The category of what belongs to a class: there may be many such for a long name.
    fn category_in(&mut self, namespace: &[String], last: &str) -> Rc<str> {
        let c = self.category_of(namespace);
        if last.is_empty() {
            return c;
        }
        let path = format!("{c}/{last}");
        if !self.interned.contains_key(&path) && !take(&mut self.room.text, path.len()) {
            self.skip("category over the limit on names");
            return self.root.clone();
        }
        self.category(path)
    }

    /// Whether the type at a path is new, and its id: that of the one there with the same content, or of
    /// a new one, which another there leaves the name `.conflict` (`DataTypeManagerDB.getUnusedConflictName`).
    fn named(&mut self, kind: i64, category: &Rc<str>, name: &str, content: u64, make: Kind) -> (bool, i64) {
        let name: Rc<str> = name.into();
        let key = (category.clone(), name.clone(), content);
        if let Some(&id) = self.same.get(&key) {
            return (false, id);
        }
        let place = (category.clone(), name.clone());
        let mut n = self.taken.get(&place).copied().unwrap_or(0);
        let mut free = name.to_string();
        if n > 0 {
            loop {
                free = if n == 1 { format!("{name}.conflict") } else { format!("{name}.conflict{}", n - 1) };
                n += 1;
                if !self.taken.contains_key(&(category.clone(), free.as_str().into())) {
                    break;
                }
            }
            self.taken.insert((category.clone(), free.as_str().into()), 1);
        }
        self.taken.insert(place, n.max(1));
        let id = self.add(kind, &free, make);
        self.same.insert(key, id);
        self.categories.insert(id, category.clone());
        (true, id)
    }

    /// A name made of others' names, cut where it is too long.
    fn made_name(&mut self, mut name: String, content: u64) -> String {
        let limit = if self.room.text > MADE_NAME { MADE_NAME } else { 64 };
        if name.len() > limit {
            let end = (0..=limit).rev().find(|n| name.is_char_boundary(*n)).unwrap_or(0);
            name.truncate(end);
            name.push_str(&format!("_{content:016x}"));
            self.skip("made name cut short");
        }
        take(&mut self.room.text, name.len());
        name
    }

    fn builtin(&mut self, class: &str) -> i64 {
        if let Some(&id) = self.builtins.get(class) {
            return id;
        }
        let id = self.add(gdt::BUILT_IN, class, Kind::BuiltIn(class.into()));
        self.builtins.insert(class.into(), id);
        id
    }

    /// A built-in type, with its size in the program (`gdt::protos` has the rest of the data organization).
    fn plain(&mut self, class: &str) -> Made {
        let len = match class {
            "VoidDataType" => 0,
            "ShortDataType" | "UnsignedShortDataType" | "WideCharDataType" | "WideChar16DataType" => 2,
            "LongLongDataType" | "UnsignedLongLongDataType" | "DoubleDataType" => 8,
            "Float10DataType" => 10,
            "IntegerDataType"
            | "UnsignedIntegerDataType"
            | "LongDataType"
            | "UnsignedLongDataType"
            | "FloatDataType"
            | "WideChar32DataType" => 4,
            c => c.strip_prefix("Undefined").and_then(|c| c.get(..1)?.parse().ok()).unwrap_or(1),
        };
        Made::new(self.builtin(class), len)
    }

    fn pointer(&mut self, to: Made, length: i8) -> Made {
        let to = self.within(to);
        let len = u64::try_from(length).unwrap_or(if self.wide { 8 } else { 4 });
        let id = match self.pointers.get(&(to.id, length)) {
            Some(&id) => id,
            None => self.add(gdt::POINTER, "*", Kind::Pointer { to: to.id, length }),
        };
        self.pointers.insert((to.id, length), id);
        Made { nest: to.nest + 1, ..Made::new(id, len) }
    }

    fn array(&mut self, element: Made, count: i32) -> Made {
        let element = self.within(element);
        let id = match self.arrays.get(&(element.id, count)) {
            Some(&id) => id,
            None => self.add(gdt::ARRAY, "[]", Kind::Array { element: element.id, count, element_length: -1 }),
        };
        self.arrays.insert((element.id, count), id);
        let len = element.len.max(1).saturating_mul(count.unsigned_abs().into());
        Made { id, len, align: element.align, nest: element.nest + 1 }
    }

    /// The type a pointer or an array is of: `undefined` when it is nested too deep.
    fn within(&mut self, of: Made) -> Made {
        if of.nest < NEST {
            return of;
        }
        self.skip("pointer or array nested too deep");
        UNDEFINED
    }

    /// `n` undefined bytes.
    fn undefined(&mut self, n: u64) -> Made {
        match n {
            1..=8 => self.plain(&format!("Undefined{n}DataType")),
            _ => self.bytes("Undefined1DataType", n),
        }
    }

    /// An array of a type of one byte.
    fn bytes(&mut self, class: &str, n: u64) -> Made {
        let one = self.plain(class);
        self.array(one, i32::try_from(n).unwrap_or(1))
    }

    /// The integer of a size (`AbstractIntegerDataType.getSignedDataType` and its unsigned kin).
    fn integer(&mut self, size: u64, signed: bool) -> Made {
        let class = match (size, signed) {
            (1, true) => "SignedByteDataType",
            (1, false) => "ByteDataType",
            (2, true) => "ShortDataType",
            (2, false) => "UnsignedShortDataType",
            (4, true) => "IntegerDataType",
            (4, false) => "UnsignedIntegerDataType",
            (8, true) => "LongLongDataType",
            (8, false) => "UnsignedLongLongDataType",
            _ => return self.undefined(size),
        };
        self.plain(class)
    }

    /// A primitive (`PdbPrimitiveTypeApplicator`): the low byte of the number is the type, the next
    /// four bits the pointer to it.
    fn primitive(&mut self, ty: TypeIndex) -> Made {
        let none: Rc<str> = "".into();
        let typedef = |me: &mut Self, name: &str, base: Made| {
            let id = me.named(gdt::TYPEDEF, &none, name, 0, Kind::Typedef { base: base.id }).1;
            Made { id, ..base }
        };
        let base = match ty & 0xff {
            0..=2 => {
                let base = self.undefined(1);
                typedef(self, "<NoType>", base)
            }
            0x03 => self.plain("VoidDataType"),
            0x08 => {
                let base = self.undefined(4);
                typedef(self, "HRESULT", base)
            }
            0x10 => self.plain("SignedCharDataType"),
            0x20 | 0x7c => self.plain("UnsignedCharDataType"),
            0x70 => self.plain("CharDataType"),
            0x71 => self.plain("WideCharDataType"),
            0x7a => self.plain("WideChar16DataType"),
            0x7b => self.plain("WideChar32DataType"),
            0x11 => self.plain("ShortDataType"),
            0x21 => self.plain("UnsignedShortDataType"),
            0x12 => self.plain("LongDataType"),
            0x22 => self.plain("UnsignedLongDataType"),
            0x74 => self.plain("IntegerDataType"),
            0x75 => self.plain("UnsignedIntegerDataType"),
            k @ (0x68 | 0x69 | 0x72 | 0x73 | 0x13 | 0x23 | 0x76 | 0x77) => {
                let (name, size, signed) = match k {
                    0x68 => ("int8", 1, true),
                    0x69 => ("uint8", 1, false),
                    0x72 => ("int16", 2, true),
                    0x73 => ("uint16", 2, false),
                    0x13 => ("long64", 8, true),
                    0x23 => ("ulong64", 8, false),
                    0x76 => ("int64", 8, true),
                    _ => ("uint64", 8, false),
                };
                let base = self.integer(size, signed);
                typedef(self, name, base)
            }
            0x30 => self.plain("BooleanDataType"),
            0x31 => self.integer(2, true),
            0x32 => self.integer(4, true),
            0x33 => self.integer(8, true),
            0x40 => self.plain("FloatDataType"),
            0x41 => self.plain("DoubleDataType"),
            0x42 => self.plain("Float10DataType"),
            k => {
                self.skip(&format!("primitive type {k:#04x}"));
                UNDEFINED
            }
        };
        match ty >> 8 & 0xf {
            0 => base,
            4 => self.pointer(base, if self.wide { 4 } else { -1 }),
            6 => self.pointer(base, if self.wide { -1 } else { 8 }),
            _ => {
                self.skip("16-bit pointer");
                self.undefined(4)
            }
        }
    }

    /// The data type of a type's number. One in itself where it cannot be is undefined, and so is a number of
    /// no record.
    fn get(&mut self, recs: &Records, ty: TypeIndex) -> Made {
        if ty < 0x1000 {
            return self.primitive(ty);
        }
        match recs.at(ty).and_then(|r| self.made[r]) {
            Some(m) => m,
            None => {
                self.skip("reference to no type");
                UNDEFINED
            }
        }
    }

    /// The first phase: every class, structure, union and enum has its id and its name, in the order the
    /// records lead to them, as Java resolves them. Those that are here again share an id; `new`: the records
    /// whose types are still to fill.
    fn name_all(&mut self, recs: &Records) -> Vec<bool> {
        let contents = recs.contents(self.wide);
        let mut new = vec![false; recs.recs.len()];
        let mut seen = new.clone();
        let (mut stack, mut parts) = (Vec::new(), Vec::new());
        for root in 0..seen.len() {
            stack.extend(recs.at(recs.first + root as TypeIndex));
            while let Some(r) = stack.pop() {
                if std::mem::replace(&mut seen[r], true) {
                    continue;
                }
                recs.parts(r, Parts::All, &mut parts);
                stack.extend(parts.drain(..).rev().filter(|p| !seen[*p]));
                let Rec::Def(d) = &recs.recs[r] else { continue };
                let Some((name, namespace)) = d.path.split_last() else { continue };
                let category = self.category_of(namespace);
                let (kind, make, len) = if d.kind == UdtKind::Enum {
                    (gdt::ENUM, Kind::Enum { size: 1, values: Vec::new() }, 1)
                } else {
                    let length = i32::try_from(d.size).unwrap_or(0);
                    let union = d.kind == UdtKind::Union;
                    let make = Kind::Composite { union, length, alignment: 1, components: Vec::new() };
                    (gdt::COMPOSITE, make, length as u64)
                };
                let id;
                (new[r], id) = self.named(kind, &category, name, contents[r], make);
                self.made[r] = Some(Made { align: 1, ..Made::new(id, len) });
            }
        }
        new
    }

    /// The second phase: the types that are made of ids alone.
    fn make_all(&mut self, recs: &Records, new: &[bool]) {
        for r in recs.order(Parts::Id) {
            let made = match &recs.recs[r] {
                Rec::None => UNDEFINED,
                Rec::Same(of) | Rec::Bits(of, ..) => self.get(recs, *of),
                Rec::Pointer(to, length) => {
                    let to = self.get(recs, *to);
                    self.pointer(to, *length)
                }
                Rec::ToMember(class, function, size) => {
                    // an opaque structure
                    // lean: Java names it by the hash of the type's text (`pmf_0dbd763d`), here the
                    // number of its record. Upgrade: the text forms of the reader's types
                    let prefix = if *function { "pmf" } else { "pdm" };
                    let path = recs.def(*class).map_or(&[][..], |d| &d.path);
                    let category = self.category_in(path, "!internals");
                    let make =
                        Kind::Composite { union: false, length: (*size).into(), alignment: 1, components: Vec::new() };
                    let name = format!("{prefix}_{:08x}", recs.first as usize + r);
                    let id = self.named(gdt::COMPOSITE, &category, &name, 0, make).1;
                    Made { align: 1, ..Made::new(id, (*size).into()) }
                }
                Rec::Array(element, size) => {
                    // ArrayTypeApplier.calculateNumElements
                    let element = self.get(recs, *element);
                    let n = element.len.max(1);
                    match size % n {
                        0 => self.array(element, i32::try_from(size / n).unwrap_or(1)),
                        _ => self.bytes("Undefined1DataType", *size),
                    }
                }
                Rec::Def(d) if d.kind == UdtKind::Enum => {
                    let Some(m) = self.made[r] else { continue };
                    self.enumeration(recs, d, m, new[r])
                }
                Rec::Def(_) => continue,
                Rec::Function { .. } => Made { align: 1, ..Made::new(self.function(recs, &recs.recs[r]), 1) },
                Rec::Shape(slots) => self.shape(recs.first as usize + r, slots),
            };
            self.made[r] = Some(made);
        }
    }

    /// The table of a class's virtual functions, without what they are.
    fn shape(&mut self, ty: usize, slots: &[u8]) -> Made {
        let (mut components, mut offset, mut align) = (Vec::with_capacity(slots.len()), 0, 1);
        for (i, s) in slots.iter().enumerate() {
            // CV_VTS_near32 (5): four bytes, a pointer where one has four; CV_VTS_near (0) and the others: two
            let slot = match (*s, self.wide) {
                (5, false) => self.pointer(UNDEFINED, -1),
                (5, true) => self.undefined(4),
                _ => self.undefined(2),
            };
            let length = slot.len as i32;
            components.push(Component { ordinal: i as i32, offset, length, name: None, ty: slot.id, bitfield: None });
            offset += length;
            align = align.max(slot.align);
        }
        let make = Kind::Composite { union: false, length: offset, alignment: align as i32, components };
        let category = self.category_in(&[], "!_anon_types_");
        let id = self.named(gdt::COMPOSITE, &category, &format!("vtshape{ty}"), 0, make).1;
        Made { id, len: offset as u64, align, nest: 0 }
    }

    /// `EnumTypeApplier`: the size and the sign are those of the integer type.
    fn enumeration(&mut self, recs: &Records, d: &Def, made: Made, new: bool) -> Made {
        let mut base = self.get(recs, d.base);
        let size = base.len.clamp(1, 8);
        if let Some(Kind::Typedef { base: of }) = self.archive.types.get(&base.id).map(|t| &t.kind) {
            base.id = *of;
        }
        // AbstractIntegerDataType.isSigned
        let signed = match self.archive.types.get(&base.id).map(|t| &t.kind) {
            Some(Kind::BuiltIn(c)) => matches!(
                c.as_str(),
                "SignedByteDataType"
                    | "ShortDataType"
                    | "IntegerDataType"
                    | "LongDataType"
                    | "LongLongDataType"
                    | "CharDataType"
                    | "SignedCharDataType"
            ),
            _ => false,
        };
        let shift = 64 - 8 * size as u32;
        let value = |v: i64| match (v << shift, signed) {
            (v, true) => v >> shift,
            (v, false) => (v as u64 >> shift) as i64,
        };
        if let Some(t) = self.archive.types.get_mut(&made.id).filter(|_| new) {
            let values = d.values.iter().map(|(name, v)| (name.clone(), value(*v))).collect();
            t.kind = Kind::Enum { size: size as i8, values };
        }
        Made::new(made.id, size)
    }

    /// The third phase: the members and the alignment of every structure, each after those it has by value.
    fn fill_all(&mut self, recs: &Records, new: &[bool]) {
        let mut ready = vec![false; recs.recs.len()];
        for r in recs.order(Parts::Value) {
            ready[r] = true;
            let align = match &recs.recs[r] {
                Rec::Same(of) | Rec::Bits(of, ..) | Rec::Array(of, _) => self.get(recs, *of).align,
                Rec::Def(d) if d.kind != UdtKind::Enum => self.fill(recs, r, d, new[r], &ready),
                _ => continue,
            };
            if let Some(m) = &mut self.made[r] {
                m.align = align;
            }
        }
    }

    /// Gives a structure its members, unless a type that is the same has them, and tells its alignment.
    fn fill(&mut self, recs: &Records, r: usize, d: &Def, new: bool, ready: &[bool]) -> u32 {
        let (Some(made), Some((name, namespace))) = (self.made[r], d.path.split_last()) else { return 1 };
        let size = made.len as u32;
        let mut members = Vec::with_capacity(d.members.len());
        for s in d.members.iter() {
            let at = recs.at(s.ty);
            if at.is_some_and(|at| !ready[at]) {
                self.skip("type in itself");
                continue;
            }
            let of = self.get(recs, s.ty);
            let (Ok(offset), Ok(len)) = (u32::try_from(s.offset), u32::try_from(of.len)) else {
                self.skip("member out of its type");
                continue;
            };
            if u64::from(offset) + u64::from(len) > u64::from(size) {
                self.skip("member out of its type");
                continue;
            }
            let bits = match at.map(|at| &recs.recs[at]) {
                Some(Rec::Bits(_, first, n)) => Some((*first, *n)),
                _ => None,
            };
            members.push(Member {
                offset,
                len,
                align: of.align,
                name: Some(s.name.clone()),
                ty: Ty::Known(of.id),
                bits,
            });
        }
        let pointer = if self.wide { 8 } else { 4 };
        let made_layout = layout::layout(members, size, d.kind == UdtKind::Union, pointer, &mut self.room.members);
        let align = made_layout.align;
        if new {
            let category = self.category_of(namespace);
            self.components(made.id, &category, name, made_layout);
        }
        align
    }

    /// Gives a composite its layout; the containers in it are types of their own.
    fn components(&mut self, id: i64, category: &Rc<str>, name: &str, l: layout::Layout<i64>) {
        let mut inside = None;
        let mut components = Vec::with_capacity(l.members.len());
        for (i, m) in l.members.into_iter().enumerate() {
            let ty = match m.ty {
                Ty::Known(t) => t,
                Ty::Padding(1) => self.builtin("CharDataType"),
                Ty::Padding(n) => self.integer(n.into(), true).id,
                Ty::Bytes(n) => self.bytes("CharDataType", n.into()).id,
                Ty::Made(made) => {
                    let content = hash(&made);
                    let inside = match &inside {
                        Some(c) => Rc::clone(c),
                        None => {
                            let path = format!("{category}/{name}");
                            let c = if take(&mut self.room.text, path.len()) {
                                self.category(path)
                            } else {
                                category.clone()
                            };
                            inside.insert(c).clone()
                        }
                    };
                    let name = self.made_name(format!("{name}{}", made.suffix), content);
                    let empty = Kind::Composite { union: made.union, length: 1, alignment: 1, components: Vec::new() };
                    let (new, id) = self.named(gdt::COMPOSITE, &inside, &name, content, empty);
                    if new {
                        self.components(id, &inside, &name, *made);
                    }
                    id
                }
            };
            let bitfield =
                m.bits.map(|(first, n)| gdt::Bitfield { base: ty, bit_size: n.into(), bit_offset: first.into() });
            components.push(Component {
                ordinal: i as i32,
                offset: m.offset as i32,
                length: m.len as i32,
                name: m.name.map(|n| n.to_string()),
                ty,
                bitfield,
            });
        }
        if let Some(t) = self.archive.types.get_mut(&id) {
            t.kind = Kind::Composite { union: l.union, length: l.len as i32, alignment: l.align as i32, components };
        }
    }

    /// How a type is written in the name of a function definition (`DataTypeNamingUtil.mangleDTName`):
    /// `node_ptr`, `int[4]_ptr`.
    fn short(&self, id: i64) -> String {
        let (mut id, mut after) = (id, Vec::new());
        let mut name = loop {
            match self.archive.types.get(&id).map(|t| (&t.kind, &t.name)) {
                Some((Kind::Pointer { to, length }, _)) => {
                    after.push(if *length > 0 { format!("_ptr{}", 8 * i32::from(*length)) } else { "_ptr".into() });
                    id = *to;
                }
                Some((Kind::Array { .. }, _)) => {
                    // the dimensions, the outer ones first
                    let mut dimensions = String::new();
                    while let Some(Kind::Array { element, count, .. }) = self.archive.types.get(&id).map(|t| &t.kind) {
                        dimensions.push_str(&format!("[{count}]"));
                        id = *element;
                    }
                    after.push(dimensions);
                }
                Some((Kind::BuiltIn(c), _)) => break gdt::protos::display_name(c).unwrap_or("undefined").to_string(),
                Some((_, name)) => {
                    // DataTypeUtilities.getNameWithoutConflict
                    let bare = name.trim_end_matches(|c: char| c.is_ascii_digit()).strip_suffix(".conflict");
                    let name = bare.unwrap_or(name);
                    let end =
                        (0..=name.len().min(MADE_NAME + 1)).rev().find(|n| name.is_char_boundary(*n)).unwrap_or(0);
                    break name[..end].replace(' ', "_").replace('*', "ptr");
                }
                None => break "undefined".into(),
            }
        };
        after.iter().rev().for_each(|a| name.push_str(a));
        name
    }

    /// A function definition: one for each category, convention and list of types, whatever the names of
    /// those are.
    fn function(&mut self, recs: &Records, rec: &Rec) -> i64 {
        let Rec::Function { ret, model, params, varargs, class } = rec else { return gdt::DEFAULT_ID };
        let ret = self.get(recs, *ret).id;
        let params: Vec<i64> = params.iter().map(|p| self.get(recs, *p).id).collect();
        let content = hash((ret, model, &params, varargs));
        let mut name = format!("_func_{model}_{}", self.short(ret));
        for p in &params {
            name.push('_');
            name.push_str(&self.short(*p));
            if name.len() > MADE_NAME {
                break;
            }
        }
        if *varargs {
            name.push_str("_varargs");
        }
        let name = self.made_name(name, content);
        let path = recs.def(*class).map_or(&[][..], |d| &d.path);
        let category = self.category_in(path, "!_anon_funcs_");
        let params = params.into_iter().map(|ty| Param { name: None, ty, length: -1 }).collect();
        let make = Kind::FunctionDef { ret, params, varargs: *varargs, noreturn: false, convention: (*model).into() };
        self.named(gdt::FUNCTION_DEF, &category, &name, content, make).1
    }

    /// The definition a function takes: its type's, with the pointer to its class as the first parameter
    /// (Java's automatic `this`) and the convention its public name tells; and the class.
    fn signature<'r>(
        &mut self,
        (pdb, recs): (&Pdb, &'r Records),
        ty: TypeIndex,
        id: bool,
        convention: Option<&'static str>,
    ) -> Option<(i64, &'r [String])> {
        // a function id of the items names the type
        let ty = match id.then(|| pdb.ids.get(ty)) {
            Some(Ok(Some(Type::FuncId { ty, .. } | Type::MemberFuncId { ty, .. }))) => ty,
            Some(_) => return None,
            None => ty,
        };
        let r = recs.at(ty)?;
        let Rec::Function { class, .. } = &recs.recs[r] else { return None };
        let def = self.made[r]?.id;
        let path = recs.def(*class).map_or(&[][..], |d| &d.path);
        // `this` without a class is a `void *` (`VariableUtilities.getAutoDataType`)
        let of = if *class == 0 { self.plain("VoidDataType") } else { self.get(recs, *class) };
        let key = (def, of.id, convention);
        if let Some(&id) = self.signatures.get(&key) {
            return Some((id, path));
        }
        let mut make = self.archive.types.get(&def)?.kind.clone();
        if let Kind::FunctionDef { params, convention: model, .. } = &mut make {
            if model == "__thiscall" {
                params.insert(0, Param { name: Some("this".into()), ty: self.pointer(of, -1).id, length: -1 });
            } else if let Some(c) = convention {
                *model = c.into();
            }
        }
        let applied = self.add(gdt::FUNCTION_DEF, "f", make);
        self.signatures.insert(key, applied);
        Some((applied, path))
    }
}

/// The convention `MicrosoftDemangler` takes from the decoration of a C function's name.
fn decorated(name: &str) -> Option<&'static str> {
    let sized = name.rsplit_once('@').is_some_and(|(_, n)| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
    match name.as_bytes().first() {
        Some(b'_') if sized => Some("__stdcall"),
        Some(b'@') if sized => Some("__fastcall"),
        _ => None,
    }
}

/// Applies a PDB (`DefaultPdbApplicator.applyTo`) to a program at `base`. `name`: the PDB's file name;
/// `is_code`: whether an address of the program can hold an instruction.
pub fn apply(pdb: &Pdb, name: &str, base: u64, is_code: &dyn Fn(u64) -> bool) -> Program {
    let (mut room, mut skipped) = (Room::new(pdb.types.size()), BTreeMap::new());
    let recs = Records::read(pdb, &mut room, &mut skipped);
    let mut t = Types {
        root: format!("/{name}").into(),
        wide: wide(pdb),
        archive: Archive { types: HashMap::new(), function_defs: Vec::new() },
        categories: HashMap::new(),
        interned: HashMap::new(),
        same: HashMap::new(),
        taken: HashMap::new(),
        builtins: HashMap::new(),
        pointers: HashMap::new(),
        arrays: HashMap::new(),
        signatures: HashMap::new(),
        next: 0,
        made: vec![None; recs.recs.len()],
        room,
        skipped,
    };
    let new = t.name_all(&recs);
    t.make_all(&recs, &new);
    t.fill_all(&recs, &new);
    let parsed = |t: &mut Types, r: Option<(u16, &[u8])>| -> Option<Symbol> {
        let (kind, bytes) = r?;
        match symbols::parse(kind, bytes) {
            Ok(s) => {
                if s.is_none() && symbols::kind_name(kind).is_none() {
                    t.skip(&format!("symbol record {kind:#06x}"));
                }
                s
            }
            Err(_) => {
                t.skip("damaged symbol record");
                None
            }
        }
    };
    let address = |at| pdb.address(at).map(|a| base + u64::from(a));
    let globals: Vec<Symbol> = pdb.globals.iter().filter_map(|&g| parsed(&mut t, pdb.symbol(g))).collect();
    let publics: Vec<Symbol> = pdb.publics.iter().filter_map(|&p| parsed(&mut t, pdb.symbol(p))).collect();
    // the typedefs of the globals
    for s in &globals {
        let Symbol::Udt { ty, name } = s else { continue };
        let path = split(name);
        let of = t.get(&recs, *ty).id;
        let Some((name, parents)) = path.split_last() else { continue };
        // none for a class of its own name
        if recs.def(*ty).is_none_or(|d| d.path != path) && of != gdt::DEFAULT_ID {
            let category = t.category_of(parents);
            t.named(gdt::TYPEDEF, &category, name, hash(of), Kind::Typedef { base: of });
        }
    }
    let conventions: HashMap<u64, &'static str> = publics
        .iter()
        .filter_map(|s| match s {
            Symbol::Public { at, name, .. } => Some((address(*at)?, decorated(name)?)),
            _ => None,
        })
        .collect();
    let mut functions: BTreeMap<u64, Function> = BTreeMap::new();
    let mut data: BTreeMap<u64, Data> = BTreeMap::new();

    // the functions of the modules: the references among the global symbols lead to them. A static function
    // that has none is applied with its module's symbols
    let mut thunks = Vec::new();
    let mut statics = Vec::new();
    for (i, m) in pdb.modules.iter().enumerate() {
        // DefaultPdbApplicator.processSymbolStream: a scope is skipped to its end
        let mut skip_to = 0;
        for (at, kind, bytes) in m.records() {
            // in a function only its static variables count ("PDB Function Internals")
            if at < skip_to && !matches!(kind, 0x1007 | 0x1008 | 0x110c | 0x110d) {
                continue;
            }
            let Some(s) = parsed(&mut t, Some((kind, bytes))) else { continue };
            if s.end().is_some_and(|e| e > at) {
                skip_to = s.end().unwrap_or(0);
            }
            match s {
                Symbol::Function { id, len, ty, at: place, flags, name, .. } => {
                    let Some(a) = address(place).filter(|a| is_code(*a)) else { continue };
                    if functions.contains_key(&a) {
                        continue;
                    }
                    let convention = conventions.get(&a).copied();
                    let signature = t.signature((pdb, &recs), ty, id, convention);
                    let mut path = split(&name);
                    // getReconciledSymbolPath: the class as its type has it, for an anonymous namespace
                    if let Some((_, class)) = signature.filter(|(_, c)| !c.is_empty() && path.len() == c.len() + 1) {
                        let own = &mut path[..class.len()];
                        if own != class && take(&mut t.room.text, class.iter().map(String::len).sum()) {
                            own.clone_from_slice(class);
                        }
                    }
                    functions.insert(
                        a,
                        Function {
                            name: Ok(valid(path)),
                            signature: signature.map(|s| s.0),
                            convention,
                            noreturn: flags & NEVER_RETURNS != 0,
                            len,
                            symbol: Some((i, at)),
                        },
                    );
                }
                Symbol::Thunk { at: place, len, name, .. } => thunks.push((place, len, name)),
                Symbol::Data { ty, at: place, name, .. } => statics.push((place, ty, name)),
                _ => {}
            }
        }
    }
    let raw = |name: &str, len| Function {
        name: Err(name.into()),
        signature: None,
        convention: None,
        noreturn: false,
        len,
        symbol: None,
    };
    let of_globals = globals.iter().filter_map(|s| match s {
        Symbol::Data { ty, at, name, .. } => Some((*at, *ty, name.clone())),
        _ => None,
    });
    for (at, ty, name) in of_globals.chain(statics) {
        // DataSymbolApplier: no data for a table, which has a name only
        if let Some(a) = address(at).filter(|_| !name.contains("`vftable'") && !name.contains("`vbtable'")) {
            let ty = Some(t.get(&recs, ty).id).filter(|t| *t != gdt::DEFAULT_ID);
            data.entry(a).or_insert(Data { name: Ok(valid(split(&name))), ty, mangled: None });
        }
    }
    for s in &publics {
        let Symbol::Public { flags, at, name } = s else { continue };
        let Some(a) = address(*at) else { continue };
        /// `cvpsfFunction`
        const FUNCTION: u32 = 2;
        if flags & FUNCTION != 0 && is_code(a) {
            functions.entry(a).or_insert_with(|| raw(name, 0));
        } else if !functions.contains_key(&a) && !is_code(a) {
            let d = data.entry(a).or_insert_with(|| Data { name: Err(name.clone()), ty: None, mangled: None });
            if d.mangled.is_none() && name.starts_with('?') {
                d.mangled = Some(name.clone());
            }
        }
    }
    for (place, len, name) in thunks {
        if let Some(a) = address(place).filter(|a| is_code(*a)) {
            functions.entry(a).or_insert_with(|| raw(&name, len.into()));
        }
    }
    let Types { archive, categories, skipped, .. } = t;
    Program { archive, categories, functions, data, skipped, file_size: pdb.file_size }
}

/// The path of a data type, with the pointers and the dimensions on it.
fn class_path(p: &Program, id: i64) -> String {
    let (mut id, mut after) = (id, Vec::new());
    let mut path = loop {
        let Some(t) = p.archive.types.get(&id) else { break "/undefined".into() };
        match &t.kind {
            Kind::BuiltIn(c) => break format!("/{}", gdt::protos::display_name(c).unwrap_or(c)),
            Kind::Pointer { to, .. } => {
                after.push(" *".to_string());
                id = *to;
            }
            Kind::Array { .. } => {
                let mut dimensions = String::new();
                while let Some(Kind::Array { element, count, .. }) = p.archive.types.get(&id).map(|t| &t.kind) {
                    dimensions.push_str(&format!("[{count}]"));
                    id = *element;
                }
                after.push(dimensions);
            }
            _ => break p.categories.get(&id).map(|c| format!("{c}/{}", t.name)).unwrap_or_default(),
        }
    };
    after.iter().rev().for_each(|a| path.push_str(a));
    path
}

impl Program {
    /// The types, functions and data, a line each, as `tools/ghidra/DumpPdb.java` writes Java's.
    pub fn dump(&self) -> String {
        let mut lines = Vec::new();
        for id in self.categories.keys() {
            let text = match self.archive.types.get(id).map(|t| &t.kind) {
                Some(Kind::Composite { union, length, alignment, components }) => {
                    let of = components.iter().map(|c| {
                        let bits = c.bitfield.map(|b| format!(":bf{},{}", b.bit_offset, b.bit_size));
                        let name = c.name.as_deref().unwrap_or("null");
                        let bits = bits.unwrap_or_default();
                        format!("{}:{}:{name}:{}{bits}", c.offset, c.length, class_path(self, c.ty))
                    });
                    let kind = if *union { "union" } else { "struct" };
                    format!("{kind} len={length} align={alignment} | {}", of.collect::<Vec<_>>().join(" | "))
                }
                Some(Kind::Typedef { base }) => format!("typedef -> {}", class_path(self, *base)),
                Some(Kind::Enum { size, values }) => {
                    let mut v = values.clone();
                    v.sort_by(|x, y| x.1.cmp(&y.1).then_with(|| x.0.cmp(&y.0)));
                    let v: Vec<_> = v.iter().map(|(n, v)| format!("{n}={v}")).collect();
                    format!("enum len={size} vals={}", v.join(","))
                }
                Some(Kind::FunctionDef { ret, params, varargs, convention, .. }) => {
                    let of: Vec<_> = params.iter().map(|x| format!(" | :{}", class_path(self, x.ty))).collect();
                    let dots = if *varargs { " varargs" } else { "" };
                    format!("funcdef cc={convention} ret={}{dots}{}", class_path(self, *ret), of.concat())
                }
                _ => continue,
            };
            lines.push(format!("T {}\t{}", class_path(self, *id), text.trim_end_matches([' ', '|'])));
        }
        let name = |n: &Result<Path, String>| n.as_ref().map_or_else(|raw| raw.clone(), |p| p.join("::"));
        for (a, f) in &self.functions {
            let convention = match f.signature.and_then(|s| self.archive.types.get(&s)).map(|t| &t.kind) {
                Some(Kind::FunctionDef { convention, .. }) => convention,
                _ => "unknown",
            };
            lines.push(format!("F {a:08x}\t{} cc={convention}", name(&f.name)));
        }
        for (a, d) in &self.data {
            let ty = d.ty.map(|t| class_path(self, t)).unwrap_or_default();
            lines.push(format!("D {a:08x}\t{}\t{ty}", name(&d.name)));
        }
        lines.sort();
        lines.push(String::new());
        lines.join("\n")
    }
}
