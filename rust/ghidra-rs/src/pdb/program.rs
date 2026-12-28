//! What a PDB says of a program, as Java's "PDB Universal" analyzer applies it with its default options
//! (`pdbapplicator/DefaultPdbApplicator`): the data types, into an archive as the `.gdt` reader's
//! (`gdt::Archive`), then the functions and the data, by address.
use super::layout::{self, Member, Ty};
use super::symbols::{self, Symbol, NEVER_RETURNS};
use super::types::{Field, Numeric, Type, TypeIndex, Udt, UdtKind};
use super::Pdb;
use crate::gdt::{self, Archive, Component, DataType, Kind, Param};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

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
}

/// A PDB applied to a program at an image base.
pub struct Program {
    pub archive: Archive,
    /// the path of each data type, by its id in the archive
    pub paths: HashMap<i64, String>,
    pub functions: BTreeMap<u64, Function>,
    pub data: BTreeMap<u64, Data>,
    /// the records of kinds that are not known, or damaged, by kind
    pub skipped: BTreeMap<String, usize>,
}

/// Types in types this deep are taken as undefined: only a damaged file has them.
const DEPTH: usize = 200;

struct Types<'a> {
    pdb: &'a Pdb,
    /// the category of the PDB's types: `/<file name>`
    root: String,
    archive: Archive,
    paths: HashMap<i64, String>,
    by_path: HashMap<String, i64>,
    next: i64,
    done: HashMap<TypeIndex, i64>,
    /// the definition of a forward reference, and the other way around (`ComplexTypeMapper`)
    mapped: HashMap<TypeIndex, TypeIndex>,
    depth: usize,
    skipped: BTreeMap<String, usize>,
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

impl Types<'_> {
    fn skip(&mut self, what: &str) {
        *self.skipped.entry(what.to_string()).or_default() += 1;
    }

    fn id(&mut self, kind: i64) -> i64 {
        self.next += 1;
        kind << 56 | self.next
    }

    /// Adds a data type at a path; a type that is there already is taken as it is.
    fn named(&mut self, kind: i64, category: &str, name: &str, make: Kind) -> i64 {
        let path = format!("{category}/{name}");
        if let Some(&id) = self.by_path.get(&path) {
            return id;
        }
        let id = self.id(kind);
        self.archive.types.insert(id, DataType { name: name.into(), category: 0, kind: make });
        self.by_path.insert(path.clone(), id);
        self.paths.insert(id, path);
        id
    }

    fn builtin(&mut self, class: &str) -> i64 {
        self.named(gdt::BUILT_IN, "", class, Kind::BuiltIn(class.into()))
    }

    fn pointer(&mut self, to: i64, length: i8) -> i64 {
        self.named(gdt::POINTER, "*", &format!("{to:x} {length}"), Kind::Pointer { to, length })
    }

    fn array(&mut self, element: i64, count: i32) -> i64 {
        let make = Kind::Array { element, count, element_length: -1 };
        self.named(gdt::ARRAY, "[]", &format!("{element:x} {count}"), make)
    }

    /// `n` undefined bytes.
    fn undefined(&mut self, n: u64) -> i64 {
        match n {
            1..=8 => self.builtin(&format!("Undefined{n}DataType")),
            _ => self.array(gdt::DEFAULT_ID, i32::try_from(n).unwrap_or(0)),
        }
    }

    /// The integer of a size (`AbstractIntegerDataType.getSignedDataType` and its unsigned kin).
    fn integer(&mut self, size: u64, signed: bool) -> i64 {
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
        self.builtin(class)
    }

    /// A primitive (`PdbPrimitiveTypeApplicator`): the low byte of the number is the type, the next
    /// four bits the pointer to it.
    fn primitive(&mut self, ty: TypeIndex) -> i64 {
        let typedef = |me: &mut Self, name: &str, base: i64| me.named(gdt::TYPEDEF, "", name, Kind::Typedef { base });
        let base = match ty & 0xff {
            0..=2 => {
                let base = self.undefined(1);
                typedef(self, "<NoType>", base)
            }
            0x03 => self.builtin("VoidDataType"),
            0x08 => {
                let base = self.undefined(4);
                typedef(self, "HRESULT", base)
            }
            0x10 => self.builtin("SignedCharDataType"),
            0x20 | 0x7c => self.builtin("UnsignedCharDataType"),
            0x70 => self.builtin("CharDataType"),
            0x71 => self.builtin("WideCharDataType"),
            0x7a => self.builtin("WideChar16DataType"),
            0x7b => self.builtin("WideChar32DataType"),
            0x11 => self.builtin("ShortDataType"),
            0x21 => self.builtin("UnsignedShortDataType"),
            0x12 => self.builtin("LongDataType"),
            0x22 => self.builtin("UnsignedLongDataType"),
            0x74 => self.builtin("IntegerDataType"),
            0x75 => self.builtin("UnsignedIntegerDataType"),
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
            0x30 => self.builtin("BooleanDataType"),
            0x31 => self.integer(2, true),
            0x32 => self.integer(4, true),
            0x33 => self.integer(8, true),
            0x40 => self.builtin("FloatDataType"),
            0x41 => self.builtin("DoubleDataType"),
            0x42 => self.builtin("Float10DataType"),
            k => {
                self.skip(&format!("primitive type {k:#04x}"));
                gdt::DEFAULT_ID
            }
        };
        match ty >> 8 & 0xf {
            0 => base,
            4 => self.pointer(base, if self.wide() { 4 } else { -1 }),
            6 => self.pointer(base, if self.wide() { -1 } else { 8 }),
            _ => {
                self.skip("16-bit pointer");
                self.undefined(4)
            }
        }
    }

    /// Whether the program has 64-bit pointers.
    fn wide(&self) -> bool {
        matches!(self.pdb.machine, 0x8664 | 0xaa64)
    }

    /// The size of a data type in the program (`gdt::protos` has the rest of the data organization).
    fn len(&self, id: i64) -> u64 {
        match self.archive.types.get(&id).map(|t| &t.kind) {
            None => 1,
            Some(Kind::BuiltIn(c)) => match c.as_str() {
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
            },
            Some(Kind::Pointer { length, .. }) => match u64::try_from(*length) {
                Ok(n) => n,
                Err(_) if self.wide() => 8,
                Err(_) => 4,
            },
            Some(Kind::Array { element, count, .. }) => {
                self.len(*element).saturating_mul(u64::from(count.unsigned_abs()))
            }
            Some(Kind::Typedef { base }) => self.len(*base),
            Some(Kind::Composite { length, .. }) => u64::from(length.unsigned_abs()),
            Some(Kind::Enum { size, .. }) => u64::from(size.unsigned_abs()),
            Some(Kind::FunctionDef { .. }) => 1,
        }
    }

    fn align(&self, id: i64) -> u32 {
        match self.archive.types.get(&id).map(|t| &t.kind) {
            Some(Kind::Array { element, .. }) => self.align(*element),
            Some(Kind::Typedef { base }) => self.align(*base),
            Some(Kind::Composite { alignment, .. }) => alignment.unsigned_abs(),
            _ => self.len(id).clamp(1, 8) as u32,
        }
    }

    /// The path of a class, structure, union or enum: `PdbNamespaceUtils.fixUnnamed`, and the name an
    /// anonymous namespace has in the mangled name.
    fn path_of(&self, ty: TypeIndex, u: &Udt) -> Path {
        let ty = self.mapped.get(&ty).copied().filter(|_| u.is_forward()).unwrap_or(ty);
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

    /// The category of a path's parent, and the category of what is in the type itself.
    fn category(&self, path: &[String]) -> String {
        let mut c = self.root.clone();
        path.iter().for_each(|p| {
            c.push('/');
            c.push_str(p);
        });
        c
    }

    fn udt(&self, ty: TypeIndex) -> Option<Udt> {
        match self.pdb.types.get(ty) {
            Ok(Some(Type::Udt(u))) => Some(u),
            _ => None,
        }
    }

    /// `ComplexTypeMapper.mapTypes`: a forward reference and a definition of one name, each with the
    /// first of the other that is not taken yet.
    fn map(&mut self) {
        let mut open: HashMap<(bool, String), VecDeque<(TypeIndex, bool)>> = HashMap::new();
        for ty in self.pdb.types.indices() {
            let Some(u) = self.udt(ty) else { continue };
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

    /// The data type of a record (`MultiphaseDataTypeResolver`). A damaged record, a type in itself
    /// where it cannot be, or one too deep is undefined.
    fn get(&mut self, ty: TypeIndex) -> i64 {
        if ty < 0x1000 {
            return self.primitive(ty);
        }
        let ty = self.mapped.get(&ty).copied().unwrap_or(ty);
        if let Some(&id) = self.done.get(&ty) {
            return id;
        }
        if self.depth >= DEPTH {
            self.skip("type nested too deep");
            return gdt::DEFAULT_ID;
        }
        self.done.insert(ty, gdt::DEFAULT_ID);
        self.depth += 1;
        let id = match self.pdb.types.get(ty) {
            Ok(Some(t)) => self.make(ty, t),
            Ok(None) => {
                let kind = self.pdb.types.raw(ty).map_or(0, |r| r.0);
                self.skip(&format!("type record {kind:#06x}"));
                gdt::DEFAULT_ID
            }
            Err(_) => {
                self.skip("damaged type record");
                gdt::DEFAULT_ID
            }
        };
        self.depth -= 1;
        self.done.insert(ty, id);
        id
    }

    fn make(&mut self, ty: TypeIndex, t: Type) -> i64 {
        match t {
            Type::Modifier { of, .. } | Type::Alias { of, .. } => self.get(of),
            Type::Bitfield { of, .. } => self.get(of),
            Type::Pointer { to, attrs, class } => {
                let size = attrs >> 13 & 0x3f;
                if let Some((class, _)) = class {
                    // a pointer to a member: an opaque structure
                    // lean: Java names it by the hash of the type's text (`pmf_0dbd763d`), here the
                    // number of its record. Upgrade: the text forms of the reader's types
                    let prefix = if attrs >> 5 & 7 == 3 { "pmf" } else { "pdm" };
                    let path = self.udt(class).map(|u| self.path_of(class, &u)).unwrap_or_default();
                    let category = format!("{}/!internals", self.category(&path));
                    let make =
                        Kind::Composite { union: false, length: size as i32, alignment: 1, components: Vec::new() };
                    return self.named(gdt::COMPOSITE, &category, &format!("{prefix}_{ty:08x}"), make);
                }
                let to = self.get(to);
                let own = if self.wide() { 8 } else { 4 };
                self.pointer(to, if size == own || size == 0 { -1 } else { size as i8 })
            }
            Type::Array { element, size, .. } => {
                let element = self.get(element);
                match self.len(element) {
                    0 => self.undefined(size),
                    n if size % n == 0 => self.array(element, i32::try_from(size / n).unwrap_or(0)),
                    _ => self.undefined(size),
                }
            }
            Type::Udt(u) if u.kind == UdtKind::Enum => self.enumeration(ty, &u),
            Type::Udt(u) => self.composite(ty, &u),
            Type::Procedure { ret, convention, args, .. } => {
                let ret = self.get(ret);
                self.function(ret, convention, args, None)
            }
            Type::MemberFunction { ret, class, this, convention, attrs, args, .. } => {
                // a constructor returns `this` (CppCompositeType, `isConstructor`)
                let ret = if attrs & 6 != 0 && this != 0 { this } else { ret };
                let ret = self.get(ret);
                self.function(ret, convention, args, Some((class, this)))
            }
            Type::VtShape(slots) => {
                let mut components = Vec::new();
                let mut offset = 0;
                for (i, s) in slots.iter().enumerate() {
                    // CV_VTS_near32 (5): a pointer; CV_VTS_near (0) and the others: two bytes
                    let ty = if *s == 5 { self.pointer(gdt::DEFAULT_ID, -1) } else { self.undefined(2) };
                    let length = self.len(ty) as i32;
                    components.push(Component { ordinal: i as i32, offset, length, name: None, ty, bitfield: None });
                    offset += length;
                }
                let alignment = components.iter().map(|c| c.length).max().unwrap_or(1);
                let make = Kind::Composite { union: false, length: offset, alignment, components };
                let category = format!("{}/!_anon_types_", self.root);
                self.named(gdt::COMPOSITE, &category, &format!("vtshape{ty}"), make)
            }
            _ => gdt::DEFAULT_ID,
        }
    }

    fn enumeration(&mut self, ty: TypeIndex, u: &Udt) -> i64 {
        let base = self.get(u.derived);
        let size = self.len(base).clamp(1, 8);
        let signed = match self.archive.types.get(&base).map(|t| &t.kind) {
            Some(Kind::BuiltIn(c)) => !c.starts_with("Unsigned") && c != "ByteDataType" && c != "BooleanDataType",
            _ => false,
        };
        let shift = 64 - 8 * size as u32;
        let fields = self.pdb.types.fields(u.fields).unwrap_or_else(|_| {
            self.skip("damaged field list");
            Vec::new()
        });
        let values = fields.into_iter().filter_map(|f| match f {
            Field::Enumerate { value: Numeric::Int(v), name } => {
                let v = (v as i64) << shift;
                Some((name, if signed { v >> shift } else { (v as u64 >> shift) as i64 }))
            }
            _ => None,
        });
        let make = Kind::Enum { size: size as i8, values: values.collect() };
        let path = self.path_of(ty, u);
        let (name, parents) = path.split_last().map_or(("", &[][..]), |(n, p)| (n.as_str(), p));
        self.named(gdt::ENUM, &self.category(parents), name, make)
    }

    fn composite(&mut self, ty: TypeIndex, u: &Udt) -> i64 {
        let path = self.path_of(ty, u);
        let (name, parents) = path.split_last().map_or(("", &[][..]), |(n, p)| (n.as_str(), p));
        let union = u.kind == UdtKind::Union;
        let size = u32::try_from(u.size).ok().filter(|n| i32::try_from(*n).is_ok()).unwrap_or(0);
        let empty = Kind::Composite { union, length: size as i32, alignment: 1, components: Vec::new() };
        let id = self.named(gdt::COMPOSITE, &self.category(parents), name, empty);
        // its members may point back to it
        self.done.insert(ty, id);
        if u.is_forward() {
            return id;
        }
        let Ok(fields) = self.pdb.types.fields(u.fields) else {
            self.skip("damaged field list");
            return id;
        };
        let mut members = Vec::new();
        for f in fields {
            let Field::Member { ty, offset, name } = f else { continue };
            let bits = match self.pdb.types.get(ty) {
                Ok(Some(Type::Bitfield { len, pos, .. })) if ty >= 0x1000 => Some((pos, len)),
                _ => None,
            };
            let known = self.get(ty);
            let len = self.len(known);
            let (Ok(offset), Ok(len)) = (u32::try_from(offset), u32::try_from(len)) else {
                self.skip("member out of its type");
                continue;
            };
            if u64::from(offset) + u64::from(len) > u64::from(size) {
                self.skip("member out of its type");
                continue;
            }
            members.push(Member {
                offset,
                len,
                align: self.align(known),
                name: Some(name),
                ty: Ty::Known(known),
                bits,
            });
        }
        let made = layout::layout(members, size, union);
        let category = self.category(parents);
        self.fill(id, &category, name, made);
        id
    }

    /// Gives a composite its layout; the containers in it are types of their own.
    fn fill(&mut self, id: i64, category: &str, name: &str, l: layout::Layout<i64>) {
        let inside = format!("{category}/{name}");
        let mut components = Vec::new();
        for (i, m) in l.members.into_iter().enumerate() {
            let ty = match m.ty {
                Ty::Known(t) => t,
                Ty::Padding(1) => self.builtin("CharDataType"),
                Ty::Padding(n) => self.integer(n.into(), true),
                Ty::Bytes(n) => {
                    let char = self.builtin("CharDataType");
                    self.array(char, n as i32)
                }
                Ty::Made(made) => {
                    let name = format!("{name}{}", made.suffix);
                    let empty = Kind::Composite { union: made.union, length: 1, alignment: 1, components: Vec::new() };
                    let id = self.named(gdt::COMPOSITE, &inside, &name, empty);
                    self.fill(id, &inside, &name, *made);
                    id
                }
            };
            let bitfield =
                m.bits.map(|(first, n)| gdt::Bitfield { base: ty, bit_size: n.into(), bit_offset: first.into() });
            components.push(Component {
                ordinal: i as i32,
                offset: m.offset as i32,
                length: m.len as i32,
                name: m.name,
                ty,
                bitfield,
            });
        }
        if let Some(t) = self.archive.types.get_mut(&id) {
            t.kind = Kind::Composite { union: l.union, length: l.len as i32, alignment: l.align as i32, components };
        }
    }

    /// How a type is written in the name of a function definition
    /// (`AbstractFunctionTypeApplicator`): `node_ptr`.
    fn short(&self, id: i64) -> String {
        match self.archive.types.get(&id) {
            None => "undefined".into(),
            Some(t) => match &t.kind {
                Kind::BuiltIn(c) => gdt::protos::display_name(c).unwrap_or("undefined").into(),
                Kind::Pointer { to, .. } => format!("{}_ptr", self.short(*to)),
                Kind::Array { element, .. } => format!("{}_array", self.short(*element)),
                _ => t.name.clone(),
            },
        }
    }

    /// A function definition (`AbstractFunctionTypeApplicator`): `__thiscall` with a `this` pointer,
    /// else `__cdecl`, whatever the record says but for a vector call.
    fn function(&mut self, ret: i64, convention: u8, args: TypeIndex, class: Option<(TypeIndex, TypeIndex)>) -> i64 {
        let mut list = match self.pdb.types.get(args) {
            Ok(Some(Type::ArgList(v))) => v,
            _ => Vec::new(),
        };
        // a last argument without a type: a variable argument list
        let varargs = list.last() == Some(&0);
        if varargs {
            list.pop();
        }
        let member = class.is_some_and(|c| c.1 != 0);
        let model = match convention {
            _ if member => "__thiscall",
            0x0b => "__thiscall",
            0x18 => "__vectorcall",
            _ => "__cdecl",
        };
        let params: Vec<i64> = list.into_iter().map(|a| self.get(a)).collect();
        let mut name = format!("_func_{model}_{}", self.short(ret));
        params.iter().for_each(|p| {
            name.push('_');
            name.push_str(&self.short(*p));
        });
        if varargs {
            name.push_str("_varargs");
        }
        let path = class.and_then(|c| self.udt(c.0).map(|u| self.path_of(c.0, &u))).unwrap_or_default();
        let category = format!("{}/!_anon_funcs_", self.category(&path));
        let params = params.into_iter().map(|ty| Param { name: None, ty, length: -1 }).collect();
        let make = Kind::FunctionDef { ret, params, varargs, noreturn: false, convention: model.into() };
        self.named(gdt::FUNCTION_DEF, &category, &name, make)
    }

    /// The definition a function takes: its type's, with the pointer to its class as the first parameter
    /// (Java's automatic `this`) and the convention its public name tells.
    fn signature(&mut self, ty: TypeIndex, id: bool, convention: Option<&str>) -> Option<(i64, Path)> {
        // a function id of the items names the type
        let ty = match id.then(|| self.pdb.ids.get(ty)) {
            Some(Ok(Some(Type::FuncId { ty, .. } | Type::MemberFuncId { ty, .. }))) => ty,
            Some(_) => return None,
            None => ty,
        };
        let class = match self.pdb.types.get(ty) {
            Ok(Some(Type::Procedure { .. })) => None,
            Ok(Some(Type::MemberFunction { class, .. })) => Some(class),
            _ => return None,
        };
        let def = self.get(ty);
        let mut make = self.archive.types.get(&def)?.kind.clone();
        let path = class.and_then(|c| self.udt(c).map(|u| self.path_of(c, &u))).unwrap_or_default();
        if let Kind::FunctionDef { params, convention: model, .. } = &mut make {
            if model == "__thiscall" {
                let of = class.map_or(gdt::DEFAULT_ID, |c| self.get(c));
                params.insert(0, Param { name: Some("this".into()), ty: self.pointer(of, -1), length: -1 });
            } else if let Some(c) = convention {
                *model = c.into();
            }
        }
        let applied = self.id(gdt::FUNCTION_DEF);
        self.archive.types.insert(applied, DataType { name: "f".into(), category: 0, kind: make });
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
    let mut t = Types {
        pdb,
        root: format!("/{name}"),
        archive: Archive { types: HashMap::new(), function_defs: Vec::new() },
        paths: HashMap::new(),
        by_path: HashMap::new(),
        next: 0,
        done: HashMap::new(),
        mapped: HashMap::new(),
        depth: 0,
        skipped: BTreeMap::new(),
    };
    t.map();
    for ty in pdb.types.indices() {
        t.get(ty);
    }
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
        let of = t.get(*ty);
        let Some((name, parents)) = path.split_last() else { continue };
        let category = t.category(parents);
        // none for a class of its own name
        if t.udt(*ty).is_none_or(|u| u.name != s.name().unwrap_or_default()) && of != gdt::DEFAULT_ID {
            t.named(gdt::TYPEDEF, &category, name, Kind::Typedef { base: of });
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
                    let signature = t.signature(ty, id, convention);
                    let mut path = split(&name);
                    // getReconciledSymbolPath: the class as its type has it, for an anonymous namespace
                    if let Some((_, class)) = &signature {
                        if !class.is_empty() && path.len() == class.len() + 1 {
                            path[..class.len()].clone_from_slice(class);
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
            let ty = Some(t.get(ty)).filter(|t| *t != gdt::DEFAULT_ID);
            data.entry(a).or_insert(Data { name: Ok(valid(split(&name))), ty });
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
            data.entry(a).or_insert(Data { name: Err(name.clone()), ty: None });
        }
    }
    for (place, len, name) in thunks {
        if let Some(a) = address(place).filter(|a| is_code(*a)) {
            functions.entry(a).or_insert_with(|| raw(&name, len.into()));
        }
    }
    let Types { archive, paths, skipped, .. } = t;
    Program { archive, paths, functions, data, skipped }
}

/// The names of the types of a program that are in no category, by the classes they are here.
fn class_path(p: &Program, id: i64) -> String {
    let Some(t) = p.archive.types.get(&id) else { return "/undefined".into() };
    match &t.kind {
        Kind::BuiltIn(c) => format!("/{}", gdt::protos::display_name(c).unwrap_or(c)),
        Kind::Pointer { to, .. } => format!("{} *", class_path(p, *to)),
        Kind::Array { element, count, .. } => format!("{}[{count}]", class_path(p, *element)),
        _ => p.paths.get(&id).cloned().unwrap_or_default(),
    }
}

impl Program {
    /// The types, functions and data, a line each, as `tools/ghidra/DumpPdb.java` writes Java's.
    pub fn dump(&self) -> String {
        let mut lines = Vec::new();
        let named: HashSet<&i64> = self.paths.keys().collect();
        for (id, t) in self.archive.types.iter().filter(|(id, _)| named.contains(id)) {
            let text = match &t.kind {
                Kind::Composite { union, length, alignment, components } => {
                    let of = components.iter().map(|c| {
                        let bits = c.bitfield.map(|b| format!(":bf{},{}", b.bit_offset, b.bit_size));
                        let name = c.name.as_deref().unwrap_or("null");
                        let bits = bits.unwrap_or_default();
                        format!("{}:{}:{name}:{}{bits}", c.offset, c.length, class_path(self, c.ty))
                    });
                    let kind = if *union { "union" } else { "struct" };
                    format!("{kind} len={length} align={alignment} | {}", of.collect::<Vec<_>>().join(" | "))
                }
                Kind::Typedef { base } => format!("typedef -> {}", class_path(self, *base)),
                Kind::Enum { size, values } => {
                    let mut v = values.clone();
                    v.sort_by(|x, y| x.1.cmp(&y.1).then_with(|| x.0.cmp(&y.0)));
                    let v: Vec<_> = v.iter().map(|(n, v)| format!("{n}={v}")).collect();
                    format!("enum len={size} vals={}", v.join(","))
                }
                Kind::FunctionDef { ret, params, varargs, convention, .. } => {
                    let of: Vec<_> = params.iter().map(|x| format!(" | :{}", class_path(self, x.ty))).collect();
                    let dots = if *varargs { " varargs" } else { "" };
                    format!("funcdef cc={convention} ret={}{dots}{}", class_path(self, *ret), of.concat())
                }
                _ => continue,
            };
            lines.push(format!("T {}\t{}", self.paths[id], text.trim_end_matches([' ', '|'])));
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
