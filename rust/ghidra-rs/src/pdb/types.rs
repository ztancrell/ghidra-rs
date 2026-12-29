//! The type records of a PDB (`pdbreader/type/`): the TPI stream (types) and the IPI stream (items).
//! A record is parsed when it is asked for. The forms with 32-bit type numbers are read, with
//! zero-terminated names and with the length-prefixed names (`..._ST`) of the toolchains before
//! Visual C++ 7.1.
// lean: the 16-bit forms (Visual C++ 4 and before, `...16MsType`) are counted as not known. Upgrade:
// their layouts, which are these with 16-bit type numbers and properties in another order
use super::{Cur, Result};
use std::collections::HashSet;

/// The number of a type: a primitive below 0x1000 (`pdb::primitive`), else a record.
pub type TypeIndex = u32;

/// The name of a record and, where it has one, the mangled name of the type.
#[derive(Debug, Clone, PartialEq)]
pub struct Udt {
    pub kind: UdtKind,
    pub count: u16,
    pub props: u16,
    pub fields: TypeIndex,
    /// an enum's integer type; else the list of derived classes
    pub derived: TypeIndex,
    pub vshape: TypeIndex,
    pub size: u64,
    pub name: String,
    pub unique: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UdtKind {
    Class,
    Struct,
    Union,
    Enum,
    Interface,
}

impl Udt {
    /// `MsProperty.isForwardReference`
    pub fn is_forward(&self) -> bool {
        self.props & 0x80 != 0
    }
}

/// A member of a field list.
#[derive(Debug, Clone, PartialEq)]
pub enum Field {
    Base {
        of: TypeIndex,
        offset: u64,
    },
    /// a direct or an indirect virtual base: its type, the type of its table pointer, the offset of that
    /// pointer and the index in the table
    VirtualBase {
        of: TypeIndex,
        pointer: TypeIndex,
        pointer_offset: u64,
        index: u64,
        direct: bool,
    },
    Member {
        ty: TypeIndex,
        offset: u64,
        name: String,
    },
    StaticMember {
        ty: TypeIndex,
        name: String,
    },
    VftPointer {
        ty: TypeIndex,
        offset: u32,
    },
    Enumerate {
        value: Numeric,
        name: String,
    },
    Method {
        ty: TypeIndex,
        attrs: u16,
        vftable: Option<u32>,
        name: String,
    },
    Overloaded {
        count: u16,
        list: TypeIndex,
        name: String,
    },
    Nested {
        ty: TypeIndex,
        name: String,
    },
    Friend {
        ty: TypeIndex,
    },
    /// the rest of the list, in another record
    More(TypeIndex),
}

#[derive(Debug, Clone, PartialEq)]
pub enum Type {
    Modifier {
        of: TypeIndex,
        flags: u16,
    },
    Pointer {
        to: TypeIndex,
        attrs: u32,
        class: Option<(TypeIndex, u16)>,
    },
    Procedure {
        ret: TypeIndex,
        convention: u8,
        attrs: u8,
        args: TypeIndex,
    },
    MemberFunction {
        ret: TypeIndex,
        class: TypeIndex,
        this: TypeIndex,
        convention: u8,
        attrs: u8,
        args: TypeIndex,
        adjust: i32,
    },
    ArgList(Vec<TypeIndex>),
    FieldList(Vec<Field>),
    Bitfield {
        of: TypeIndex,
        len: u8,
        pos: u8,
    },
    /// (attributes, type, offset in the table of an introducing virtual method)
    MethodList(Vec<(u16, TypeIndex, Option<u32>)>),
    Array {
        element: TypeIndex,
        index: TypeIndex,
        size: u64,
        name: String,
    },
    Udt(Udt),
    /// the kind of each slot, 4 bits each
    VtShape(Vec<u8>),
    Vftable {
        class: TypeIndex,
        base: TypeIndex,
        offset: u32,
        names: Vec<String>,
    },
    Label(u16),
    /// a string of the IPI stream, and the list of its parts
    StringId {
        parts: TypeIndex,
        text: String,
    },
    FuncId {
        scope: TypeIndex,
        ty: TypeIndex,
        name: String,
    },
    MemberFuncId {
        class: TypeIndex,
        ty: TypeIndex,
        name: String,
    },
    /// `LF_BUILDINFO`, `LF_SUBSTR_LIST`
    Items {
        build: bool,
        items: Vec<TypeIndex>,
    },
    UdtLine {
        udt: TypeIndex,
        file: u32,
        line: u32,
        module: Option<u16>,
    },
    TypeServer {
        age: u32,
        name: String,
    },
    /// `LF_PRECOMP`, `LF_ENDPRECOMP`: what is in another file
    Precompiled,
    Alias {
        of: TypeIndex,
        name: String,
    },
}

/// A number of a record (`Numeric`): an integer, or the kind of one that is none.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Numeric {
    Int(i128),
    Other(u16),
}

impl Numeric {
    /// a size or an offset
    fn unsigned(self) -> Result<u64> {
        match self {
            Numeric::Int(n) => u64::try_from(n).map_err(|_| format!("a size of {n}")),
            Numeric::Other(k) => Err(format!("a size as the number of kind {k:#x}")),
        }
    }
}

/// `Numeric`: a value below 0x8000 as it is, else the kind of the number that follows.
pub(super) fn numeric(c: &mut Cur) -> Result<Numeric> {
    let k = c.u16()?;
    Ok(Numeric::Int(match k {
        0..=0x7fff => k.into(),
        0x8000 => i128::from(c.u8()? as i8),
        0x8001 => i128::from(c.u16()? as i16),
        0x8002 => c.u16()?.into(),
        0x8003 => i128::from(c.u32()? as i32),
        0x8004 => c.u32()?.into(),
        0x8009 => i128::from(c.u64()? as i64),
        0x800a => c.u64()?.into(),
        0x8017 | 0x8018 => {
            let low = u128::from(c.u64()?);
            (u128::from(c.u64()?) << 64 | low) as i128
        }
        _ => {
            // real, complex and other numbers: no size, offset or integer value
            let len = match k {
                0x8005 => 4,
                0x8006 | 0x800c => 8,
                0x8007 => 10,
                0x8008 | 0x800d | 0x8019 => 16,
                0x800b => 6,
                0x800e => 20,
                0x800f => 32,
                0x801a => 8,
                0x801b => 2,
                0x8010 => c.u16()?.into(),
                _ => return Err(format!("the number of kind {k:#x}")),
            };
            c.skip(len)?;
            return Ok(Numeric::Other(k));
        }
    }))
}

/// The name of a record kind (`cvinfo.h`'s `LEAF_ENUM_e`), `None` for one that is not known.
pub fn kind_name(kind: u16) -> Option<&'static str> {
    Some(match kind {
        0x000a => "LF_VTSHAPE",
        0x000e => "LF_LABEL",
        0x0014 => "LF_ENDPRECOMP",
        0x1001 => "LF_MODIFIER",
        0x1002 => "LF_POINTER",
        0x1003 => "LF_ARRAY_ST",
        0x1004 => "LF_CLASS_ST",
        0x1005 => "LF_STRUCTURE_ST",
        0x1006 => "LF_UNION_ST",
        0x1007 => "LF_ENUM_ST",
        0x1008 => "LF_PROCEDURE",
        0x1009 => "LF_MFUNCTION",
        0x100b => "LF_BARRAY",
        0x1201 => "LF_ARGLIST",
        0x1203 => "LF_FIELDLIST",
        0x1204 => "LF_DERIVED",
        0x1205 => "LF_BITFIELD",
        0x1206 => "LF_METHODLIST",
        0x1503 => "LF_ARRAY",
        0x1504 => "LF_CLASS",
        0x1505 => "LF_STRUCTURE",
        0x1506 => "LF_UNION",
        0x1507 => "LF_ENUM",
        0x1509 => "LF_PRECOMP",
        0x150a => "LF_ALIAS",
        0x1515 => "LF_TYPESERVER2",
        0x1519 => "LF_INTERFACE",
        0x151d => "LF_VFTABLE",
        0x1601 => "LF_FUNC_ID",
        0x1602 => "LF_MFUNC_ID",
        0x1603 => "LF_BUILDINFO",
        0x1604 => "LF_SUBSTR_LIST",
        0x1605 => "LF_STRING_ID",
        0x1606 => "LF_UDT_SRC_LINE",
        0x1607 => "LF_UDT_MOD_SRC_LINE",
        0x1608 => "LF_CLASS2",
        0x1609 => "LF_STRUCTURE2",
        0x160a => "LF_UNION2",
        // the numbers are Java's (`Enum19MsType`, `Interface19MsType`), which is not certain of them
        0x160b => "LF_ENUM2",
        0x160c => "LF_INTERFACE2",
        _ => return None,
    })
}

/// `ClassFieldMsAttributes`: the method introduces a virtual function, whose table offset follows.
fn introduces(attrs: u16) -> bool {
    matches!(attrs >> 2 & 7, 4 | 6)
}

fn field(c: &mut Cur, kind: u16) -> Result<Field> {
    Ok(match kind {
        0x1400 | 0x151a => {
            c.skip(2)?;
            Field::Base { of: c.u32()?, offset: numeric(c)?.unsigned()? }
        }
        0x1401 | 0x1402 => {
            c.skip(2)?;
            let (of, pointer) = (c.u32()?, c.u32()?);
            let pointer_offset = numeric(c)?.unsigned()?;
            Field::VirtualBase { of, pointer, pointer_offset, index: numeric(c)?.unsigned()?, direct: kind == 0x1401 }
        }
        0x1403 | 0x1502 => {
            c.skip(2)?;
            Field::Enumerate { value: numeric(c)?, name: c.name(kind == 0x1403)? }
        }
        0x1404 => {
            c.skip(2)?;
            Field::More(c.u32()?)
        }
        0x1405 | 0x150d => {
            c.skip(2)?;
            Field::Member { ty: c.u32()?, offset: numeric(c)?.unsigned()?, name: c.name(kind == 0x1405)? }
        }
        0x1406 | 0x150e => {
            c.skip(2)?;
            Field::StaticMember { ty: c.u32()?, name: c.name(kind == 0x1406)? }
        }
        0x1407 | 0x150f => Field::Overloaded { count: c.u16()?, list: c.u32()?, name: c.name(kind == 0x1407)? },
        0x1408 | 0x1510 | 0x1512 => {
            c.skip(2)?;
            Field::Nested { ty: c.u32()?, name: c.name(kind == 0x1408)? }
        }
        0x1409 => {
            c.skip(2)?;
            Field::VftPointer { ty: c.u32()?, offset: 0 }
        }
        0x140c => {
            c.skip(2)?;
            Field::VftPointer { ty: c.u32()?, offset: c.u32()? }
        }
        0x140a => {
            c.skip(2)?;
            Field::Friend { ty: c.u32()? }
        }
        0x140b | 0x1511 => {
            let (attrs, ty) = (c.u16()?, c.u32()?);
            let vftable = introduces(attrs).then(|| c.u32()).transpose()?;
            Field::Method { ty, attrs, vftable, name: c.name(kind == 0x140b)? }
        }
        _ => return Err(format!("the member of kind {kind:#x}")),
    })
}

/// A class, structure, union or enum. `new`: the records of Visual Studio 2019 (`Class19MsType` and
/// its kin), whose count and properties come in another order.
fn udt(c: &mut Cur, kind: UdtKind, st: bool, new: bool) -> Result<Udt> {
    let mut count = 0;
    let props;
    if new {
        props = c.u32()? as u16;
    } else {
        (count, props) = (c.u16()?, c.u16()?);
    }
    let (mut derived, mut vshape, mut size) = (0, 0, 0);
    let fields;
    if kind == UdtKind::Enum {
        derived = c.u32()?;
        fields = c.u32()?;
    } else {
        fields = c.u32()?;
        if kind != UdtKind::Union {
            (derived, vshape) = (c.u32()?, c.u32()?);
        }
        if new {
            count = numeric(c)?.unsigned()?.min(0xffff) as u16;
        }
        size = numeric(c)?.unsigned()?;
    }
    let name = c.name(st)?;
    // MsProperty.hasUniqueName
    let unique = if props & 0x200 != 0 { Some(c.name(st)?) } else { None };
    Ok(Udt { kind, count, props, fields, derived, vshape, size, name, unique })
}

/// The type of a record: its kind and the bytes after it. `None`: a kind that is not known.
pub fn parse(kind: u16, bytes: &[u8]) -> Result<Option<Type>> {
    let c = &mut Cur::new(bytes);
    let index_list = |c: &mut Cur| -> Result<Vec<TypeIndex>> {
        let n = c.u32()? as usize;
        let bytes = c.bytes(n.checked_mul(4).ok_or("a list too long")?)?;
        Ok(bytes.as_chunks().0.iter().map(|b| u32::from_le_bytes(*b)).collect())
    };
    Ok(Some(match kind {
        0x000a => {
            let n = usize::from(c.u16()?);
            let bytes = c.bytes(n.div_ceil(2))?;
            Type::VtShape((0..n).map(|i| bytes[i / 2] >> (4 * (i % 2)) & 0xf).collect())
        }
        0x000e => Type::Label(c.u16()?),
        0x0014 | 0x1509 => Type::Precompiled,
        0x1001 => Type::Modifier { of: c.u32()?, flags: c.u16()? },
        0x1002 => {
            let (to, attrs) = (c.u32()?, c.u32()?);
            // a pointer to a member: its class and its representation
            let class = matches!(attrs >> 5 & 7, 2 | 3).then(|| Ok::<_, String>((c.u32()?, c.u16()?))).transpose()?;
            Type::Pointer { to, attrs, class }
        }
        0x1003 | 0x1503 => {
            let (element, index) = (c.u32()?, c.u32()?);
            Type::Array { element, index, size: numeric(c)?.unsigned()?, name: c.name(kind == 0x1003)? }
        }
        0x1004 | 0x1504 | 0x1608 => Type::Udt(udt(c, UdtKind::Class, kind == 0x1004, kind == 0x1608)?),
        0x1005 | 0x1505 | 0x1609 => Type::Udt(udt(c, UdtKind::Struct, kind == 0x1005, kind == 0x1609)?),
        0x1006 | 0x1506 | 0x160a => Type::Udt(udt(c, UdtKind::Union, kind == 0x1006, kind == 0x160a)?),
        0x1007 | 0x1507 => Type::Udt(udt(c, UdtKind::Enum, kind == 0x1007, false)?),
        0x160b => Type::Udt(udt(c, UdtKind::Enum, false, true)?),
        0x1519 | 0x160c => Type::Udt(udt(c, UdtKind::Interface, false, kind == 0x160c)?),
        0x1008 => {
            let (ret, convention, attrs) = (c.u32()?, c.u8()?, c.u8()?);
            c.skip(2)?;
            Type::Procedure { ret, convention, attrs, args: c.u32()? }
        }
        0x1009 => {
            let (ret, class, this) = (c.u32()?, c.u32()?, c.u32()?);
            let (convention, attrs) = (c.u8()?, c.u8()?);
            c.skip(2)?;
            Type::MemberFunction { ret, class, this, convention, attrs, args: c.u32()?, adjust: c.u32()? as i32 }
        }
        0x1201 | 0x1204 => Type::ArgList(index_list(c)?),
        0x1203 => {
            let mut fields = Vec::new();
            while c.left() >= 2 {
                // LF_PAD1 to LF_PAD15: that many bytes to the next member
                let pad = c.peek().filter(|b| *b >= 0xf0);
                if let Some(b) = pad {
                    c.skip(usize::from(b & 0xf).max(1).min(c.left()))?;
                    continue;
                }
                let kind = c.u16()?;
                fields.push(field(c, kind)?);
            }
            Type::FieldList(fields)
        }
        0x1205 => Type::Bitfield { of: c.u32()?, len: c.u8()?, pos: c.u8()? },
        0x1206 => {
            let mut methods = Vec::new();
            while c.left() >= 8 {
                let attrs = c.u16()?;
                c.skip(2)?;
                let ty = c.u32()?;
                methods.push((attrs, ty, introduces(attrs).then(|| c.u32()).transpose()?));
            }
            Type::MethodList(methods)
        }
        0x150a => Type::Alias { of: c.u32()?, name: c.name(false)? },
        0x1515 => {
            c.skip(16)?;
            Type::TypeServer { age: c.u32()?, name: c.name(false)? }
        }
        0x151d => {
            let (class, base, offset) = (c.u32()?, c.u32()?, c.u32()?);
            let len = c.u32()? as usize;
            let names = c.bytes(len)?.split(|b| *b == 0).map(super::text).collect();
            Type::Vftable { class, base, offset, names }
        }
        0x1601 => Type::FuncId { scope: c.u32()?, ty: c.u32()?, name: c.name(false)? },
        0x1602 => Type::MemberFuncId { class: c.u32()?, ty: c.u32()?, name: c.name(false)? },
        0x1603 => {
            let n = usize::from(c.u16()?);
            let items = c.bytes(n * 4)?.as_chunks().0.iter().map(|b| u32::from_le_bytes(*b)).collect();
            Type::Items { build: true, items }
        }
        0x1604 => Type::Items { build: false, items: index_list(c)? },
        0x1605 => Type::StringId { parts: c.u32()?, text: c.name(false)? },
        0x1606 | 0x1607 => {
            let (udt, file, line) = (c.u32()?, c.u32()?, c.u32()?);
            let module = (kind == 0x1607).then(|| c.u16()).transpose()?;
            Type::UdtLine { udt, file, line, module }
        }
        _ => return Ok(None),
    }))
}

/// A TPI or IPI stream (`TypeProgramInterface`): its records by number.
#[derive(Default)]
pub struct Types {
    data: Vec<u8>,
    first: TypeIndex,
    /// the offset of each record's kind
    at: Vec<u32>,
}

impl Types {
    /// The stream's header and the place of each record. A record cut short ends the list.
    pub fn read(data: Vec<u8>) -> Result<Types> {
        let c = &mut Cur::new(&data);
        let (version, header) = (c.u32()?, c.u32()? as usize);
        // TypeProgramInterfaceParser: 19961031 (VC 5) and later have 32-bit type numbers
        if version < 19_960_000 {
            return Err(format!("the type stream of version {version} (16-bit type numbers)"));
        }
        let (first, end) = (c.u32()?, c.u32()?);
        let mut at = Vec::new();
        let mut o = header;
        while let Some(b) = data.get(o..o + 4) {
            let len = usize::from(u16::from_le_bytes([b[0], b[1]]));
            if len < 2 || o + 2 + len > data.len() || at.len() as u64 >= u64::from(end.saturating_sub(first)) {
                break;
            }
            at.push(o as u32 + 2);
            o += 2 + len;
        }
        Ok(Types { data, first, at })
    }

    /// The number of bytes of the stream.
    pub fn size(&self) -> usize {
        self.data.len()
    }

    /// The numbers of the records.
    pub fn indices(&self) -> std::ops::Range<TypeIndex> {
        self.first..self.first.saturating_add(self.at.len() as u32)
    }

    /// The kind and the bytes of a record.
    pub fn raw(&self, ty: TypeIndex) -> Option<(u16, &[u8])> {
        let at = *self.at.get(ty.checked_sub(self.first)? as usize)? as usize;
        let len = usize::from(u16::from_le_bytes([self.data[at - 2], self.data[at - 1]]));
        let b = &self.data[at..at + len];
        Some((u16::from_le_bytes([b[0], b[1]]), &b[2..]))
    }

    /// A record: `Ok(None)` where it is of a kind that is not known.
    pub fn get(&self, ty: TypeIndex) -> Result<Option<Type>> {
        let (kind, bytes) = self.raw(ty).ok_or(format!("no type {ty:#x}"))?;
        parse(kind, bytes).map_err(|e| format!("type {ty:#x}: {e}"))
    }

    /// The members of a field list, over the records it goes on in.
    pub fn fields(&self, list: TypeIndex) -> Result<Vec<Field>> {
        let (mut out, mut next, mut seen) = (Vec::new(), Some(list).filter(|l| *l != 0), HashSet::new());
        while let Some(ty) = next.take() {
            if !seen.insert(ty) {
                return Err(format!("the field list {ty:#x} goes on in itself"));
            }
            let Some(Type::FieldList(fields)) = self.get(ty)? else {
                return Err(format!("the field list {ty:#x} is another record"));
            };
            for f in fields {
                match f {
                    Field::More(ty) => next = Some(ty),
                    f => out.push(f),
                }
            }
        }
        Ok(out)
    }
}
