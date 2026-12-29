//! The symbol records of a PDB (`pdbreader/symbol/`): those of the global stream and of the modules.
//! What the program uses is parsed; the other known records have their name only (`kind_name`).
use super::types::{Numeric, TypeIndex};
use super::{Cur, Result};

/// A place in the program: a section, counted from 1, and an offset in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Place {
    pub section: u16,
    pub offset: u32,
}

/// Where a local variable is while the program is in a range of it.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Home {
    Register(u16),
    /// a part of the variable in a register
    Part(u16),
    /// from the frame pointer of the function (`Symbol::Frame`)
    Frame(i32),
    RegisterRelative {
        register: u16,
        offset: i32,
    },
    Other,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Symbol {
    /// `id`: the type is a function id of the IPI stream
    Function {
        global: bool,
        id: bool,
        parent: u32,
        end: u32,
        len: u32,
        ty: TypeIndex,
        at: Place,
        flags: u8,
        name: String,
    },
    Thunk {
        parent: u32,
        end: u32,
        at: Place,
        len: u16,
        name: String,
    },
    Block {
        parent: u32,
        end: u32,
        len: u32,
        at: Place,
        name: String,
    },
    InlineSite {
        parent: u32,
        end: u32,
        inlinee: TypeIndex,
    },
    End,
    Label {
        at: Place,
        flags: u8,
        name: String,
    },
    Data {
        global: bool,
        thread: bool,
        ty: TypeIndex,
        at: Place,
        name: String,
    },
    Public {
        flags: u32,
        at: Place,
        name: String,
    },
    Udt {
        ty: TypeIndex,
        name: String,
    },
    Constant {
        ty: TypeIndex,
        value: Numeric,
        name: String,
    },
    /// `S_FRAMEPROC`: the flags of the function's frame
    Frame {
        flags: u32,
    },
    BaseRelative {
        offset: i32,
        ty: TypeIndex,
        name: String,
    },
    RegisterRelative {
        offset: i32,
        ty: TypeIndex,
        register: u16,
        name: String,
    },
    Register {
        ty: TypeIndex,
        register: u16,
        name: String,
    },
    Local {
        ty: TypeIndex,
        flags: u16,
        name: String,
    },
    /// the home of the local before it, and the range it holds in (none: the whole function)
    Range {
        home: Home,
        range: Option<(Place, u16)>,
    },
    /// a symbol of a module, by the module's number (from 1) and the offset in its stream
    Reference {
        module: u16,
        offset: u32,
        name: String,
    },
}

impl Symbol {
    pub fn name(&self) -> Option<&str> {
        use Symbol::*;
        match self {
            Function { name, .. }
            | Thunk { name, .. }
            | Block { name, .. }
            | Label { name, .. }
            | Data { name, .. }
            | Public { name, .. }
            | Udt { name, .. }
            | Constant { name, .. }
            | BaseRelative { name, .. }
            | RegisterRelative { name, .. }
            | Register { name, .. }
            | Local { name, .. }
            | Reference { name, .. } => Some(name),
            InlineSite { .. } | End | Frame { .. } | Range { .. } => None,
        }
    }

    /// The offset of the end record of a scope.
    pub fn end(&self) -> Option<u32> {
        match self {
            Symbol::Function { end, .. }
            | Symbol::Thunk { end, .. }
            | Symbol::Block { end, .. }
            | Symbol::InlineSite { end, .. } => Some(*end),
            _ => None,
        }
    }
}

/// The flag of a function that does not return (`ProcedureFlags.doesNotReturn`).
pub const NEVER_RETURNS: u8 = 0x08;

/// The names of the known kinds (`cvinfo.h`'s `SYM_ENUM_e`), sorted by kind.
const KINDS: &[(u16, &str)] = &[
    (0x0006, "S_END"),
    (0x0206, "S_THUNK32_ST"),
    (0x0207, "S_BLOCK32_ST"),
    (0x0209, "S_LABEL32_ST"),
    (0x1001, "S_REGISTER_ST"),
    (0x1002, "S_CONSTANT_ST"),
    (0x1003, "S_UDT_ST"),
    (0x1006, "S_BPREL32_ST"),
    (0x1007, "S_LDATA32_ST"),
    (0x1008, "S_GDATA32_ST"),
    (0x1009, "S_PUB32_ST"),
    (0x100a, "S_LPROC32_ST"),
    (0x100b, "S_GPROC32_ST"),
    (0x100d, "S_REGREL32_ST"),
    (0x100e, "S_LTHREAD32_ST"),
    (0x100f, "S_GTHREAD32_ST"),
    (0x1012, "S_FRAMEPROC"),
    (0x1019, "S_ANNOTATION"),
    (0x1101, "S_OBJNAME"),
    (0x1102, "S_THUNK32"),
    (0x1103, "S_BLOCK32"),
    (0x1104, "S_WITH32"),
    (0x1105, "S_LABEL32"),
    (0x1106, "S_REGISTER"),
    (0x1107, "S_CONSTANT"),
    (0x1108, "S_UDT"),
    (0x1109, "S_COBOLUDT"),
    (0x110a, "S_MANYREG"),
    (0x110b, "S_BPREL32"),
    (0x110c, "S_LDATA32"),
    (0x110d, "S_GDATA32"),
    (0x110e, "S_PUB32"),
    (0x110f, "S_LPROC32"),
    (0x1110, "S_GPROC32"),
    (0x1111, "S_REGREL32"),
    (0x1112, "S_LTHREAD32"),
    (0x1113, "S_GTHREAD32"),
    (0x1116, "S_COMPILE2"),
    (0x1117, "S_MANYREG2"),
    (0x111c, "S_LMANDATA"),
    (0x111d, "S_GMANDATA"),
    (0x1124, "S_UNAMESPACE"),
    (0x1125, "S_PROCREF"),
    (0x1126, "S_DATAREF"),
    (0x1127, "S_LPROCREF"),
    (0x1128, "S_ANNOTATIONREF"),
    (0x1129, "S_TOKENREF"),
    (0x112a, "S_GMANPROC"),
    (0x112b, "S_LMANPROC"),
    (0x112c, "S_TRAMPOLINE"),
    (0x112d, "S_MANCONSTANT"),
    (0x1132, "S_SEPCODE"),
    (0x1136, "S_SECTION"),
    (0x1137, "S_COFFGROUP"),
    (0x1138, "S_EXPORT"),
    (0x1139, "S_CALLSITEINFO"),
    (0x113a, "S_FRAMECOOKIE"),
    (0x113b, "S_DISCARDED"),
    (0x113c, "S_COMPILE3"),
    (0x113d, "S_ENVBLOCK"),
    (0x113e, "S_LOCAL"),
    (0x113f, "S_DEFRANGE"),
    (0x1140, "S_DEFRANGE_SUBFIELD"),
    (0x1141, "S_DEFRANGE_REGISTER"),
    (0x1142, "S_DEFRANGE_FRAMEPOINTER_REL"),
    (0x1143, "S_DEFRANGE_SUBFIELD_REGISTER"),
    (0x1144, "S_DEFRANGE_FRAMEPOINTER_REL_FULL_SCOPE"),
    (0x1145, "S_DEFRANGE_REGISTER_REL"),
    (0x1146, "S_LPROC32_ID"),
    (0x1147, "S_GPROC32_ID"),
    (0x114c, "S_BUILDINFO"),
    (0x114d, "S_INLINESITE"),
    (0x114e, "S_INLINESITE_END"),
    (0x114f, "S_PROC_ID_END"),
    (0x1153, "S_FILESTATIC"),
    (0x1155, "S_LPROC32_DPC"),
    (0x1156, "S_LPROC32_DPC_ID"),
    (0x1159, "S_ARMSWITCHTABLE"),
    (0x115a, "S_CALLEES"),
    (0x115b, "S_CALLERS"),
    (0x115c, "S_POGODATA"),
    (0x115d, "S_INLINESITE2"),
    (0x115e, "S_HEAPALLOCSITE"),
    (0x115f, "S_MOD_TYPEREF"),
    (0x1160, "S_REF_MINIPDB"),
    (0x1161, "S_PDBMAP"),
    (0x1168, "S_INLINEES"),
];

/// The name of a kind, `None` for one that is not known.
pub fn kind_name(kind: u16) -> Option<&'static str> {
    KINDS.binary_search_by_key(&kind, |k| k.0).ok().map(|i| KINDS[i].1)
}

/// An offset and the section after it, as most records have them.
fn place(c: &mut Cur) -> Result<Place> {
    let offset = c.u32()?;
    Ok(Place { section: c.u16()?, offset })
}

fn range(c: &mut Cur) -> Result<Option<(Place, u16)>> {
    Ok(Some((place(c)?, c.u16()?)))
}

/// The symbol of a record: its kind and the bytes after it. `None`: a kind with nothing the
/// program uses, or one that is not known (`kind_name`).
pub fn parse(kind: u16, bytes: &[u8]) -> Result<Option<Symbol>> {
    let c = &mut Cur::new(bytes);
    // the kinds with a length before the name instead of a zero after it
    let st = matches!(kind, 0x0206..=0x100f);
    Ok(Some(match kind {
        0x0006 | 0x114e | 0x114f => Symbol::End,
        0x100a | 0x100b | 0x110f | 0x1110 | 0x1146 | 0x1147 | 0x1155 | 0x1156 => {
            let (parent, end) = (c.u32()?, c.u32()?);
            c.skip(4)?; // the next function
            let len = c.u32()?;
            c.skip(8)?; // the first and the last address with the frame set up
            Symbol::Function {
                global: matches!(kind, 0x100b | 0x1110 | 0x1147),
                id: matches!(kind, 0x1146 | 0x1147 | 0x1156),
                parent,
                end,
                len,
                ty: c.u32()?,
                at: place(c)?,
                flags: c.u8()?,
                name: c.name(st)?,
            }
        }
        0x0206 | 0x1102 => {
            let (parent, end) = (c.u32()?, c.u32()?);
            c.skip(4)?;
            let (at, len) = (place(c)?, c.u16()?);
            c.skip(1)?; // the kind of thunk
            Symbol::Thunk { parent, end, at, len, name: c.name(st)? }
        }
        0x0207 | 0x1103 => {
            Symbol::Block { parent: c.u32()?, end: c.u32()?, len: c.u32()?, at: place(c)?, name: c.name(st)? }
        }
        0x114d | 0x115d => Symbol::InlineSite { parent: c.u32()?, end: c.u32()?, inlinee: c.u32()? },
        0x0209 | 0x1105 => Symbol::Label { at: place(c)?, flags: c.u8()?, name: c.name(st)? },
        0x1007 | 0x1008 | 0x100e | 0x100f | 0x110c | 0x110d | 0x1112 | 0x1113 => Symbol::Data {
            global: matches!(kind, 0x1008 | 0x100f | 0x110d | 0x1113),
            thread: matches!(kind, 0x100e | 0x100f | 0x1112 | 0x1113),
            ty: c.u32()?,
            at: place(c)?,
            name: c.name(st)?,
        },
        0x1009 | 0x110e => Symbol::Public { flags: c.u32()?, at: place(c)?, name: c.name(st)? },
        0x1003 | 0x1108 => Symbol::Udt { ty: c.u32()?, name: c.name(st)? },
        0x1002 | 0x1107 => Symbol::Constant { ty: c.u32()?, value: super::types::numeric(c)?, name: c.name(st)? },
        0x1012 => {
            // the frame's size, the padding and its offset, the saved registers, the handler
            c.skip(22)?;
            Symbol::Frame { flags: c.u32()? }
        }
        0x1006 | 0x110b => Symbol::BaseRelative { offset: c.u32()? as i32, ty: c.u32()?, name: c.name(st)? },
        0x100d | 0x1111 => {
            Symbol::RegisterRelative { offset: c.u32()? as i32, ty: c.u32()?, register: c.u16()?, name: c.name(st)? }
        }
        0x1001 | 0x1106 => Symbol::Register { ty: c.u32()?, register: c.u16()?, name: c.name(st)? },
        0x113e => Symbol::Local { ty: c.u32()?, flags: c.u16()?, name: c.name(st)? },
        0x1141 => {
            let register = c.u16()?;
            c.skip(2)?;
            Symbol::Range { home: Home::Register(register), range: range(c)? }
        }
        0x1142 => Symbol::Range { home: Home::Frame(c.u32()? as i32), range: range(c)? },
        0x1143 => {
            let register = c.u16()?;
            c.skip(6)?;
            Symbol::Range { home: Home::Part(register), range: range(c)? }
        }
        0x1144 => Symbol::Range { home: Home::Frame(c.u32()? as i32), range: None },
        0x1145 => {
            let (register, part) = (c.u16()?, c.u16()? >> 4);
            let offset = c.u32()? as i32;
            let home = if part == 0 { Home::RegisterRelative { register, offset } } else { Home::Other };
            Symbol::Range { home, range: range(c)? }
        }
        0x113f | 0x1140 => Symbol::Range { home: Home::Other, range: None },
        0x1125..=0x1129 => {
            c.skip(4)?;
            Symbol::Reference { offset: c.u32()?, module: c.u16()?, name: c.name(st)? }
        }
        _ => return Ok(None),
    }))
}

/// The records of a run of symbols: the offset of each in its stream, its kind and its bytes.
/// `base`: the offset of the first. It ends at a record that is cut short.
pub fn records(data: &[u8], base: usize) -> impl Iterator<Item = (u32, u16, &[u8])> {
    let mut o = 0;
    std::iter::from_fn(move || {
        let (at, b) = (o, data.get(o..o + 4)?);
        let len = usize::from(u16::from_le_bytes([b[0], b[1]]));
        let bytes = data.get(o + 4..o + 2 + len)?;
        o += 2 + len;
        Some(((base + at) as u32, u16::from_le_bytes([b[2], b[3]]), bytes))
    })
}
