//! `ghidra-rs pdb <file>`: what the reader finds in a PDB, one record a line. The fields are the ones
//! of `llvm-pdbutil dump`, in its order, for `tools/pdb-check.sh`.
use super::symbols::{self, Place, Symbol};
use super::types::{self, Field, Numeric, Type, Types, Udt, UdtKind};
use super::Pdb;
use std::collections::BTreeMap;
use std::fmt::Write;

/// The records of each kind, and the number of those that could not be read.
#[derive(Default)]
struct Counts {
    kinds: BTreeMap<u16, usize>,
    damaged: usize,
}

fn index(ty: u32) -> String {
    if ty == 0 {
        "-".into()
    } else {
        format!("0x{ty:04X}")
    }
}

fn number(n: &Numeric) -> String {
    match n {
        Numeric::Int(n) => n.to_string(),
        Numeric::Other(k) => format!("number:{k:#x}"),
    }
}

fn place(at: Place) -> String {
    format!("{:04}:{:04}", at.section, at.offset)
}

fn udt(u: &Udt) -> String {
    let mut s = u.name.clone();
    if let Some(n) = &u.unique {
        let _ = write!(s, " {n}");
    }
    let (fields, derived) = (index(u.fields), index(u.derived));
    let _ = match u.kind {
        UdtKind::Enum => write!(s, " {fields} {derived}"),
        UdtKind::Union => write!(s, " {fields} {}", u.size),
        _ => write!(s, " {} {derived} {fields} {}", index(u.vshape), u.size),
    };
    s
}

fn vftable(offset: Option<u32>) -> i64 {
    offset.map_or(-1, i64::from)
}

fn field(f: &Field) -> String {
    match f {
        Field::Base { of, offset } => format!("LF_BCLASS {} {offset}", index(*of)),
        Field::VirtualBase { of, pointer, pointer_offset, index: i, direct } => {
            let kind = if *direct { "LF_VBCLASS" } else { "LF_IVBCLASS" };
            format!("{kind} {} {} {pointer_offset} {i}", index(*of), index(*pointer))
        }
        Field::Member { ty, offset, name } => format!("LF_MEMBER {name} {} {offset}", index(*ty)),
        Field::StaticMember { ty, name } => format!("LF_STMEMBER {name} {}", index(*ty)),
        Field::VftPointer { ty, .. } => format!("LF_VFUNCTAB {}", index(*ty)),
        Field::Enumerate { value, name } => format!("LF_ENUMERATE {name} {}", number(value)),
        Field::Method { ty, vftable: v, name, .. } => format!("LF_ONEMETHOD {name} {} {}", index(*ty), vftable(*v)),
        Field::Overloaded { count, list, name } => format!("LF_METHOD {name} {count} {}", index(*list)),
        Field::Nested { ty, name } => format!("LF_NESTTYPE {name} {}", index(*ty)),
        Field::Friend { ty } => format!("LF_FRIENDCLS {}", index(*ty)),
        Field::More(ty) => format!("LF_INDEX {}", index(*ty)),
    }
}

fn type_text(t: &Type) -> String {
    let list = |v: &[u32]| v.iter().map(|t| index(*t)).collect::<Vec<_>>().join(" ");
    match t {
        Type::Modifier { of, .. } | Type::Alias { of, .. } => index(*of),
        Type::Pointer { to, attrs, .. } => {
            let mode = match attrs >> 5 & 7 {
                0 => "pointer",
                1 => "ref",
                2 => "data member pointer",
                3 => "member fn pointer",
                4 => "rvalue ref",
                _ => "?",
            };
            let kind = match attrs & 0x1f {
                10 => "ptr32",
                12 => "ptr64",
                _ => "?",
            };
            format!("{} {mode} {kind}", index(*to))
        }
        Type::Procedure { ret, args, .. } => format!("{} {}", index(*ret), index(*args)),
        Type::MemberFunction { ret, class, this, args, adjust, .. } => {
            format!("{} {} {} {} {adjust}", index(*ret), index(*args), index(*class), index(*this))
        }
        Type::ArgList(v) | Type::Items { items: v, .. } => list(v),
        Type::FieldList(v) => v.iter().map(field).collect::<Vec<_>>().join(" "),
        Type::Bitfield { of, len, pos } => format!("{} {pos} {len}", index(*of)),
        Type::MethodList(v) => {
            v.iter().map(|(_, ty, o)| format!("{} {}", index(*ty), vftable(*o))).collect::<Vec<_>>().join(" ")
        }
        Type::Array { element, index: i, size, name } => format!("{name} {size} {} {}", index(*i), index(*element)),
        Type::Udt(u) => udt(u),
        Type::VtShape(_) | Type::Label(_) | Type::Precompiled => String::new(),
        Type::Vftable { class, base, offset, names } => {
            format!("{} {} {offset} {}", index(*class), index(*base), names.join(" "))
        }
        Type::StringId { parts, text } => format!("{} {text}", index(*parts)),
        Type::FuncId { scope, ty, name } => format!("{name} {} {}", index(*ty), index(*scope)),
        Type::MemberFuncId { class, ty, name } => format!("{name} {} {}", index(*ty), index(*class)),
        Type::UdtLine { udt, file, line, .. } => format!("{} {file} {line}", index(*udt)),
        Type::TypeServer { age, name } => format!("{name} {age}"),
    }
}

fn symbol_text(s: &Symbol) -> String {
    let name = s.name().unwrap_or_default();
    match s {
        Symbol::Function { parent, end, len, ty, at, .. } => {
            format!("{name} {parent} {end} {} {len} {}", place(*at), index(*ty))
        }
        Symbol::Thunk { parent, end, len, at, .. } => format!("{name} {parent} {end} {len} {}", place(*at)),
        Symbol::Block { parent, end, len, at, .. } => format!("{name} {parent} {end} {len} {}", place(*at)),
        Symbol::Label { at, .. } => format!("{name} {}", place(*at)),
        Symbol::Data { ty, at, .. } => format!("{name} {} {}", index(*ty), place(*at)),
        Symbol::Public { at, .. } => format!("{name} {}", place(*at)),
        Symbol::Udt { ty, .. } => format!("{name} {}", index(*ty)),
        Symbol::Constant { ty, value, .. } => format!("{name} {} {}", index(*ty), number(value)),
        Symbol::BaseRelative { offset, ty, .. } => format!("{name} {} {offset}", index(*ty)),
        Symbol::RegisterRelative { offset, ty, .. } => format!("{name} {} {offset}", index(*ty)),
        Symbol::Register { ty, .. } | Symbol::Local { ty, .. } => format!("{name} {}", index(*ty)),
        Symbol::Reference { module, offset, .. } => format!("{name} {module} {offset}"),
        Symbol::InlineSite { .. } | Symbol::End | Symbol::Frame { .. } | Symbol::Range { .. } => String::new(),
    }
}

fn type_records(out: &mut String, tag: &str, types: &Types, counts: &mut Counts) {
    for ty in types.indices() {
        let Some((kind, bytes)) = types.raw(ty) else { continue };
        *counts.kinds.entry(kind).or_default() += 1;
        let text = match types::parse(kind, bytes) {
            Ok(Some(t)) => type_text(&t),
            Ok(None) => "not known".into(),
            Err(e) => {
                counts.damaged += 1;
                format!("damaged: {e}")
            }
        };
        let kind = types::kind_name(kind).map_or(format!("{kind:#06x}"), String::from);
        let _ = writeln!(out, "{tag} 0x{ty:04X} {kind} {} {text}", bytes.len() + 4);
    }
}

fn symbol_record(out: &mut String, tag: &str, (at, kind, bytes): (u32, u16, &[u8]), counts: &mut Counts) {
    *counts.kinds.entry(kind).or_default() += 1;
    let text = match symbols::parse(kind, bytes) {
        Ok(s) => s.as_ref().map(symbol_text).unwrap_or_default(),
        Err(e) => {
            counts.damaged += 1;
            format!("damaged: {e}")
        }
    };
    let kind = symbols::kind_name(kind).map_or(format!("{kind:#06x}"), String::from);
    let _ = writeln!(out, "{tag} {at} {kind} {} {text}", bytes.len() + 4);
}

fn count_text(out: &mut String, what: &str, counts: &Counts, name: fn(u16) -> Option<&'static str>) {
    let unknown: usize = counts.kinds.iter().filter(|(k, _)| name(**k).is_none()).map(|(_, n)| n).sum();
    let total: usize = counts.kinds.values().sum();
    let _ = writeln!(out, "# {what}: {total}, not known: {unknown}, damaged: {}", counts.damaged);
    for (kind, n) in &counts.kinds {
        let kind = name(*kind).map_or(format!("{kind:#06x}"), String::from);
        let _ = writeln!(out, "#   {n} {kind}");
    }
}

/// The records of a PDB, and the number of each kind.
pub fn dump(pdb: &Pdb) -> String {
    let mut out = format!("# version {}, {}, machine {:#x}\n", pdb.version, pdb.identity, pdb.machine);
    let (mut kinds, mut syms) = (Counts::default(), Counts::default());
    type_records(&mut out, "T", &pdb.types, &mut kinds);
    type_records(&mut out, "I", &pdb.ids, &mut kinds);
    for (tag, list) in [("G", &pdb.globals), ("P", &pdb.publics)] {
        for &at in list {
            match pdb.symbol(at) {
                Some((kind, bytes)) => symbol_record(&mut out, tag, (at, kind, bytes), &mut syms),
                None => syms.damaged += 1,
            }
        }
    }
    for (i, m) in pdb.modules.iter().enumerate() {
        let _ = writeln!(out, "M {i:04} {}", m.name);
        m.records().for_each(|r| symbol_record(&mut out, &format!("S{i:04}"), r, &mut syms));
        match pdb.lines(m) {
            Ok(lines) => lines.iter().for_each(|l| {
                let _ = writeln!(out, "L{i:04} {} {} {} {}", place(l.at), l.len, l.line, l.file);
            }),
            Err(e) => {
                let _ = writeln!(out, "# the lines of {}: {e}", m.name);
            }
        }
    }
    for s in &pdb.sections {
        let _ = writeln!(out, "H {} {:#x} {:#x}", s.name, s.address, s.size);
    }
    count_text(&mut out, "types", &kinds, types::kind_name);
    count_text(&mut out, "symbols", &syms, symbols::kind_name);
    pdb.notes.iter().for_each(|n| {
        let _ = writeln!(out, "# left out: {n}");
    });
    out
}
