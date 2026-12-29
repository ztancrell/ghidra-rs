//! The classes of a program by its RTTI, as text (`analyze --classes`): each class with its base
//! classes, its vftables and their functions. Not Java's: it has the structures only.

use super::rtti::{Kind, Program, Rtti, Rtti3, VfTable};
use super::Image;
use std::collections::{BTreeMap, HashMap};
use std::fmt::Write;

/// The bases of a class as its array has them: each class with all of its own bases behind it.
const DEEPEST: usize = 32;

/// One block of lines for each type descriptor, by address; `name` names a function:
///
/// ```text
/// class outer::Derived
///   type 00403140, hierarchy 00402240, multiple virtual
///   base Base +0x8
///     base Root virtual, vbptr +0x4, vbtable +0x4
///   vftable 00402450 +0x0, 2 functions
///     00401030 FUN_00401030
/// ```
///
/// A base is at an offset in the object, or, a virtual one, where the vbtable that the object points
/// to at `vbptr` says at `vbtable`. A vftable is that of the part of the object at its offset.
pub fn write(img: &Image, rtti: &Rtti, name: &dyn Fn(u64) -> String) -> String {
    let px = Program::new(img, &|_, _| false);
    let class = |rtti0: u64| {
        let label = rtti.labels.get(&rtti0).and_then(|l| l.last());
        label.map_or_else(|| px.name(rtti0), |l| rtti.namespaces[l.ns].join("::"))
    };
    let at = |kind: Kind| rtti.data.iter().filter(move |d| *d.1 == kind).map(|d| *d.0);
    // the class of a hierarchy is the first of its bases
    let mut hierarchies: HashMap<u64, u64> = HashMap::new();
    for rtti3 in at(Kind::ClassHierarchyDescriptor) {
        let mut model = Rtti3::new(rtti3, false);
        if let Ok(Some(own)) = model.array(&px).and_then(|a| a.class(&px)) {
            hierarchies.entry(own.at).or_insert(rtti3);
        }
    }
    let mut tables: BTreeMap<u64, Vec<&VfTable>> = BTreeMap::new();
    for t in &rtti.tables {
        if let Some(rtti0) = px.reference(t.locator + 12) {
            tables.entry(rtti0).or_default().push(t);
        }
    }
    let mut out = String::from("ghidra-rs-classes 1\n");
    for rtti0 in at(Kind::TypeDescriptor) {
        let _ = write!(out, "class {}\n  type {rtti0:08x}", class(rtti0));
        let mut bases = String::new();
        if let Some(&rtti3) = hierarchies.get(&rtti0) {
            let attributes = px.int(rtti3 + 4).unwrap_or(0);
            let multiple = if attributes & 1 != 0 { ", multiple" } else { "" };
            let of_virtual = if attributes & 2 != 0 { ", virtual" } else { "" };
            let _ = write!(out, ", hierarchy {rtti3:08x}{multiple}{of_virtual}");
            write_bases(&px, rtti3, &class, &mut bases);
        }
        out.push('\n');
        out.push_str(&bases);
        for t in tables.get(&rtti0).into_iter().flatten() {
            let offset = px.int(t.locator + 4).unwrap_or(0);
            let s = if t.count == 1 { "" } else { "s" };
            let _ = writeln!(out, "  vftable {:08x} +{offset:#x}, {} function{s}", t.at, t.count);
            for i in 0..t.count {
                if let Some(f) = px.absolute(t.at + px.ptr * u64::from(i)) {
                    let _ = writeln!(out, "    {f:08x} {}", name(f));
                }
            }
        }
    }
    out
}

fn write_bases(px: &Program, rtti3: u64, class: &dyn Fn(u64) -> String, out: &mut String) {
    let mut model = Rtti3::new(rtti3, false);
    let Ok(bases) = model.array(px).and_then(|a| a.bases(px)) else { return };
    // the ends of the classes this one is a base of
    let mut open: Vec<usize> = Vec::new();
    for (i, base) in bases.iter().enumerate() {
        while open.last().is_some_and(|&end| end <= i) {
            open.pop();
        }
        let depth = open.len().min(DEEPEST);
        let [contained, m, p, v, attributes] = [4, 8, 12, 16, 20].map(|o| px.int(base.at + o).unwrap_or(0));
        open.push((i + 1).saturating_add(usize::try_from(contained).unwrap_or(0)));
        let Some(rtti0) = px.reference(base.at).filter(|_| i > 0) else { continue };
        // private or protected (clang's IsPrivate)
        let private = if attributes & 4 != 0 { " private" } else { "" };
        let _ = write!(out, "{:1$}base {2}{private}", "", 2 * depth, class(rtti0));
        let _ = match p {
            -1 => writeln!(out, " +{m:#x}"),
            // a virtual base itself, not a base of one
            _ if attributes & 0x10 != 0 => writeln!(out, " virtual, vbptr +{p:#x}, vbtable +{v:#x}"),
            _ => writeln!(out, " +{m:#x} in a virtual one, vbptr +{p:#x}, vbtable +{v:#x}"),
        };
    }
}

/// `--rtti`: every structure the RTTI analyzer laid down, one a line: its address, size and data-type,
/// its symbol, its plate comment and its end-of-line comment, with tabs between them (a line break is
/// `\n`), then the error bookmarks; as tools/ghidra/DumpRtti.java writes them for Java. A last line
/// `ended` tells where the analyzer ended early.
pub fn dump(img: &Image, rtti: &Rtti) -> String {
    let ptr = img.ptr_size().into();
    let mut out = String::new();
    let line = |t: Option<&String>| t.map_or(String::new(), |t| t.replace('\n', "\\n"));
    for (&at, &kind) in &rtti.data {
        let ty = match kind {
            Kind::TypeDescriptor => "TypeDescriptor".to_string(),
            Kind::TypeName(n) => format!("char[{n}]"),
            Kind::CompleteObjectLocator => "RTTICompleteObjectLocator".into(),
            Kind::ClassHierarchyDescriptor => "RTTIClassHierarchyDescriptor".into(),
            Kind::BaseClassArray(n) if ptr == 4 => format!("RTTIBaseClassDescriptor *[{n}]"),
            Kind::BaseClassArray(n) => format!("RTTIBaseClassDescriptor *32 __((image-base-relative))[{n}]"),
            Kind::BaseClassDescriptor => "RTTIBaseClassDescriptor".into(),
            Kind::VfTable(n) => format!("pointer[{n}]"),
            Kind::Pointer => "pointer".into(),
        };
        let label = rtti.labels.get(&at).and_then(|l| l.last());
        let label = label.map_or(String::new(), |l| format!("{}::{}", rtti.namespaces[l.ns].join("::"), l.name));
        let (plate, eol) = (line(rtti.plates.get(&at)), line(rtti.eol_comments.get(&at)));
        let _ = writeln!(out, "{at:08x} {} {ty}\t{label}\t{plate}\t{eol}", kind.size(ptr));
    }
    for (at, text) in &rtti.notes {
        let _ = writeln!(out, "bookmark {at:08x} {text}");
    }
    if let Some((at, why)) = &rtti.ended {
        let _ = writeln!(out, "ended {at:08x} {why}");
    }
    out
}
