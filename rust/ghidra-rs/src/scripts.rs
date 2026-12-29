//! Writers that reproduce the output files of the mercs2 Ghidra scripts
//! (tools/ghidra/ExportFunctions.java and ExportGaps.java) from an `Analysis`.

use crate::analysis::{Analysis, Image};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::Write;

// ExportFunctions.LUA_MARKERS
const LUA_MARKERS: [&str; 5] = [
    "attempt to %s a %s value",
    "attempt to compare two %s values",
    "attempt to compare %s with %s",
    "C stack overflow",
    "%s expected, got %s",
];

fn quote(s: &str) -> String {
    format!("\"{}\"", s.replace('"', "\"\""))
}

/// MSVC qualified name `a@b@c@@` -> `c::b::a`, with simple template arguments.
/// Returns the name and the rest of the input.
fn qualified(s: &str) -> Option<(String, &str)> {
    let mut parts = Vec::new();
    let mut rest = s;
    while !rest.starts_with('@') {
        let (part, r) = component(rest)?;
        parts.push(part);
        rest = r;
    }
    parts.reverse();
    Some((parts.join("::"), &rest[1..]))
}

fn component(s: &str) -> Option<(String, &str)> {
    if let Some(t) = s.strip_prefix("?$") {
        let i = t.find('@')?;
        let mut args = Vec::new();
        let mut rest = &t[i + 1..];
        while !rest.starts_with('@') {
            let (arg, r) = template_arg(rest)?;
            args.push(arg);
            rest = r;
        }
        return Some((format!("{}<{}>", &t[..i], args.join(",")), &rest[1..]));
    }
    let i = s.find('@')?;
    Some((s[..i].to_string(), &s[i + 1..]))
}

fn template_arg(s: &str) -> Option<(String, &str)> {
    let simple = [
        ("H", "int"),
        ("I", "unsigned_int"),
        ("M", "float"),
        ("N", "double"),
        ("_N", "bool"),
        ("D", "char"),
        ("E", "unsigned_char"),
    ];
    if let Some(r) = s.strip_prefix('V').or_else(|| s.strip_prefix('U')) {
        return qualified(r);
    }
    if let Some(r) = s.strip_prefix("$0") {
        // encoded integer: digit 0-9 means 1-10, else hex letters A-P ending in '@'
        let c = r.chars().next()?;
        if let Some(d) = c.to_digit(10) {
            return Some(((d + 1).to_string(), &r[1..]));
        }
        let end = r.find('@')?;
        let v = r[..end].bytes().fold(0u64, |v, b| v * 16 + (b - b'A') as u64);
        return Some((v.to_string(), &r[end + 1..]));
    }
    simple.iter().find(|(k, _)| s.starts_with(k)).map(|(k, v)| (v.to_string(), &s[k.len()..]))
}

/// The name the Demangler analyzer leaves on a function's symbol (`mdmang::microsoft_demangle`
/// at a function; `DemangledObject.applyTo`: its namespaces' and its safe
/// names, as `getName(true)` shows them), else the symbol's own name (where Java returns `null`
/// or fails). `bits`: the size of the program's addresses, which decides what a C name is
/// (`MDObjectC`: `_initterm` is `initterm` in a 32-bit program and stays in a 64-bit one). An
/// error where the conversion is not ported.
pub fn demangle(sym: &str, bits: u32) -> std::io::Result<String> {
    let ctx = crate::mdmang::Context { arch: bits, is_function: true };
    Ok(match crate::mdmang::microsoft_demangle(sym, ctx) {
        Ok(Some(d)) => d.qualified_name().unwrap_or_else(|| sym.to_string()),
        Err(e) if e.is_not_ported() => return Err(std::io::Error::other(format!("{sym}: {e}"))),
        _ => sym.to_string(),
    })
}

/// RTTI: vftable address -> owning class, from MSVC CompleteObjectLocators.
pub fn vftables(img: &Image) -> BTreeMap<u64, String> {
    let class = |name: String| {
        let mangled = name.strip_prefix(".?AV").or_else(|| name.strip_prefix(".?AU"))?;
        Some(qualified(mangled)?.0)
    };
    vftable_types(img).into_iter().filter_map(|(v, (_, name))| Some((v, class(name)?))).collect()
}

/// RTTI: vftable address -> the type descriptor (RTTI 0) its CompleteObjectLocator names and
/// that descriptor's name (`.?AVname@@`), for the descriptors of a class or a struct.
pub fn vftable_types(img: &Image) -> BTreeMap<u64, (u64, String)> {
    let mut out = BTreeMap::new();
    let Some(rdata) = img.section(".rdata") else { return out };
    for o in (0..rdata.data.len().saturating_sub(4)).step_by(4) {
        let slot = rdata.addr + o as u64;
        let Some(col) = img.read_u32(slot) else { continue };
        if img.block_of(col.into()).map(|s| s.name.as_str()) != Some(".rdata") || img.read_u32(col.into()) != Some(0) {
            continue;
        }
        let Some(td) = img.read_u32((col + 12).into()) else { continue };
        let Some(sec) = img.block_of((td + 8).into()) else { continue };
        let start = (u64::from(td) + 8 - sec.addr) as usize;
        let name: Vec<u8> = sec.data[start..].iter().take_while(|&&b| b != 0).take(512).copied().collect();
        let Ok(name) = std::str::from_utf8(&name) else { continue };
        if name.starts_with(".?AV") || name.starts_with(".?AU") {
            out.insert(slot + 4, (td.into(), name.to_string()));
        }
    }
    out
}

/// The function whose body holds each instruction (lowest entry wins where bodies overlap).
pub(crate) fn containing(an: &Analysis) -> HashMap<u64, u64> {
    let mut m = HashMap::new();
    for (&f, body) in &an.bodies {
        for &a in body {
            m.entry(a).or_insert(f);
        }
    }
    m
}

/// tools/ghidra/ExportFunctions.java: one CSV row per function in .text. A PRX also gets a row
/// for each function at an import stub (the `.sceStub.text.*` sections), named as the import.
/// `fid`: the functions Function ID marked (`fid::apply`), with the names it applied.
/// A function of the PDB has its name there, with its namespaces.
pub fn export_functions(
    img: &Image,
    an: &Analysis,
    fid: &BTreeMap<u64, crate::fid::Applied>,
    out: &mut dyn Write,
) -> std::io::Result<usize> {
    let owner = containing(an);
    // getCalledFunctions counts every call reference to a function entry, so also the
    // COMPUTED_CALL of an indirect call whose target constant propagation found.
    let callee = |i: &crate::analysis::Ins| {
        an.call_target(img, i)
            .or(i.computed.filter(|t| i.flow == crate::analysis::Flow::CallInd && an.funcs.contains(t)))
    };
    // vftable slots -> class; a walk stops at the next labelled or referenced slot
    let tables = vftables(img);
    let mut labelled: HashSet<u64> = an.insns.values().flat_map(|i| i.refs.iter().copied()).collect();
    labelled.extend(tables.keys().flat_map(|&v| [v, v - 4]));
    let mut vclass: HashMap<u64, &str> = HashMap::new();
    for (&v, cls) in &tables {
        for i in 0..4096u32 {
            let slot = v + 4 * u64::from(i);
            if i > 0 && labelled.contains(&slot) {
                break;
            }
            match img.read_u32(slot) {
                Some(t) if an.is_text(t.into()) => {
                    vclass.entry(t.into()).or_insert(cls);
                }
                _ => break,
            }
        }
    }
    // functions that reference a Lua runtime message (by the string's start address)
    let mut lua_strings = HashSet::new();
    for s in img.sections.iter().filter(|s| s.name != ".text") {
        for m in LUA_MARKERS {
            let hits = s.data.windows(m.len()).enumerate().filter(|(_, w)| *w == m.as_bytes());
            for (i, _) in hits {
                let start = s.data[..i].iter().rposition(|&b| b == 0).map_or(0, |z| z + 1);
                lua_strings.insert(s.addr + start as u64);
            }
        }
    }
    let mut lua = HashSet::new();
    let mut callers: HashMap<u64, HashSet<u64>> = HashMap::new();
    for (&a, i) in &an.insns {
        let Some(&f) = owner.get(&a) else { continue };
        if i.refs.iter().any(|r| lua_strings.contains(r)) {
            lua.insert(f);
        }
        if let Some(t) = callee(i) {
            callers.entry(t).or_default().insert(f);
        }
    }
    let exports: HashMap<u64, &str> = img.exports.iter().map(|(a, n)| (*a, n.as_str())).collect();
    writeln!(out, "address,size,name,exported,fid,vtable_class,lua,callees,callers,data_refs")?;
    let mut n = 0;
    for (&f, body) in &an.bodies {
        let stub = img.imports.get(&f).filter(|_| img.format == crate::analysis::Format::Prx);
        if !an.is_text(f) && stub.is_none() {
            continue;
        }
        let callees: HashSet<u64> = body.iter().filter_map(|a| callee(&an.insns[a])).collect();
        // Ghidra's references to code constants (`PUSH offset callback`) are data references too
        let data_refs: usize = body.iter().map(|a| an.insns[a].refs.len() + an.insns[a].code_imms.len()).sum();
        let debug = crate::factsout::pdb_function_name(img, f);
        let name = match (exports.get(&f), fid.get(&f)) {
            _ if debug.is_some() => debug.unwrap_or_default(),
            (Some(s), _) => demangle(s, 8 * img.ptr_size())?,
            (None, Some(a)) if a.conflict => a.name.clone(),
            (None, Some(a)) => demangle(&a.name, 8 * img.ptr_size())?,
            _ => stub.map_or(String::new(), |(_, n)| n.clone()),
        };
        writeln!(
            out,
            "0x{f:08x},{},{},{},{},{},{},{},{},{}",
            an.body_size(f),
            quote(&name),
            exports.contains_key(&f) as u8,
            fid.contains_key(&f) as u8,
            quote(vclass.get(&f).copied().unwrap_or("")),
            lua.contains(&f) as u8,
            callees.len(),
            callers.get(&f).map_or(0, |c| c.len()),
            data_refs
        )?;
        n += 1;
    }
    Ok(n)
}

/// tools/ghidra/ExportGaps.java: .text ranges outside every function body.
/// Returns (covered, total) .text bytes.
pub fn export_gaps(img: &Image, an: &Analysis, out: &mut dyn Write) -> std::io::Result<(u64, u64)> {
    let total = (an.text_end - an.text_start) as usize;
    let mut covered = vec![false; total];
    for body in an.bodies.values() {
        for &a in body.iter().filter(|&&a| an.is_text(a)) {
            let o = (a - an.text_start) as usize;
            covered[o..o + an.insns[&a].len as usize].fill(true);
        }
    }
    let text = img.section(".text").expect(".text");
    writeln!(out, "address,size,class")?;
    let mut o = 0;
    while o < total {
        if covered[o] {
            o += 1;
            continue;
        }
        let start = o;
        while o < total && !covered[o] {
            o += 1;
        }
        let bytes = &text.data[start..o];
        let addr = an.text_start + start as u64;
        let class = if bytes.iter().all(|&b| b == 0 || b == 0x90 || b == 0xcc) {
            "padding"
        } else if addr.is_multiple_of(4)
            && bytes.len().is_multiple_of(4)
            && bytes.chunks(4).all(|c| img.block_of(u32::from_le_bytes(c.try_into().unwrap()).into()).is_some())
        {
            "table"
        } else {
            "unexamined"
        };
        writeln!(out, "0x{addr:08x},{},{class}", o - start)?;
    }
    let n = covered.iter().filter(|&&c| c).count() as u64;
    Ok((n, total as u64))
}

/// tools/ghidra/DumpPurges.java: one line per function, in address order: entry, purge
/// (2147483647 unknown), thunked entry (`-`; `EXTERNAL` for a jump through an import slot,
/// whose thunked function Ghidra keeps in its EXTERNAL block, and for a function at an import
/// stub of a PRX, where Java, which reads no import of a PRX, has `-`), body min, body max,
/// address count, no-return.
pub fn dump_purges(img: &Image, an: &Analysis, out: &mut dyn Write) -> std::io::Result<usize> {
    for (&f, body) in &an.bodies {
        let slot = an
            .slot_thunk(f)
            .or((img.format == crate::analysis::Format::Prx).then_some(f))
            .filter(|s| img.imports.contains_key(s));
        let thunk = match (an.thunk_of.get(&f), slot) {
            (Some(t), _) => format!("{t:08x}"),
            (None, Some(_)) => "EXTERNAL".into(),
            (None, None) => "-".into(),
        };
        let noreturn = an.is_noreturn(f) || slot.is_some_and(|s| an.noreturn.contains(&s));
        let min = body.first().copied().unwrap_or(f);
        let max = body.last().map_or(f, |a| a + an.insns[a].len as u64 - 1);
        let purge = an.callee_purges.get(&f).map_or(i64::from(i32::MAX), |&p| i64::from(p));
        writeln!(out, "{f:08x} {purge} {thunk} {min:08x} {max:08x} {} {noreturn}", an.body_size(f))?;
    }
    Ok(an.bodies.len())
}

/// The references the instructions make besides their direct flows, one line each, for
/// `tools/refs-diff.sh` (`tools/ghidra/DumpReferences.java` is the Java side): from, to and the
/// class of the reference type: `RW` (READ, WRITE, INDIRECTION: `Ins` does not tell them apart),
/// `DATA` (DATA, PARAM), `CALL` and `JUMP` (the computed ones). A flow into an import goes to
/// `EXTERNAL:<name>`.
pub fn dump_references(img: &Image, an: &Analysis, out: &mut dyn Write) -> std::io::Result<usize> {
    use crate::analysis::Flow;
    let mut n = 0;
    for (&a, i) in &an.insns {
        let mut rows: BTreeSet<(String, &str)> = BTreeSet::new();
        for t in i.refs.iter().chain(&i.rw).chain(&i.code_imms) {
            rows.insert((format!("{t:08x}"), if i.rw.contains(t) { "RW" } else { "DATA" }));
        }
        let kind = if i.flow == Flow::CallInd || an.call_return(a, i) { "CALL" } else { "JUMP" };
        let through = i.slot.and_then(|s| match (img.imports.get(&s), img.got_external.get(&s)) {
            (_, Some(t)) => Some(format!("{t:08x}")),
            (Some((_, name)), None) => Some(format!("EXTERNAL:{name}")),
            _ => img.read_ptr(s).filter(|&t| img.block_of(t).is_some_and(|b| b.exec)).map(|t| format!("{t:08x}")),
        });
        if matches!(i.flow, Flow::CallInd | Flow::JumpInd) {
            let cases = an.tables.get(&a).into_iter().flatten().chain(&i.computed).map(|t| format!("{t:08x}"));
            rows.extend(cases.chain(through).map(|t| (t, kind)));
        }
        n += rows.len();
        for (to, class) in rows {
            writeln!(out, "{a:08x} {to} {class}")?;
        }
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::demangle;

    /// A C name by the size of the program: `MDObjectC` takes the `_` of `__cdecl` off in a
    /// 32-bit program only.
    #[test]
    fn a_c_name_in_32_and_64_bits() {
        assert_eq!(demangle("_initterm", 32).unwrap(), "initterm");
        assert_eq!(demangle("_initterm", 64).unwrap(), "_initterm");
    }
}
