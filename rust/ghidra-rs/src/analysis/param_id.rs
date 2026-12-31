//! Ghidra's analyzer "Decompiler Parameter ID" (`DecompilerFunctionAnalyzer`,
//! `DecompilerParameterIdCmd`): on a small PE every function without a signature of its own is
//! decompiled, callees before callers, and the parameters and the return value found in it become
//! its prototype, which the decompile of a caller then reads.
//!
//! It works on the facts of the program (`factsout::export_analyzed`) and gives them back with
//! the new `func` records. A function whose decompile fails keeps its record and is counted.

use super::image::Format;
use super::{Analysis, Flow, Image};
use crate::decomp::{Found, ParamFinder};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt::Write as _;

/// From this many bytes of memory on, the analyzer is off.
const MAX_MEMORY: u64 = 2 * 1024 * 1024;

/// What the analyzer did.
#[derive(Debug, Default)]
pub(crate) struct Report {
    /// the functions with a prototype saved
    saved: usize,
    /// those with a signature already, or whose record is not derived: left alone, as Java leaves
    /// a signature of a source above ANALYSIS
    signed: usize,
    /// the saved ones that call, directly or not, one of `failed`: their callee has no prototype as in Java
    on_failed: usize,
    /// those the decompiler failed on, with its error, and those with a record of a form `with_prototype`
    /// does not read: they keep the record they had
    failed: Vec<(u64, String)>,
}

impl std::fmt::Display for Report {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Report { saved, signed, on_failed, failed } = self;
        write!(
            f,
            "Decompiler Parameter ID: {saved} prototypes saved ({on_failed} call a function not decompiled), {signed} functions with a signature, \
             {} not decompiled",
            failed.len()
        )?;
        let mut why: BTreeMap<String, Vec<u64>> = BTreeMap::new();
        for (at, e) in failed {
            why.entry(without_addresses(e)).or_default().push(*at);
        }
        for (e, at) in why {
            write!(f, "\n  {} not decompiled, the first 0x{:x}: {e}", at.len(), at[0])?;
        }
        Ok(())
    }
}

/// An error without the addresses in it, to group by.
fn without_addresses(e: &str) -> String {
    let words = e.split(' ').map(|w| if w.starts_with("0x") { "0x..." } else { w });
    words.collect::<Vec<_>>().join(" ")
}

/// `DecompilerFunctionAnalyzer.getDefaultEnablement`: a PE of less than 2 MiB of memory. `teb` is the
/// size of the block the TEB analyzer adds.
pub(crate) fn enabled(img: &Image, teb: u64) -> bool {
    let memory: u64 = img.sections.iter().map(|s| s.data.len() as u64).sum();
    img.format == Format::Pe && memory + teb < MAX_MEMORY
}

/// Runs the analyzer on the facts `text`. `thunks`: each thunk with the function at the end of its chain,
/// none for an external one. Gives the facts back with the prototypes found.
pub(crate) fn run(
    img: &Image,
    an: &Analysis,
    cspec: &str,
    thunks: &HashMap<u64, Option<u64>>,
    text: &str,
) -> Result<(String, Report), String> {
    let arch = super::hooks::decomp_arch(img, cspec)?;
    let mut finder = ParamFinder::new(arch, text.to_string()).map_err(|e| e.to_string())?;
    let mut thunks_of: HashMap<u64, Vec<u64>> = HashMap::new();
    for (&thunk, &end) in thunks {
        thunks_of.entry(end.unwrap_or(thunk)).or_default().push(thunk);
    }
    let mut report = Report::default();
    let mut records: HashMap<u64, String> = HashMap::new();
    let (calls, starts) = call_graph(img, an, thunks, &tail_calls(text));
    let mut on_failed: HashSet<u64> = HashSet::new();
    for f in callees_first(&calls, &starts) {
        if finder.record(f).is_none_or(has_signature) {
            report.signed += 1;
            continue;
        }
        let found = match finder.find(f) {
            Ok(found) => found,
            Err(e) => {
                report.failed.push((f, e.to_string()));
                on_failed.insert(f);
                continue;
            }
        };
        // a thunk has the prototype of its function
        let of_f = thunks_of.get(&f).into_iter().flatten();
        // one without a record has none to change, one with a signature of its own keeps it
        let of_f = of_f.filter(|&&t| finder.record(t).is_some_and(|xml| !has_signature(xml)));
        let changed = std::iter::once(f).chain(of_f.copied());
        let new: Result<Vec<(u64, String)>, u64> = changed
            .map(|at| {
                let xml = finder.record(at).and_then(|xml| with_prototype(xml, at, &found, img.ptr_size()));
                xml.map(|xml| (at, xml)).ok_or(at)
            })
            .collect();
        let new = match new {
            Ok(new) => new,
            // the function and its thunks keep their records: none of them is changed without the others
            Err(at) => {
                report.failed.push((f, format!("the func record of 0x{at:x} is not of the form factsout.rs writes")));
                on_failed.insert(f);
                continue;
            }
        };
        for (at, xml) in new {
            finder.set_record(at, &xml);
            records.insert(at, xml);
        }
        report.saved += 1;
        if callees(&calls, f).any(|c| on_failed.contains(c)) {
            on_failed.insert(f);
            report.on_failed += 1;
        }
    }
    Ok((replace_records(text, &records), report))
}

/// The facts with the `func` records of `records` in place of theirs.
fn replace_records(text: &str, records: &HashMap<u64, String>) -> String {
    let mut out = String::with_capacity(text.len() + text.len() / 8);
    for line in text.lines() {
        let entry = line.strip_prefix("func\t").and_then(|l| l.split('\t').next());
        match entry.and_then(|a| u64::from_str_radix(a, 16).ok()).and_then(|a| Some((a, records.get(&a)?))) {
            Some((a, xml)) => {
                let _ = writeln!(out, "func\t{a:x}\t{xml}");
            }
            None => {
                out.push_str(line);
                out.push('\n');
            }
        }
    }
    out
}

/// Whether a `func` record has a signature of its own (Java: a signature source other than DEFAULT).
fn has_signature(xml: &str) -> bool {
    [" cat=\"0\"", " voidlock=\"true\"", "<returnsym typelock=\"true\""].iter().any(|lock| xml.contains(lock))
}

/// The jumps that are calls to Ghidra, by their `override` records: `InstructionDB.setFlowOverride` turns their
/// references into call references.
fn tail_calls(text: &str) -> HashSet<u64> {
    let records = text.lines().filter_map(|l| l.strip_prefix("override\t")?.split('\t').next());
    records.filter_map(|a| u64::from_str_radix(a, 16).ok()).collect()
}

/// The functions with a body that are no thunks, each with those it calls, and the start points of the graph:
/// the entry points and the functions nothing calls.
fn call_graph(
    img: &Image,
    an: &Analysis,
    thunks: &HashMap<u64, Option<u64>>,
    tails: &HashSet<u64>,
) -> (BTreeMap<u64, Vec<u64>>, BTreeSet<u64>) {
    let mut called: HashSet<u64> = HashSet::new();
    let mut calls: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
    for (&f, body) in &an.bodies {
        let mut targets: Vec<u64> = Vec::new();
        for a in body {
            let Some(i) = an.insns.get(a) else { continue };
            if tails.contains(a) || matches!(i.flow, Flow::Call | Flow::CallInd) {
                // the target of an indirect call too, where the analysis found it
                targets.extend(i.target.or(i.computed));
                targets.extend(an.call_refs.get(a).into_iter().flatten());
            }
        }
        called.extend(&targets);
        if !thunks.contains_key(&f) {
            let ends = targets.iter().filter_map(|t| thunks.get(t).copied().unwrap_or(Some(*t)));
            calls.insert(f, ends.collect());
        }
    }
    let exported: HashSet<u64> = img.exports.iter().map(|e| e.0).chain(img.entry).collect();
    let starts = calls.keys().copied().filter(|f| exported.contains(f) || !called.contains(f)).collect();
    (calls, starts)
}

/// Port of `AcyclicCallGraphBuilder` with the queue that runs its graph (`ConcurrentGraphQ`): depth
/// first from the start points, then from the lowest function left, each function after those it calls
/// but for a call back to one still open, which is dropped.
///
/// Java takes the start points in the order of a `HashSet` and runs independent functions at the same time,
/// so which call of a cycle it drops is not determined there. Here the start points go by address.
fn callees_first(calls: &BTreeMap<u64, Vec<u64>>, starts: &BTreeSet<u64>) -> Vec<u64> {
    let mut order = Vec::with_capacity(calls.len());
    let mut seen: HashSet<u64> = HashSet::new();
    for &root in starts.iter().chain(calls.keys()) {
        if !seen.insert(root) {
            continue;
        }
        // the open functions, each with the callees it still has to visit
        let mut open = vec![(root, callees(calls, root))];
        while let Some((f, left)) = open.last_mut() {
            match left.next() {
                Some(&c) if calls.contains_key(&c) && seen.insert(c) => open.push((c, callees(calls, c))),
                Some(_) => {}
                None => {
                    order.push(*f);
                    open.pop();
                }
            }
        }
    }
    order
}

fn callees(calls: &BTreeMap<u64, Vec<u64>>, f: u64) -> std::slice::Iter<'_, u64> {
    calls.get(&f).map_or(&[][..], |c| c).iter()
}

/// The `func` record `xml` of the function at `entry` with the prototype `found`
/// (`HighFunctionDBUtil.commitParamsToDatabase` with COMMIT_NO_VOID: a `void` result keeps the return
/// value the function has). The stack variables stay but for those a parameter lies on.
fn with_prototype(xml: &str, entry: u64, found: &Found, ptr: u32) -> Option<String> {
    let (head, rest) = xml.split_once("<symbollist")?;
    let (symbols, rest) = match rest.strip_prefix("/>") {
        Some(rest) => ("", rest),
        None => rest.strip_prefix('>')?.split_once("</symbollist>")?,
    };
    let (middle, rest) = rest.split_once("<prototype extrapop=\"")?;
    let (tag, rest) = rest.split_once('>')?;
    let (ret, tail) = rest.split_once("</returnsym>")?;
    let (extrapop, _) = tag.split_once('"')?;

    let mut out = format!("{head}<symbollist>");
    for (k, p) in found.params.iter().enumerate() {
        let this = if p.this { " thisptr=\"true\"" } else { "" };
        let range = match p.space.as_str() {
            "stack" => "<rangelist/>".to_string(),
            _ => format!("<rangelist><range space=\"ram\" first=\"0x{0:x}\" last=\"0x{0:x}\"/></rangelist>", entry - 1),
        };
        let _ = write!(
            out,
            "<mapsym><symbol name=\"{}\" typelock=\"true\" namelock=\"true\" merge=\"false\"{this} cat=\"0\" \
             index=\"0x{k:x}\">{}</symbol><addr space=\"{}\" offset=\"0x{:x}\" size=\"{}\"/>{range}</mapsym>",
            crate::factsout::esc(&p.name),
            p.ty,
            p.space,
            p.offset,
            p.size
        );
    }
    for local in symbols.split_inclusive("</mapsym>").filter(|l| !under_parameter(l, found)) {
        out.push_str(local);
    }
    out.push_str("</symbollist>");
    let mut out = out.replace("<symbollist></symbollist>", "<symbollist/>");

    // DecompilerParameterIdCmd.checkModelNameConsistency: a `__stdcall` that pops nothing
    let pops_nothing = extrapop.parse() == Ok(ptr);
    let model = match found.model.as_str() {
        "__stdcall" if pops_nothing && !found.params.is_empty() => "__cdecl",
        m => m,
    };
    let void = if found.params.is_empty() { " voidlock=\"true\"" } else { "" };
    // of the function itself: a prototype found does not change them
    let kept = |attribute: &'static str| if tag.contains(attribute) { attribute } else { "" };
    let (inline, noreturn) = (kept(" inline=\"true\""), kept(" noreturn=\"true\""));
    let custom = if found.custom { " custom=\"true\"" } else { "" };
    // in the order of `FunctionPrototype.encode`
    let _ = write!(
        out,
        "{middle}<prototype extrapop=\"{extrapop}\" model=\"{model}\" modellock=\"true\"{void}{inline}{noreturn}{custom}>"
    );
    match &found.ret {
        Some(r) => out.push_str(&format!("<returnsym typelock=\"true\">{r}")),
        None => out.push_str(ret),
    }
    Some(out + "</returnsym>" + tail)
}

/// Whether the stack variable `local` (a `<mapsym>`) lies on a parameter.
fn under_parameter(local: &str, found: &Found) -> bool {
    let place = || {
        let (offset, rest) = local.split_once("<addr space=\"stack\" offset=\"0x")?.1.split_once("\" size=\"")?;
        let size: u64 = rest.split('"').next()?.parse().ok()?;
        Some((u64::from_str_radix(offset, 16).ok()?, size))
    };
    let Some((offset, size)) = place() else { return false };
    let mut stack = found.params.iter().filter(|p| p.space == "stack");
    stack.any(|p| offset < p.offset.saturating_add(p.size.into()) && p.offset < offset.saturating_add(size))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::tests::bare;

    /// A callee reached only through a register, where the analysis found it, comes before its caller.
    #[test]
    fn the_target_of_an_indirect_call_comes_first() {
        let insns = [(0x10, Flow::CallInd, None), (0x11, Flow::Return, None), (0x20, Flow::Return, None)];
        let (mut an, _) = bare(&insns, &[]);
        an.bodies = BTreeMap::from([(0x10, [0x10, 0x11].into()), (0x20, [0x20].into())]);
        let order = |an: &Analysis| {
            let (calls, starts) = call_graph(&Image::default(), an, &HashMap::new(), &HashSet::new());
            callees_first(&calls, &starts)
        };
        assert_eq!(order(&an), [0x10, 0x20]);
        an.call_refs.insert(0x10, [0x20].into());
        assert_eq!(order(&an), [0x20, 0x10]);
    }

    /// The attributes of a prototype come in Java's order (`FunctionPrototype.encode`), and those of the
    /// function itself stay.
    #[test]
    fn the_attributes_of_a_prototype_in_javas_order() {
        let old = "<symbollist/><prototype extrapop=\"8\" model=\"unknown\" inline=\"true\" noreturn=\"true\">\
                   <returnsym><addr/><void/></returnsym></prototype>";
        let found = Found { model: "__fastcall".into(), params: Vec::new(), ret: None, custom: true };
        let new = with_prototype(old, 0x1000, &found, 8).unwrap();
        let tag =
            "<prototype extrapop=\"8\" model=\"__fastcall\" modellock=\"true\" voidlock=\"true\" inline=\"true\" \
                   noreturn=\"true\" custom=\"true\"><returnsym><addr/><void/>";
        assert!(new.contains(tag), "{new}");
    }
}
