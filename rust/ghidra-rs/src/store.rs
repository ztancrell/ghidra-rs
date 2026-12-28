//! The project store: the edits a project keeps on top of ghidra-rs's analysis, as one plain
//! text file that diffs in git (DESIGN.md, Decided 2026-11-15). Every run analyses from scratch;
//! `Store::apply` then lays the edits over the result. A `Project` is an analysis with its
//! store: each edit through it changes both, and `Project::finish` proves that the store alone
//! gives the same program again. See rust/README.md "Project store".
//!
//! One record per line, fields separated by one space, addresses as `0x%08x`: 8 hex
//! digits, or more (up to 16) for an address past 32 bits; a stack offset has 8. The first line
//! names the binary and the seed set the store was made on (FNV-1a 64 hashes, `Basis`). The
//! records that change what disassembly decodes or reads (`clear`, `noreturn`, `code`,
//! `switch`, `override`) follow in the order the edits made them, since their order matters;
//! the ones that only set the final state (`function`, `body`, `thunk`) come last, sorted by
//! address within a kind. `apply` replays the file from top to bottom.
//!
//! ```text
//! ghidra-rs-store 2 binary 0x<16 hex> seeds 0x<16 hex>
//! clear <first>-<last>               instructions overlapping the range are removed
//! noreturn <addr> on|off             the no-return flag of a function (or import slot)
//! noreturn <addr> end <end>          the flag is that of <end>, which a start pattern marked and <addr> was made
//!                                    a thunk of: while it is, the records before this one say nothing of it
//! switch <jump> <target>...          the targets of a computed jump
//! code <addr>                        disassemble from here (flow is followed)
//! override <addr> call_return|none   the flow override of an instruction
//! function <entry> create|remove     a function analysis lacks, or one it has
//! body <entry> <first>-<last>...     a fixed body in place of the flow from the entry
//! thunk <entry> off|<target>         the function is (not) a thunk
//! name <entry> <name>                the function's name (console `rename`)
//! var <entry> <from> <to>            the variable the decompiler names <from> is named <to>
//! proto <entry> <declaration>        the function's locked prototype (console `retype` of a parameter)
//! local <entry> <stack offset> <type> <name>   a locked stack local (console `retype` of a local)
//! comment <addr> <text>              a pre comment at the address (console `comment`)
//! ```
//!
//! The last three are the decompiler's edits (`crate::console`): the final state, sorted like
//! `function`, after it. `apply` does not read them.

use crate::analysis::{Analysis, Flow, Image, Ins};
use crate::sleigh::Sleigh;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt::Write as _;

const MAGIC: &str = "ghidra-rs-store";
const VERSION: &str = "2";

/// What a store was made on: FNV-1a 64 of the binary's bytes, and of the seed set the analysis
/// ran with (a byte for `--functions-from`, then the seeds sorted, without repeats). A store
/// applied to another binary or seed set would edit a program it was never proven on.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct Basis {
    pub binary: u64,
    pub seeds: u64,
}

impl Basis {
    pub fn new(binary: &[u8], seeds: &[u64], exact: bool) -> Basis {
        const START: u64 = 0xcbf2_9ce4_8422_2325;
        let fnv = |h: u64, b: &u8| (h ^ u64::from(*b)).wrapping_mul(0x0000_0100_0000_01b3);
        let mut s = seeds.to_vec();
        s.sort_unstable();
        s.dedup();
        // a seed below 4 GiB hashes as its four bytes, as before the analysis kept 64-bit addresses
        let bytes = |&a: &u64| u32::try_from(a).map_or(a.to_le_bytes().to_vec(), |a| a.to_le_bytes().to_vec());
        let seeds: Vec<u8> = s.iter().flat_map(bytes).collect();
        Basis { binary: binary.iter().fold(START, fnv), seeds: seeds.iter().fold(fnv(START, &u8::from(exact)), fnv) }
    }
}

/// A record whose place among the others matters: replayed in edit order.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Step {
    Clear(u64, u64),
    NoReturn(u64, bool),
    /// a function made a thunk of one that a start pattern marked, and that end (`noreturn <addr> end <end>`)
    NoReturnEnd(u64, u64),
    Code(u64),
    Switch(u64, Vec<u64>),
    /// true: CALL_RETURN, false: none
    Override(u64, bool),
    /// `CreateFunctionCmd.fixupFunctionBody` (`edit reflow`, a script's fixup): the body is
    /// computed again from the flow
    Reflow(u64),
}

#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub struct Store {
    pub basis: Basis,
    /// in edit order
    pub steps: Vec<Step>,
    /// true: create, false: remove
    pub functions: BTreeMap<u64, bool>,
    pub bodies: BTreeMap<u64, Vec<(u64, u64)>>,
    pub thunks: BTreeMap<u64, Option<u64>>,
    /// function names (`name`)
    pub names: BTreeMap<u64, String>,
    /// (function, the decompiler's name) -> the name given (`var`)
    pub vars: BTreeMap<(u64, String), String>,
    /// function -> its locked prototype, a declaration (`proto`; console `retype` of a parameter)
    pub protos: BTreeMap<u64, String>,
    /// (function, stack offset) -> a locked local declared `<type> <name>` (`local`; console
    /// `retype` of a local)
    pub locals: BTreeMap<(u64, u32), String>,
    /// pre comments (`comment`)
    pub comments: BTreeMap<u64, String>,
}

impl std::fmt::Display for Store {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let ranges = |r: &[(u64, u64)]| r.iter().fold(String::new(), |s, (a, b)| s + &format!(" 0x{a:08x}-0x{b:08x}"));
        let Basis { binary, seeds } = self.basis;
        writeln!(f, "{MAGIC} {VERSION} binary 0x{binary:016x} seeds 0x{seeds:016x}")?;
        for step in &self.steps {
            match step {
                Step::Clear(lo, hi) => writeln!(f, "clear{}", ranges(&[(*lo, *hi)]))?,
                Step::NoReturn(a, on) => writeln!(f, "noreturn 0x{a:08x} {}", if *on { "on" } else { "off" })?,
                Step::NoReturnEnd(a, e) => writeln!(f, "noreturn 0x{a:08x} end 0x{e:08x}")?,
                Step::Code(a) => writeln!(f, "code 0x{a:08x}")?,
                Step::Switch(a, targets) => {
                    let t = targets.iter().fold(String::new(), |s, t| s + &format!(" 0x{t:08x}"));
                    writeln!(f, "switch 0x{a:08x}{t}")?
                }
                Step::Override(a, on) => {
                    writeln!(f, "override 0x{a:08x} {}", if *on { "call_return" } else { "none" })?
                }
                Step::Reflow(a) => writeln!(f, "reflow 0x{a:08x}")?,
            }
        }
        for (a, create) in &self.functions {
            writeln!(f, "function 0x{a:08x} {}", if *create { "create" } else { "remove" })?;
        }
        for (a, r) in &self.bodies {
            writeln!(f, "body 0x{a:08x}{}", ranges(r))?;
        }
        for (a, t) in &self.thunks {
            writeln!(f, "thunk 0x{a:08x} {}", t.map_or("off".into(), |t| format!("0x{t:08x}")))?;
        }
        for (a, n) in &self.names {
            writeln!(f, "name 0x{a:08x} {n}")?;
        }
        for ((a, from), to) in &self.vars {
            writeln!(f, "var 0x{a:08x} {from} {to}")?;
        }
        for (a, d) in &self.protos {
            writeln!(f, "proto 0x{a:08x} {d}")?;
        }
        for ((a, off), d) in &self.locals {
            writeln!(f, "local 0x{a:08x} 0x{off:08x} {d}")?;
        }
        for (a, t) in &self.comments {
            writeln!(f, "comment 0x{a:08x} {t}")?;
        }
        Ok(())
    }
}

impl Store {
    /// An empty store for the analysis of `basis`.
    pub fn new(basis: Basis) -> Store {
        Store { basis, ..Store::default() }
    }

    /// Reads the text of a store. Anything it does not know is an error, never skipped.
    pub fn parse(text: &str) -> Result<Store, String> {
        let mut lines = text.lines().enumerate();
        let first: Vec<&str> = lines.next().map_or("", |l| l.1).split(' ').collect();
        let hash =
            |t: &str| t.strip_prefix("0x").filter(|h| h.len() == 16).and_then(|h| u64::from_str_radix(h, 16).ok());
        let basis = match first.as_slice() {
            [MAGIC, VERSION, "binary", b, "seeds", s] => hash(b).zip(hash(s)),
            _ => None,
        };
        let Some((binary, seeds)) = basis else {
            return Err(format!(
                "not a project store this version reads: the first line must be `{MAGIC} {VERSION} binary 0x<16 hex> \
                 seeds 0x<16 hex>` (a version 1 store names no binary: make it again)"
            ));
        };
        let mut s = Store::new(Basis { binary, seeds });
        for (n, line) in lines {
            let err = |why: &str| format!("line {}: {why}: {line}", n + 1);
            let addr = |t: &str| {
                // as Display writes it: 8 digits, or more past 32 bits and then no leading zero
                let one_spelling = |h: &&str| h.len() == 8 || (9..=16).contains(&h.len()) && !h.starts_with('0');
                let digits = |h: &&str| h.bytes().all(|b| b.is_ascii_hexdigit());
                let hex = t.strip_prefix("0x").filter(one_spelling).filter(digits);
                hex.and_then(|h| u64::from_str_radix(h, 16).ok()).ok_or_else(|| err("bad address"))
            };
            let range = |t: &str| -> Result<(u64, u64), String> {
                let (a, b) = t.split_once('-').ok_or_else(|| err("bad range"))?;
                let r = (addr(a)?, addr(b)?);
                if r.0 > r.1 {
                    return Err(err("bad range"));
                }
                Ok(r)
            };
            let fields: Vec<&str> = line.split(' ').collect();
            let step = match fields.as_slice() {
                ["clear", r] => Some(range(r).map(|(lo, hi)| Step::Clear(lo, hi))?),
                ["noreturn", a, v @ ("on" | "off")] => Some(Step::NoReturn(addr(a)?, *v == "on")),
                ["noreturn", a, "end", e] => Some(Step::NoReturnEnd(addr(a)?, addr(e)?)),
                ["switch", a, t @ ..] if !t.is_empty() => {
                    Some(Step::Switch(addr(a)?, t.iter().map(|t| addr(t)).collect::<Result<_, _>>()?))
                }
                ["code", a] => Some(Step::Code(addr(a)?)),
                ["override", a, v @ ("call_return" | "none")] => Some(Step::Override(addr(a)?, *v == "call_return")),
                ["reflow", a] => Some(Step::Reflow(addr(a)?)),
                _ => None,
            };
            if let Some(step) = step {
                if !(s.functions.is_empty() && s.bodies.is_empty() && s.thunks.is_empty()) {
                    return Err(err("an ordered record after the function, body and thunk records"));
                }
                s.steps.push(step);
                continue;
            }
            let fresh = match fields.as_slice() {
                ["function", a, v @ ("create" | "remove")] => s.functions.insert(addr(a)?, *v == "create").is_none(),
                ["body", a, r @ ..] if !r.is_empty() => {
                    let body = r.iter().map(|r| range(r)).collect::<Result<_, _>>()?;
                    s.bodies.insert(addr(a)?, body).is_none()
                }
                ["thunk", a, "off"] => s.thunks.insert(addr(a)?, None).is_none(),
                ["thunk", a, t] => s.thunks.insert(addr(a)?, Some(addr(t)?)).is_none(),
                ["name", a, n] if is_name(n) => s.names.insert(addr(a)?, n.to_string()).is_none(),
                ["var", a, from, to] if is_name(from) && is_name(to) => {
                    s.vars.insert((addr(a)?, from.to_string()), to.to_string()).is_none()
                }
                ["proto", a, d @ ..] if !d.is_empty() => s.protos.insert(addr(a)?, d.join(" ")).is_none(),
                ["local", a, off, d @ ..] if !d.is_empty() => {
                    let off = u32::try_from(addr(off)?).map_err(|_| err("a stack offset past 32 bits"))?;
                    s.locals.insert((addr(a)?, off), d.join(" ")).is_none()
                }
                ["comment", a, t @ ..] if !t.is_empty() => s.comments.insert(addr(a)?, t.join(" ")).is_none(),
                _ => return Err(err("unknown record")),
            };
            if !fresh {
                return Err(err("a second record of this kind for the address"));
            }
        }
        Ok(s)
    }

    pub fn load(path: &str) -> Result<Store, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
        Store::parse(&text).map_err(|e| format!("{path}: {e}"))
    }

    /// Writes the store to `<path>.part` and renames it over `path`, so a failed write leaves
    /// the old store whole (as `edit` does).
    pub fn save(&self, path: &str) -> Result<(), String> {
        let part = format!("{path}.part");
        std::fs::write(&part, self.to_string()).map_err(|e| format!("{part}: {e}"))?;
        std::fs::rename(&part, path).map_err(|e| format!("{path}: {e}"))
    }

    /// An error unless the store was made on `basis`: the same binary and seed set.
    pub fn check(&self, basis: Basis) -> Result<(), String> {
        let mut why = Vec::new();
        if self.basis.binary != basis.binary {
            why.push(format!("binary 0x{:016x}, the store's 0x{:016x}", basis.binary, self.basis.binary));
        }
        if self.basis.seeds != basis.seeds {
            why.push(format!("seed set 0x{:016x}, the store's 0x{:016x}", basis.seeds, self.basis.seeds));
        }
        match why.is_empty() {
            true => Ok(()),
            false => Err(format!("the store was made on another analysis: {}", why.join("; "))),
        }
    }

    /// Lays the edits over a fresh analysis, in the order of the file, and computes again the
    /// bodies the edits touch: of the functions the file makes, removes, gives a body or
    /// fixes up (`reflow`), and of the functions whose body holds an address it clears,
    /// overrides, gives a switch or makes a function entry, or a reference to a function whose
    /// no-return flag it sets. The other bodies stay as analysis set them.
    // ponytail: a touched body is the flow from its entry (`body_of`), not Java's
    // CreateFunctionCmd / fixupFunctionBody on the edited program A record that cannot hold when its turn comes (no instruction decodes at a
    /// `code`, `switch`, `override` or `function` address, a `body` or `thunk` of no function,
    /// a `thunk` whose thunked function is none, or thunks in a loop)
    /// is an error.
    pub fn apply(&self, an: &mut Analysis, img: &Image, sl: &Sleigh) -> Result<(), String> {
        let need_insn = |an: &Analysis, kind: &str, a: u64| match an.insns.contains_key(&a) {
            true => Ok(()),
            false => Err(format!("store: {kind} 0x{a:08x}: no instruction there")),
        };
        let mut touched: BTreeSet<u64> = BTreeSet::new();
        let mut reflowed: BTreeSet<u64> = BTreeSet::new();
        // the functions made, removed, marked or given another purge
        let mut moved: BTreeSet<u64> = self.functions.keys().chain(self.thunks.keys()).copied().collect();
        for step in &self.steps {
            match *step {
                Step::Clear(lo, hi) => touched.extend(clear_insns(an, lo, hi)),
                Step::NoReturn(a, on) => drop(if on { an.noreturn.insert(a) } else { an.noreturn.remove(&a) }),
                Step::NoReturnEnd(..) => {}
                Step::Code(a) => {
                    an.disassemble(img, sl, &[a], false);
                    need_insn(an, "code", a)?;
                }
                Step::Switch(a, ref targets) => {
                    need_insn(an, "switch", a)?;
                    touched.insert(a);
                    an.tables.insert(a, targets.clone());
                }
                Step::Override(a, on) => {
                    need_insn(an, "override", a)?;
                    touched.insert(a);
                    an.overrides.insert(a, on);
                }
                Step::Reflow(f) => drop(reflowed.insert(f)),
            }
        }
        for (&f, &create) in &self.functions {
            if create {
                need_insn(an, "function", f)?;
                an.funcs.insert(f);
            } else {
                an.funcs.remove(&f);
                an.unthunk(f);
            }
        }
        for (kind, f) in self.bodies.keys().map(|f| ("body", f)).chain(self.thunks.keys().map(|f| ("thunk", f))) {
            if !an.funcs.contains(f) {
                return Err(format!("store: {kind} 0x{f:08x}: no function there"));
            }
        }
        an.fixed_bodies = self.bodies.clone();
        an.thunks.clear();
        // the records hold together: the thunks of the analysis they replace make no loop with them
        an.thunk_of.retain(|f, _| !self.thunks.contains_key(f));
        for (&f, &t) in &self.thunks {
            an.set_thunk(img, f, t).map_err(|e| format!("store: {e}"))?;
            an.callee_purges.remove(&f); // its own again, or the new end's
        }
        // what a start pattern says of a function made, ahead of the marks: an edit's wins
        let made = self.functions.iter().filter(|f| *f.1).map(|f| *f.0).collect();
        an.start_at_made(img, sl, &made)?;
        // an `off` takes the mark of a start pattern with it, whatever the records after it say: `Project`
        // names every function whose mark it took, and gives none back (`create_function`)
        for step in &self.steps {
            if let Step::NoReturn(g, false) = *step {
                an.start_noreturn.remove(&g);
            }
        }
        // One flag for a function and its thunks: the last record of any of them, else the one a thunk
        // record brings in. A store `Project` wrote names every function whose mark changed, so this
        // changes nothing; one made by hand may name one of them.
        // lean: a `code` record between them sees the functions named only. Upgrade: the thunk records
        // among the ordered ones
        let mut marked: BTreeSet<u64> = BTreeSet::new();
        let mut done: BTreeSet<u64> = BTreeSet::new();
        for step in self.steps.iter().rev() {
            match *step {
                Step::NoReturn(f, on) => {
                    marked.insert(f);
                    if done.insert(an.thunked_end(f)) {
                        marked.extend(an.set_noreturn(f, on));
                    }
                }
                // while it is one of that end: a later record may say it is none, or another's
                Step::NoReturnEnd(f, e) if an.thunk_of.contains_key(&f) && an.thunked_end(f) == e => {
                    done.insert(e);
                }
                _ => {}
            }
        }
        for &f in self.thunks.keys() {
            if done.insert(an.thunked_end(f)) {
                marked.extend(an.flag_of_thunk(f).map(|on| an.set_noreturn(f, on)).unwrap_or_default());
            }
        }
        moved.extend(&marked);
        touched.extend(self.functions.keys());
        // the records' functions, the ones a script fixed up (`reflow`) and the ones holding a
        // touched address; removing a function re-flows no other body (FunctionManagerDB), nor does a
        // thunk mark
        let mut redo: BTreeSet<u64> =
            self.functions.keys().chain(self.bodies.keys()).chain(&reflowed).copied().collect();
        redo.extend(
            an.bodies.iter().filter(|(_, b)| touched.iter().any(|a| b.binary_search(a).is_ok())).map(|(&f, _)| f),
        );
        // what refers to a function marked, as `Project::set_noreturn` does
        if !marked.is_empty() {
            let refer = |&(&a, i): &(&u64, &Ins)| refs_from(an, a, i).iter().any(|r| marked.contains(&r.0));
            let from: HashSet<u64> = an.insns.iter().filter(refer).map(|(&a, _)| a).collect();
            redo.extend(an.bodies.iter().filter(|(_, b)| b.iter().any(|a| from.contains(a))).map(|(&f, _)| f));
        }
        for &f in &redo {
            if an.funcs.contains(&f) && an.insns.contains_key(&f) {
                let body = an.body_of(f);
                an.bodies.insert(f, body);
            } else {
                an.bodies.remove(&f);
                an.callee_purges.remove(&f);
            }
        }
        // Java's analyzers on what the edits changed: X86 Function Callee Purge, and Constant
        // Propagation, at the next `disassemble`
        redo.extend(self.thunks.keys());
        moved.extend(an.purges_after_edit(img, &redo));
        touched.extend(redo);
        an.walk_again(img, &touched, &moved);
        an.stack_purges(img);
        Ok(())
    }
}

/// The address ranges of these instructions, in address order: a body as a `body` record holds it.
fn ranges(an: &Analysis, insns: impl IntoIterator<Item = u64>) -> Vec<(u64, u64)> {
    let mut ranges: Vec<(u64, u64)> = Vec::new();
    for a in insns {
        let last = a + an.insns[&a].len as u64 - 1;
        match ranges.last_mut() {
            Some(r) if r.1 + 1 == a => r.1 = last,
            _ => ranges.push((a, last)),
        }
    }
    ranges
}

/// A name the store and the console take for a function or variable: a C identifier.
pub fn is_name(s: &str) -> bool {
    let mut c = s.chars();
    c.next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_') && c.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Ghidra's `clearListing(lo, hi)` for instructions: every one overlapping the range goes,
/// with its switch targets and flow override.
fn clear_insns(an: &mut Analysis, lo: u64, hi: u64) -> Vec<u64> {
    let before = an.insns.range(..lo).next_back().filter(|(&a, i)| a + i.len as u64 > lo);
    let from = before.map_or(lo, |(&a, _)| a);
    let gone: Vec<u64> = an.insns.range(from..=hi).map(|(&a, _)| a).collect();
    for a in &gone {
        an.insns.remove(a);
        an.call_refs.remove(a);
        an.jump_refs.remove(a);
        an.jump_more.remove(a);
        an.tables.remove(a);
        an.overrides.remove(a);
    }
    gone
}

/// The kind of a reference, named as Ghidra's `RefType` prints it.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Ref {
    UnconditionalJump,
    ConditionalJump,
    ComputedJump,
    UnconditionalCall,
    ComputedCall,
    Data,
}

impl Ref {
    pub fn is_jump(self) -> bool {
        matches!(self, Ref::UnconditionalJump | Ref::ConditionalJump | Ref::ComputedJump)
    }

    pub fn is_flow(self) -> bool {
        self != Ref::Data
    }

    pub fn name(self) -> &'static str {
        match self {
            Ref::UnconditionalJump => "UNCONDITIONAL_JUMP",
            Ref::ConditionalJump => "CONDITIONAL_JUMP",
            Ref::ComputedJump => "COMPUTED_JUMP",
            Ref::UnconditionalCall => "UNCONDITIONAL_CALL",
            Ref::ComputedCall => "COMPUTED_CALL",
            Ref::Data => "DATA",
        }
    }
}

/// The references of the instruction at `a`: (to, kind).
fn refs_from(an: &Analysis, a: u64, i: &Ins) -> Vec<(u64, Ref)> {
    let mut out: Vec<(u64, Ref)> = Vec::new();
    match i.flow {
        Flow::Jump => out.extend(i.target.map(|t| (t, Ref::UnconditionalJump))),
        Flow::CondJump => out.extend(i.target.map(|t| (t, Ref::ConditionalJump))),
        Flow::Call => out.extend(i.target.map(|t| (t, Ref::UnconditionalCall))),
        Flow::JumpInd => match an.tables.get(&a) {
            Some(cases) => out.extend(cases.iter().map(|&t| (t, Ref::ComputedJump))),
            None => out.extend(i.computed.map(|t| (t, Ref::ComputedJump))),
        },
        Flow::CallInd => out.extend(i.computed.map(|t| (t, Ref::ComputedCall))),
        Flow::Fall | Flow::Return => {}
    }
    out.extend(i.refs.iter().chain(&i.code_imms).map(|&t| (t, Ref::Data)));
    out
}

/// An analysis with its store, edited together through Ghidra's script primitives.
pub struct Project<'a> {
    pub img: &'a Image,
    pub sl: &'a Sleigh,
    pub an: Analysis,
    pub store: Store,
    // ponytail: a Vec per instruction (about 100 MB on mercs2); a map of the shared ones only
    // if memory ever matters
    /// the functions whose body holds each instruction
    owners: HashMap<u64, Vec<u64>>,
    /// the references to each address, sorted: (from, kind)
    refs: HashMap<u64, Vec<(u64, Ref)>>,
}

impl<'a> Project<'a> {
    /// `an`: the analysis with `store` applied.
    pub fn new(img: &'a Image, sl: &'a Sleigh, an: Analysis, store: Store) -> Project<'a> {
        let mut p = Project { img, sl, an, store, owners: HashMap::new(), refs: HashMap::new() };
        for (&f, body) in &p.an.bodies {
            for &a in body {
                p.owners.entry(a).or_default().push(f);
            }
        }
        let all: Vec<u64> = p.an.insns.keys().copied().collect();
        p.index_refs(&all, true);
        for (&slot, &t) in &p.an.table_slots {
            p.refs.entry(t).or_default().push((slot, Ref::Data));
        }
        p.refs.values_mut().for_each(|v| v.sort_unstable());
        p
    }

    fn index_refs(&mut self, insns: &[u64], add: bool) {
        for &a in insns {
            for (to, kind) in refs_from(&self.an, a, &self.an.insns[&a]) {
                let v = self.refs.entry(to).or_default();
                match (v.binary_search(&(a, kind)), add) {
                    (Err(at), true) => v.insert(at, (a, kind)),
                    (Ok(at), false) => drop(v.remove(at)),
                    _ => {}
                }
            }
        }
    }

    /// `getReferencesTo(a)`, by source address. Fall-through is not a reference.
    pub fn refs_to(&self, a: u64) -> Vec<(u64, Ref)> {
        self.refs.get(&a).cloned().unwrap_or_default()
    }

    /// `getInstructionContaining(a)`: its address.
    pub fn insn_containing(&self, a: u64) -> Option<u64> {
        self.an.insns.range(..=a).next_back().filter(|(&s, i)| a < s + i.len as u64).map(|(&s, _)| s)
    }

    /// `getFunctionContaining(a)`. Bodies can share instructions here: the function starting
    /// at the instruction, else the lowest entry.
    pub fn function_containing(&self, a: u64) -> Option<u64> {
        let s = self.insn_containing(a)?;
        if self.an.funcs.contains(&s) {
            return Some(s);
        }
        self.owners.get(&s)?.iter().min().copied()
    }

    /// The functions whose bodies hold the instruction at `a`.
    pub fn owners_at(&self, a: u64) -> &[u64] {
        self.owners.get(&a).map_or(&[], |v| v)
    }

    /// The instruction has a CALL_RETURN flow override.
    pub fn call_return(&self, a: u64) -> bool {
        self.an.insns.get(&a).is_some_and(|i| self.an.call_return(a, i))
    }

    /// `getFlowType().isCall()`: a call, or a jump overridden to a call that returns.
    pub fn is_call(&self, a: u64) -> bool {
        let i = &self.an.insns[&a];
        matches!(i.flow, Flow::Call | Flow::CallInd) || i.flow == Flow::Jump && self.call_return(a)
    }

    /// `getFlowType().isJump()`.
    pub fn is_jump(&self, a: u64) -> bool {
        matches!(self.an.insns[&a].flow, Flow::Jump | Flow::CondJump | Flow::JumpInd) && !self.call_return(a)
    }

    /// `getFlows()`: the targets of the instruction's flow references.
    pub fn flows(&self, a: u64) -> Vec<u64> {
        let refs = refs_from(&self.an, a, &self.an.insns[&a]);
        refs.into_iter().filter(|r| r.1.is_flow()).map(|r| r.0).collect()
    }

    /// `getFallThrough()`.
    pub fn fallthrough(&self, a: u64) -> Option<u64> {
        let i = &self.an.insns[&a];
        let calls = matches!(i.flow, Flow::Call | Flow::CallInd);
        (i.falls_through() && !(calls && self.call_return(a))).then_some(a + i.len as u64)
    }

    /// `Function.getThunkedFunction`: the mark of the store, else derived: a body of one jump
    /// to a function or through an import slot; else the thunk analysis made (`Analysis::stored_thunk`).
    pub fn thunked(&self, f: u64) -> Option<u64> {
        if let Some(&t) = self.an.thunks.get(&f) {
            return t;
        }
        let one_jump = || {
            let [a] = self.an.bodies.get(&f)?.as_slice() else { return None };
            let i = &self.an.insns[a];
            match i.flow {
                Flow::Jump => i.target.filter(|t| *t != f && self.an.funcs.contains(t)),
                Flow::JumpInd => i.slot.filter(|s| self.img.imports.contains_key(s)),
                _ => None,
            }
        };
        one_jump().or_else(|| self.an.stored_thunk(f))
    }

    /// The bytes of a function's body (`getBody().getNumAddresses()`).
    pub fn body_bytes(&self, f: u64) -> u64 {
        self.an.bodies.get(&f).map_or(0, |b| b.iter().map(|a| self.an.insns[a].len as u64).sum())
    }

    /// Computes the bodies of `funcs` again and keeps `owners` in step.
    fn rebody(&mut self, funcs: impl IntoIterator<Item = u64>) {
        for f in funcs.into_iter().collect::<BTreeSet<u64>>() {
            for a in self.an.bodies.remove(&f).unwrap_or_default() {
                if let Some(v) = self.owners.get_mut(&a) {
                    v.retain(|g| *g != f);
                }
            }
            if self.an.funcs.contains(&f) {
                let body = self.an.body_of(f);
                for &a in &body {
                    self.owners.entry(a).or_default().push(f);
                }
                self.an.bodies.insert(f, body);
            }
        }
    }

    fn owners_of(&self, insns: impl IntoIterator<Item = u64>) -> Vec<u64> {
        insns.into_iter().flat_map(|a| self.owners.get(&a).cloned().unwrap_or_default()).collect()
    }

    /// The functions whose flow enters `a`: through a jump, or by falling into it.
    fn flowing_into(&self, a: u64) -> Vec<u64> {
        let jumps = self.refs_to(a).into_iter().filter(|r| r.1.is_jump()).map(|r| r.0);
        let before = self.an.insns.range(..a).next_back().filter(|(&s, i)| s + i.len as u64 == a).map(|(&s, _)| s);
        self.owners_of(jumps.chain(before))
    }

    /// `disassemble(a)`: true when an instruction starts at `a` afterwards.
    pub fn disassemble(&mut self, a: u64) -> bool {
        if self.an.insns.contains_key(&a) {
            return true;
        }
        let new = self.an.disassemble(self.img, self.sl, &[a], false);
        if !self.an.insns.contains_key(&a) {
            return false;
        }
        self.store.steps.push(Step::Code(a));
        self.index_refs(&new, true);
        let reached: Vec<u64> = new.iter().flat_map(|&n| self.flowing_into(n)).collect();
        self.rebody(reached);
        true
    }

    /// `clearListing(lo, hi)`.
    pub fn clear(&mut self, lo: u64, hi: u64) {
        let gone: Vec<u64> = match self.insn_containing(lo) {
            Some(first) => self.an.insns.range(first..=hi).map(|(&a, _)| a).collect(),
            None => self.an.insns.range(lo..=hi).map(|(&a, _)| a).collect(),
        };
        self.index_refs(&gone, false);
        let owners = self.owners_of(gone.iter().copied());
        if gone.is_empty() {
            return;
        }
        clear_insns(&mut self.an, lo, hi);
        self.store.steps.push(Step::Clear(lo, hi));
        self.rebody(owners);
    }

    /// `createFunction(a, null)`. False without an instruction at `a`: Java Ghidra makes a
    /// function of one undefined byte there, which this analysis cannot hold.
    pub fn create_function(&mut self, a: u64) -> bool {
        if !self.an.insns.contains_key(&a) {
            return false;
        }
        if self.an.funcs.insert(a) {
            // a `remove` record means analysis has the function: dropping the record brings it back
            let again = self.store.functions.remove(&a) == Some(false);
            if !again {
                self.store.functions.insert(a, true);
            }
            let split: BTreeSet<u64> = self.owners_of([a]).into_iter().chain([a]).collect();
            // CreateFunctionCmd.subtractBodyFromExisting (java:407-460): a body a record fixed loses what
            // the new function takes of it: from the new entry to the end of the new body where the owner
            // lies before, to the owner's entry where it lies behind. The flow gives the others theirs
            let end = self.an.body_of(a).last().copied().unwrap_or(a);
            for &g in split.iter().filter(|g| **g != a) {
                let Some(old) = self.an.fixed_bodies.get(&g).map(|_| self.an.body_of(g)) else { continue };
                let cut = if g < a { a..=end } else { a..=g - 1 };
                let body = ranges(&self.an, old.into_iter().filter(|i| !cut.contains(i)));
                if !body.is_empty() {
                    self.an.fixed_bodies.insert(g, body.clone());
                    self.store.bodies.insert(g, body);
                }
            }
            self.rebody(split.iter().copied());
            if again {
                // no record says it was gone, so its body and those it cuts are kept as they are made here: a
                // `body` record each, which no later edit of another function changes (Java's bodies are sets
                // of addresses; a replay's flow would run on the functions of the end)
                for &f in &split {
                    let body = ranges(&self.an, self.an.bodies.get(&f).into_iter().flatten().copied());
                    if !body.is_empty() {
                        self.an.fixed_bodies.insert(f, body.clone());
                        self.store.bodies.insert(f, body);
                    }
                }
            } else {
                // the label, the mark and the thunk of a start pattern, as `Store::apply` gives them: with the
                // function the thunk makes at its target, and less the mark an `off` before took
                let made = BTreeSet::from([a]);
                let funcs = self.an.start_potential.contains(&a).then(|| self.an.funcs.clone());
                let tried =
                    self.an.start_at_made(self.img, self.sl, &made).expect("the pattern files `Analysis::run` read");
                if self.store.steps.iter().any(|s| matches!(s, Step::NoReturn(g, false) if *g == a)) {
                    self.an.start_noreturn.remove(&a);
                }
                // the function a `thunk="true"` pattern made at the target has a record of its own: an edit
                // that takes the thunk off leaves it
                let new: Vec<u64> = funcs.iter().flat_map(|had| self.an.funcs.difference(had)).copied().collect();
                for &t in &new {
                    if self.store.functions.remove(&t) != Some(false) {
                        self.store.functions.insert(t, true);
                    }
                }
                if !new.is_empty() {
                    self.owners.clear();
                    for (&f, body) in &self.an.bodies {
                        for &i in body {
                            self.owners.entry(i).or_default().push(f);
                        }
                    }
                }
                // what the pattern's thunk command came to when it ran: Java's runs once, when the function
                // is added (FunctionStartAnalyzer.java:331-335), and a replay finds every function of the
                // edits there at once, so a record says it. An import's needs none
                for f in tried {
                    if !self.an.ext_thunks.contains_key(&f) && !self.an.thunks.contains_key(&f) {
                        let t = self.an.thunk_of.get(&f).copied();
                        self.set_thunk(f, t).expect("the thunk the pattern made");
                    }
                }
                // and the thunk its code made the function at the target (CreateFunctionCmd.resolveThunk)
                for &t in &new {
                    if let Some(&e) = self.an.thunk_of.get(&t).filter(|_| !self.an.thunks.contains_key(&t)) {
                        self.set_thunk(t, Some(e)).expect("the thunk its code made it");
                    }
                }
            }
            // the thunk its code makes it (CreateFunctionCmd.resolveThunk). Where analysis has the
            // function a record says what it is here; where not, one of a single jump needs none.
            // An import's needs none, the analysis keeps no link for it
            let (lone, t) = (self.thunked(a), self.an.thunk_target(a));
            if again && lone.is_none_or(|t| self.an.funcs.contains(&t)) || lone.is_none() && t.is_some() {
                let t = t.or(lone).filter(|&t| self.an.thunked_end(t) != a);
                self.set_thunk(a, t).expect("a function that makes no loop");
            }
        }
        true
    }

    /// `removeFunction(f)`: its marks in the store go with it.
    pub fn remove_function(&mut self, f: u64) {
        if !self.an.funcs.remove(&f) {
            return;
        }
        if self.store.functions.remove(&f) != Some(true) {
            self.store.functions.insert(f, false);
        } else {
            // an edit made it: the label and the mark its start pattern gave it go with it, as a replay
            // makes neither
            let made = self.an.start_made.remove(&f);
            if made.is_some() {
                self.an.start_potential.insert(f); // a match with no function, as before the edit
            }
            let (label, mark) = made.unwrap_or_default();
            if label {
                self.an.start_labels.remove(&f);
            }
            if mark {
                self.an.start_noreturn.remove(&f);
            }
        }
        self.store.bodies.remove(&f);
        self.store.thunks.remove(&f);
        self.an.fixed_bodies.remove(&f);
        self.an.thunks.remove(&f);
        // FunctionManagerDB.java:396: the first of its thunks goes with it. The others are plain functions
        // from here on, with a record that says so
        if let Some(first) = self.an.first_thunk(f) {
            self.an.thunk_of.remove(&first);
            self.remove_function(first);
        }
        let thunks: Vec<u64> = self.an.thunk_of.iter().filter(|(_, &t)| t == f).map(|(&g, _)| g).collect();
        for g in thunks.into_iter().filter(|g| self.an.funcs.contains(g)).collect::<Vec<u64>>() {
            self.set_thunk(g, None).expect("no thunk, no loop");
        }
        self.an.unthunk(f);
        // FunctionManagerDB.removeFunction deletes the function only: the bodies that jump or
        // fall into it stay as they are until a script fixes them up (`reflow`, `set_body`). A `body`
        // record each says so: a replay's flow would run on into the code of `f`
        for g in self.flowing_into(f).into_iter().collect::<BTreeSet<u64>>() {
            let body = ranges(&self.an, self.an.bodies.get(&g).into_iter().flatten().copied());
            if g != f && self.an.funcs.contains(&g) && !body.is_empty() {
                self.an.fixed_bodies.insert(g, body.clone());
                self.store.bodies.insert(g, body);
            }
        }
        self.rebody([f]);
    }

    /// `Function.setNoReturn`: on a thunk, the flag of the function at its end, and so of every
    /// thunk of that. A record for `f` and for each function whose mark changed, and a new body for
    /// the functions that refer to one of them.
    pub fn set_noreturn(&mut self, f: u64, on: bool) {
        let mut marked = BTreeSet::from([f]);
        marked.extend(self.an.set_noreturn(f, on));
        self.store.steps.extend(marked.iter().map(|&g| Step::NoReturn(g, on)));
        let from = marked.iter().flat_map(|&g| self.refs_to(g)).map(|r| r.0);
        self.rebody(self.owners_of(from));
    }

    /// `Instruction.setFlowOverride`: CALL_RETURN or NONE.
    pub fn set_override(&mut self, a: u64, call_return: bool) {
        self.an.overrides.insert(a, call_return);
        self.store.steps.push(Step::Override(a, call_return));
        self.rebody(self.owners_of([a]));
    }

    /// `Function.setThunkedFunction`.
    pub fn set_thunk(&mut self, f: u64, target: Option<u64>) -> Result<(), String> {
        self.an.set_thunk(self.img, f, target)?;
        self.store.thunks.insert(f, target);
        // a thunk has the flag of its end, whatever mark it had, and so have its own thunks
        let an = &self.an;
        if let Some(on) = an.flag_of_thunk(f) {
            let differs = |g: &u64| an.noreturn.contains(g) != on || !on && an.start_noreturn.contains(g);
            if an.flag_group(f).iter().any(differs) {
                self.set_noreturn(f, on);
            }
        } else {
            // a start pattern marked the end, and the flag stays: no older record of these may change it
            let group = an.flag_group(f);
            if self.store.steps.iter().any(|s| matches!(s, Step::NoReturn(g, _) if group.contains(g))) {
                self.store.steps.push(Step::NoReturnEnd(f, an.thunked_end(f)));
            }
        }
        Ok(())
    }

    /// `Function.setBody`: the body is these instructions, whatever the flow says. Java throws
    /// OverlappingFunctionException where the new body overlaps another function's; here
    /// bodies the flow derives may share instructions, so only the instructions the body gains
    /// are checked, and one another function holds is that error (nothing changes).
    pub fn set_body(&mut self, f: u64, insns: &BTreeSet<u64>) -> Result<(), String> {
        let old = self.an.bodies.get(&f).map_or(&[][..], Vec::as_slice);
        let taken =
            insns.iter().find(|a| old.binary_search(a).is_err() && self.owners_of([**a]).iter().any(|&g| g != f));
        if let Some(&a) = taken {
            let last = a + self.an.insns[&a].len as u64 - 1;
            return Err(format!("Unable to create function at {f:08x} due to overlap with range [{a:08x},{last:08x}]"));
        }
        let ranges = ranges(&self.an, insns.iter().copied());
        self.an.fixed_bodies.insert(f, ranges.clone());
        self.store.bodies.insert(f, ranges);
        self.rebody([f]);
        Ok(())
    }

    /// `CreateFunctionCmd.fixupFunctionBody`: the body is the flow from the entry again.
    pub fn reflow(&mut self, f: u64) {
        self.an.fixed_bodies.remove(&f);
        self.store.bodies.remove(&f);
        self.store.steps.push(Step::Reflow(f));
        self.rebody([f]);
    }

    /// COMPUTED_JUMP references from the jump at `a` to `targets`.
    pub fn set_switch(&mut self, a: u64, targets: Vec<u64>) {
        self.index_refs(&[a], false);
        self.an.tables.insert(a, targets.clone());
        self.store.steps.push(Step::Switch(a, targets));
        self.index_refs(&[a], true);
        self.rebody(self.owners_of([a]));
    }

    /// Ends the edits: the store, once it is shown to give this program again when applied to
    /// `base` (the analysis before any store). A difference is an error, so a store is never
    /// written that does not hold what the commands did.
    pub fn finish(self, mut base: Analysis) -> Result<Store, String> {
        self.store.apply(&mut base, self.img, self.sl)?;
        let live = &self.an;
        let first = |a: Vec<u64>, b: Vec<u64>| {
            let (a, b): (BTreeSet<u64>, BTreeSet<u64>) = (a.into_iter().collect(), b.into_iter().collect());
            a.symmetric_difference(&b).next().copied()
        };
        let start_marks = |an: &Analysis| an.start_noreturn.iter().copied().collect::<Vec<u64>>();
        let labels = live
            .start_labels
            .iter()
            .find(|(a, l)| base.start_labels.get(a) != Some(l))
            .or_else(|| base.start_labels.iter().find(|(a, _)| !live.start_labels.contains_key(a)));
        let thunks = live
            .thunk_of
            .iter()
            .find(|(f, t)| base.thunk_of.get(f) != Some(t))
            .or_else(|| base.thunk_of.iter().find(|(f, _)| !live.thunk_of.contains_key(f)));
        let keys = |an: &Analysis| an.insns.keys().copied().collect::<Vec<u64>>();
        let differs = [
            ("instructions", first(keys(live), keys(&base))),
            ("functions", first(live.funcs.iter().copied().collect(), base.funcs.iter().copied().collect())),
            (
                "no-return flags",
                first(live.noreturn.iter().copied().collect(), base.noreturn.iter().copied().collect()),
            ),
            ("marks of start patterns", first(start_marks(live), start_marks(&base))),
            ("labels", labels.map(|(&a, _)| a)),
            ("thunks", thunks.map(|(&f, _)| f)),
            ("switch targets", first(live.tables.keys().copied().collect(), base.tables.keys().copied().collect())),
            ("switch targets", live.tables.iter().find(|(a, t)| base.tables.get(a) != Some(t)).map(|(&a, _)| a)),
            ("bodies", first(live.bodies.keys().copied().collect(), base.bodies.keys().copied().collect())),
            ("bodies", live.bodies.iter().find(|(f, b)| base.bodies.get(f) != Some(b)).map(|(&f, _)| f)),
        ];
        let mut why = String::new();
        for (what, at) in differs {
            if let Some(a) = at {
                let _ = write!(why, " {what} differ, first at 0x{a:08x};");
            }
        }
        if !why.is_empty() {
            return Err(format!("the store does not reproduce the edits (nothing written):{why}"));
        }
        Ok(self.store)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::Section;

    /// A cleared jump through a pointer loses the COMPUTED_JUMP references of its instruction: the code
    /// decoded there again would be a thunk of the old target.
    #[test]
    fn a_cleared_jump_loses_its_references() {
        let sl = Sleigh::load(&Sleigh::sla_path("x86")).unwrap();
        // 401000 JMP EAX; 401002 RET; 401003 RET
        let data = vec![0xff, 0xe0, 0xc3, 0xc3];
        let text = Section { name: ".text".into(), exec: true, readonly: true, zero_tail: 0, addr: 0x401000, data };
        let img = Image { sections: vec![text], exports: vec![(0x401000, "main".into())], ..Image::default() };
        let base = Analysis::run(&img, &sl, &[], false).unwrap();
        let mut p = Project::new(&img, &sl, base, Store::default());
        p.an.jump_refs.insert(0x401000, 0x401002);
        p.an.jump_more.insert(0x401000, 0x401003);
        p.clear(0x401000, 0x401001);
        assert!(!p.an.insns.contains_key(&0x401000));
        assert!(p.an.jump_refs.is_empty() && p.an.jump_more.is_empty());
    }

    /// `noreturn <addr> end` without the end, which two commits before the merge wrote, is no record: an
    /// error, not an edit dropped.
    #[test]
    fn an_end_record_without_its_end_is_an_error() {
        let header = Store::default().to_string();
        let old = Store::parse(&format!("{header}noreturn 0x00401020 end\n"));
        assert!(old.as_ref().is_err_and(|e| e.contains("unknown record")), "{old:?}");
        assert!(Store::parse(&format!("{header}noreturn 0x00401020 end 0x00401010\n")).is_ok());
    }
}
