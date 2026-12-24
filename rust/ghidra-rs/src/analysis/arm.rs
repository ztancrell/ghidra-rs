//! ARM's parts of the analysis (ARM:LE:32:v8, ARM and Thumb), which the entry `ARM` of the
//! processor registry names (`lang/arm.rs`): Function Start Search with ARM_LE_patterns.xml,
//! whose patterns set TMode; the `tbb`/`tbh` switch tables; and what is ported of the ARM
//! constant analyzer (ArmAnalyzer.java) with the Reference and Data Reference analyzers behind
//! it. docs/ports/arm.md has what Java does on the sample (traced) and what is left.

use super::start_search::{self, After, StartAct, StartHits, StartSet};
use super::{Analysis, Flow, Image};
use crate::lang::SwitchTable;
use crate::sleigh::{Parse, Sleigh};
use std::collections::{BTreeMap, BTreeSet, HashSet};

/// ARM_LE_patterns.xml, the pattern file of ARM:LE:32:* (patternconstraints.xml), read as data
/// at build time
pub(crate) const ARM_LE_PATTERNS: &str =
    include_str!("../../../../Ghidra/Processors/ARM/data/patterns/ARM_LE_patterns.xml");

/// How far to each side of what a task added the repeated search (After Code, After Data)
/// lets a match start.
// lean: Java's searcher is given the set alone (MemoryBytePatternSearcher.search,
// ProgramMemorySearcher), so a match starts inside it. The reach makes up for the order of the
// tasks here: a prerequisite that holds in Java when the code is new (the bytes before it are
// defined) may hold here a task later, when the code is new no more. Measured on armhf `ls`
// (docs/ports/arm.md): 274 of Java's 283 functions with the set alone, 281 with the reach.
// Upgrade: the order of Java's tasks (background commands in the queue), then the set alone
const SEARCH_REACH: u64 = 32;

/// The 16 bits at `a`, a Thumb instruction's half.
fn half(img: &Image, a: u64) -> Option<u32> {
    let s = img.block_of(a)?;
    let o = (a - s.addr) as usize;
    Some(u32::from(u16::from_le_bytes(s.data.get(o..o + 2)?.try_into().ok()?)))
}

/// ThumbExpandImm of the `i:imm3:imm8` of a 32-bit Thumb instruction's two halves: the byte
/// in one of four lanes, or `1:imm8<6:0>` rotated right.
fn thumb_imm(w1: u32, w2: u32) -> u32 {
    let imm8 = w2 & 0xff;
    let imm12 = (w1 >> 10 & 1) << 11 | (w2 >> 12 & 7) << 8 | imm8;
    match imm12 >> 8 {
        0 => imm8,
        1 => imm8 << 16 | imm8,
        2 => imm8 << 24 | imm8 << 8,
        3 => imm8 << 24 | imm8 << 16 | imm8 << 8 | imm8,
        _ => (0x80 | imm8 & 0x7f).rotate_right(imm12 >> 7),
    }
}

/// Where the matches of `set` with their mark at `o` start: `o` for a `<pattern>`, and for a
/// pair the start of each prepattern that makes a pattern with a postpattern there
/// (PatternPairSet.createFinalPatterns, as `StartSet::hit`).
fn match_starts(set: &StartSet, d: &[u8], o: usize) -> Vec<usize> {
    let bits = |p: &[(u8, u8)]| p.iter().map(|&(_, m)| m.count_ones()).sum::<u32>();
    let posts: Vec<u32> = set
        .posts
        .iter()
        .filter(|p| start_search::matches(&d[o..], p))
        .map(|p| bits(p))
        .filter(|&b| b >= set.post)
        .collect();
    if posts.is_empty() || set.pres.is_empty() {
        return posts.first().map(|_| o).into_iter().collect();
    }
    let pres = set.pres.iter().filter(|p| o >= p.len() && start_search::matches(&d[o - p.len()..o], p));
    pres.filter(|p| posts.iter().any(|&b| bits(p) + b >= set.total)).map(|p| o - p.len()).collect()
}

impl Analysis {
    /// The search of FunctionStartAnalyzer.added (FunctionStartAnalyzer.java:795-833) with
    /// ARM_LE_patterns.xml (`sets`): over the executable blocks, or `around` the addresses a
    /// task added (After Code, After Data). Every pattern that matches at a multiple of its
    /// `<align>` applies its actions in order, as `start_hits_aarch64` has them:
    /// `<codeboundary/>` schedules undefined bytes for disassembly; the function action goes
    /// through checkPreRequisites (FunctionStartAnalyzer.java:223-287: `after="defined"`,
    /// `"data"`, `"ptr"`, `"function"`, then `validcode="N"` with `validcodemax`) and
    /// applyActionToSet (:289-325). The `<setcontext>` of a match (TMode) is stored at
    /// undefined bytes before they are disassembled (setCurrentContext), and the validity
    /// check decodes with it in a context of its own (PseudoDisassemblerContext).
    // lean: `after="function"` asks for a function that holds the byte before the match
    // (getFunctionAbove was not read). `thunk="true"` is applied by `pattern_thunk` when the
    // function is made. Upgrade: getFunctionAbove as Java has it
    pub(super) fn start_hits_arm(
        &self,
        img: &Image,
        sl: &Sleigh,
        p: &mut Parse,
        owner: &[u8],
        sets: &[StartSet],
        around: Option<&BTreeSet<u64>>,
    ) -> StartHits {
        let mut hits = StartHits::default();
        let Some(mode) = img.lang.mode_bit else { return hits };
        let pure_data = self.pure_data_refs();
        let mut flows: HashSet<u64> = self.tables.values().flatten().copied().collect();
        for i in self.insns.values() {
            flows.extend(i.target);
            flows.extend(i.computed);
            flows.extend(&i.rw);
        }
        // what the task added, start to end: a match starts there (the searcher is given the
        // set, ProgramMemorySearcher), its mark may lie past it, behind a prepattern
        let mut added: BTreeMap<u64, u64> = BTreeMap::new();
        for &a in around.into_iter().flatten() {
            let len = match self.insns.get(&a) {
                Some(i) => u64::from(i.len),
                None => {
                    let at = (a.max(self.code_lo) - self.code_lo) as usize;
                    owner.iter().skip(at).take(8).take_while(|&&b| b == 3).count() as u64
                }
            };
            added.insert(a.saturating_sub(SEARCH_REACH), a + len.max(1) + SEARCH_REACH);
        }
        let starts_in = |a: u64| added.range(..=a).next_back().is_some_and(|(_, &end)| a < end);
        let longest = sets.iter().flat_map(|s| &s.pres).map(Vec::len).max().unwrap_or(0) as u64;
        let mut addrs: BTreeSet<u64> = BTreeSet::new();
        for s in img.sections.iter().filter(|s| s.exec) {
            let (lo, hi) = (s.addr, s.addr + s.data.len() as u64);
            match around {
                None => addrs.extend(lo..hi),
                Some(_) => added.range(lo..hi).for_each(|(&a, &end)| addrs.extend(a..(end + longest).min(hi))),
            }
        }
        for a in addrs.into_iter().filter(|&a| a >= self.code_lo && a < self.code_hi) {
            let Some(s) = img.block_of(a).filter(|s| s.exec) else { continue };
            let (d, o) = (&s.data, (a - s.addr) as usize);
            let state = owner[(a - self.code_lo) as usize];
            // setCurrentContext: at undefined bytes only (an instruction keeps its context)
            let store = |v: Option<u32>| {
                if let (0, Some(v)) = (state, v) {
                    let _ = sl.set_context_at(a, mode, v);
                }
            };
            // postreqFailedResult holds the address: a later match stores no context after
            // its actions (postMatchApply)
            let mut failed = false;
            for set in sets.iter().filter(|x| a.is_multiple_of(1 << x.act.align)) {
                let starts = match_starts(set, d, o);
                let here = around.is_none() || starts.iter().any(|&st| starts_in(s.addr + st as u64));
                if starts.is_empty() || !here {
                    continue;
                }
                let act = &set.act;
                // `codeLocations`: a boundary, and below every accepted match, but no defined data
                if act.boundary && state < 3 {
                    hits.protected.insert(a);
                }
                if act.boundary && state == 0 {
                    hits.disassemble.insert(a);
                }
                let (possible, after_defined) = match act.kind {
                    StartAct::Func => (false, false),
                    StartAct::FuncAfterDefined => (false, true),
                    StartAct::PossibleFunc => (true, false),
                    StartAct::PossibleFuncAfterDefined => (true, true),
                    StartAct::Boundary | StartAct::Nothing => {
                        if !failed {
                            store(act.setcontext);
                        }
                        continue;
                    }
                };
                // checkPreRequisites: a function there (`validcode="function"`: none is taken),
                // then checkAfterName
                let above = a
                    .checked_sub(1)
                    .and_then(|b| self.instruction_containing(owner, b))
                    .and_then(|b| self.body_owner.get(&b));
                let named = !act.valid_function
                    && (!after_defined || self.after_defined(img, owner, a, &flows, &pure_data))
                    && match act.after {
                        After::None => true,
                        After::Data => a > self.code_lo && owner[(a - 1 - self.code_lo) as usize] >= 3,
                        After::Ptr => pure_data.contains(&a) && !flows.contains(&a),
                        After::Function => above.is_some_and(|f| self.body_owner.get(&a) != Some(f)),
                    };
                if !named {
                    failed = true;
                    continue;
                }
                if act.validcode > 0 {
                    let max = if act.validcode_max > 0 { act.validcode_max } else { act.validcode };
                    let run = {
                        let _trial = sl.trial_context();
                        if let Some(v) = act.setcontext {
                            let _ = sl.set_context_at(a, mode, v);
                        }
                        self.valid_code_run(img, sl, p, owner, a, max)
                    };
                    if run.is_none_or(|n| n < act.validcode) {
                        continue;
                    }
                }
                // applyActionToSet
                if !a.is_multiple_of(img.lang.insn_align.into()) {
                    continue;
                }
                if state < 3 {
                    hits.protected.insert(a);
                }
                let take = match state {
                    0 => {
                        store(act.setcontext);
                        hits.disassemble.insert(a);
                        true
                    }
                    1 => !self.body_owner.contains_key(&a) && !self.in_function_above(owner, a, &flows),
                    _ => false,
                };
                if take {
                    let set = if possible { &mut hits.possible } else { &mut hits.funcs };
                    set.insert(a);
                }
            }
        }
        // potentialFuncResult.subtract(funcResult)
        hits.possible.retain(|a| !hits.funcs.contains(a));
        hits
    }
}

/// What is ported of ARM Constant Reference Analyzer (ArmAnalyzer.java, a
/// ConstantPropagationAnalyzer at REFERENCE_ANALYSIS.before() x4) and of the Reference and Data
/// Reference analyzers behind it, as one task on each batch of functions
/// (`lang::Language::constants`). Returns the data it defined.
///
/// - evaluateReference (ArmAnalyzer.java:192-203): the memory an instruction reads or writes
///   through an address the fold knows is defined data (createData). In an executable block
///   that is a literal pool: nothing is disassembled there, and a start pattern that must
///   follow something defined matches behind it.
/// - evaluateReference on a computed jump (:182-190, doArmThumbDisassembly): `bx pc` in Thumb
///   code goes on in ARM code at the next word, the veneer in front of a PLT stub.
/// - Data Reference (DataOperandReferenceAnalyzer; OperandReferenceAnalyzer.java:539,
///   getNormalizedDisassemblyAddress): the code a pointer in data names is disassembled where
///   isValidSubroutine accepts it, Thumb code where the pointer has the low bit. The pointers
///   are the loader's of `.got*` (`Image::elf_pointers`), the data words instructions refer to
///   (the Reference analyzer's checkForPointer) and runs of two or more code pointers (Create
///   Address Tables). No function is made there ("don't ever create a function from a data
///   pointer"); the calls of the new code make theirs, and Function Start Search After Code
///   finds the starts.
// lean: one pass over every instruction decoded so far, with the local fold's references;
// Java flows constants over the functions of the batch (SymbolicPropogator). Not ported: the
// mode of another `bx`/`blx` through a register (the fold keeps no low bit), `ldr pc`, the
// LR-set calls (evaluateContext), the flow overrides of evaluateReturn, the references to
// code an instruction makes as a constant (PARAM, DATA), recoverSwitches (off by default).
// Create Address Tables' runs come at REFERENCE_ANALYSIS here, not at its own priority.
// Upgrade: the walks of `propagate` with ArmAnalyzer's evaluator
pub(crate) fn constants(
    an: &mut Analysis,
    img: &Image,
    sl: &Sleigh,
    p: &mut Parse,
    owner: &mut [u8],
    queue: &mut Vec<u64>,
    body_noreturn: &mut HashSet<u64>,
) -> BTreeSet<u64> {
    let mut data = BTreeSet::new();
    let Some(mode) = img.lang.mode_bit else { return data };
    let lo = an.code_lo;
    let ix = |a: u64| (a - lo) as usize;
    // createData at each READ and WRITE reference
    let read: Vec<(u64, usize)> = an
        .insns
        .values()
        .flat_map(|i| i.rw.iter().map(move |&r| (r, if i.load > 0 { usize::from(i.load) } else { 4 })))
        .collect();
    for (r, n) in read {
        if !an.is_code(img, r) {
            continue;
        }
        let (o, e) = (ix(r), (ix(r) + n).min(owner.len()));
        if owner[o..e].iter().all(|&b| b == 0) {
            owner[o..e].fill(3);
            data.insert(r);
        }
    }
    // `bx pc` in Thumb code: ARM code at the next word
    let veneers: Vec<u64> = an
        .insns
        .iter()
        .filter(|(a, i)| i.flow == Flow::JumpInd && i.len == 2 && half(img, **a) == Some(0x4778))
        .map(|(&a, _)| a)
        .collect();
    for a in veneers {
        let t = (a + 4) & !3;
        if !an.is_code(img, t) {
            continue;
        }
        if let std::collections::hash_map::Entry::Vacant(jump) = an.tables.entry(a) {
            if owner[ix(t)] == 0 {
                let _ = sl.set_context_at(t, mode, 0);
                queue.push(t);
            }
            jump.insert(vec![t]);
        }
        // CreateFunctionCmd.resolveThunk (CreateThunkFunctionCmd.getThunkedAddr follows the
        // computed jump's reference): a function that is the veneer is a thunk of the function
        // at the stub, made where there is none
        if an.funcs.contains(&a) && !an.thunk_of.contains_key(&a) {
            an.funcs.insert(t);
            an.thunk_of.insert(a, t);
        }
    }
    // the pointers in data
    let mut slots: BTreeSet<u64> = img.elf_pointers.iter().map(|p| p.0).collect();
    for i in an.insns.values() {
        slots.extend(i.refs.iter().copied().filter(|&r| r.is_multiple_of(4) && !an.is_code(img, r)));
    }
    // hasDataAccessReferences: not where something reads or writes the target
    let reads: HashSet<u64> = an.insns.values().flat_map(|i| i.rw.iter().copied()).collect();
    let mut dests: BTreeSet<u64> = BTreeSet::new();
    for i in an.insns.values() {
        dests.extend(i.refs.iter().copied());
        dests.extend(i.target);
    }
    // the checks go by every mark (`body_noreturn`), the disassembly by the names'
    std::mem::swap(&mut an.noreturn, body_noreturn);
    for slot in slots {
        let Some(v) = img.read_u32(slot).map(u64::from).filter(|&v| v >= 4096) else { continue };
        let (t, thumb) = (v & !1, v & 1 == 1);
        if !an.is_code(img, t) {
            continue;
        }
        // Java's reference is to the pointer's value, low bit and all
        an.table_slots.insert(slot, v);
        if owner[ix(t)] != 0 || reads.contains(&t) {
            continue;
        }
        let valid = {
            let _trial = sl.trial_context();
            if thumb {
                let _ = sl.set_context_at(t, mode, 1);
            }
            an.valid_subroutine(img, sl, p, owner, &dests, t, true, true)
        };
        if valid {
            // PseudoDisassembler.setTargetContextForDisassembly
            if thumb {
                let _ = sl.set_context_at(t, mode, 1);
            }
            queue.push(t);
        }
    }
    std::mem::swap(&mut an.noreturn, body_noreturn);
    // a call through a register whose value the fold knows (a COMPUTED_CALL reference, then
    // Subroutine References' function): at code that is there, or at the address a pointer in
    // data names, in the mode of its low bit (the fold's own value has lost the bit)
    let calls: Vec<u64> = an
        .insns
        .values()
        .filter(|i| i.flow == Flow::CallInd)
        .filter_map(|i| i.computed)
        .map(|t| t & !1)
        .filter(|&t| an.is_code(img, t))
        .collect();
    for t in calls {
        if owner[ix(t)] == 0 {
            let Some(thumb) = an.table_slots.values().find(|&&v| v & !1 == t).map(|&v| v & 1 == 1) else { continue };
            if thumb {
                let _ = sl.set_context_at(t, mode, 1);
            }
            queue.push(t);
        }
        if owner[ix(t)] <= 1 {
            an.funcs.insert(t);
        }
    }
    an.descend(img, sl, p, owner, queue, &mut Vec::new());
    data
}

/// `tbb [pc, rm]` and `tbh [pc, rm, lsl #1]` (Thumb-2), the switch of GCC: the table follows
/// the instruction and holds each case's distance from the table in halfwords, one or two
/// bytes an entry. The entry count is the `cmp rm, #N` among the eight instructions before
/// (the straight-line history, after that of the first jump that reached the run), N + 1.
/// Every case must lie past the table in the jump's own section.
// lean: a pattern over the instruction words, as `aarch64_switch_table`. Java recovers the
// tables with the decompiler (DecompilerSwitchAnalyzer, at CODE_ANALYSIS on each function); a
// `tbb`/`tbh` this does not bound is counted (`arm_switch_misses`), and the other computed
// jumps of a switch (`ldr pc, [pc, rm, lsl #2]`, `add pc`) are not looked for. Upgrade: the
// decompiler's jump-table recovery, once `analyze` can run it on ARM
pub(crate) fn switch(an: &mut Analysis, img: &Image, at: u64, before: &[u64], recent: &[u64]) -> Option<SwitchTable> {
    let (h1, h2) = (half(img, at)?, half(img, at + 2)?);
    if h1 != 0xe8df || h2 & 0xffe0 != 0xf000 {
        return None;
    }
    let (width, index) = (1 + (h2 >> 4 & 1), h2 & 0xf);
    let hist: Vec<u64> = before.iter().chain(recent).copied().filter(|&h| h != at).collect();
    // `cmp rm, #imm8`, 16 bits, or `cmp.w rm, #imm`
    let bound = hist.iter().rev().take(8).find_map(|&h| {
        let (w1, len) = (half(img, h)?, an.insns.get(&h)?.len);
        match len {
            2 if w1 & 0xf800 == 0x2800 && w1 >> 8 & 7 == index => Some(w1 & 0xff),
            4 if w1 & 0xfbf0 == 0xf1b0 && w1 & 0xf == index => {
                let w2 = half(img, h + 2)?;
                (w2 & 0x8f00 == 0x0f00).then(|| thumb_imm(w1, w2))
            }
            _ => None,
        }
    });
    let found = (|| {
        let (n, table, sec) = (bound?.checked_add(1).filter(|&n| n <= 4096)?, at + 4, img.block_of(at)?);
        let mut cases = Vec::new();
        for i in 0..n {
            let e = table + u64::from(i * width);
            let entry = match width {
                1 => u64::from(*sec.data.get((e - sec.addr) as usize)?),
                _ => half(img, e)?.into(),
            };
            let t = table + 2 * entry;
            if t < table + u64::from(n * width) || (t - sec.addr) as usize >= sec.data.len() {
                return None;
            }
            cases.push(t);
        }
        Some(SwitchTable { table, cases, width })
    })();
    if found.is_none() {
        an.arm_switch_misses.insert(at);
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::Section;

    // The file reads with its `<align>` and `<setcontext>` rules and its `after` kinds; the
    // Thumb pairs need 32 fixed bits: `bx lr` before `push {r4, lr}; sub sp, #8`.
    #[test]
    fn arm_patterns_read_with_their_context() {
        let sets = start_search::start_patterns(ARM_LE_PATTERNS).expect("ARM_LE_patterns.xml");
        let first = &sets[0];
        assert_eq!((first.act.kind, first.act.align, first.act.setcontext), (StartAct::Func, 1, Some(1)));
        assert!(first.hit(&[0x70, 0x47, 0x10, 0xb5, 0x82, 0xb0], 2));
        assert!(!first.hit(&[0x10, 0xbd, 0x10, 0xb5, 0x82, 0xb0], 2));
        assert!(sets.iter().any(|s| s.act.thunk && s.act.setcontext == Some(0) && s.act.align == 2));
        assert!(sets.iter().any(|s| s.act.after == After::Function && s.act.validcode == 4));
        assert!(sets.iter().any(|s| s.act.after == After::Ptr) && sets.iter().any(|s| s.act.after == After::Data));
        assert!(sets.iter().any(|s| (s.act.validcode, s.act.validcode_max) == (10, 20)));
    }

    // `cmp r3, #2; bhi; tbb [pc, r3]` with the table 2, 3, 5: three cases past the table.
    #[test]
    fn tbb_table_with_its_bound() {
        let mut data = vec![0x02, 0x2b, 0x06, 0xd8, 0xdf, 0xe8, 0x03, 0xf0, 0x02, 0x03, 0x05, 0x00];
        data.resize(22, 0);
        let text = Section { name: ".text".into(), exec: true, readonly: true, zero_tail: 0, addr: 0x1000, data };
        let img = Image { sections: vec![text], lang: &crate::lang::arm::ARM, ..Image::default() };
        let insns = [(0x1000, Flow::Fall, None), (0x1002, Flow::CondJump, Some(0x1012))];
        let (mut an, _) = super::super::tests::bare(&insns, &[]);
        an.insns.values_mut().for_each(|i| i.len = 2);
        let t = switch(&mut an, &img, 0x1004, &[], &[0x1000, 0x1002]).expect("a table");
        assert_eq!((t.table, t.width, t.cases), (0x1008, 1, vec![0x100c, 0x100e, 0x1012]));
        // without the `cmp` in the history the jump is counted
        assert!(switch(&mut an, &img, 0x1004, &[], &[0x1002]).is_none());
        assert!(an.arm_switch_misses.contains(&0x1004));
    }
}
