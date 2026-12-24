//! ARM's parts of the analysis (ARM:LE:32:v8, ARM and Thumb), which the entry `ARM` of the
//! processor registry names (`lang/arm.rs`): the `tbb`/`tbh` switch tables, and what is ported
//! of the ARM constant analyzer (ArmAnalyzer.java) with the Reference and Data Reference
//! analyzers behind it. Function Start Search is every processor's (`start_search.rs`); its
//! patterns set TMode. docs/ports/arm.md has what Java does on the sample (traced) and what is left.

use super::{Analysis, Flow, Image};
use crate::lang::SwitchTable;
use crate::sleigh::{Parse, Sleigh};
use std::collections::{BTreeSet, HashSet};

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
        use crate::analysis::patterns::{self, Action, After, Align, StartSet};
        let sets = patterns::read(patterns::file("ARM_LE_patterns.xml").unwrap()).unwrap();
        let first = &sets[0];
        let context = |s: &StartSet, v| s.actions.contains(&Action::SetContext { name: "TMode".into(), value: v });
        assert!(first.func().is_some_and(|f| !f.possible) && context(first, 1));
        assert_eq!(first.aligns, [Align { mark: 0, mask: 1 }]);
        // a Thumb pair starts at an even address
        assert!(first.matches_at(&[0x70, 0x47, 0x10, 0xb5, 0x82, 0xb0], 2, 0));
        assert!(!first.matches_at(&[0x70, 0x47, 0x10, 0xb5, 0x82, 0xb0], 2, 1));
        assert!(!first.matches_at(&[0x10, 0xbd, 0x10, 0xb5, 0x82, 0xb0], 2, 0));
        let funcs = || sets.iter().filter_map(|s| Some((s, s.func()?)));
        assert!(funcs().any(|(s, f)| f.thunk && context(s, 0) && s.aligns == [Align { mark: 0, mask: 3 }]));
        assert!(funcs().any(|(_, f)| f.after == After::Function && f.validcode == 4));
        assert!(funcs().any(|(_, f)| f.after == After::Ptr) && funcs().any(|(_, f)| f.after == After::Data));
        assert!(funcs().any(|(_, f)| (f.validcode, f.validcode_max) == (10, 20)));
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
