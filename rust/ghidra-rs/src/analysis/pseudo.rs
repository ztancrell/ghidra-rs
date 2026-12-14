//! PseudoDisassembler's checks that the bytes at an address are a valid subroutine
//! (`valid_subroutine`, `valid_code_run`).

use super::{Analysis, Flow, Fold, Image};
use crate::sleigh::Sleigh;
use std::collections::{BTreeMap, BTreeSet};

/// PseudoDisassembler.MAX_REPEAT_BYTES_LIMIT: the instructions in a row that may be one repeated
/// byte, the same one, in a subroutine `valid_subroutine` accepts.
const MAX_REPEAT_BYTES_LIMIT: u32 = 4;

impl Analysis {
    /// PseudoDisassembler.checkValidSubroutine(entry, context, true, false, true) with
    /// setMaxInstructions(max) (PseudoDisassembler.java:609-842), as FunctionStartAction asks
    /// for `validcode="N"` (FunctionStartAnalyzer.java:271-281): at most `max` instructions
    /// from `entry`, following fallthroughs, then jump targets. Returns the instructions in one
    /// run from the entry (getLastCheckValidInstructionCount), or `None` where the code is not
    /// valid: an instruction that does not decode, a conditional jump to its own fallthrough,
    /// a call out of the executable blocks, a jump into the middle of an instruction, defined
    /// data in the body.
    // lean: checkPseudoBody's offcut references are not tested (no reference store).
    // Upgrade: with `valid_subroutine`'s `dests`
    pub(super) fn valid_code_run(
        &self,
        img: &Image,
        sl: &Sleigh,
        p: &mut crate::sleigh::Parse,
        owner: &[u8],
        entry: u64,
        max: u32,
    ) -> Option<u32> {
        // PseudoDisassemblerContext: the context the trial stores by address is its own (ARM)
        let _trial = sl.trial_context();
        if img.read_u32(entry) == Some(0) && img.read_u32(entry + 4) == Some(0) {
            return None;
        }
        let mut body: BTreeMap<u64, u8> = BTreeMap::new();
        let inside = |body: &BTreeMap<u64, u8>, t: u64| {
            body.range(..=t).next_back().is_some_and(|(&s, &l)| t < s + u64::from(l))
        };
        // getNextTarget: the first untried target outside the body
        let next_untried = |body: &BTreeMap<u64, u8>, untried: &mut Vec<u64>| {
            while !untried.is_empty() {
                let t = untried.remove(0);
                if !inside(body, t) {
                    return Some(t);
                }
            }
            None
        };
        let (mut targets, mut untried) = (Vec::new(), Vec::new());
        let mut fold = Fold::default();
        let (mut count, mut run_end) = (0, entry);
        let mut target = Some(entry);
        for _ in 0..max {
            let Some(a) = target else { break };
            if !self.is_code(img, a) || !a.is_multiple_of(img.lang.insn_align.into()) {
                return None;
            }
            let i = self.decode(img, sl, p, a, &mut fold)?;
            let next = a + u64::from(i.len);
            if a == run_end {
                run_end = next;
                count += 1;
            }
            body.insert(a, i.len);
            let jump = matches!(i.flow, Flow::Jump | Flow::CondJump).then_some(i.target).flatten();
            let (mut new_target, mut fall) = (None, None);
            if i.falls_through() {
                // checkNonReturning
                if i.flow == Flow::Call && i.target.is_some_and(|t| self.bodies.contains_key(&t) && self.is_noreturn(t))
                {
                    target = next_untried(&body, &mut untried);
                    continue;
                }
                (new_target, fall) = (Some(next), Some(next));
            } else {
                if targets.contains(&next) {
                    new_target = Some(next);
                } else if let Some(t) = jump.filter(|&t| !inside(&body, t)) {
                    new_target = Some(t);
                }
                if new_target.is_none() {
                    new_target = next_untried(&body, &mut untried);
                }
            }
            if let Some(t) = jump {
                if fall == Some(t) {
                    return None;
                }
                if self.bodies.contains_key(&t) {
                    new_target = next_untried(&body, &mut untried);
                } else {
                    targets.push(t);
                    untried.push(t);
                }
            }
            if i.flow == Flow::Call && i.target.is_some_and(|t| !self.is_code(img, t) && img.block_of(t).is_some()) {
                return None;
            }
            target = new_target;
        }
        if targets.iter().any(|&t| inside(&body, t) && !body.contains_key(&t)) {
            return None;
        }
        // checkPseudoBody: no defined data in the body
        let data = |(&s, &l): (&u64, &u8)| {
            let o = (s - self.code_lo) as usize;
            owner.get(o..o + l as usize).is_none_or(|b| b.iter().any(|&b| b >= 3))
        };
        (!body.iter().any(data)).then_some(count)
    }

    /// PseudoDisassembler.isValidSubroutine(entry, false), which Ghidra asks before it
    /// disassembles at a code constant ("Found code from operand reference"): the flow from
    /// `entry` (not into calls, nor jumps to functions) decodes without a bad instruction, runs
    /// into no existing code, jumps only to instruction starts, never branches conditionally
    /// to its own fallthrough, and returns, jumps through a register or reaches a function;
    /// a single instruction must reach a function. With `existing` (isValidSubroutine(entry,
    /// true), asked for pointers in data), the flow may run through existing instructions and a
    /// single instruction is enough. With `must_terminate`, more than four instructions in a row
    /// made of one repeated byte (`00 00`, `CC`) are no code (`repeated_byte`).
    /// `checkPseudoBody`: no defined data in the body, no
    /// reference (`dests`) into the middle of an instruction of the body, and without
    /// `existing` no reference to the body but to its entry. Without `must_terminate` this is
    /// PseudoDisassembler.isValidCode, which Create Address Tables asks.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn valid_subroutine(
        &self,
        img: &Image,
        sl: &Sleigh,
        p: &mut crate::sleigh::Parse,
        owner: &[u8],
        dests: &BTreeSet<u64>,
        entry: u64,
        existing: bool,
        must_terminate: bool,
    ) -> bool {
        // PseudoDisassemblerContext: the context the trial stores by address is its own (ARM)
        let _trial = sl.trial_context();
        if img.read_u32(entry) == Some(0) && img.read_u32(entry + 4) == Some(0) {
            return false;
        }
        let (mut body, mut targets) = (BTreeMap::new(), Vec::new());
        let (mut terminated, mut called) = (false, false);
        let mut work = vec![entry];
        let mut fold = Fold::default();
        while let Some(mut a) = work.pop() {
            // the repeated byte of the last instructions of this block and how many they are
            // (RepeatInstructionByteTracker)
            let mut run = (0u8, 0u32);
            while body.len() < 4000 && !body.contains_key(&a) {
                if !self.is_code(img, a) {
                    return false;
                }
                let Some(i) = self.decode(img, sl, p, a, &mut fold) else { return false };
                // checkValidSubroutine only (PseudoDisassembler.java:673: the block the
                // instruction came from has a conflict). The pseudo-disassembler lets four
                // instructions in a row be one repeated byte (MAX_REPEAT_BYTES_LIMIT,
                // PseudoDisassembler.java:70, 879); the fifth is a parse conflict of its block
                // (Disassembler.java:1068). A block is a run of fallthroughs, ended by a call
                // (endBlockOnCall), so the count starts again there.
                if must_terminate {
                    match Self::repeated_byte(img, a, i.len) {
                        Some(b) if b == run.0 => run.1 += 1,
                        Some(b) => run = (b, 1),
                        None => run.1 = 0,
                    }
                    if run.1 > MAX_REPEAT_BYTES_LIMIT {
                        return false;
                    }
                    if matches!(i.flow, Flow::Call | Flow::CallInd) {
                        run.1 = 0;
                    }
                }
                let o = (a - self.code_lo) as usize;
                let taken = |b: u8| b >= 3 || b != 0 && !existing; // 3, 4: defined data (a switch table, a pointer)
                if owner.get(o..o + i.len as usize).is_none_or(|b| b.iter().any(|&b| taken(b))) {
                    return false;
                }
                body.insert(a, i.len);
                let next = a + i.len as u64;
                match (i.flow, i.target) {
                    (Flow::Return, _) | (Flow::JumpInd, _) => terminated = true,
                    (Flow::Call, Some(t)) => {
                        called |= self.funcs.contains(&t);
                        if self.noreturn.contains(&t) {
                            break;
                        }
                    }
                    (Flow::CondJump, Some(t)) if t == next => return false,
                    (Flow::Jump | Flow::CondJump, Some(t)) if self.funcs.contains(&t) => called = true,
                    (Flow::Jump | Flow::CondJump, Some(t)) => {
                        targets.push(t);
                        work.push(t);
                    }
                    _ => {}
                }
                if !i.falls_through() {
                    break;
                }
                a = next;
            }
        }
        let start_of = |t: u64| body.range(..=t).next_back().map(|(&s, &l)| (s, t < s + l as u64));
        if targets.iter().any(|&t| matches!(start_of(t), Some((s, true)) if s != t)) {
            return false; // a jump into the middle of an instruction of the body
        }
        if must_terminate && !(terminated || called) {
            return false;
        }
        // checkPseudoBody
        if body.iter().any(|(&s, &l)| dests.range(s + 1..s + l as u64).next().is_some()) {
            return false; // an offcut reference
        }
        existing
            || (called || body.len() > 1)
                && !body.iter().any(|(&s, &l)| dests.range(s..s + l as u64).any(|&t| t != entry))
    }

    /// PseudoInstruction.getRepeatedByte (PseudoInstruction.java:154): the byte of an instruction
    /// whose bytes are all the same.
    fn repeated_byte(img: &Image, a: u64, len: u8) -> Option<u8> {
        let s = img.block_of(a)?;
        let o = (a - s.addr) as usize;
        let bytes = s.data.get(o..o + len as usize)?;
        let first = *bytes.first()?;
        bytes.iter().all(|&b| b == first).then_some(first)
    }
}
