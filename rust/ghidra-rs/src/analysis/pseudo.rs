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
    /// data in the body, more than four instructions in a row made of one repeated byte
    /// (`valid_subroutine`).
    // lean: checkPseudoBody's offcut references are not tested (no reference store).
    // Upgrade: with `valid_subroutine`'s `dests`
    // lean: only the instructions counted are looked at. Java decodes `max` instructions from the
    // start of each block (pseudoDisassembleBlock), so behind a call or a jump a bad one past the
    // count refuses the code too. Upgrade: decode the block ahead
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
        // the repeated byte of the last instructions of the block and how many they are, and
        // where the block goes on: it ends at a call and where nothing falls through
        let (mut run, mut block_next) = ((0u8, 0u32), None);
        let mut target = Some(entry);
        for _ in 0..max {
            let Some(a) = target else { break };
            if !self.is_code(img, a) || !a.is_multiple_of(img.lang.insn_align.into()) {
                return None;
            }
            let i = self.decode(img, sl, p, a, &mut fold)?;
            let next = a + u64::from(i.len);
            if block_next != Some(a) {
                run.1 = 0;
            }
            match Self::repeated_byte(img, a, i.len) {
                Some(b) if b == run.0 => run.1 += 1,
                Some(b) => run = (b, 1),
                None => run.1 = 0,
            }
            if run.1 > MAX_REPEAT_BYTES_LIMIT {
                return None;
            }
            block_next = (i.falls_through() && !matches!(i.flow, Flow::Call | Flow::CallInd)).then_some(next);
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
        // untriedTargetList, and getNextTarget: the first of it no instruction of the body covers. One
        // inside an instruction of the body is not walked, and is refused at the end
        let mut untried: Vec<u64> = Vec::new();
        let covered = |body: &BTreeMap<u64, u8>, t: u64| {
            body.range(..=t).next_back().is_some_and(|(&s, &l)| t < s + u64::from(l))
        };
        let next_target = |body: &BTreeMap<u64, u8>, untried: &mut Vec<u64>| {
            untried.iter().position(|&t| !covered(body, t)).map(|k| untried.remove(k))
        };
        let mut fold = Fold::default();
        let mut block = Some(entry);
        while let Some(mut a) = block.take() {
            // the repeated byte of the last instructions of this block and how many they are
            // (RepeatInstructionByteTracker)
            let mut run = (0u8, 0u32);
            while body.len() < 4000 {
                if body.contains_key(&a) {
                    block = next_target(&body, &mut untried);
                    break;
                }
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
                // where no instruction follows by itself: right behind it when something jumped there,
                // else where it jumps, else the next target
                let go_on = |to: Option<u64>, body: &BTreeMap<u64, u8>, untried: &mut Vec<u64>| {
                    Some(next)
                        .filter(|n| targets.contains(n))
                        .or(to.filter(|&t| !covered(body, t)))
                        .or_else(|| next_target(body, untried))
                };
                match (i.flow, i.target) {
                    (Flow::Return | Flow::JumpInd, _) => {
                        terminated = true;
                        block = go_on(None, &body, &mut untried);
                        break;
                    }
                    // checkNonReturning, before the call is looked at (Function.hasNoReturn: of a mark
                    // the analyzers found too)
                    (Flow::Call, Some(t)) if self.is_noreturn(t) => {
                        block = next_target(&body, &mut untried);
                        break;
                    }
                    (Flow::CallInd, _) if i.slot.is_some_and(|s| self.noreturn.contains(&s)) => {
                        block = next_target(&body, &mut untried);
                        break;
                    }
                    (Flow::Call, Some(t)) => called |= self.funcs.contains(&t),
                    (Flow::CondJump, Some(t)) if t == next => return false,
                    // a jump to a function: the next target, even where the instruction falls through
                    (Flow::Jump | Flow::CondJump, Some(t)) if self.funcs.contains(&t) => {
                        called = true;
                        block = next_target(&body, &mut untried);
                        break;
                    }
                    (Flow::Jump, t) => {
                        block = go_on(t, &body, &mut untried);
                        targets.extend(t);
                        untried.extend(t);
                        break;
                    }
                    (Flow::CondJump, Some(t)) => {
                        targets.push(t);
                        untried.push(t);
                    }
                    _ => {}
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

#[cfg(test)]
mod tests {
    use crate::analysis::{Analysis, Image, Section};
    use crate::sleigh::Sleigh;
    use std::collections::BTreeSet;

    /// A jump into the middle of an instruction already in the body is not walked, also where the
    /// bytes there decode (getNextTarget), and makes the subroutine invalid.
    #[test]
    fn a_jump_into_the_body_is_no_code() {
        let mut data = vec![0xc3]; // 401000 RET
        data.resize(0x10, 0);
        data.extend([
            0x90, // 401010 NOP
            0xb8, 0x90, 0x90, 0x90, 0xc3, // 401011 MOV EAX,0xc3909090
            0xeb, 0xfc, // 401016 JMP 0x401014 (NOP; RET)
        ]);
        let text = Section { name: ".text".into(), exec: true, readonly: true, zero_tail: 0, addr: 0x401000, data };
        let mut img = Image { sections: vec![text], ..Image::default() };
        let sl = Sleigh::load(&Sleigh::sla_path("x86")).unwrap();
        for (last, want) in [([0xeb, 0xfc], false), ([0xc3, 0x00], true)] {
            img.sections[0].data[0x16..].copy_from_slice(&last);
            let an = Analysis::run(&img, &sl, &[0x401000], true).unwrap();
            let owner = an.listing(&img);
            let valid =
                an.valid_subroutine(&img, &sl, &mut sl.new_parse(), &owner, &BTreeSet::new(), 0x401010, false, true);
            assert_eq!(valid, want, "{last:x?}");
        }
    }

    /// The check does not go on behind a call of a function marked as non-returning
    /// (checkNonReturning).
    #[test]
    fn a_call_that_does_not_return_ends_the_block() {
        let mut data = vec![0xc3]; // 401000 RET
        data.resize(0x10, 0);
        data.extend([
            0x74, 0x06, // 401010 JZ 0x401018
            0xe8, 0xe9, 0xff, 0xff, 0xff, // 401012 CALL 0x401000
            0xb8, 0xc3, 0x90, 0x90, 0x90, 0xc3, // 401017 MOV EAX,0x909090c3; at 401018 RET
        ]);
        let text = Section { name: ".text".into(), exec: true, readonly: true, zero_tail: 0, addr: 0x401000, data };
        let img = Image { sections: vec![text], ..Image::default() };
        let sl = Sleigh::load(&Sleigh::sla_path("x86")).unwrap();
        let mut an = Analysis::run(&img, &sl, &[0x401000], true).unwrap();
        let owner = an.listing(&img);
        for marked in [false, true] {
            if marked {
                an.noreturn.insert(0x401000);
            }
            let valid =
                an.valid_subroutine(&img, &sl, &mut sl.new_parse(), &owner, &BTreeSet::new(), 0x401010, false, true);
            assert_eq!(valid, marked);
        }
    }
}
