//! Stack purges: X86 Function Callee Purge (`callee_purge`), and the purge of a function's
//! returns (`stack_purges`).

use super::{Analysis, Flow, Image};
use std::collections::{BTreeSet, HashMap, HashSet};

impl Analysis {
    /// X86 Function Callee Purge (`FunctionPurgeAnalysisCmd`) on the functions added or with a
    /// changed body since its last turn, in address order (`analyzeFunction`). Only a purge
    /// that is unknown (or past 128) is looked for; a thunk's purge is its thunked function's,
    /// read and set (`FunctionDB.getStackPurgeSize`). The purge instruction is searched in the
    /// body, else in the flow from the entry (`locatePurgeInstruction`); its value is the RET's
    /// operand, or for a CALL_RETURN flow the purge the function it reaches has at this moment
    /// (none for a non-returning one). `body_noreturn`: the non-returning functions the
    /// bodies go by.
    // ponytail: the non-returning functions are this analysis's rule on the bodies (Java's
    // analyzer runs at 302 with its own rule)
    pub(super) fn callee_purge(&mut self, img: &Image, set: &BTreeSet<u64>, body_noreturn: &HashSet<u64>) {
        let known = std::mem::replace(&mut self.noreturn, body_noreturn.clone());
        for &f in set.iter().filter(|f| self.bodies.contains_key(f)) {
            let at = self.thunked_end(f);
            if self.callee_purges.get(&at).is_some_and(|&n| n <= 128) {
                continue;
            }
            let found = self.purge_insn(img, &self.bodies[&f]).or_else(|| {
                let flow = self.walk(f, |a| self.bodies.contains_key(&a));
                self.purge_insn(img, &flow)
            });
            if let Some(n) = found.and_then(|(a, n)| n.or_else(|| self.call_purge(a))) {
                self.callee_purges.insert(at, n);
            }
        }
        self.noreturn = known;
    }

    /// X86 Function Callee Purge on the functions a store made or changed; the ones with another purge
    /// now.
    pub(crate) fn purges_after_edit(&mut self, img: &Image, set: &BTreeSet<u64>) -> Vec<u64> {
        // canAnalyze: 32-bit only
        if !img.lang.callee_purge {
            return Vec::new();
        }
        let all: BTreeSet<u64> = set.iter().chain(self.thunk_of.keys()).copied().collect();
        let before: Vec<Option<u32>> = all.iter().map(|f| self.callee_purges.get(f).copied()).collect();
        self.callee_purge(img, set, &self.noreturn.clone());
        for &f in all.iter().filter(|f| self.bodies.contains_key(f)) {
            if let Some(&n) = self.callee_purges.get(&self.thunked_end(f)) {
                self.callee_purges.insert(f, n); // a thunk's is its thunked function's, as after `run`
            }
        }
        all.iter().zip(before).filter(|(f, was)| self.callee_purges.get(f) != was.as_ref()).map(|(&f, _)| f).collect()
    }

    /// findPurgeInstruction: the first RET or RETF of `body` by address, among its first 2048
    /// instructions, with its operand; else the last CALL_RETURN flow (CALL_TERMINATOR or
    /// COMPUTED_CALL_TERMINATOR), without a value.
    fn purge_insn(&self, img: &Image, body: &[u64]) -> Option<(u64, Option<u32>)> {
        let mut backup = None;
        for &a in body.iter().take(2048) {
            let i = &self.insns[&a];
            if i.flow == Flow::Return {
                let sec = img.block_of(a)?;
                let b = &sec.data[(a - sec.addr) as usize..];
                let b = &b[b.iter().take_while(|&&x| matches!(x, 0xf2 | 0xf3 | 0x66)).count()..];
                // an IRET is no "ret" or "retf": the search goes on
                match b {
                    [0xc2 | 0xca, lo, hi, ..] => return Some((a, Some(u16::from_le_bytes([*lo, *hi]) as u32))),
                    [0xc3 | 0xcb, ..] => return Some((a, Some(0))),
                    _ => continue,
                }
            }
            if matches!(i.flow, Flow::Jump | Flow::Call | Flow::CallInd | Flow::JumpInd) && self.call_return(a, i) {
                backup = Some((a, None));
            }
        }
        backup
    }

    /// getPurgeValue of a CALL_RETURN flow: the purge of the function at its target, unless
    /// that function does not return.
    fn call_purge(&self, a: u64) -> Option<u32> {
        let t = self.insns[&a].target.filter(|&t| self.bodies.contains_key(&t) && !self.is_noreturn(t))?;
        self.callee_purges.get(&self.thunked_end(t)).copied()
    }

    /// Each function's stack purge, as Ghidra sets it from the function's returns: the `n` of
    /// `RET n` (0 for `RET`), where every return of the body agrees.
    pub fn stack_purges(&mut self, img: &Image) {
        self.purge.clear();
        if !img.lang.stack_purges {
            return; // no callee purge: the stack shift of a call is the prototype's (0)
        }
        for (&f, body) in &self.bodies {
            let mut pops = body.iter().filter(|a| self.insns[a].flow == Flow::Return).map(|&a| {
                let s = img.block_of(a).unwrap();
                match s.data[(a - s.addr) as usize..].strip_prefix(&[0xf3]).unwrap_or(&s.data[(a - s.addr) as usize..])
                {
                    [0xc3, ..] => Some(0),
                    [0xc2, lo, hi, ..] => Some(u16::from_le_bytes([*lo, *hi]) as u32),
                    _ => None,
                }
            });
            if let Some(Some(n)) = pops.next() {
                if pops.all(|p| p == Some(n)) {
                    self.purge.insert(f, n);
                }
            }
        }
    }

    /// The bytes the RETs of `f` pop (`RET n`), where they agree.
    /// Replace the purges a call's stack effect goes by (function entry or import slot ->
    /// bytes popped besides the return address); returns the ones replaced.
    pub fn swap_call_purges(&mut self, purges: HashMap<u64, u32>) -> HashMap<u64, u32> {
        std::mem::replace(&mut self.purge, purges)
    }

    pub fn purge(&self, f: u64) -> Option<u32> {
        self.purge.get(&f).copied()
    }
}

#[cfg(test)]
mod tests {
    use crate::analysis::{Analysis, Image, Section};
    use crate::sleigh::Sleigh;
    use std::collections::{BTreeSet, HashSet};

    /// The purge behind a jump to a function: not that of one that does not return, and a thunk has
    /// the flag of its end, whatever mark it had before (Function.hasNoReturn).
    #[test]
    fn the_purge_of_a_marked_thunk_is_its_ends() {
        let mut code = vec![0x31, 0xc0, 0xeb, 0x0c]; // 401000 XOR EAX,EAX; JMP 0x401010
        code.resize(0x10, 0);
        code.extend([0xeb, 0x0e]); // 401010 JMP 0x401020
        code.resize(0x20, 0);
        code.extend([0xc2, 0x04, 0x00]); // 401020 RET 0x4
        let text =
            Section { name: ".text".into(), exec: true, readonly: true, zero_tail: 0, addr: 0x401000, data: code };
        let img = Image { sections: vec![text], ..Image::default() };
        let sl = Sleigh::load(&Sleigh::sla_path("x86")).unwrap();
        let mut an = Analysis::run(&img, &sl, &[0x401000, 0x401010, 0x401020], true).unwrap();
        for (marks, want) in [([0x401010].as_slice(), Some(4)), (&[0x401010, 0x401020], None)] {
            an.callee_purges.remove(&0x401000);
            an.callee_purge(&img, &BTreeSet::from([0x401000]), &marks.iter().copied().collect::<HashSet<u64>>());
            assert_eq!(an.callee_purges.get(&0x401000).copied(), want, "{marks:x?}");
        }
    }
}
