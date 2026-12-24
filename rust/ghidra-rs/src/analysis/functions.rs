//! Functions, their bodies and their thunks: CreateFunctionCmd (`create_function`,
//! `resolve_thunk`, `fixup_body`), and the walks that give a function's body.

use super::{Analysis, Flow, Image, Ins};
use crate::sleigh::Sleigh;
use std::collections::{BTreeSet, HashSet};

impl Analysis {
    /// The function a chain of thunks made by `resolve_thunk` ends at (`f` itself if none).
    pub(crate) fn thunked_end(&self, mut f: u64) -> u64 {
        for _ in 0..16 {
            match self.thunk_of.get(&f) {
                Some(&t) => f = t,
                None => break,
            }
        }
        f
    }

    /// The functions that share the no-return flag of `f`: the end of its thunks and every thunk of
    /// that. FunctionDB.setNoReturn on a thunk sets its thunked function's flag, and
    /// isFunctionFlagSet reads that one (FunctionDB.java:1160-1173, 1217-1225).
    pub(crate) fn flag_group(&self, f: u64) -> BTreeSet<u64> {
        let end = self.thunked_end(f);
        self.thunk_of.keys().copied().filter(|&t| self.thunked_end(t) == end).chain([end]).collect()
    }

    /// Function.setNoReturn of an edit, live and on replay: the mark of every function that shares the
    /// flag of `f`; off takes the mark of a start pattern (`start_noreturn`) too. The functions whose
    /// mark changed.
    // The flag is Java's: one, on the end, which `is_noreturn` reads. The marks of the thunks say
    // something else, whether a call of that address has the CALL_RETURN override, and Java leaves the
    // overrides of a thunk's calls as they are. lean: an edit makes them all the same, so a function
    // that is a thunk no more keeps the last flag, where Java's has its own back. Upgrade: the override
    // of a call in the analysis, not derived from the mark
    pub(crate) fn set_noreturn(&mut self, f: u64, on: bool) -> Vec<u64> {
        let group = self.flag_group(f).into_iter();
        let mark = |g: &u64| match on {
            true => self.noreturn.insert(*g),
            false => self.noreturn.remove(g) | self.start_noreturn.remove(g),
        };
        group.filter(mark).collect()
    }

    /// The flag `f` has once an edit makes it a thunk or none (FunctionDB.setThunkedFunction): its
    /// end's, for `set_noreturn`. None where a start pattern marked the end: that flag stays on,
    /// and `is_noreturn` does not read it.
    pub(crate) fn flag_of_thunk(&self, f: u64) -> Option<bool> {
        let on = self.is_noreturn(f);
        (on || !self.start_noreturn.contains(&self.thunked_end(f))).then_some(on)
    }

    /// Function.setThunkedFunction of an edit, live and on replay: `f` is a thunk of `t`, or none. A
    /// function the program does not have and a loop are errors, as in
    /// FunctionManagerDB.setThunkedFunction (FunctionManagerDB.java:301-346).
    pub(crate) fn set_thunk(&mut self, img: &Image, f: u64, t: Option<u64>) -> Result<(), String> {
        if let Some(t) = t {
            if !self.funcs.contains(&t) && !img.imports.contains_key(&t) {
                return Err(format!("thunk 0x{f:08x} 0x{t:08x}: no function at 0x{t:08x}"));
            }
            if self.thunked_end(t) == f {
                return Err(format!("thunk 0x{f:08x} 0x{t:08x}: a loop of thunks"));
            }
            self.thunk_of.insert(f, t);
        } else {
            self.thunk_of.remove(&f);
        }
        self.thunks.insert(f, t);
        Ok(())
    }

    /// The function at `f` is gone after an edit: it is no thunk, and nothing is a thunk of it.
    // lean: its thunks stay plain functions, where FunctionManagerDB.removeFunction removes them too.
    // Upgrade: remove them, with a record each
    pub(crate) fn unthunk(&mut self, f: u64) {
        self.thunk_of.retain(|&k, t| k != f && *t != f);
    }

    /// CreateFunctionCmd at `f`, a function with an instruction and no body yet: the flow from
    /// the entry up to the entries of the functions made so far (getFunctionBody), less what
    /// other bodies hold (subtractBodyFromExisting, which also cuts those bodies), made a thunk
    /// where the entry is a jump (resolveThunk); once more when the thunk's target, made
    /// meanwhile, overlaps the body (OverlappingFunctionException). `referring`: the thunks
    /// whose target this is (referringThunkAddresses); a body that holds one is no function.
    /// Bodies made or cut go to `changed`. With `allowed`, only those functions are made.
    pub(super) fn create_function(
        &mut self,
        f: u64,
        allowed: Option<&HashSet<u64>>,
        referring: &mut Vec<u64>,
        changed: &mut BTreeSet<u64>,
    ) -> bool {
        if self.bodies.contains_key(&f) || !self.insns.contains_key(&f) || allowed.is_some_and(|s| !s.contains(&f)) {
            return false;
        }
        for _ in 0..2 {
            let body = self.walk(f, |a| self.bodies.contains_key(&a));
            let body = self.subtract_existing(f, body, changed);
            if let Some(b) = self.resolve_thunk(f, &body, allowed, referring, changed) {
                self.set_body(f, b, changed);
                return true;
            }
            if referring.iter().any(|r| body.binary_search(r).is_ok()) {
                return false;
            }
            if !body.iter().any(|a| self.body_owner.contains_key(a)) {
                self.set_body(f, body, changed);
                return true;
            }
        }
        false
    }

    /// subtractBodyFromExisting: each function whose body overlaps `body` loses the part from
    /// `f` to the end of `body` (it lies before `f`) or up to its own entry (it lies after);
    /// `body` loses what the function keeps.
    fn subtract_existing(&mut self, f: u64, mut body: Vec<u64>, changed: &mut BTreeSet<u64>) -> Vec<u64> {
        let over: BTreeSet<u64> =
            body.iter().filter_map(|a| self.body_owner.get(a).copied()).filter(|&g| g != f).collect();
        for g in over {
            let Some(&max) = body.last() else { break };
            let end = if g < f { max } else { g - 1 };
            if let Some(gb) = self.bodies.get_mut(&g) {
                let n = gb.len();
                gb.retain(|&a| {
                    let cut = (f..=end).contains(&a);
                    if cut {
                        self.body_owner.remove(&a);
                    }
                    !cut
                });
                if gb.len() != n {
                    changed.insert(g);
                }
            }
            body.retain(|a| self.body_owner.get(a) != Some(&g));
        }
        body
    }

    /// CreateFunctionCmd.resolveThunk with CreateThunkFunctionCmd: a function that
    /// getThunkedAddr takes for a thunk (`thunked_addr`) is a thunk of the function at the target,
    /// made first where there is none (getReferencedFunction), but not where the target lies in
    /// another function's body, has no instruction, or is a thunk on the way. The thunk's body
    /// is `body` less the target's body; where `body` held the target, that must leave one
    /// range from the entry, else it must not overlap the target. Returns the thunk's body.
    fn resolve_thunk(
        &mut self,
        f: u64,
        body: &[u64],
        allowed: Option<&HashSet<u64>>,
        referring: &mut Vec<u64>,
        changed: &mut BTreeSet<u64>,
    ) -> Option<Vec<u64>> {
        let t = self.thunked_addr(f).filter(|&t| t != f)?;
        if referring.contains(&f) {
            return None;
        }
        if !self.bodies.contains_key(&t) {
            if self.body_owner.contains_key(&t) || !self.insns.contains_key(&t) || referring.contains(&t) {
                return None;
            }
            referring.push(f);
            let made = self.create_function(t, allowed, referring, changed);
            referring.pop();
            // getFunctionContaining(entry): the target's body may hold the entry now
            if !made || self.body_owner.contains_key(&f) {
                return None;
            }
        }
        let thunk: Vec<u64> = body.iter().copied().filter(|a| self.body_owner.get(a) != Some(&t)).collect();
        // createThunkFunction throws OverlappingFunctionException where the body holds a third
        // function's code (made with the target); CreateFunctionCmd tries again
        if thunk.iter().any(|a| self.body_owner.get(a).is_some_and(|&g| g != f)) {
            return None;
        }
        let one_range =
            thunk.first() == Some(&f) && thunk.windows(2).all(|w| w[0] + self.insns[&w[0]].len as u64 == w[1]);
        let held = body.binary_search(&t).is_ok();
        if held && !one_range || !held && thunk.len() != body.len() {
            return None;
        }
        self.thunk_of.insert(f, t);
        Some(thunk)
    }

    /// The target of a jump through a pointer (`JMP [slot]`, SecuROM's slots) as
    /// ConstantPropagationAnalyzer finds it: the slot's value (VarnodeContext reads writable
    /// memory, as the analyzer's "trust writable memory" default; an import slot is external),
    /// non-zero, in an executable block, not inside an instruction nor inside a function but at
    /// its entry (evaluatePureDataRef).
    fn slot_jump(&self, img: &Image, owner: &[u8], a: u64) -> Option<u64> {
        let i = self.insns.get(&a).filter(|i| i.flow == Flow::JumpInd)?;
        let s = i.slot.filter(|s| !img.imports.contains_key(s))?;
        let t = img.read_ptr(s).filter(|&t| t != 0 && self.is_code(img, t))?;
        let inside = owner[(t - self.code_lo) as usize] >= 2 || self.body_owner.get(&t).is_some_and(|&g| g != t);
        (!inside).then_some(t)
    }

    /// Constant propagation's computed jumps through a pointer on the functions of `set`: the
    /// COMPUTED_JUMP reference's target is disassembled (evaluateReference), and a function
    /// whose entry is such a jump becomes a thunk of it, its target made a function, as the
    /// Reference analyzer does (OperandReferenceAnalyzer: a computed jump of a function that
    /// is no thunk but CreateThunkFunctionCmd.isThunk, CreateFunctionCmd again). Returns
    /// (thunk, target); the targets are in `funcs`, for CreateFunctionCmd after the task.
    // ponytail: only jumps through a direct slot, with the slot's value as the image holds it
    // (Java's propagation would see a store to the slot earlier in the flow); and the thunk
    // step runs on functions added, where Java's Reference analyzer runs on code added and
    // CreateFunctionCmd.resolveThunk on the rest. Where the constant analyzer is ported
    // (constprop.rs) this runs at 600 and its walks have disassembled the targets; elsewhere at
    // 596, and it disassembles them.
    pub(super) fn slot_jumps(
        &mut self,
        img: &Image,
        sl: &Sleigh,
        p: &mut crate::sleigh::Parse,
        owner: &mut [u8],
        set: &BTreeSet<u64>,
    ) -> Vec<(u64, u64)> {
        let jumps: Vec<(u64, u64)> = set
            .iter()
            .filter_map(|f| self.bodies.get(f))
            .flatten()
            .filter_map(|&a| self.slot_jump(img, owner, a).map(|t| (a, t)))
            .collect();
        let mut queue: Vec<u64> =
            jumps.iter().map(|&(_, t)| t).filter(|&t| owner[(t - self.code_lo) as usize] == 0).collect();
        self.descend(img, sl, p, owner, &mut queue, &mut Vec::new());
        let mut thunks = Vec::new();
        for (a, t) in jumps {
            // memRefs.length <= 2: the read of the slot and the COMPUTED_JUMP
            if self.insns[&a].refs.len() > 1 {
                continue;
            }
            // CreateThunkFunctionCmd.isThunk on the function holding a jump past its entry is
            // not ported (counted, `slot_jumps_inside`)
            if !set.contains(&a) {
                self.slot_jumps_inside.insert(a);
                continue;
            }
            if self.thunk_of.contains_key(&a) || t == a || !self.insns.contains_key(&t) {
                continue;
            }
            // getReferencedFunction: a function at the target, or none containing it
            if !self.bodies.contains_key(&t) {
                if self.body_owner.contains_key(&t) {
                    continue;
                }
                self.funcs.insert(t);
            }
            thunks.push((a, t));
        }
        thunks
    }

    /// Function.setBody (FUNCTION_BODY_CHANGED; a new function's body with FUNCTION_ADDED).
    pub(super) fn set_body(&mut self, f: u64, body: Vec<u64>, changed: &mut BTreeSet<u64>) {
        for a in self.bodies.get(&f).into_iter().flatten() {
            if self.body_owner.get(a) == Some(&f) {
                self.body_owner.remove(a);
            }
        }
        for &a in &body {
            self.body_owner.insert(a, f);
        }
        self.bodies.insert(f, body);
        self.funcs.insert(f);
        changed.insert(f);
    }

    /// CreateFunctionCmd.fixupFunctionBody: the flow from the entry, as at creation; a
    /// function that is no thunk and whose entry jumps to a function becomes its thunk
    /// (resolveThunk); a body that overlaps others cuts them as at creation.
    // ponytail: the thunk case takes a target that is a function already and a body that
    // overlaps none; Java's would make the target and set the thunk even where the body then
    // fails (CreateThunkFunctionCmd.applyTo on an existing function)
    pub(super) fn fixup_body(&mut self, f: u64, changed: &mut BTreeSet<u64>) {
        let new = self.walk(f, |a| self.bodies.contains_key(&a));
        let overlaps = new.iter().any(|a| self.body_owner.get(a).is_some_and(|&g| g != f));
        if !self.thunk_of.contains_key(&f) && !overlaps {
            if let Some(t) =
                self.thunked_addr(f).filter(|t| *t != f && self.bodies.contains_key(t) && self.thunked_end(*t) != f)
            {
                self.thunk_of.insert(f, t);
                if self.bodies.get(&f) != Some(&new) {
                    self.set_body(f, new, changed);
                }
                return;
            }
        }
        if new.is_empty() || self.bodies.get(&f) == Some(&new) {
            return;
        }
        let new = if overlaps { self.subtract_existing(f, new, changed) } else { new };
        self.set_body(f, new, changed);
    }

    /// CreateThunkFunctionCmd.getThunkedAddr with its check for side effects
    /// (CreateThunkFunctionCmd.java:548-649): the address the function at `f` would be a thunk
    /// of. The first instruction is the entry's, or, where that has no p-code (`ENDBR64`,
    /// `NOP`), the next in address order (getInstructionAfter, java:565-572). A direct jump
    /// there is a thunk (getSimpleFlow). Else up to eight instructions are walked while they
    /// fall through: none may store, or read a register that none of them set (`RegUse`); a
    /// jump of at most 8 bytes is walked through (isLocalBranch); the walk ends at a direct
    /// jump, and its target is the thunked address where every register set on the way was
    /// used (getFlowingAddrFromFinalState). So `CMP [mem],0; JMP f` is a thunk of `f`, and
    /// `MOV ECX,1; JMP f` is not.
    // lean: a walk that ends at a jump through a pointer or a register is no thunk here
    // (getFlowingAddress over the references of the instruction; `slot_jumps` has the body of
    // one such jump), nor is one that ends at a call that does not return. Upgrade: the
    // references of the last instruction
    pub(super) fn thunked_addr(&self, f: u64) -> Option<u64> {
        let mut a = match self.insns.get(&f)?.nop {
            true => *self.insns.range(f + 1..).next()?.0,
            false => f,
        };
        let first = &self.insns[&a];
        if first.flow == Flow::Jump {
            return first.target;
        }
        let (mut set, mut used) = (Vec::new(), Vec::new());
        for _ in 0..8 {
            let i = self.insns.get(&a)?;
            if !i.regs.apply(&mut set, &mut used) {
                return None;
            }
            match (i.flow, i.target) {
                (Flow::Fall, _) => a += i.len as u64,
                (Flow::Jump, Some(t)) if t.abs_diff(a) <= 8 => a = t,
                (Flow::Jump, Some(t)) => return set.iter().all(|v| used.contains(v)).then_some(t),
                _ => return None,
            }
        }
        None
    }

    /// The function `f` is a thunk of by its own record (`thunk_of`). As FunctionDB.isThunk, which reads
    /// a stored field: until `set_thunk` or a removed function takes it away, also when an edit has
    /// cleared the jump. This is how a thunk of more than one instruction is known.
    pub fn stored_thunk(&self, f: u64) -> Option<u64> {
        self.thunk_of.get(&f).copied().filter(|t| *t != f && self.funcs.contains(t))
    }

    /// The jump of a body that is one jump, or one jump after an entry instruction without
    /// p-code (`thunk_insn`): the body the facts name a thunk by.
    pub fn thunk_jump(&self, f: u64, body: &[u64]) -> Option<&Ins> {
        let first = self.insns.get(&f)?;
        match (first.nop, body) {
            (false, [_]) => Some(first),
            (true, [_, a]) => self.insns.get(a),
            _ => None,
        }
    }

    /// The slot of a function whose body is one `JMP [slot]`; on x86-64 also one after an
    /// entry instruction without p-code (`ENDBR64; BND JMP [slot]` of `.plt.sec`), which
    /// CreateThunkFunctionCmd.getThunkedAddr steps over (CreateThunkFunctionCmd.java:568-572).
    /// The PE path keeps the one-instruction body.
    pub fn slot_thunk(&self, f: u64) -> Option<u64> {
        if let Some(&slot) = self.ext_thunks.get(&f) {
            return Some(slot);
        }
        let (body, first) = (self.bodies.get(&f)?, self.insns.get(&f)?);
        let (jmp, n) = match first.nop && self.width == 8 {
            true => (self.insns.get(&(f + first.len as u64))?, 2),
            false => (first, 1),
        };
        (body.len() == n && jmp.flow == Flow::JumpInd).then_some(jmp.slot).flatten()
    }

    /// The address ranges of a function's body (Ghidra's body AddressSet): its instructions'
    /// bytes, adjacent ones merged.
    pub(super) fn body_ranges(&self, f: u64) -> Vec<(u64, u64)> {
        let mut out: Vec<(u64, u64)> = Vec::new();
        // the body set (func.getBody)
        for &a in self.bodies.get(&f).into_iter().flatten() {
            let hi = a + self.insns[&a].len as u64 - 1;
            match out.last_mut() {
                Some(last) if last.1.checked_add(1) == Some(a) => last.1 = hi,
                _ => out.push((a, hi)),
            }
        }
        out
    }

    /// Ghidra's CALL_RETURN flow override at an instruction, which ghidra-rs derives: a call of
    /// a non-returning function (the no-return analyzer) and a jump to a function (Shared
    /// Return Calls). An override of the project store wins.
    pub fn call_return(&self, a: u64, i: &Ins) -> bool {
        self.call_return_by(a, i, &self.noreturn, |t| self.funcs.contains(&t))
    }

    /// `call_return` by these non-returning functions and these entries.
    pub(super) fn call_return_by(
        &self,
        a: u64,
        i: &Ins,
        noreturn: &HashSet<u64>,
        is_entry: impl Fn(u64) -> bool,
    ) -> bool {
        if let Some(&o) = self.overrides.get(&a) {
            return o;
        }
        match i.flow {
            Flow::Call => i.target.is_some_and(|t| noreturn.contains(&t)) && !self.fallthru.contains(&a),
            // not on ELF (x86-64): see `descend`
            Flow::CallInd => self.width != 8 && i.slot.is_some_and(|s| noreturn.contains(&s)),
            Flow::Jump => i.target.is_some_and(|t| is_entry(t) && self.insns.contains_key(&t)),
            _ => false,
        }
    }

    /// The body of function `f`: the instructions of the ranges the store set for it, else the
    /// flow from its entry up to other function entries.
    pub fn body_of(&self, f: u64) -> Vec<u64> {
        if let Some(ranges) = self.fixed_bodies.get(&f) {
            return ranges.iter().flat_map(|&(lo, hi)| self.insns.range(lo..=hi).map(|(&a, _)| a)).collect();
        }
        self.walk(f, |a| self.funcs.contains(&a))
    }

    /// The flow from `f` (getFunctionBody without other functions): fallthroughs (not past a
    /// CALL_RETURN call), jumps and switch cases, up to the entries `is_entry` names.
    pub(super) fn walk(&self, f: u64, is_entry: impl Fn(u64) -> bool) -> Vec<u64> {
        let mut seen = BTreeSet::new();
        let mut work = vec![f];
        while let Some(a) = work.pop() {
            if (a != f && is_entry(a)) || !seen.insert(a) {
                continue;
            }
            let Some(i) = self.insns.get(&a) else {
                seen.remove(&a);
                continue;
            };
            let calls = matches!(i.flow, Flow::Call | Flow::CallInd);
            // the override of a jump matters only where the store set one: a derived one
            // targets a function entry, where the walk stops anyway
            let tail = self.overrides.get(&a) == Some(&true);
            if i.falls_through() && !(calls && self.call_return(a, i)) {
                work.push(a + i.len as u64);
            }
            if matches!(i.flow, Flow::Jump | Flow::CondJump) && !tail {
                work.extend(i.target);
            }
            if let Some(cases) = self.tables.get(&a) {
                work.extend(cases);
            }
        }
        seen.into_iter().collect()
    }

    /// The function a call references, as Ghidra's `getCalledFunctions` counts it: a direct
    /// CALL; a JMP to a function entry (Shared Return Calls makes it a call; counting these
    /// matches Ghidra better than not, though Ghidra leaves some as jumps, e.g. 0x72cc00);
    /// `CALL [slot]` through an import slot (the slot stands for the external function);
    /// `CALL [global]` whose initial value is a function entry.
    pub fn call_target(&self, img: &Image, i: &Ins) -> Option<u64> {
        match (i.flow, i.slot) {
            (Flow::Call | Flow::Jump, _) => i.target.filter(|t| self.funcs.contains(t)),
            (Flow::CallInd, Some(s)) if img.imports.contains_key(&s) => Some(s),
            (Flow::CallInd, Some(s)) => img.read_ptr(s).filter(|t| self.funcs.contains(t)),
            _ => None,
        }
    }

    pub fn body_size(&self, f: u64) -> u64 {
        self.bodies[&f].iter().map(|a| self.insns[a].len as u64).sum()
    }
}

#[cfg(test)]
mod tests {
    use crate::analysis::tests::bare;
    use crate::analysis::Flow;

    #[test]
    fn thunk_body_never_takes_a_third_functions_code() {
        // 0x10 JMP 0x12; 0x12 JMP 0x11 makes 0x11 first: 0x10's first body less 0x12's would
        // hold 0x11, so the thunk is tried again on the flow up to the entries made
        let (an, _) = bare(
            &[(0x10, Flow::Jump, Some(0x12)), (0x11, Flow::Return, None), (0x12, Flow::Jump, Some(0x11))],
            &[0x10],
        );
        assert_eq!(an.bodies[&0x10], [0x10]);
        assert_eq!(an.bodies[&0x11], [0x11]);
        assert_eq!(an.thunk_of.get(&0x10), Some(&0x12));
        assert_eq!(an.thunk_of.get(&0x12), Some(&0x11));
    }

    #[test]
    fn a_thunk_may_compare_before_its_jump() {
        use crate::analysis::RegUse;
        use crate::sleigh::{PcodeOp, Varnode};
        let (reg, ram, uniq, cons) = (1, 2, 3, 0);
        let v = |space, offset, size| Varnode { space, offset, size };
        let op = |opc, out, ins: &[Varnode]| PcodeOp { opc, out, ins: ins.to_vec() };
        // CMP byte ptr [0x1000],0: a read of memory and flags of one byte
        let cmp = [op(22, Some(v(reg, 0x200, 1)), &[v(ram, 0x1000, 1), v(cons, 0, 1)])];
        // MOV ECX,1: a register set
        let mov = [op(1, Some(v(reg, 4, 4)), &[v(cons, 1, 4)])];
        // JMP ECX: the register used
        let jmp_reg = [op(6, None, &[v(reg, 4, 4)])];
        // MOV EAX,[ESP + 4]: ESP read, which nothing set
        let load = [
            op(19, Some(v(uniq, 0x100, 4)), &[v(reg, 0x10, 4), v(cons, 4, 4)]),
            op(2, Some(v(reg, 0, 4)), &[v(cons, ram as u64, 4), v(uniq, 0x100, 4)]),
        ];
        // MOV [0x1000],EAX: a COPY into memory; PUSH: a STORE; MOV EDI,EDI: a COPY onto itself
        let to_mem = [op(1, Some(v(ram, 0x1000, 4)), &[v(reg, 0, 4)])];
        let store = [op(3, None, &[v(cons, ram as u64, 4), v(reg, 0x10, 4), v(reg, 0, 4)])];
        let same = [op(1, Some(v(reg, 0x1c, 4)), &[v(reg, 0x1c, 4)])];
        let of = |ops: &[PcodeOp]| RegUse::of(ops, reg, ram);
        assert_eq!(of(&cmp), RegUse::default());
        assert_eq!(of(&same), RegUse::default());
        assert_eq!(of(&to_mem), RegUse::BAD);
        assert_eq!(of(&store), RegUse::BAD);
        let (mut set, mut used) = (Vec::new(), Vec::new());
        assert!(!of(&load).apply(&mut set, &mut used));
        assert!(of(&mov).apply(&mut set, &mut used) && set == [(4, 4)] && used.is_empty());
        assert!(of(&jmp_reg).apply(&mut set, &mut used) && used == [(4, 4)]);

        // 0x10 CMP; 0x11 JMP 0x40 is a thunk of 0x40. 0x20 MOV ECX,1; 0x21 JMP 0x40 leaves ECX
        // set and is none; 0x30 reads ESP and is none; 0x50 walks a short jump
        let (mut an, _) = bare(
            &[
                (0x10, Flow::Fall, None),
                (0x11, Flow::Jump, Some(0x40)),
                (0x20, Flow::Fall, None),
                (0x21, Flow::Jump, Some(0x40)),
                (0x30, Flow::Fall, None),
                (0x31, Flow::Jump, Some(0x40)),
                (0x40, Flow::Return, None),
                (0x50, Flow::Fall, None),
                (0x51, Flow::Jump, Some(0x54)),
                (0x54, Flow::Jump, Some(0x40)),
            ],
            &[0x40],
        );
        let mut put = |a: u64, ops: &[PcodeOp]| an.insns.get_mut(&a).unwrap().regs = of(ops);
        [0x10, 0x50].iter().for_each(|&a| put(a, &cmp));
        [0x11, 0x21, 0x31, 0x51, 0x54].iter().for_each(|&a| put(a, &[]));
        put(0x20, &mov);
        put(0x30, &load);
        assert_eq!([0x10, 0x20, 0x30, 0x50].map(|f| an.thunked_addr(f)), [Some(0x40), None, None, Some(0x40)]);
        // CreateFunctionCmd makes the thunk, with the compare in its body
        let mut changed = Default::default();
        assert!(an.create_function(0x10, None, &mut Vec::new(), &mut changed));
        assert_eq!((an.thunk_of.get(&0x10), &an.bodies[&0x10][..]), (Some(&0x40), &[0x10, 0x11][..]));
        // an instruction whose p-code is not known ends the walk
        an.insns.get_mut(&0x50).unwrap().regs = RegUse::BAD;
        assert_eq!(an.thunked_addr(0x50), None);
    }
}
