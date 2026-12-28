//! Functions, their bodies and their thunks: CreateFunctionCmd (`create_function`,
//! `fixup_body`), and the walks that give a function's body.

use super::{Analysis, Flow, Image, Ins};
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
            // the thunk it is so far does not count: the new one takes its place
            let old = self.thunk_of.remove(&f);
            if self.thunked_end(t) == f {
                self.thunk_of.extend(old.map(|old| (f, old)));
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
    // FunctionManagerDB.doRemoveFunction removes the first of its thunks too (java:396): `first_thunk`,
    // which the callers remove, with a record in a store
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
    // lean: a function whose signature has a source (an import's) is no candidate in Java
    // (getSignatureSource). Upgrade: with signatures in the analysis
    pub(super) fn fixup_body(&mut self, f: u64, changed: &mut BTreeSet<u64>) {
        let new = self.walk(f, |a| self.bodies.contains_key(&a));
        if !self.thunk_of.contains_key(&f) && self.rethunk(f, Some(&new), changed) {
            return;
        }
        if new.is_empty() || self.bodies.get(&f) == Some(&new) {
            return;
        }
        let overlaps = new.iter().any(|a| self.body_owner.get(a).is_some_and(|&g| g != f));
        let new = if overlaps { self.subtract_existing(f, new, changed) } else { new };
        self.set_body(f, new, changed);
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
