//! Thunks: CreateThunkFunctionCmd (`thunked_addr`, `resolve_thunk`, `rethunk`), and what the Reference
//! analyzer does with a computed jump that makes a thunk of the function holding it
//! (`reference_thunks`). docs/ports/thunks.md says what is ported and what is left out.

use super::{Analysis, Flow, Image, Ins};
use crate::sleigh::Sleigh;
use std::collections::{BTreeSet, HashSet};

/// What CreateThunkFunctionCmd.getThunkedAddr says of a thunk.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Thunked {
    /// of the code at this address
    At(u64),
    /// of the external function of this import slot
    Import(u64),
    /// Address.NO_ADDRESS: a thunk by its instructions, the jump that ends it has no reference yet
    /// (the address of the jump)
    Unknown(u64),
}

/// MAX_NUMBER_OF_THUNKING_INSTRUCTIONS (CreateThunkFunctionCmd.java:52)
const MAX_THUNK: usize = 8;

impl Analysis {
    /// CreateThunkFunctionCmd.getThunkedAddr (CreateThunkFunctionCmd.java:548-649): what the function
    /// at `f` would be a thunk of. The first instruction is the entry's, or, where that has no
    /// p-code (`ENDBR64`, `NOP`), the next in address order (getInstructionAfter, java:565-572). One
    /// that flows to a single address, a jump or a call that does not come back, is a thunk
    /// (getSimpleFlow). Else up to eight instructions are walked while they fall through; a jump
    /// of at most 8 bytes is walked through (isLocalBranch); the walk ends at a jump, or at a call
    /// that does not come back, and what that refers to is the thunked function
    /// (getFlowingAddrFromFinalState, getFlowingAddress).
    ///
    /// With `pure` (checkForSideEffects) no instruction on the way may store, or read a register that
    /// none of them set (`RegUse`), and every register set must be used: `CMP [mem],0; JMP f` is a
    /// thunk of `f`, `MOV ECX,1; JMP f` is not.
    // lean: the registers the program context has a value for at the entry (addSetRegisters) and the
    // hidden ones (Register.isHidden, java:793) are not known here, so a thunk that reads or sets one is
    // none. Upgrade: `tracked_set` and `hidden` of the `.pspec`.
    // lean: a 16-bit address space wants flags checked too (allow8bitNonUse); no such language is in
    pub(super) fn thunked_addr(&self, f: u64, pure: bool) -> Option<Thunked> {
        let mut a = match self.insns.get(&f)?.nop {
            true => *self.insns.range(f + 1..).next()?.0,
            false => f,
        };
        let first = &self.insns[&a];
        // getSimpleFlow: an instruction with a delay slot is walked
        if !self.delay_slot && (matches!(first.flow, Flow::Jump | Flow::JumpInd) || self.ends_in_call(a, first)) {
            if let [t] = self.flows_of(a, first)[..] {
                return Some(Thunked::At(t));
            }
        }
        let (mut set, mut used) = (Vec::new(), Vec::new());
        for _ in 0..MAX_THUNK {
            let i = self.insns.get(&a)?;
            if pure && !i.regs.apply(&mut set, &mut used) {
                return None;
            }
            let ends = self.ends_in_call(a, i);
            match i.flow {
                Flow::Fall => {
                    a += i.len as u64;
                    continue;
                }
                Flow::Jump | Flow::JumpInd if !ends => {
                    if let [t] = self.flows_of(a, i)[..] {
                        if t.abs_diff(a) <= 8 {
                            a = t;
                            continue;
                        }
                    }
                }
                Flow::Jump | Flow::JumpInd => {}
                Flow::Call | Flow::CallInd if ends || !pure => {}
                _ => return None,
            }
            if pure && !set.iter().all(|v| used.contains(v)) {
                return None;
            }
            return self.flowing_address(a, i);
        }
        None
    }

    /// CreateThunkFunctionCmd.isThunk: the function at `f` would be a thunk.
    pub(super) fn is_thunk(&self, f: u64) -> bool {
        self.thunked_addr(f, true).is_some()
    }

    /// FlowType.isCall and isTerminal: a call that does not come back, or a jump with the CALL_RETURN
    /// override.
    fn ends_in_call(&self, a: u64, i: &Ins) -> bool {
        self.call_return_by(a, i, &self.noreturn, |t| self.bodies.contains_key(&t))
    }

    /// Instruction.getFlows: the destinations of the flow references, INDIRECTION ones left out.
    fn flows_of(&self, a: u64, i: &Ins) -> Vec<u64> {
        let computed = || self.computed_target(i).into_iter().collect();
        match i.flow {
            Flow::Jump | Flow::CondJump | Flow::Call => i.target.into_iter().collect(),
            Flow::JumpInd => match (self.tables.get(&a), self.jump_refs.get(&a)) {
                (Some(cases), _) => cases.iter().copied().collect::<BTreeSet<u64>>().into_iter().collect(),
                // a second target counts beside the first, the reference's or the instruction's own
                (None, first) => {
                    let first = first.copied().or_else(|| self.computed_target(i));
                    first.into_iter().chain(first.and(self.jump_more.get(&a).copied())).collect()
                }
            },
            Flow::CallInd => match self.call_refs.get(&a) {
                Some(refs) => refs.iter().copied().collect(),
                None => computed(),
            },
            Flow::Fall | Flow::Return => Vec::new(),
        }
    }

    /// getFlowingAddress (CreateThunkFunctionCmd.java:940-981): where the jump or call at `a` goes by
    /// its references. More than one flow reference says nothing, and the INDIRECTION to a slot is
    /// one; a slot's own reference counts where it has one, an import or pointer data.
    fn flowing_address(&self, a: u64, i: &Ins) -> Option<Thunked> {
        let through = |s: u64| match self.import_slots.contains(&s) {
            true => Some(Thunked::Import(s)),
            false => self.table_slots.get(&s).map(|&t| Thunked::At(t)),
        };
        let flows = self.flows_of(a, i);
        if let Some(s) = i.slot.filter(|_| matches!(i.flow, Flow::JumpInd | Flow::CallInd)) {
            return through(s).filter(|t| flows.is_empty() || matches!(t, Thunked::Import(_)));
        }
        match flows[..] {
            [t] => Some(Thunked::At(t)),
            // no flow reference: the last data reference (ARM's `ldr pc,[slot]`)
            [] => {
                let all = i.own_refs || self.conventions.is_none();
                let known = |k: usize| all || k < 8 && i.direct >> k & 1 == 1;
                match i.rw.iter().enumerate().rfind(|&(k, _)| known(k)) {
                    Some((_, &s)) => through(s),
                    None => Some(Thunked::Unknown(a)),
                }
            }
            _ => None,
        }
    }

    /// CreateFunctionCmd.resolveThunk with CreateThunkFunctionCmd.applyTo, for a function that is not
    /// there yet: one that `thunked_addr` takes for a thunk is a thunk of the function at the target,
    /// made first where there is none (`referenced_function`). The thunk's body is `body` less the
    /// target's body; where `body` held the target, that must leave one range from the entry, else it
    /// must not overlap the target. Returns the thunk's body.
    pub(super) fn resolve_thunk(
        &mut self,
        f: u64,
        body: &[u64],
        allowed: Option<&HashSet<u64>>,
        referring: &mut Vec<u64>,
        changed: &mut BTreeSet<u64>,
    ) -> Option<Vec<u64>> {
        let to = self.thunked_addr(f, true)?;
        if referring.contains(&f) {
            return None;
        }
        let foreign = |an: &Analysis, b: &[u64]| b.iter().any(|a| an.body_owner.get(a).is_some_and(|&g| g != f));
        let t = match self.known_target(to)? {
            Thunked::Import(slot) => {
                if foreign(self, body) {
                    return None;
                }
                self.import_thunk(f, body, slot);
                return Some(body.to_vec());
            }
            Thunked::At(t) => self.referenced_function(f, t, allowed, referring, changed)?,
            Thunked::Unknown(_) => return None,
        };
        // getFunctionContaining(entry): the target's body may hold the entry now
        if self.body_owner.get(&f).is_some_and(|&g| g != f) {
            return None;
        }
        let thunk: Vec<u64> = body.iter().copied().filter(|a| self.body_owner.get(a) != Some(&t)).collect();
        // createThunkFunction throws OverlappingFunctionException where the body holds a third
        // function's code (made with the target); CreateFunctionCmd tries again
        if foreign(self, &thunk) {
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

    /// CreateThunkFunctionCmd.applyTo on the function there is at `f` (java:193-213): its thunked function
    /// is set, made first where there is none, and then its body, where one is given: a body that
    /// overlaps another function's fails after the thunk was set, and stays one. A loop of thunks
    /// is refused (setThunkedFunction). False where Java's command fails.
    pub(super) fn rethunk(&mut self, f: u64, body: Option<&[u64]>, changed: &mut BTreeSet<u64>) -> bool {
        // "Specified body overlaps existing function" (java:158-166) comes first: no thunked function is made
        if body.is_some_and(|b| b.iter().any(|a| self.body_owner.get(a).is_some_and(|&g| g != f))) {
            return false;
        }
        let Some(to) = self.thunked_addr(f, true).and_then(|to| self.known_target(to)) else { return false };
        match to {
            Thunked::Import(slot) => {
                let own = self.bodies.get(&f).cloned().unwrap_or_default();
                self.import_thunk(f, body.unwrap_or(&own), slot);
            }
            Thunked::At(t) => {
                let allowed = self.allowed.clone();
                let made = self.referenced_function(f, t, allowed.as_deref(), &mut Vec::new(), changed);
                if made.is_none() || self.thunked_end(t) == f {
                    return false;
                }
                self.thunk_of.insert(f, t);
            }
            Thunked::Unknown(_) => return false,
        }
        if let Some(body) = body {
            if self.bodies.get(&f).map(Vec::as_slice) != Some(body) {
                self.set_body(f, body.to_vec(), changed);
            }
        }
        true
    }

    /// getReferencedFunction where the address of a thunk is not known (CreateThunkFunctionCmd.java:
    /// 293-317): resolveComputableFlow runs constants over the block of the entry and leaves the
    /// reference it finds at the jump.
    // lean: the value is the one the fold had when the jump was decoded, whose block may begin before the
    // entry; Java's starts at the block's first address with nothing known. getFirstBlockJumpCall
    // finds nothing more: a computed jump without a reference has no destination. Upgrade: `decode`
    // from the entry with a fresh fold
    fn known_target(&mut self, to: Thunked) -> Option<Thunked> {
        let Thunked::Unknown(a) = to else { return Some(to) };
        // two targets: getFlows().length != 1
        if self.jump_more.contains_key(&a) {
            return None;
        }
        let t = self.insns[&a].computed?;
        self.jump_refs.insert(a, t);
        Some(Thunked::At(t))
    }

    /// getReferencedFunction (CreateThunkFunctionCmd.java:319-383) for the thunk at `f`: the function at
    /// `t`, or one made there, but not where `t` is `f`, lies in another function's body, has no
    /// instruction, or is a thunk on the way.
    // lean: a target outside every block makes no thunk; Java makes an external function of the library
    // `<EXTERNAL>` for it (getExternalFunction). Upgrade: external functions without an import slot
    fn referenced_function(
        &mut self,
        f: u64,
        t: u64,
        allowed: Option<&HashSet<u64>>,
        referring: &mut Vec<u64>,
        changed: &mut BTreeSet<u64>,
    ) -> Option<u64> {
        if t == f {
            return None;
        }
        if self.bodies.contains_key(&t) {
            return Some(t);
        }
        if self.body_owner.contains_key(&t) || !self.insns.contains_key(&t) || referring.contains(&t) {
            return None;
        }
        referring.push(f);
        let made = self.create_function(t, allowed, referring, changed);
        referring.pop();
        made.then_some(t)
    }

    /// FunctionStartAction's `thunk="true"` on the function at `f` (FunctionStartAnalyzer.java:331-335,
    /// CreateThunkFunctionCmd(addr, false)): a thunk whatever its instructions do besides; its body stays.
    /// Where the jump has no reference yet (the search at 402 and the function variant at 498 come ahead
    /// of the constants, 596) the import slot the stub loads says where it goes.
    // lean: the slot is the language's `plt_slot`, or the last import slot an instruction from the entry to
    // the jump reads, where Java runs its SymbolicPropogator over the block. Upgrade: the fold's value at
    // the jump, as an external address
    pub(super) fn pattern_thunk(&mut self, img: &Image, f: u64, changed: &mut BTreeSet<u64>) {
        // a thunk already, or one a record of a store says something of (`thunks`): an edit's wins
        let thunk = self.thunk_of.contains_key(&f) || self.ext_thunks.contains_key(&f) || self.thunks.contains_key(&f);
        if !self.bodies.contains_key(&f) || thunk {
            return;
        }
        let to = self.thunked_addr(f, false);
        let slot = || {
            let named = img.lang.plt_slot.and_then(|slot| slot(img, f)).filter(|s| self.import_slots.contains(s));
            let Some(Thunked::Unknown(jump)) = to else { return named };
            if jump < f {
                return named; // a walk that went backwards
            }
            let reads = self.insns.range(f..=jump).flat_map(|(_, i)| &i.rw).copied();
            named.or_else(|| reads.rev().find(|s| self.import_slots.contains(s)))
        };
        match (to, slot()) {
            (Some(Thunked::Import(s)), _) | (Some(Thunked::Unknown(_)) | None, Some(s)) => {
                self.ext_thunks.insert(f, s);
            }
            (Some(to), None) | (Some(to @ Thunked::At(_)), _) => {
                let Some(Thunked::At(t)) = self.known_target(to) else { return };
                let allowed = self.allowed.clone();
                let made = self.referenced_function(f, t, allowed.as_deref(), &mut Vec::new(), changed);
                if made.is_some() && self.thunked_end(t) != f {
                    self.thunk_of.insert(f, t);
                }
            }
            (None, None) => {}
        }
    }

    /// The thunk that goes with the function `f`: FunctionManagerDB.doRemoveFunction (FunctionManagerDB.java:396,
    /// `if (thunks.hasNext())`) removes one of its thunks, the first of the thunk table; the others are
    /// plain functions from then on, also when `f` is made again.
    // lean: a function of one jump that an edit made has no `thunk_of` entry (`Project::thunked` derives it), so
    // it is never the first thunk, and stays when its function goes. Upgrade: an entry for it.
    // lean: the first by address; Java's table is in the order of the symbol ids, so of the time the functions
    // were made. Upgrade: that order kept in the analysis
    pub(crate) fn first_thunk(&self, f: u64) -> Option<u64> {
        self.thunk_of.iter().find(|&(_, &t)| t == f).map(|(&g, _)| g)
    }

    /// CreateFunctionCmd.resolveThunk for a function an edit makes: the function it is a thunk of.
    // lean: the target must be a function already; Java makes it. Upgrade: `Project::create_function` there first
    pub(crate) fn thunk_target(&self, f: u64) -> Option<u64> {
        match self.thunked_addr(f, true)? {
            Thunked::At(t) if self.funcs.contains(&t) && self.thunked_end(t) != f => Some(t),
            _ => None,
        }
    }

    /// `f`, with this body, is a thunk of the import of `slot`. The body of a lone `JMP [slot]` says so
    /// itself (`slot_thunk`); a longer one is kept in `ext_thunks`.
    // lean: `ext_thunks` is read for the no-return flag only: the facts and `Project::thunked` show an import
    // thunk of more than one instruction as a plain function. Upgrade: both readers
    fn import_thunk(&mut self, f: u64, body: &[u64], slot: u64) {
        let lone = match self.insns.get(&f).is_some_and(|i| i.nop) && self.width == 8 {
            true => 2,
            false => 1,
        };
        if body.len() != lone {
            self.ext_thunks.insert(f, slot);
        }
    }

    /// FunctionAnalyzer.added ("Subroutine References", FunctionAnalyzer.java:60-150): the targets of the
    /// calls among the instructions `set` where no function is. A call of the next instruction counts:
    /// fallthroughCall compares the two addresses by identity (java:193), so it never holds.
    /// `computed`: also the target the local fold has for a call through a register (MIPS).
    // lean: a target without an instruction makes no function; Java makes one of a single byte
    // there and comes back for it (isPlaceHolderFunctionThatShouldBeFixed). Upgrade: functions without code
    pub(super) fn called(&self, set: &BTreeSet<u64>, computed: bool) -> BTreeSet<u64> {
        let mut out = BTreeSet::new();
        for a in set {
            let Some(i) = self.insns.get(a) else { continue };
            match i.flow {
                Flow::Call => out.extend(i.target),
                Flow::CallInd => {
                    out.extend(self.call_refs.get(a).into_iter().flatten());
                    out.extend(i.computed.filter(|t| computed && t.is_multiple_of(4)));
                }
                _ => {}
            }
        }
        out.retain(|t| !self.bodies.contains_key(t) && self.insns.contains_key(t));
        out
    }

    /// SharedReturnJumpAnalyzer.added (SharedReturnJumpAnalyzer.java:50-105): the functions the jumps among
    /// the instructions `set` go to, which Shared Return Calls looks at again.
    pub(super) fn jumped_to(&self, set: &BTreeSet<u64>) -> BTreeSet<u64> {
        let jumps = |a: &u64| {
            let i = self.insns.get(a).filter(|i| matches!(i.flow, Flow::Jump | Flow::CondJump | Flow::JumpInd))?;
            Some(self.flows_of(*a, i))
        };
        set.iter().filter_map(jumps).flatten().filter(|t| self.bodies.contains_key(t)).collect()
    }

    /// ExternalEntryFunctionAnalyzer.added ("External Entry References"): the external entry points where no
    /// function is, an instruction starts and the one before does not fall into it
    /// (isGoodFunctionStart, ExternalEntryFunctionAnalyzer.java:98-122).
    pub(super) fn entry_starts(&self, entries: impl IntoIterator<Item = u64>) -> BTreeSet<u64> {
        let falls = |e: u64| self.insns.range(..e).next_back().is_some_and(|(&b, _)| self.fall_through(b) == Some(e));
        let good = |e: &u64| self.insns.contains_key(e) && !self.bodies.contains_key(e) && !falls(*e);
        entries.into_iter().filter(good).collect()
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

    /// The COMPUTED_JUMP references Constant Propagation makes at the jumps through a pointer among the
    /// instructions `set` (`jump_refs`), and the code at their targets (evaluateReference).
    // ponytail: the slot's value as the image holds it; Java's propagation would see a store to the slot
    // earlier in the flow
    pub(super) fn slot_references(
        &mut self,
        img: &Image,
        sl: &Sleigh,
        p: &mut crate::sleigh::Parse,
        owner: &mut [u8],
        set: &BTreeSet<u64>,
    ) {
        let jumps: Vec<(u64, u64)> = set
            .iter()
            .filter(|a| !self.jump_refs.contains_key(a))
            .filter_map(|&a| self.slot_jump(img, owner, a).map(|t| (a, t)))
            .collect();
        let mut queue: Vec<u64> =
            jumps.iter().map(|&(_, t)| t).filter(|&t| owner[(t - self.code_lo) as usize] == 0).collect();
        self.descend(img, sl, p, owner, &mut queue, &mut Vec::new());
        self.jump_refs.extend(jumps);
    }

    /// OperandReferenceAnalyzer.added at the computed jumps and calls of `set`
    /// (OperandReferenceAnalyzer.java:293-321): the function that holds one, no thunk so far but
    /// CreateThunkFunctionCmd.isThunk, is made again by CreateFunctionCmd, a thunk now
    /// (handleExistingFunction), and the function analyzers are told of it. So a jump past the
    /// entry makes one too.
    pub(super) fn reference_thunks(&mut self, img: &Image, set: &BTreeSet<u64>, changed: &mut BTreeSet<u64>) {
        for &a in set {
            let Some(i) = self.insns.get(&a) else { continue };
            // the jump of a PLT stub: the constants gave it the reference to the import (596)
            // lean: the slot is read from the words of the stub (`plt_slot`, AArch64 and ARM). Upgrade: the
            // fold's value, as in `pattern_thunk`
            let stub = self.body_owner.get(&a).copied().filter(|_| i.flow == Flow::JumpInd);
            let slot = stub.and_then(|g| img.lang.plt_slot?(img, g)).filter(|s| self.import_slots.contains(s));
            if let (Some(g), Some(s)) = (stub, slot) {
                self.ext_thunks.insert(g, s);
                continue;
            }
            let jumps = i.flow == Flow::JumpInd || i.flow == Flow::CallInd && self.ends_in_call(a, i);
            // memRefs.length <= 2: the read of the slot and the COMPUTED_JUMP
            if !jumps || i.refs.len() > 1 || self.flows_of(a, i).len() != 1 {
                continue;
            }
            let Some(&g) = self.body_owner.get(&a) else { continue };
            if self.thunk_of.contains_key(&g)
                || self.slot_thunk(g).is_some_and(|s| self.import_slots.contains(&s))
                || !self.is_thunk(g)
            {
                continue;
            }
            if !self.rethunk(g, None, changed) {
                self.fixup_body(g, changed);
            }
            changed.insert(g);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Thunked;
    use crate::analysis::tests::bare;
    use crate::analysis::Flow;

    /// Two COMPUTED_JUMP references at one jump: getFlows().length != 1, so no thunk.
    #[test]
    fn a_jump_with_two_targets_is_no_thunk() {
        use crate::analysis::RegUse;
        let (mut an, _) = bare(
            &[(0x10, Flow::JumpInd, None), (0x40, Flow::Return, None), (0x50, Flow::Return, None)],
            &[0x10, 0x40, 0x50],
        );
        an.insns.values_mut().for_each(|i| i.regs = RegUse::default());
        an.jump_refs.insert(0x10, 0x40);
        assert_eq!(an.thunked_addr(0x10, true), Some(Thunked::At(0x40)));
        an.jump_more.insert(0x10, 0x50);
        assert_eq!(an.thunked_addr(0x10, true), None);
    }

    /// The same where the first target is the instruction's own, of a jump through a register.
    #[test]
    fn a_register_jump_with_two_targets_is_no_thunk() {
        use crate::analysis::RegUse;
        let (mut an, _) = bare(
            &[(0x10, Flow::JumpInd, None), (0x40, Flow::Return, None), (0x50, Flow::Return, None)],
            &[0x10, 0x40, 0x50],
        );
        an.insns.values_mut().for_each(|i| i.regs = RegUse::default());
        an.insns.get_mut(&0x10).unwrap().computed = Some(0x40);
        assert_eq!(an.thunked_addr(0x10, true), Some(Thunked::At(0x40)));
        an.jump_more.insert(0x10, 0x50);
        assert_eq!(an.thunked_addr(0x10, true), None);
    }

    /// applyTo (java:158-166): a body that overlaps another function fails before the thunked function is made.
    #[test]
    fn a_body_over_another_function_makes_no_thunk() {
        let (mut an, _) = bare(
            &[
                (0x10, Flow::Jump, Some(0x40)),
                (0x20, Flow::Fall, None),
                (0x21, Flow::Return, None),
                (0x40, Flow::Return, None),
            ],
            &[0x20],
        );
        an.funcs.insert(0x10);
        an.bodies.insert(0x10, vec![0x10]);
        an.body_owner.insert(0x10, 0x10);
        let mut changed = Default::default();
        assert!(!an.rethunk(0x10, Some(&[0x10, 0x21]), &mut changed));
        assert!(!an.bodies.contains_key(&0x40) && !an.thunk_of.contains_key(&0x10));
    }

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
        let at = Some(Thunked::At(0x40));
        assert_eq!([0x10, 0x20, 0x30, 0x50].map(|f| an.thunked_addr(f, true)), [at, None, None, at]);
        // CreateFunctionCmd makes the thunk, with the compare in its body
        let mut changed = Default::default();
        assert!(an.create_function(0x10, None, &mut Vec::new(), &mut changed));
        assert_eq!((an.thunk_of.get(&0x10), &an.bodies[&0x10][..]), (Some(&0x40), &[0x10, 0x11][..]));
        // an instruction whose p-code is not known ends the walk
        an.insns.get_mut(&0x50).unwrap().regs = RegUse::BAD;
        assert_eq!(an.thunked_addr(0x50, true), None);
    }

    /// getFlowingAddress: a jump through a register or a pointer past the first instruction, a call
    /// that does not come back, and a jump whose target nothing says yet.
    #[test]
    fn a_thunk_may_end_in_a_computed_jump_or_a_call_that_does_not_return() {
        use crate::analysis::RegUse;
        let (mut an, _) = bare(
            &[
                (0x10, Flow::Fall, None), // LEA EBX,[EBX]
                (0x11, Flow::JumpInd, None),
                (0x20, Flow::Call, Some(0x40)),
                (0x30, Flow::Fall, None),
                (0x31, Flow::Call, Some(0x40)),
                (0x40, Flow::Return, None),
            ],
            &[0x40],
        );
        an.insns.values_mut().for_each(|i| i.regs = RegUse::default());
        // no reference yet: a thunk, of what is not known (Address.NO_ADDRESS)
        assert_eq!(an.thunked_addr(0x10, true), Some(Thunked::Unknown(0x11)));
        an.jump_refs.insert(0x11, 0x40);
        assert_eq!(an.thunked_addr(0x10, true), Some(Thunked::At(0x40)));
        // through a slot: the INDIRECTION and the COMPUTED_JUMP are two flow references
        an.insns.get_mut(&0x11).unwrap().slot = Some(0x1000);
        assert_eq!(an.thunked_addr(0x10, true), None);
        an.jump_refs.clear();
        assert_eq!(an.thunked_addr(0x10, true), None);
        an.table_slots.insert(0x1000, 0x40);
        assert_eq!(an.thunked_addr(0x10, true), Some(Thunked::At(0x40)));
        an.import_slots.insert(0x1000);
        assert_eq!(an.thunked_addr(0x10, true), Some(Thunked::Import(0x1000)));
        // a call that comes back is a side effect, one that does not is a way out
        assert_eq!([0x20, 0x30].map(|f| an.thunked_addr(f, true)), [None, None]);
        assert_eq!(an.thunked_addr(0x30, false), Some(Thunked::At(0x40)));
        an.noreturn.insert(0x40);
        assert_eq!([0x20, 0x30].map(|f| an.thunked_addr(f, true)), [Some(Thunked::At(0x40)); 2]);
        // a branch with a delay slot is walked, not taken at once
        an.delay_slot = true;
        an.insns.get_mut(&0x20).unwrap().regs = RegUse::BAD;
        assert_eq!(an.thunked_addr(0x20, true), None);
    }

    /// OperandReferenceAnalyzer: a computed jump past the entry of a plain function makes it a thunk,
    /// and the function at its target.
    #[test]
    fn a_computed_jump_past_the_entry_makes_a_thunk() {
        use crate::analysis::RegUse;
        let insns = [(0x10, Flow::Fall, None), (0x11, Flow::JumpInd, None), (0x40, Flow::Return, None)];
        let (mut an, _) = bare(&insns, &[0x10]);
        assert!(an.thunk_of.is_empty());
        an.insns.values_mut().for_each(|i| i.regs = RegUse::default());
        an.jump_refs.insert(0x11, 0x40);
        let mut changed = Default::default();
        an.reference_thunks(&crate::analysis::Image::default(), &[0x11].into(), &mut changed);
        assert_eq!(an.thunk_of.get(&0x10), Some(&0x40));
        assert!(an.bodies.contains_key(&0x40) && changed.contains(&0x10));
        assert_eq!(an.bodies[&0x10], [0x10, 0x11]);
    }

    /// CreateThunkFunctionCmd.applyTo on a function there: the target is made, a loop is refused.
    #[test]
    fn a_function_there_becomes_a_thunk() {
        let insns = [(0x10, Flow::Return, None), (0x40, Flow::Return, None)];
        let (mut an, mut changed) = bare(&insns, &[0x10]);
        let to = |an: &mut crate::analysis::Analysis, t| {
            let i = an.insns.get_mut(&0x10).unwrap();
            (i.flow, i.target) = (Flow::Jump, Some(t));
        };
        to(&mut an, 0x40);
        an.fixup_body(0x10, &mut changed);
        assert_eq!(an.thunk_of.get(&0x10), Some(&0x40));
        assert!(an.bodies.contains_key(&0x40));
        an.thunk_of = [(0x40, 0x10)].into();
        assert!(!an.rethunk(0x10, None, &mut changed));
        assert_eq!(an.thunk_of.get(&0x10), None);
        // no function where another function holds the target
        to(&mut an, 0x50);
        an.body_owner.insert(0x50, 0x40);
        assert!(!an.rethunk(0x10, None, &mut changed));
    }

    /// The sets of Subroutine References, Shared Return Calls and External Entry References: from the
    /// instructions given, no others.
    #[test]
    fn functions_come_from_the_instructions_added() {
        let (mut an, _) = bare(
            &[
                (0x10, Flow::Call, Some(0x11)), // the next instruction: fallthroughCall never holds
                (0x11, Flow::Jump, Some(0x40)),
                (0x20, Flow::Call, Some(0x30)),
                (0x21, Flow::CallInd, None),
                (0x22, Flow::Return, None),
                (0x30, Flow::Fall, None),
                (0x31, Flow::JumpInd, None),
                (0x40, Flow::Return, None),
            ],
            &[0x40],
        );
        an.call_refs.insert(0x21, [0x31, 0x40, 0x99].into());
        assert_eq!(an.called(&[0x10].into(), false), [0x11].into());
        // no function where one is (0x40), nor where no instruction starts (0x99)
        assert_eq!(an.called(&[0x20, 0x21, 0x22].into(), false), [0x30, 0x31].into());
        an.jump_refs.insert(0x31, 0x40);
        assert_eq!(an.jumped_to(&[0x20].into()), [].into());
        assert_eq!(an.jumped_to(&[0x11].into()), [0x40].into());
        assert_eq!(an.jumped_to(&[0x31].into()), [0x40].into());
        // Repair Flow Damage sees the jump's reference
        assert!(an.refs_from(0x31).iter().any(|r| r.0 == 0x40));
        // 0x31 is fallen into, 0x40 is a function, 0x99 has no instruction
        assert_eq!(an.entry_starts([0x20, 0x31, 0x40, 0x99]), [0x20].into());
    }

    /// `thunk="true"`: a thunk whatever the stub does besides; of an import where the stub reads its slot.
    #[test]
    fn a_pattern_makes_a_thunk_of_a_stub() {
        let (mut an, _) = bare(
            &[
                (0x10, Flow::Fall, None),
                (0x11, Flow::JumpInd, None),
                (0x20, Flow::Fall, None),
                (0x21, Flow::Jump, Some(0x40)),
                (0x30, Flow::Return, None),
                (0x40, Flow::Return, None),
            ],
            &[0x10, 0x20, 0x30, 0x40],
        );
        an.thunk_of.clear(); // what CreateFunctionCmd made of them
        let (img, mut changed) = (crate::analysis::Image::default(), [].into());
        an.pattern_thunk(&img, 0x10, &mut changed);
        assert!(an.ext_thunks.is_empty()); // no slot says where it goes
        an.insns.get_mut(&0x10).unwrap().rw.push(0x1000);
        an.import_slots.insert(0x1000);
        for f in [0x10, 0x20, 0x30] {
            an.pattern_thunk(&img, f, &mut changed);
        }
        assert_eq!(an.ext_thunks.get(&0x10), Some(&0x1000));
        assert_eq!((an.ext_thunks.len(), an.thunk_of.get(&0x20)), (1, Some(&0x40)));
        assert!(!an.thunk_of.contains_key(&0x30));
    }
}
