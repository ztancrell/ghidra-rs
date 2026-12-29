//! Non-returning functions: the named ones, and FindNoReturnFunctionsAnalyzer's evidence at
//! the call sites.

use super::{Analysis, Flow, Ins};
use std::collections::{BTreeSet, HashSet};

/// Ghidra's list for ELF (noReturnFunctionConstraints.xml), read as data at build time
pub(super) const ELF_NORETURN: &str = include_str!("../../../../Ghidra/Features/Base/data/ElfFunctionsThatDoNotReturn");

/// Ghidra's list for a PE (noReturnFunctionConstraints.xml), read as data at build time
pub(super) const PE_NORETURN: &str = include_str!("../../../../Ghidra/Features/Base/data/PEFunctionsThatDoNotReturn");

/// NoReturnFunctionAnalyzer's test of a symbol's name against a list file
/// (NoReturnFunctionAnalyzer.java:81-104, 229-251): leading `_`s are stripped from the name and
/// from the file's lines, and a line that ends in `*` is a prefix.
pub(super) fn listed_noreturn(list: &str, name: &str) -> bool {
    let name = name.trim_start_matches('_');
    let lines = list.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#'));
    lines
        .map(|l| l.trim_start_matches('_'))
        .any(|l| l == name || l.strip_suffix('*').is_some_and(|p| name.starts_with(p)))
}

/// References by destination: sorted (destination, source).
struct RefsTo(Vec<(u64, u64)>);

impl RefsTo {
    fn new(mut refs: Vec<(u64, u64)>) -> Self {
        refs.sort_unstable();
        Self(refs)
    }

    fn get(&self, to: u64) -> impl Iterator<Item = u64> + '_ {
        let first = self.0.partition_point(|r| r.0 < to);
        self.0[first..].iter().take_while(move |r| r.0 == to).map(|r| r.1)
    }
}

impl Analysis {
    /// FindNoReturnFunctionsAnalyzer.added: the call sites of `seen`'s complement (the
    /// instructions this analyzer has not looked at, its `set`) give evidence that a target does
    /// not return (`checkNonReturningIndicators`); a target with 3 callers that do (the evidence
    /// threshold) or that only calls non-returning functions (`targetOnlyCallsNoReturn`) is
    /// marked, again once more if some stayed suspicious. A mark on a thunk is its thunked
    /// function's (FunctionDB.setNoReturn), and so on every thunk of it. The calls of an address
    /// found lose their fallthrough (`setNoFallThru`) and the functions holding them get their
    /// bodies fixed up (`fixCallingFunctionBody`); the calls of the other addresses marked keep
    /// theirs (`fallthru`). Bodies set go to `changed`. `int3`: the instruction at an address is
    /// INT3.
    // ponytail: run after each batch of functions made, where Java's instruction analyzer runs
    // on instructions added (DISASSEMBLY + 2), so the functions it sees may differ;
    // "Repair Flow Damage" follows (`repair_flow_damage`, on the addresses returned); not
    // ported: a function made at a target that is none (setFunctionNonReturning), nor the
    // call-fixup exception
    pub(super) fn find_noreturn(
        &mut self,
        changed: &mut BTreeSet<u64>,
        seen: &mut HashSet<u64>,
        int3: &dyn Fn(u64) -> bool,
    ) -> BTreeSet<u64> {
        let set: Vec<u64> = self.insns.keys().copied().filter(|a| !seen.contains(a)).collect();
        if set.is_empty() {
            return BTreeSet::new();
        }
        seen.extend(&set);
        // a function marked first and made a thunk later has the flag of its end from then on
        // (FunctionDB.isFunctionFlagSet): the calls marked before keep their override, a new one
        // falls through until the end is marked
        let new: Vec<u64> = set.iter().copied().filter(|a| self.calls_unmarked_thunk(*a)).collect();
        for a in new {
            self.fallthru.insert(a);
            if let Some(&g) = self.body_owner.get(&a) {
                self.fixup_body(g, changed);
            }
        }
        // detect_noreturn starts at a new call that falls through: without one it finds nothing
        let starts = |a: &u64| {
            let i = &self.insns[a];
            matches!(i.flow, Flow::Call | Flow::CallInd) && !self.call_return(*a, i)
        };
        if !set.iter().any(starts) {
            return BTreeSet::new();
        }
        // the references the analyzer reads: calls (with computed ones) and reads or writes
        let (mut calls_to, mut data_to) = (Vec::new(), Vec::new());
        for (&a, i) in &self.insns {
            if let Some(t) = self.call_flows(i) {
                calls_to.push((t, a));
            }
            // hasInconsistentRefsTo asks for a read or a write, not a DATA reference: the
            // operands' own addresses (DEFAULT references), and once Constant Propagation has
            // had the instruction, the ones it found. Before that a folded address is no
            // reference in Java. Where Constant Propagation is not ported no walk sets `own_refs`:
            // the fold stands in for it
            let all = i.own_refs || self.conventions.is_none();
            let known = |k: &usize| all || i.direct >> k.min(&7) & 1 == 1 && *k < 8;
            data_to.extend(i.rw.iter().enumerate().filter(|(k, _)| known(k)).map(|(_, &t)| (t, a)));
        }
        let (calls_to, data_to) = (RefsTo::new(calls_to), RefsTo::new(data_to));
        let mut found = BTreeSet::new();
        for _ in 0..2 {
            if !self.detect_noreturn(&set, &calls_to, &data_to, &mut found, int3) {
                break;
            }
        }
        if found.is_empty() {
            return found;
        }
        let ends: HashSet<u64> = found.iter().map(|&t| self.thunked_end(t)).collect();
        let marked: Vec<u64> =
            self.bodies.keys().chain(&found).copied().filter(|&f| ends.contains(&self.thunked_end(f))).collect();
        // setNoFallThru on the calls of the addresses found; the calls of the other addresses
        // marked (FunctionDB's flag is the thunked function's) keep their fallthrough
        for m in marked.iter().filter(|m| !found.contains(m) && !self.noreturn.contains(m)) {
            self.fallthru.extend(calls_to.get(*m).filter(|c| self.insns[c].flow == Flow::Call));
        }
        for t in &found {
            for c in calls_to.get(*t) {
                self.fallthru.remove(&c);
            }
        }
        self.noreturn.extend(&marked);
        // fixCallingFunctionBody: the functions holding a call of an address found
        let callers: BTreeSet<u64> =
            found.iter().flat_map(|t| calls_to.get(*t)).filter_map(|a| self.body_owner.get(&a).copied()).collect();
        for g in callers {
            self.fixup_body(g, changed);
        }
        found
    }

    /// A direct call of a function with a mark of its own whose thunked end has none.
    fn calls_unmarked_thunk(&self, a: u64) -> bool {
        let Some(t) = self.insns.get(&a).filter(|i| i.flow == Flow::Call).and_then(|i| i.target) else { return false };
        self.noreturn.contains(&t) && self.thunked_end(t) != t && !self.is_noreturn(t)
    }

    /// The call targets of an instruction (Instruction.getFlows, getAllFlows): the direct one,
    /// or the computed one of an indirect call.
    fn call_flows(&self, i: &Ins) -> Option<u64> {
        match i.flow {
            Flow::Call => i.target,
            Flow::CallInd => self.computed_target(i),
            _ => None,
        }
    }

    /// The computed target an indirect call or jump has a reference to. Where Constant Propagation
    /// runs in the queue, its walks (596) make that reference, not the local fold: an analyzer that
    /// looks at a new instruction before them (Non-Returning Functions, Repair Flow Damage) sees none.
    pub(super) fn computed_target(&self, i: &Ins) -> Option<u64> {
        i.computed.filter(|_| i.walked || self.conventions.is_none())
    }

    /// A function that does not return: marked, or a thunk of one (Function.hasNoReturn).
    pub fn is_noreturn(&self, f: u64) -> bool {
        let t = self.thunked_end(f);
        // an ELF's PLT thunk of a non-returning import: x86-64's by its one jump, and the thunks
        // the PLT hooks made (`ext_thunks`: AArch64, ARM)
        self.noreturn.contains(&t)
            || (self.width == 8 || self.ext_thunks.contains_key(&t)) && self.import_thunk_noreturn(t)
    }

    /// A function of one `JMP [slot]` through a non-returning import's slot: Ghidra makes it a
    /// thunk of the external function (CreateThunkFunctionCmd.getThunkedExternalFunction),
    /// whose no-return flag it takes. ELF only (a PLT entry); the PE path keeps its rule.
    fn import_thunk_noreturn(&self, f: u64) -> bool {
        self.slot_thunk(f).is_some_and(|s| self.noreturn.contains(&s))
    }

    /// detectNoReturn: one pass over the calls of `set`; true if a suspicious target stayed
    /// under the threshold.
    fn detect_noreturn(
        &self,
        set: &[u64],
        calls_to: &RefsTo,
        data_to: &RefsTo,
        found: &mut BTreeSet<u64>,
        int3: &dyn Fn(u64) -> bool,
    ) -> bool {
        const THRESHOLD: usize = 3;
        let mut checked = HashSet::new();
        let mut suspicious = false;
        for &a in set {
            if !checked.insert(a) {
                continue;
            }
            let i = &self.insns[&a];
            // a call with a fallthrough (a CALL_RETURN override has none)
            if !matches!(i.flow, Flow::Call | Flow::CallInd) || self.call_return(a, i) {
                continue;
            }
            let Some(why) = self.noreturn_reason(a, data_to, calls_to, int3) else { continue };
            let Some(t) = self.call_flows(i) else { continue };
            // GHIDRA_RS_NORETURN_DEBUG=<hex target>: the calls that are evidence against it, as
            // Java's reason list has them
            let debug = std::env::var("GHIDRA_RS_NORETURN_DEBUG").is_ok_and(|v| u64::from_str_radix(&v, 16) == Ok(t));
            let say = |call: u64, why: (&str, u64)| {
                if debug {
                    eprintln!(
                        "noreturn {t:#x}: call {call:#x}: {} at {:#x} ({} functions)",
                        why.0,
                        why.1,
                        self.bodies.len()
                    );
                }
            };
            say(a, why);
            let mut count = 1;
            for from in calls_to.get(t) {
                if !checked.insert(from) || found.contains(&t) {
                    continue;
                }
                let Some(why) = self.noreturn_reason(from, data_to, calls_to, int3) else { continue };
                say(from, why);
                count += 1;
                if count >= THRESHOLD {
                    found.insert(t);
                    break;
                }
            }
            if count < THRESHOLD {
                if self.only_calls_noreturn(t, found) {
                    found.insert(t);
                    continue;
                }
                suspicious = true;
            }
        }
        suspicious
    }

    /// checkNonReturningIndicators: from the call's fallthrough on, while instructions fall
    /// through: a function starts there or inside the instruction, no instruction is there
    /// (data), a read or write from earlier in the calling function (or from anywhere, outside
    /// a function) or a call refers to it (hasInconsistentRefsTo), an address table is there,
    /// or it is an INT3. Returns Java's explanation and the address it is about.
    fn noreturn_reason(
        &self,
        call: u64,
        data_to: &RefsTo,
        calls_to: &RefsTo,
        int3: &dyn Fn(u64) -> bool,
    ) -> Option<(&'static str, u64)> {
        // getFallThrough is null under a CALL_RETURN override: nothing to check
        if self.call_return(call, &self.insns[&call]) {
            return None;
        }
        let caller = self.body_owner.get(&call).copied();
        let mut fall = call + self.insns[&call].len as u64;
        let next = self.bodies.range(fall..).next().map(|(&f, _)| f);
        loop {
            if next == Some(fall) {
                return Some(("Function defined after call", fall));
            }
            let Some(i) = self.insns.get(&fall) else { return Some(("Falls into data after call", call)) };
            if next.is_some_and(|n| n < fall + i.len as u64) {
                return Some(("Function defined in instruction after call", fall));
            }
            let data = data_to.get(fall).any(|from| match caller {
                Some(g) => from < fall && self.body_owner.get(&from) == Some(&g),
                None => true,
            });
            if data {
                return Some(("Data Reference after call", fall));
            }
            if calls_to.get(fall).next().is_some() {
                return Some(("Call Reference after call", fall));
            }
            if self.table_slots.contains_key(&fall) {
                return Some(("Data after call", fall));
            }
            if int3(fall) {
                return Some(("INT3 interrupt after call", fall));
            }
            if i.flow != Flow::Fall {
                return None;
            }
            fall += i.len as u64;
        }
    }

    /// targetOnlyCallsNoReturn: every path from `t` (SimpleBlockModel's blocks, calls not
    /// followed, computed jumps followed as their COMPUTED_JUMP destinations: switch cases and a
    /// computed target) ends in a call or jump to a non-returning function.
    fn only_calls_noreturn(&self, t: u64, found: &BTreeSet<u64>) -> bool {
        let nr = |d: u64| found.contains(&d) || self.is_noreturn(d);
        let mut todo = vec![t];
        let mut visited = HashSet::new();
        let mut hit = false;
        while let Some(mut a) = todo.pop() {
            if !visited.insert(a) {
                continue;
            }
            // the block from `a`: to its first instruction that is not a plain fallthrough
            let i = loop {
                let Some(i) = self.insns.get(&a) else { return false };
                if i.flow != Flow::Fall {
                    break i;
                }
                a += i.len as u64;
            };
            let ret = self.call_return(a, i);
            let fall = a + i.len as u64;
            match i.flow {
                Flow::Return => return false,
                Flow::Call | Flow::Jump => {
                    let Some(d) = i.target else { return false };
                    if nr(d) {
                        hit = true;
                    } else if ret {
                        // CALL_TERMINATOR: a call or a jump to a function that returns
                        return false;
                    } else if i.flow == Flow::Jump {
                        todo.push(d);
                    }
                    if i.flow == Flow::Call && !ret {
                        todo.push(fall);
                    }
                }
                Flow::CondJump => {
                    let d = i.target.unwrap_or(fall);
                    if nr(d) {
                        hit = true;
                    } else {
                        todo.push(d);
                    }
                    todo.push(fall);
                }
                Flow::CallInd | Flow::JumpInd => {
                    let computed = self.computed_target(i);
                    let slot = i.slot.is_some_and(|s| self.noreturn.contains(&s));
                    let cases = self.tables.get(&a).map_or(&[][..], Vec::as_slice);
                    let dests = slot || computed.is_some() || !cases.is_empty();
                    if !dests && (ret || i.flow == Flow::JumpInd) {
                        return false;
                    }
                    if slot || computed.is_some_and(nr) {
                        hit = true;
                    } else if ret {
                        return false;
                    }
                    if i.flow == Flow::CallInd {
                        if !ret {
                            todo.push(fall);
                        }
                    } else {
                        // COMPUTED_JUMP destinations (switch cases, a computed target) are
                        // followed: only an INDIRECTION one (isIndirect) is not
                        for &d in cases.iter().chain(computed.iter().filter(|&&d| !nr(d))) {
                            if nr(d) {
                                hit = true;
                            } else {
                                todo.push(d);
                            }
                        }
                    }
                }
                Flow::Fall => unreachable!(),
            }
        }
        hit
    }
}

#[cfg(test)]
mod tests {
    use crate::analysis::tests::bare;
    use crate::analysis::Flow;
    use std::collections::{BTreeSet, HashSet};

    #[test]
    fn noreturn_takes_three_call_sites_of_evidence() {
        // calls of 0x40 followed by a function (0x11, 0x21) and by no instruction (0x31);
        // 0x50 is a thunk of 0x40
        let calls = |n: u64| {
            // 0x60 calls the thunk 0x50 before the mark: it keeps its fallthrough (setNoFallThru
            // overrides only the calls of 0x40)
            let mut v = vec![
                (0x40, Flow::Return, None),
                (0x50, Flow::Jump, Some(0x40)),
                (0x60, Flow::Call, Some(0x50)),
                (0x61, Flow::Return, None),
            ];
            for k in 1..=n {
                v.push((0x10 * k, Flow::Call, Some(0x40)));
                if k < 3 {
                    v.push((0x10 * k + 1, Flow::Return, None));
                }
            }
            v
        };
        for (n, nr) in [(2, false), (3, true)] {
            let (mut an, mut changed) = bare(&calls(n), &[0x40, 0x50, 0x10, 0x11, 0x20, 0x21, 0x30]);
            an.find_noreturn(&mut changed, &mut HashSet::new(), &|_| false);
            assert_eq!(an.noreturn.contains(&0x40), nr);
            assert_eq!(an.noreturn.contains(&0x50), nr);
            assert!(!an.call_return(0x60, &an.insns[&0x60]));
            assert_eq!(an.call_return(0x10, &an.insns[&0x10]), nr);
        }
    }

    #[test]
    fn known_noreturn_names_are_the_list_files() {
        use super::{listed_noreturn, PE_NORETURN};
        for name in ["longjmp", "exit", "_exit", "ExitProcess", "_CxxThrowException", "__CxxFrameHandler3"] {
            assert!(listed_noreturn(PE_NORETURN, name), "{name}");
        }
        for name in ["_amsg_exit", "RaiseException", "FatalAppExitA", "exits"] {
            assert!(!listed_noreturn(PE_NORETURN, name), "{name}");
        }
        // a line that ends in `*` is a prefix; `#` lines and leading `_`s do not count
        assert!(listed_noreturn("# list\n__abort*\n", "_abort_now") && !listed_noreturn("# abort\n", "abort"));
    }

    /// Before the functions at the calls are made, any read or write of the code behind a call
    /// is evidence ("Data Reference after call"); once the call is in a function, only one
    /// from earlier in that function. A DATA reference is none, nor a folded address before
    /// Constant Propagation has had the instruction.
    #[test]
    fn a_read_behind_a_call_is_evidence_outside_a_function() {
        use crate::analysis::{Analysis, Image, Section};
        use crate::sleigh::Sleigh;
        // three calls of 0x40; 0x80, 0x81 and 0x82 refer to the instruction behind each
        let code = [
            (0x10, Flow::Call, Some(0x40)),
            (0x11, Flow::Return, None),
            (0x20, Flow::Call, Some(0x40)),
            (0x21, Flow::Return, None),
            (0x30, Flow::Call, Some(0x40)),
            (0x31, Flow::Return, None),
            (0x40, Flow::Return, None),
            (0x80, Flow::Fall, None),
            (0x81, Flow::Fall, None),
            (0x82, Flow::Return, None),
        ];
        // kind: 0 a DATA reference, 1 a folded read, 2 a read of the operand's own address
        let text =
            Section { name: ".text".into(), exec: true, readonly: true, zero_tail: 0, addr: 0x1000, data: vec![0xc3] };
        let img = Image { sections: vec![text], ..Image::default() };
        let sl = Sleigh::load(&Sleigh::sla_path("x86")).unwrap();
        let conventions = Analysis::run(&img, &sl, &[0x1000], false).unwrap().conventions;
        let run_as = |ported: bool, funcs: &[u64], kind: u8| {
            let (mut an, mut changed) = bare(&code, funcs);
            an.conventions = conventions.clone().filter(|_| ported);
            for (from, to) in [(0x80, 0x11), (0x81, 0x21), (0x82, 0x31)] {
                let i = an.insns.get_mut(&from).unwrap();
                i.refs.push(to);
                if kind > 0 {
                    i.rw.push(to);
                }
                i.direct = (kind == 2) as u8;
            }
            an.find_noreturn(&mut changed, &mut HashSet::new(), &|_| false);
            an.noreturn.contains(&0x40)
        };
        let run = |funcs: &[u64], kind: u8| run_as(true, funcs, kind);
        assert!(run(&[0x40], 2));
        assert!(!run(&[0x40], 1));
        assert!(!run(&[0x40], 0));
        // the calls are in functions, the reads in another one
        assert!(!run(&[0x40, 0x10, 0x20, 0x30, 0x80], 2));
        // a language whose Constant Propagation is not ported: no walk will confirm the fold
        assert!(run_as(false, &[0x40], 1) && !run_as(false, &[0x40], 0));
    }

    /// A marked function that became a thunk of an unmarked one: the calls seen before keep their
    /// override, a new one falls through.
    #[test]
    fn a_marked_function_made_a_thunk_returns() {
        let code = [
            (0x10, Flow::Call, Some(0x40)),
            (0x11, Flow::Return, None),
            (0x20, Flow::Call, Some(0x40)),
            (0x21, Flow::Return, None),
            (0x40, Flow::Jump, Some(0x50)),
            (0x50, Flow::Return, None),
        ];
        let (mut an, mut changed) = bare(&code, &[0x10, 0x20, 0x40, 0x50]);
        an.noreturn.insert(0x40);
        an.thunk_of.insert(0x40, 0x50);
        an.find_noreturn(&mut changed, &mut HashSet::from([0x10]), &|_| false);
        assert!(an.call_return(0x10, &an.insns[&0x10]));
        assert!(!an.call_return(0x20, &an.insns[&0x20]));
        assert!(!an.is_noreturn(0x40));
    }

    #[test]
    fn only_calls_noreturn_follows_switch_cases() {
        // 0x60: a switch whose case 0x62 returns and case 0x63 calls 0x40, which does not return
        let (mut an, _) = bare(
            &[
                (0x40, Flow::Return, None),
                (0x60, Flow::JumpInd, None),
                (0x62, Flow::Return, None),
                (0x63, Flow::Call, Some(0x40)),
            ],
            &[0x40, 0x60],
        );
        an.noreturn.insert(0x40);
        an.tables.insert(0x60, vec![0x63]);
        assert!(an.only_calls_noreturn(0x60, &BTreeSet::new()));
        an.tables.insert(0x60, vec![0x62, 0x63]);
        assert!(!an.only_calls_noreturn(0x60, &BTreeSet::new()));
    }

    /// The local fold's target of an indirect jump is no reference before a walk had the jump, for
    /// targetOnlyCallsNoReturn and for Repair Flow Damage as for the calls.
    #[test]
    fn computed_target_waits_for_the_walk() {
        use crate::analysis::{Analysis, Image, Section};
        use crate::sleigh::Sleigh;
        let mut data = vec![0xb8, 0x10, 0x10, 0x40, 0x00, 0x41, 0xff, 0xe0]; // 401000 MOV EAX,0x401010; INC ECX; JMP EAX
        data.resize(0x10, 0);
        data.extend([0xe8, 0x0b, 0x00, 0x00, 0x00, 0xc3]); // 401010 CALL 0x401020; RET
        data.resize(0x20, 0);
        data.push(0xc3); // 401020 RET
        let text = Section { name: ".text".into(), exec: true, readonly: true, zero_tail: 0, addr: 0x401000, data };
        let img = Image { sections: vec![text], ..Image::default() };
        let sl = Sleigh::load(&Sleigh::sla_path("x86")).unwrap();
        let mut an = Analysis::run(&img, &sl, &[0x401000], false).unwrap();
        an.noreturn.insert(0x401020);
        assert_eq!(an.insns[&0x401006].computed, Some(0x401010));
        for walked in [true, false] {
            an.insns.get_mut(&0x401006).unwrap().walked = walked;
            assert_eq!(an.only_calls_noreturn(0x401000, &BTreeSet::new()), walked);
            assert_eq!(an.refs_from(0x401006).is_empty(), !walked);
        }
    }
}
