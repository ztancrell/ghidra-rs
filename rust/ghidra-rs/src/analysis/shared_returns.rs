//! Shared Return Calls (SharedReturnAnalysisCmd).

use super::{Analysis, Flow, RangeSet};
use std::collections::{BTreeSet, HashSet};

impl Analysis {
    /// SharedReturnAnalysisCmd with "assume contiguous functions" (x86's default) and without
    /// conditional branches, on `set`: the entries of the functions added or with a body set
    /// since its last turn (a FUNCTION_ANALYZER at 398). The jump
    /// scan set is built per function of `set` as `checkAboveFunction` /
    /// `checkBelowFunction` build it (from the previous function's entry to the next one's,
    /// a single-range body taken out again), and the jump sources in it are walked in address
    /// order with Java's cached "function after / before the source", whose staleness decides
    /// some targets. A target becomes a function when an unconditional jump (a jump's first
    /// flow reference) passes the next function entry or goes before the previous one, no
    /// conditional flow reaches it, no instruction falls into it and it is not a lone return
    /// (`checkIfCouldHaveFallThruTo`). The functions are the ones with a body (the function
    /// manager's); the targets go to `funcs` and are made by CreateFunctionCmd after the task
    /// (Java queues them with `AutoAnalysisManager.createFunction` at 397, before the next
    /// task). The jumps to a function in `set` are not given CALL_RETURN here
    /// (`processFunctionJumpReferences`): ghidra-rs derives that override (`call_return`).
    pub(super) fn shared_returns(&mut self, set: &BTreeSet<u32>) {
        let mut cond = HashSet::new();
        for i in self.insns.values() {
            if i.flow == Flow::CondJump {
                cond.extend(i.target);
            }
        }
        let funcs = &self.bodies;
        let mut scan = RangeSet::default();
        for &f in set.iter().filter(|f| funcs.contains_key(f)) {
            // checkAboveFunction
            let prev = funcs.range(..f).next_back().map_or(0, |(&p, _)| p);
            scan.add(prev, f);
            // checkBelowFunction
            let body = self.body_ranges(f);
            if body.len() > 1 {
                body.iter().for_each(|&(lo, hi)| scan.add(lo, hi));
            }
            let next = funcs.range(f + 1..).next().map_or(u32::MAX, |(&n, _)| n - 1);
            scan.add(f, next);
            if body.len() <= 1 {
                body.iter().for_each(|&(lo, hi)| scan.remove(lo, hi));
            }
        }
        let mut created = BTreeSet::new();
        // Java's cache: None is null, Some(None) is Address.NO_ADDRESS
        let (mut after, mut before): (Option<Option<u32>>, Option<Option<u32>>) = (None, None);
        let after_of = |a: u32| funcs.range(a + 1..).next().map(|(&n, _)| n);
        let before_of = |a: u32| funcs.range(..a).next_back().map(|(&p, _)| p);
        for (&src, i) in scan.ranges().flat_map(|(lo, hi)| self.insns.range(lo..=hi)) {
            // the first flow reference: the jump's target, or a computed jump's lowest case
            let dest = match i.flow {
                Flow::Jump => i.target,
                Flow::JumpInd => self.tables.get(&src).and_then(|c| c.iter().min().copied()),
                _ => None,
            };
            let Some(dest) = dest else { continue };
            if cond.contains(&dest) {
                continue;
            }
            if src < dest {
                if after == Some(None) {
                    continue;
                }
                if after.is_none_or(|a| a.is_some_and(|a| a <= src)) {
                    after = Some(after_of(src));
                    if after == Some(None) {
                        continue;
                    }
                }
                if after.flatten().is_some_and(|a| dest >= a) {
                    self.shared_target(dest, &mut created);
                }
            } else {
                if after.is_none() {
                    after = Some(after_of(src));
                }
                if before == Some(None) {
                    let Some(a) = after.flatten() else { continue };
                    if src < a {
                        continue;
                    }
                    before = None;
                    after = Some(after_of(src));
                }
                let keep = before.is_some() && after.is_some_and(|a| a.is_none_or(|a| src < a));
                if !keep {
                    before = Some(before_of(src));
                    if before == Some(None) {
                        continue;
                    }
                }
                if before.flatten().is_some_and(|b| dest < b) {
                    self.shared_target(dest, &mut created);
                }
            }
        }
        self.funcs.extend(created);
    }

    /// SharedReturnAnalysisCmd.createFunction: nothing for an existing function (its jump
    /// overrides are derived, see `call_return`), else a function unless something could fall
    /// into the target (`checkIfCouldHaveFallThruTo`): no instruction there, an instruction
    /// whose fallthrough is the target, or a lone terminator (a return).
    fn shared_target(&self, dest: u32, created: &mut BTreeSet<u32>) {
        if self.bodies.contains_key(&dest) {
            return;
        }
        let Some(i) = self.insns.get(&dest) else { return };
        if i.flow == Flow::Return {
            return;
        }
        let falls_in = self.insns.range(..dest).next_back().is_some_and(|(&a, p)| {
            a + p.len as u32 == dest
                && p.falls_through()
                && !(matches!(p.flow, Flow::Call | Flow::CallInd) && self.call_return(a, p))
        });
        if !falls_in {
            created.insert(dest);
        }
    }
}
