//! The Reference analyzer (OperandReferenceAnalyzer): what the operands of an instruction, and
//! the data words they reference, point at.

use super::{Analysis, Flow, Image, Refs};
use crate::sleigh::Sleigh;
use std::collections::{BTreeSet, HashSet};

impl Analysis {
    /// The reference loop of OperandReferenceAnalyzer.added (OperandReferenceAnalyzer.java:
    /// 266-475) over the instructions `log`, whose references first join `refs`: each
    /// reference or code constant to something undefined, asked once (`checked`, Java's
    /// checkedTargets). An address table there becomes pointers; else the target is one to
    /// disassemble (`disTargets`) where nothing reads or writes it, the instruction is no jump
    /// or call and does not compute with the value, and `valid_subroutine` accepts it. Returns
    /// those targets.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn operand_targets(
        &mut self,
        img: &Image,
        sl: &Sleigh,
        p: &mut crate::sleigh::Parse,
        owner: &mut [u8],
        refs: &mut Refs,
        checked: &mut HashSet<u32>,
        log: &[u32],
    ) -> Vec<u32> {
        let min_table = Self::min_table(img);
        let mut pairs = Vec::new();
        for &a in log {
            // an instruction Repair Flow Damage cleared after the queue's task was told of it
            // has no references
            let Some(i) = self.insns.get(&a) else { continue };
            refs.dests.extend(i.refs.iter().chain(&i.code_imms).chain(&i.target));
            refs.dests.extend(self.tables.get(&a).into_iter().flatten());
            refs.reads.extend(i.refs.iter().filter(|&&t| self.is_code(img, t)));
            // (MIPS: the constants of a branch and its delay slot are the slot instruction's,
            // which flows nowhere)
            let flows = !img.lang.delay_slot && !matches!(i.flow, Flow::Fall | Flow::Return);
            pairs.extend(i.refs.iter().chain(&i.code_imms).map(|&t| (a, t, flows)));
        }
        let mut queue = Vec::new();
        for (a, t, flows) in pairs {
            let defined = self.is_code(img, t) && owner[(t - self.code_lo) as usize] != 0;
            if defined || !checked.insert(t) {
                continue;
            }
            // OperandReferenceAnalyzer.getAddressTable, createFlowTable: an address table
            // an instruction refers to becomes pointers, and nothing is disassembled there
            if let Some(elems) = self.table_entry(img, owner, &refs.dests, t, 3).filter(|e| e.len() >= min_table) {
                if !flows {
                    self.make_table(img, owner, refs, t, &elems);
                }
                continue;
            }
            // "Subroutine References": not where something reads or writes the target, not
            // from a jump or call, not a value the instruction computes with
            if self.is_code(img, t)
                && !refs.reads.contains(&t)
                && !flows
                && !self.used_for_calculation(img, sl, p, a, t)
                && self.valid_subroutine(img, sl, p, owner, &refs.dests, t, false, true)
            {
                queue.push(t);
            }
        }
        queue
    }

    /// OperandReferenceAnalyzer.isUsedForCalculation: the instruction at `a` computes with the
    /// constant `t` (any operation but COPY, LOAD and STORE on it or on a copy of it), or
    /// loads or stores through a copy of it.
    fn used_for_calculation(&self, img: &Image, sl: &Sleigh, p: &mut crate::sleigh::Parse, a: u32, t: u32) -> bool {
        let Some(sec) = img.block_of(a) else { return false };
        if sl.decode(p, a as u64, &sec.data[(a - sec.addr) as usize..]).is_err() {
            return false;
        }
        let Ok(ops) = sl.pcode(p) else { return false };
        let mut target: Option<crate::sleigh::Varnode> = None;
        for op in &ops {
            let through = matches!(op.opc, 2 | 3);
            if through && target.is_some() && op.ins.get(1) == target.as_ref() {
                return true;
            }
            for v in &op.ins {
                if target.as_ref() == Some(v) || v.space == 0 && v.offset == t as u64 {
                    if through {
                        continue;
                    }
                    if op.opc != 1 {
                        return true;
                    }
                    if let Some(o) = &op.out {
                        target = Some(*o);
                    }
                }
            }
        }
        false
    }

    /// OperandReferenceAnalyzer (`added`, `checkForPointer`): a data word an instruction
    /// references, holding an address no other reference points into, becomes a pointer; the
    /// pointer's reference into undecoded code is disassembled where isValidSubroutine(target,
    /// true) accepts it. This is how Ghidra reaches functions only a vtable names (deleting
    /// destructors). The pointers of address tables (`table_slots`) go the same way
    /// (DataOperandReferenceAnalyzer), so a table that mixes code and data pointers still
    /// reaches its code. `slots` are the referenced addresses to look at. Returns those
    /// targets; `asked` holds the ones already asked.
    /// ponytail: no string check at the slot (checkForAscii/Unicode) and no pointer chains.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn pointer_targets(
        &self,
        img: &Image,
        sl: &Sleigh,
        p: &mut crate::sleigh::Parse,
        owner: &[u8],
        refs: &Refs,
        slots: &BTreeSet<u32>,
        asked: &mut HashSet<u32>,
    ) -> Vec<u32> {
        let dests = &refs.dests;
        // checkForPointer: a value of 4096 up, and no reference into the rest of the slot, of
        // getDefaultPointerSize bytes (OperandReferenceAnalyzer.java:961-972)
        let w = img.ptr_size();
        let pointers = slots.iter().filter(|&&t| !self.is_code(img, t)).filter_map(|&t| {
            img.read_ptr(t).filter(|&v| v >= 4096 && dests.range(t + 1..t.saturating_add(w)).next().is_none())
        });
        let mut out = Vec::new();
        for v in pointers.chain(self.table_slots.values().copied()) {
            // hasDataAccessReferences: not where something reads or writes the target
            if self.is_code(img, v)
                && owner[(v - self.code_lo) as usize] == 0
                && asked.insert(v)
                && !refs.reads.contains(&v)
                && self.valid_subroutine(img, sl, p, owner, &refs.dests, v, true, true)
            {
                out.push(v);
            }
        }
        out
    }
}
