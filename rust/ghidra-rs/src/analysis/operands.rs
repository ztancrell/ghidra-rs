//! The Reference analyzer (OperandReferenceAnalyzer): what the operands of an instruction, and
//! the data words they reference, point at.

use super::{Analysis, Flow, Image, Refs, Section};
use crate::sleigh::Sleigh;
use std::collections::{BTreeSet, HashSet};

/// `OperandReferenceAnalyzer.getStringLength` with its defaults: the characters before the
/// terminator, 5 or more of 0x20..0x7e, tab, CR and LF, within 1000 bytes.
pub(crate) fn ascii_len(bytes: &[u8]) -> Option<u64> {
    let window = &bytes[..bytes.len().min(1000)];
    let n = window.iter().position(|&b| !matches!(b, 0x20..=0x7e | 9 | 10 | 13))?;
    (window[n] == 0 && n >= 5).then_some(n as u64)
}

/// `OperandReferenceAnalyzer.checkUnicodeString`: the characters of the UTF-16 string at `t` in `sec`
/// before the terminator, 4 or more of 0x20..0x7e, tab, CR and LF, within 1000 (getWStrLen), in the
/// byte order of the program; none where a string from 8 bytes before is longer by more than 2.
pub(crate) fn utf16_len(sec: &Section, t: u64, big_endian: bool) -> Option<u32> {
    let len = |a: u64| {
        (0..1000u32).find_map(|i| {
            let o = (a.checked_sub(sec.addr)? + 2 * u64::from(i)) as usize;
            let b = [*sec.data.get(o)?, *sec.data.get(o + 1)?];
            match if big_endian { u16::from_be_bytes(b) } else { u16::from_le_bytes(b) } {
                0 => Some(Some(i)),
                9 | 10 | 13 | 0x20..=0x7e => None,
                _ => Some(None),
            }
        })?
    };
    len(t).filter(|&n| n > 3 && len(t.wrapping_sub(8)).is_none_or(|m| m <= n + 2))
}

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
        checked: &mut HashSet<u64>,
        log: &[u64],
    ) -> Vec<u64> {
        let min_table = Self::min_table(img);
        let mut pairs = Vec::new();
        for &a in log {
            // an instruction Repair Flow Damage cleared after the queue's task was told of it
            // has no references
            let Some(i) = self.insns.get(&a) else { continue };
            refs.dests.extend(i.refs.iter().chain(&i.code_imms).chain(&i.target));
            refs.dests.extend(self.tables.get(&a).into_iter().flatten());
            // `rw` has the loads of any size (`Ins::load`), each a READ (SymbolicPropogator.java:927-947);
            // the slot of a jump or call is INDIRECTION
            refs.reads.extend(i.rw.iter().filter(|&&t| Some(t) != i.slot));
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
    fn used_for_calculation(&self, img: &Image, sl: &Sleigh, p: &mut crate::sleigh::Parse, a: u64, t: u64) -> bool {
        let Some(sec) = img.block_of(a) else { return false };
        if sl.decode(p, a, &sec.data[(a - sec.addr) as usize..]).is_err() {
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
                if target.as_ref() == Some(v) || v.space == 0 && v.offset == t {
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
    /// targets, the last address first: `descend` takes the last first, and Java disassembles them by
    /// ascending address (createDisassemblyCommandsForAddress, java:528-557). `asked` holds the slots
    /// whose target was looked at: Java makes a pointer of a word once (`stuffDefined`, java:343-354 and
    /// 454), and Data Reference looks at the pointers made since its last turn, whatever it found at the
    /// same target before.
    /// With `in_code` a slot may lie in an executable block, as Java takes it: no instruction may hold
    /// the address (getInstructionContaining, OperandReferenceAnalyzer.java:360) nor a byte of the
    /// pointer (clearAllUndefined, java:1024). The stubs of a packer keep addresses next to their code.
    /// Nor may a string start there (checkForAscii and checkForUnicode come first, java:458-464). In a
    /// relocatable program only a word with a relocation is one, in any block (`Image::may_point`,
    /// java:956).
    // lean: `in_code` is the Reference task's (x86-32). The pass after the queue (every other
    // language) keeps to the blocks that are not executable: Java asks for a relocation in an ELF
    // of type ET_DYN too, and `Image::relocations` has a PE's only. Upgrade: an ELF's
    /// ponytail: no pointer chains.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn pointer_targets(
        &self,
        img: &Image,
        sl: &Sleigh,
        p: &mut crate::sleigh::Parse,
        owner: &[u8],
        refs: &Refs,
        slots: &BTreeSet<u64>,
        asked: &mut HashSet<u64>,
        in_code: bool,
    ) -> Vec<u64> {
        let dests = &refs.dests;
        // the bytes from `t + 1` on that another reference goes into (desiredDataMemoryContainsReference)
        let inside = |t: u64, len: u64| dests.range(t + 1..t.saturating_add(len)).next().is_some();
        // checkForAscii: any string, with a reference into it or not; checkForUnicode: not one with a
        // reference into its first bytes, as many as it has characters (java:833-881)
        let string = |t: u64| {
            img.block_of(t).is_some_and(|s| {
                ascii_len(&s.data[(t - s.addr) as usize..]).is_some()
                    || utf16_len(s, t, img.lang.big_endian).is_some_and(|n| !inside(t, n.into()))
            })
        };
        // checkForPointer: a value of 4096 up, and no reference into the rest of the slot, of
        // getDefaultPointerSize bytes (OperandReferenceAnalyzer.java:963-991)
        let w = img.ptr_size();
        let undefined = |t: u64| {
            let free = |b: u64| b < self.code_hi && owner[(b - self.code_lo) as usize] == 0;
            !self.is_code(img, t) || in_code && (t..t + u64::from(w)).all(free)
        };
        let pointers = slots.iter().filter(|&&t| undefined(t) && img.may_point(t)).filter_map(|&t| {
            let v = img.read_ptr(t).filter(|&v| v >= 4096 && self.is_code(img, v))?;
            (!inside(t, w.into()) && !string(t)).then_some((t, v))
        });
        // lean: a slot whose target is code by now is not in `asked`, where Java has made its pointer:
        // its target is looked at if a repair clears that code. Upgrade: the pointers as data
        let mut checked = HashSet::new(); // the call's own checkedTargets
        let mut out = BTreeSet::new();
        for (t, v) in pointers.chain(self.table_slots.iter().map(|(&t, &v)| (t, v))) {
            // hasDataAccessReferences: not where something reads or writes the target
            if self.is_code(img, v)
                && owner[(v - self.code_lo) as usize] == 0
                && asked.insert(t)
                && checked.insert(v)
                && !refs.reads.contains(&v)
                && self.valid_subroutine(img, sl, p, owner, &refs.dests, v, true, true)
            {
                out.insert(v);
            }
        }
        out.into_iter().rev().collect()
    }
}
