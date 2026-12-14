//! The RTTI analyzer's vftables (CreateVfTableBackgroundCmd, VfTableModel).

use super::{Analysis, Image};
use crate::sleigh::Sleigh;
use std::collections::{BTreeSet, HashSet};

impl Analysis {
    /// RttiUtil.getVfTableCount: the words from `table` that are virtual function pointers. It
    /// ends at a word that is 0 or no address of the image, at one outside `.text` and `.nep`
    /// (where the image has either block), past the first word at a slot with a reference in
    /// `ends` (referenceIndicatesEndOfTable), and at a target that is no function and that
    /// isValidSubroutine(target, true, false) refuses.
    #[allow(clippy::too_many_arguments)]
    fn vf_table_count(
        &self,
        img: &Image,
        sl: &Sleigh,
        p: &mut crate::sleigh::Parse,
        owner: &[u8],
        dests: &BTreeSet<u64>,
        ends: &HashSet<u64>,
        table: u64,
    ) -> u32 {
        let named = img.section(".text").is_some() || img.section(".nep").is_some();
        let mut count = 0;
        loop {
            let slot = table + 4 * u64::from(count);
            let Some(v) = img.read_u32(slot).map(u64::from).filter(|&v| v != 0) else { break };
            let Some(block) = img.block_of(v) else { break };
            if named && block.name != ".text" && block.name != ".nep" {
                break;
            }
            if count > 0 && ends.contains(&slot) {
                break;
            }
            if !self.funcs.contains(&v) && !self.valid_subroutine(img, sl, p, owner, dests, v, true, false) {
                break;
            }
            count += 1;
        }
        count
    }

    /// The RTTI analyzer's vftables (CreateVfTableBackgroundCmd, VfTableModel): the words of
    /// each vftable `scripts::vftables` finds become pointers (`vf_slots`), each a reference to
    /// its function, `vf_table_count` of them. A reference ends a table
    /// (referenceIndicatesEndOfTable) unless analysis made it and it reads: here a READ or WRITE
    /// reference (`rw`) whose address is not in the instruction's own bytes (constant
    /// propagation's; an operand's own address is the disassembler's, source DEFAULT).
    // lean: the references are those of the instructions decoded when `disassemble` first runs
    // with constants, where Java has those made before the RTTI analyzer ran (priority 599), and
    // a computed WRITE is taken as a READ; the meta pointer before a table and the terminator
    // after it are not made; `--facts`, the store and `run`'s RTTI seeds do not take `vf_slots`.
    // Upgrade: the analyzer in `run`'s task queue, its pointers in `table_slots`.
    pub(super) fn vf_tables(&mut self, img: &Image, sl: &Sleigh, p: &mut crate::sleigh::Parse, owner: &[u8]) {
        let (mut dests, mut ends) = (BTreeSet::new(), HashSet::new());
        for (&a, i) in &self.insns {
            dests.extend(i.refs.iter().chain(&i.code_imms).chain(&i.target));
            dests.extend(self.tables.get(&a).into_iter().flatten());
            let bytes = img.block_of(a).and_then(|s| s.data.get((a - s.addr) as usize..)?.get(..i.len as usize));
            for &t in &i.refs {
                let operand =
                    bytes.is_some_and(|b| u32::try_from(t).is_ok_and(|t| b.windows(4).any(|w| w == t.to_le_bytes())));
                if operand || !i.rw.contains(&t) {
                    ends.insert(t);
                }
            }
        }
        for &table in crate::scripts::vftables(img).keys() {
            let count = self.vf_table_count(img, sl, p, owner, &dests, &ends, table);
            for slot in (0..count).map(|i| table + 4 * u64::from(i)) {
                if let Some(v) = img.read_u32(slot) {
                    self.vf_slots.insert(slot, v.into());
                }
            }
        }
    }
}
