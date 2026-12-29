//! The RTTI analyzer in the analysis: its turn in the queue (`rtti.rs` has the analyzer) and the
//! functions of a vftable (RttiUtil.getVfTableCount), which go by the code found so far.

use super::rtti::{self, Kind, Rtti};
use super::{Analysis, Format, Image};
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
            let slot = table + u64::from(img.ptr_size()) * u64::from(count);
            let Some(v) = img.read_ptr(slot).filter(|&v| v != 0) else { break };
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

    /// The RTTI analyzer's turn (RttiAnalyzer.added, on a PE of Visual Studio or clang): `rtti` is
    /// what it makes, `vf_slots` the pointers in it, each a reference. Returns the functions of the
    /// vftables, in the order Java makes them.
    /// A reference ends a table (referenceIndicatesEndOfTable) unless analysis made it and it reads:
    /// here a READ or WRITE reference (`rw`) whose address is not in the instruction's own bytes
    /// (constant propagation's; an operand's own address is the disassembler's, source DEFAULT).
    // lean: a computed WRITE is taken as a READ. Upgrade: the kind of each reference in `Ins`
    pub(super) fn rtti_analyzer(
        &mut self,
        img: &Image,
        sl: &Sleigh,
        p: &mut crate::sleigh::Parse,
        owner: &mut [u8],
    ) -> Vec<u64> {
        if img.format != Format::Pe || !rtti::visual_studio_or_clang(img) {
            return Vec::new();
        }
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
        let code_in =
            |lo: u64, hi: u64| self.insns.range(..=hi).next_back().is_some_and(|(&a, i)| a + u64::from(i.len) > lo);
        // the structures are defined data when Java counts: one in an executable block is no function
        let mut listing: Option<Vec<u8>> = None;
        let mut count = |rtti: &Rtti, table| {
            let listing = listing.get_or_insert_with(|| {
                let mut listing = owner.to_vec();
                self.mark_rtti(img, rtti, &mut listing);
                listing
            });
            self.vf_table_count(img, sl, p, listing, &dests, &ends, table)
        };
        let found = Rtti::find(img, &code_in, &mut count);
        self.mark_rtti(img, &found, owner);
        if let Some((at, first)) = found.notes.first() {
            self.warnings.push(format!(
                "RTTI Analyzer: {} structures Java marks with an error bookmark, first at 0x{at:x}: {first}",
                found.notes.len()
            ));
        }
        self.vf_slots = found.pointers(img);
        self.rtti = found;
        let mut functions = self.rtti.functions(img);
        functions.retain(|&f| self.is_code(img, f));
        functions
    }

    /// Marks what the RTTI analyzer laid down in the executable blocks as defined data in the listing
    /// `owner`: a lone pointer as one of an address table (4), the rest as a table (3).
    pub(super) fn mark_rtti(&self, img: &Image, rtti: &Rtti, owner: &mut [u8]) {
        let ptr = img.ptr_size().into();
        for (&at, &kind) in rtti.data.iter().filter(|d| self.is_code(img, *d.0)) {
            let mark = if kind == Kind::Pointer { 4 } else { 3 };
            let bytes = owner[(at - self.code_lo) as usize..].iter_mut().take(kind.size(ptr) as usize);
            bytes.filter(|b| **b == 0).for_each(|b| *b = mark);
        }
    }

    /// Where the pointers of the RTTI analyzer's data lead out of that data: what Data Reference
    /// looks at (DataOperandReferenceAnalyzer; no defined data, OperandReferenceAnalyzer.java:360).
    pub(super) fn rtti_leads<'a>(&'a self, img: &'a Image) -> impl Iterator<Item = u64> + 'a {
        let ptr = img.ptr_size().into();
        self.vf_slots.values().copied().filter(move |&t| !self.rtti.defines(t, ptr))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    /// Of what the RTTI data points to, only what is no data of it leads on: the vftable of
    /// `type_info` and a function, not a descriptor, a hierarchy or a meta pointer.
    #[test]
    fn what_the_rtti_data_leads_to() {
        let mut an = super::super::tests::bare(&[], &[]).0;
        an.rtti.data = BTreeMap::from([
            (0x1000, Kind::TypeDescriptor),
            (0x1100, Kind::ClassHierarchyDescriptor),
            (0x1200, Kind::Pointer),
        ]);
        let img = Image::default();
        an.vf_slots =
            BTreeMap::from([(0x1000, 0x2000), (0x1300, 0x1000), (0x1304, 0x110c), (0x1308, 0x1203), (0x130c, 0x1204)]);
        let leads: Vec<u64> = an.rtti_leads(&img).collect();
        assert_eq!(leads, [0x2000, 0x1204]);
    }
}
