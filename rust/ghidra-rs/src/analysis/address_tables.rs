//! Create Address Tables (AddressTableAnalyzer, AddressTable).

use super::{ptr_value, Analysis, Flow, Image, Refs, Section};
use crate::sleigh::Sleigh;
use std::collections::{BTreeMap, BTreeSet};

/// AddressTableAnalyzer.findPossibleStrings over `[from, to)`: the ranges of UTF-16 strings
/// longer than 4 characters (tab, CR, LF and 0x20..0x7e, up to a 0 or half the range).
fn utf16_strings(s: &Section, from: u64, to: u64) -> Vec<std::ops::RangeInclusive<u64>> {
    let max = (to - from) / 2;
    let short =
        |a: u64| s.data.get((a - s.addr) as usize..(a - s.addr) as usize + 2).map(|b| u16::from_le_bytes([b[0], b[1]]));
    let mut out = Vec::new();
    let mut a = from;
    while a < to {
        let mut n = 0;
        while n < max {
            match short(a + 2 * n) {
                Some(0) => {
                    n += 1;
                    break;
                }
                Some(9 | 10 | 13 | 0x20..=0x7e) => n += 1,
                _ => break,
            }
        }
        if n > 4 {
            out.push(a..=a + 2 * n);
            a += 2 * n;
        } else {
            a += 1;
        }
    }
    out
}

impl Analysis {
    /// AddressTable.getThresholdRunOfValidPointers(BILLION_CASES): the run of pointers that
    /// happens by chance once in a billion, at least 2.
    pub(super) fn min_table(img: &Image) -> usize {
        let bytes: f64 = img.sections.iter().map(|s| s.data.len() as f64).sum();
        ((1e-9f64).ln() / (bytes / 2f64.powi(32)).ln()).ceil().max(2.0) as usize
    }

    /// Bytes at `a` that hold no instruction and no data but pointers (which a table may take
    /// over, as AddressTable.getEntry and makeTable allow), so none of the RTTI analyzer's.
    fn undefined(&self, img: &Image, owner: &[u8], a: u64) -> bool {
        (!self.is_code(img, a) || matches!(owner[(a - self.code_lo) as usize], 0 | 4))
            && !self.rtti.holds(a, img.ptr_size().into())
    }

    /// AddressTable.getEntry(top, checkExisting, `min`, alignment 1, MINIMUM_SAFE_ADDRESS): the
    /// run of words from `top` that are addresses of the image (not below 1024), cut by a
    /// word without a relocation in a relocatable program (`Image::may_point`), by a
    /// reference to a word after the second, by a word that points into the middle of an
    /// instruction or to one something falls into (checkForCollisionAtTarget), by the next
    /// reference destination and by the next instruction or data that is no pointer.
    pub(super) fn table_entry(
        &self,
        img: &Image,
        owner: &[u8],
        dests: &BTreeSet<u64>,
        top: u64,
        min: usize,
    ) -> Option<Vec<u64>> {
        let s = img.block_of(top)?;
        let end = s.addr + s.data.len() as u64;
        if !self.undefined(img, owner, top) {
            return None;
        }
        let collides = |t: u64| {
            self.is_code(img, t)
                && match owner[(t - self.code_lo) as usize] {
                    2 => true, // into the middle of an instruction
                    1 => self.insns.range(..t).next_back().is_some_and(|(&a, i)| {
                        a + i.len as u64 == t
                            && i.falls_through()
                            && !(i.flow == Flow::Call && i.target.is_some_and(|t| self.noreturn.contains(&t)))
                    }),
                    _ => false,
                }
        };
        // program.getDefaultPointerSize() words (AddressTable.java:1074-1100); an 8-byte value
        // past 32 bits is in no block
        let w = u64::from(img.ptr_size());
        let mut elems: Vec<u64> = Vec::new();
        let mut cur = top;
        while cur + w <= end {
            // lean: little endian whatever the language, as before the processor registry (no
            // big-endian language runs Create Address Tables). Upgrade: `img.lang.big_endian`
            let v = ptr_value(&s.data[(cur - s.addr) as usize..][..w as usize], false)
                .filter(|&v| img.in_reach(v))
                .unwrap_or(0);
            if v < 1024
                || img.block_of(v).is_none()
                || !img.may_point(cur)
                || (elems.len() > 1 && dests.contains(&cur))
                || collides(v)
            {
                break;
            }
            elems.push(v);
            cur += w;
        }
        let mut count = elems.len();
        if count >= min {
            let stop = dests.range(top + 1..top + w * count as u64).next().copied();
            let stop = stop.into_iter().chain((top..top + w * count as u64).find(|&a| !self.undefined(img, owner, a)));
            if let Some(at) = stop.min() {
                count = count.min(((at - top) / w) as usize);
            }
        }
        elems.truncate(count);
        (count >= min).then_some(elems)
    }

    /// AddressTable.makeTable: the words from `top` become pointers, each a reference to its
    /// value.
    pub(super) fn make_table(&mut self, img: &Image, owner: &mut [u8], refs: &mut Refs, top: u64, elems: &[u64]) {
        let w = u64::from(img.ptr_size());
        for (i, &v) in elems.iter().enumerate() {
            let slot = top + w * i as u64;
            self.table_slots.insert(slot, v);
            refs.dests.insert(v);
            if self.is_code(img, slot) {
                let o = (slot - self.code_lo) as usize;
                owner[o..].iter_mut().take(w as usize).filter(|b| **b == 0).for_each(|b| *b = 4);
            }
        }
    }

    /// `--abi-callers` from Java's function list: the address tables of ghidra-rs's own
    /// discovery (`own`: the `table_slots` of a `run` without seeds, whose task queue makes
    /// them at 899 from the references of the code decoded by then) become pointers here too,
    /// where no table has the slot and no instruction covers it. A run from the list decodes
    /// every function before its first table, so a reference Java did not have yet cuts the
    /// table (`table_entry`). `w` is the pointer size. Returns the slots taken.
    pub fn take_tables(&mut self, own: &BTreeMap<u64, u64>, w: u32) -> usize {
        let free = |an: &Analysis, slot: u64| {
            !an.table_slots.contains_key(&slot)
                && an.insns.range(..slot + u64::from(w)).next_back().is_none_or(|(&a, i)| a + u64::from(i.len) <= slot)
        };
        let taken: Vec<(u64, u64)> = own.iter().map(|(&s, &v)| (s, v)).filter(|&(s, _)| free(self, s)).collect();
        self.table_slots.extend(taken.iter().copied());
        taken.len()
    }

    /// Ghidra's Create Address Tables analyzer (AddressTableAnalyzer, AddressTable.getEntry and
    /// checkTable) over the bytes no instruction covers, in every section: runs of at least
    /// `getThresholdRunOfValidPointers` (one in a billion by chance) 4-aligned words that are
    /// addresses (`table_entry`), cut by a pointer into the middle of an instruction, a UTF-16
    /// string, or a jump of more than 0xffffff between neighbours (which drops that entry).
    /// Adds the slots to `table_slots` and returns the entries to disassemble
    /// (`getFunctionEntries`): those of a table whose every entry lies in an executable block
    /// and is the start of an instruction or, where nothing is defined, valid code
    /// (PseudoDisassembler.isValidCode). An entry at defined data (a pointer of this or another
    /// table) is not, so a table of pointers to pointers stays data.
    /// Not modelled: Ghidra's other defined data (strings, structures); the analyzer's
    /// disassembly between one table and the next (here after the whole pass).
    pub(super) fn address_tables(
        &mut self,
        img: &Image,
        sl: &Sleigh,
        p: &mut crate::sleigh::Parse,
        owner: &mut [u8],
        refs: &mut Refs,
    ) -> Vec<u64> {
        let min = Self::min_table(img);
        let mut code = Vec::new();
        for s in &img.sections {
            let end = s.addr + s.data.len() as u64;
            let mut top = s.addr;
            while top + 4 <= end {
                let Some(elems) = self.table_entry(img, owner, &refs.dests, top, min) else {
                    top += 4;
                    continue;
                };
                let count = elems.len();
                // processAddressTable: checkTable, make the table, carry on one entry past it
                let w = u64::from(img.ptr_size());
                let mut first = 0;
                while first < count {
                    let at = |i: usize| top + w * i as u64;
                    let strings = utf16_strings(s, at(first), at(count));
                    // checkTable tests `start + 4 * i` and its byte 3 whatever the pointer size
                    // (AddressTableAnalyzer.java:401-407)
                    let chk = |i: usize| at(first) + 4 * (i - first) as u64;
                    let mut len = 0;
                    for i in first..count {
                        let offcut = self.is_code(img, elems[i]) && owner[(elems[i] - self.code_lo) as usize] == 2;
                        let far = i > first && elems[i - 1].abs_diff(elems[i]) > 0xff_ffff;
                        if strings.iter().any(|r| r.contains(&chk(i)) || r.contains(&(chk(i) + 3))) || far || offcut {
                            break;
                        }
                        len += 1;
                    }
                    if len >= min {
                        self.make_table(img, owner, refs, at(first), &elems[first..first + len]);
                        // getFunctionEntries, over the whole table that is left
                        let rest = &elems[first..];
                        let valid: Vec<u64> = rest
                            .iter()
                            .copied()
                            .filter(|&v| {
                                self.is_code(img, v)
                                    && match owner[(v - self.code_lo) as usize] {
                                        0 => self.valid_subroutine(img, sl, p, owner, &refs.dests, v, true, false),
                                        b => b == 1,
                                    }
                            })
                            .collect();
                        if valid.len() >= rest.len() {
                            code.extend(valid);
                        }
                    }
                    first += len + 1;
                }
                // past the table's bytes (AddressTableAnalyzer.java:187-191); the next top is
                // 4-aligned (tableAlignment, 4 whatever the pointer size)
                top += w * count as u64;
            }
        }
        code
    }
}

#[cfg(test)]
mod tests {
    use crate::analysis::tests::bare;
    use crate::analysis::Flow;
    use std::collections::BTreeMap;

    #[test]
    fn own_tables_are_taken_where_nothing_stands() {
        let (mut an, _) = bare(&[(0x10, Flow::Return, None)], &[]);
        an.table_slots.insert(0x20, 1);
        let own = BTreeMap::from([(0x10, 7), (0x0d, 7), (0x20, 7), (0x30, 7)]);
        // 0x10: an instruction covers it; 0x0d: its last byte runs into the instruction;
        // 0x20: a table of this analysis has the slot; 0x30: free
        assert_eq!(an.take_tables(&own, 4), 1);
        assert_eq!(an.table_slots, BTreeMap::from([(0x20, 1), (0x30, 7)]));
    }
}
