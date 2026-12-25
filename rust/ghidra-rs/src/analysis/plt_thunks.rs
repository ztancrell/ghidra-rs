//! AArch64 PLT thunks: AARCH64PltThunkAnalyzer, and the `thunk` action of a start pattern.

use super::patterns::{self, StartSet};
use super::{Analysis, Image};
use std::collections::BTreeSet;

/// aarch64-pltThunks.xml, the patterns of AARCH64PltThunkAnalyzer, read as data at build time
const AARCH64_PLT_PATTERNS: &str = include_str!("../../../../Ghidra/Processors/AARCH64/data/aarch64-pltThunks.xml");

impl Analysis {
    /// The slot a PLT entry at or right after `f` jumps through: `adrp x16, page` then
    /// `ldr x17, [x16, #off]` among its first instructions (the value AARCH64PltThunkAnalyzer's
    /// propagation has in x17 at the `br x17` is this slot's word).
    pub(super) fn plt_slot(img: &Image, f: u64) -> Option<u64> {
        (0..3).map(|k| f + 4 * k).find_map(|a| {
            let (adrp, ldr) = (img.read_u32(a)?, img.read_u32(a + 4)?);
            if adrp & 0x9f00_001f != 0x9000_0010 || ldr & 0xffc0_03ff != 0xf940_0211 {
                return None;
            }
            let imm = i64::from((adrp >> 5 & 0x7_ffff) << 2 | adrp >> 29 & 3);
            let page = (a & !0xfff).wrapping_add(((imm << 43 >> 43) << 12) as u64);
            Some(page.wrapping_add(u64::from(ldr >> 10 & 0xfff) * 8)).filter(|&s| img.in_reach(s))
        })
    }

    /// AARCH64PltThunkAnalyzer.added (AARCH64PltThunkAnalyzer.java:118-160) on `.plt`, which
    /// the loader disassembled: each match of aarch64-pltThunks.xml outside every function is a
    /// thunk of the external function its slot names, its body the pattern's four instructions
    /// (analyzePltThunk, CreateThunkFunctionCmd with thunkBody). Returns the thunks made.
    // lean: the slot is read from the `adrp` and `ldr` words (`plt_slot`), where Java runs its
    // SymbolicPropogator over the four instructions; only a slot that is an import makes a
    // thunk (Java: any destination in memory, made a function first), the others are counted.
    // Upgrade: the fold's value of x17 at the `br`, and createDestinationFunction
    pub(super) fn plt_thunks(&mut self, img: &Image) -> Result<BTreeSet<u64>, String> {
        let mut made = BTreeSet::new();
        let Some(plt) = img.section(".plt") else { return Ok(made) };
        let sets = patterns::read(AARCH64_PLT_PATTERNS)?;
        let mut unresolved = 0;
        for o in (0..plt.data.len()).step_by(4) {
            let a = plt.addr + o as u64;
            if self.body_owner.contains_key(&a) || !sets.iter().any(|s| s.matches_at(&plt.data, o, plt.addr)) {
                continue;
            }
            let body: Vec<u64> = (0..4).map(|k| a + 4 * k).collect();
            let slot = Self::plt_slot(img, a).filter(|s| img.imports.contains_key(s));
            match slot.filter(|_| body.iter().all(|b| self.insns.contains_key(b))) {
                Some(slot) => {
                    self.ext_thunks.insert(a, slot);
                    self.set_body(a, body, &mut made);
                }
                None => unresolved += 1,
            }
        }
        if unresolved > 0 {
            self.warnings.push(format!(
                "not ported: AARCH64 ELF PLT Thunks: {unresolved} PLT entries whose slot is no import, no thunk made"
            ));
        }
        Ok(made)
    }

    /// FunctionStartAction's `thunk="true"` on the function at `f` (FunctionStartAnalyzer.java:
    /// 331-335, CreateThunkFunctionCmd(addr, false)): where a thunk pattern of
    /// AARCH64_LE_patterns.xml matches at its entry and the PLT slot it jumps through is an
    /// import, the function is a thunk of that external function; its body stays.
    // lean: applied when CreateFunctionCmd makes the function; Java applies it in the search at
    // 402 to a function there already, and in FunctionStartFuncAnalyzer (498) to one made
    // later. The slot is `plt_slot`'s, as in `plt_thunks`
    pub(super) fn pattern_thunk(&mut self, img: &Image, sets: &[StartSet], f: u64) {
        let Some(s) = img.block_of(f) else { return };
        let thunk =
            |x: &StartSet| x.func().is_some_and(|t| t.thunk) && x.matches_at(&s.data, (f - s.addr) as usize, s.addr);
        if !sets.iter().any(thunk) {
            return;
        }
        let Some(plt_slot) = img.lang.plt_slot else { return };
        if let Some(slot) = plt_slot(img, f).filter(|s| img.imports.contains_key(s)) {
            self.ext_thunks.insert(f, slot);
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::analysis::patterns::{self, After};
    use crate::analysis::{Analysis, Image, Section};

    /// AARCH64_LE_patterns.xml and aarch64-pltThunks.xml read as Java reads them, a pair's
    /// match, and the slot of a PLT entry.
    #[test]
    fn aarch64_patterns_and_plt_slot() {
        let sets = patterns::read(patterns::file("AARCH64_LE_patterns.xml").unwrap()).unwrap();
        // a possible start after a return, with a code boundary; four that want something
        // defined before and three valid instructions; two more; then the three thunks
        let kinds: Vec<(bool, After)> =
            sets.iter().map(|s| s.func().map_or((false, After::None), |f| (f.possible, f.after))).collect();
        let (any, def, start) = ((true, After::None), (true, After::Defined), (false, After::None));
        assert_eq!(kinds, [any, def, def, def, def, any, any, start, start, start]);
        assert!(sets[0].boundary());
        assert!(sets[1..5].iter().all(|s| s.func().is_some_and(|f| f.validcode == 3) && !s.boundary()));
        assert!(sets[7..].iter().all(|s| s.func().is_some_and(|f| f.thunk && f.valid_function) && s.boundary()));
        // ret, then bti c: a pair; nothing stands before the ret
        let code: Vec<u8> = [0xd65f_03c0u32, 0xd503_245f].iter().flat_map(|w| w.to_le_bytes()).collect();
        assert!(sets[0].matches_at(&code, 4, 0) && !sets[0].matches_at(&code, 0, 0));
        let plt = patterns::read(super::AARCH64_PLT_PATTERNS).unwrap();
        assert!(plt.len() == 2 && plt.iter().all(|s| s.actions.is_empty()));
        // bti c; adrp x16, 0x13f000; ldr x17, [x16, #0xb50]; add x16, x16, #0xb50; br x17
        let words = [0xd503_245fu32, 0x9000_01f0, 0xf945_aa11, 0x912d_4210, 0xd61f_0220];
        let data: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        assert!(plt[0].matches_at(&data, 4, 0) && !plt[0].matches_at(&data, 0, 0) && sets[8].matches_at(&data, 0, 0));
        let text = Section { name: ".plt".into(), exec: true, readonly: true, zero_tail: 0, addr: 0x10_39b0, data };
        let mut img = Image {
            sections: vec![text],
            lang: &crate::lang::aarch64::AARCH64,
            format: crate::analysis::Format::Elf,
            ..Image::default()
        };
        assert_eq!(Analysis::plt_slot(&img, 0x10_39b0), Some(0x13_fb50));
        // the same in a kernel, whose addresses have the top bit set
        let base = 0xffff_8000_8000_0000;
        img.sections[0].addr += base;
        let got = Section {
            name: ".got".into(),
            exec: false,
            readonly: true,
            zero_tail: 0,
            addr: base + 0x13_fb50,
            data: vec![0; 8],
        };
        img.sections.push(got);
        assert_eq!(Analysis::plt_slot(&img, base + 0x10_39b0), Some(base + 0x13_fb50));
    }
}
