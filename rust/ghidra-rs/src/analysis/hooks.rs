//! The analysis hooks the processor registry names (`lang::Language::switch_table`,
//! `plt_thunks`, `plt_slot`) for the idioms `analysis.rs` has ported. A new processor keeps
//! its hooks in its own file under `lang/`; one that needs what is private to `Analysis` gets
//! a function here.

use super::{Analysis, Image};
use crate::lang::SwitchTable;
use std::collections::BTreeSet;

/// x86-32: `JMP dword ptr [reg*4 + table]` (`Analysis::switch_table`).
pub(crate) fn x86_switch(
    an: &mut Analysis,
    img: &Image,
    at: u32,
    _before: &[u32],
    recent: &[u32],
) -> Option<SwitchTable> {
    an.switch_table(img, at, recent).map(|(table, cases)| SwitchTable { table, cases, width: img.ptr_size() })
}

/// x86-64: the same with 8-byte entries, then the position-independent form with its 4-byte
/// offsets (`Analysis::pic_switch_table`), whose misses are counted.
pub(crate) fn x86_64_switch(
    an: &mut Analysis,
    img: &Image,
    at: u32,
    before: &[u32],
    recent: &[u32],
) -> Option<SwitchTable> {
    x86_switch(an, img, at, before, recent).or_else(|| match an.pic_switch_table(img, at, &[before, recent].concat()) {
        Some(Ok((table, cases))) => Some(SwitchTable { table, cases, width: 4 }),
        Some(Err(())) => {
            an.pic_switch_misses.insert(at);
            None
        }
        None => None,
    })
}

/// MIPS: the pattern that stands in for the decompiler's jump-table recovery
/// (`Analysis::mips_switch_table`); a jump it does not explain is counted.
pub(crate) fn mips_switch(
    an: &mut Analysis,
    img: &Image,
    at: u32,
    before: &[u32],
    recent: &[u32],
) -> Option<SwitchTable> {
    match an.mips_switch_table(img, at, before, recent) {
        Some((table, cases)) => Some(SwitchTable { table, cases, width: 4 }),
        None => {
            an.mips_switch_misses.insert(at);
            None
        }
    }
}

/// AArch64: `Analysis::aarch64_switch_table` (x86's are byte patterns); a table it finds and
/// cannot bound is counted.
pub(crate) fn aarch64_switch(
    an: &mut Analysis,
    img: &Image,
    at: u32,
    before: &[u32],
    recent: &[u32],
) -> Option<SwitchTable> {
    match an.aarch64_switch_table(img, at, &[before, recent].concat()) {
        Some(Ok((table, cases, width))) => Some(SwitchTable { table, cases, width }),
        Some(Err(())) => {
            an.aarch64_switch_misses.insert(at);
            None
        }
        None => None,
    }
}

/// AARCH64 ELF PLT Thunks (`Analysis::plt_thunks`).
pub(crate) fn aarch64_plt_thunks(an: &mut Analysis, img: &Image) -> Result<BTreeSet<u32>, String> {
    an.plt_thunks(img)
}

/// The GOT slot of an AArch64 PLT stub (`Analysis::plt_slot`).
pub(crate) fn aarch64_plt_slot(img: &Image, f: u32) -> Option<u32> {
    Analysis::plt_slot(img, f)
}
