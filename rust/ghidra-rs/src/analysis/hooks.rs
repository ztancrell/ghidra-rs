//! The analysis hooks the processor registry names (`lang::Language::switch_table`,
//! `plt_thunks`, `plt_slot`) for the idioms the modules of `analysis/` have ported. A new processor keeps
//! its hooks in its own file under `lang/`; one that needs what is private to `Analysis` gets
//! a function here.

use super::{Analysis, Image};
use crate::lang::{CallRules, SwitchTable};
use std::collections::{BTreeSet, HashMap};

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

/// What [`decompiler_switch`] keeps between the jumps of one analysis.
#[derive(Default)]
pub(crate) struct DecompSwitch {
    /// the decompiler's architecture of the image, made at the first jump (`None` inside: it
    /// could not be made, and no table is recovered)
    arch: Option<Option<Box<crate::decomp::Arch>>>,
    /// where the FDEs start (GCC Exception Handlers disassembles each function from there)
    starts: Option<BTreeSet<u32>>,
    /// the jump tables of each function decompiled: indirect jump, cases
    tables: HashMap<u32, HashMap<u32, Vec<u32>>>,
    /// the functions the decompiler gave no tables for, with its error
    failed: Vec<(u32, String)>,
}

impl DecompSwitch {
    /// How many functions the decompiler gave no jump tables for, and the first with its error.
    pub(crate) fn failures(&self) -> Option<(usize, String)> {
        let (at, why) = self.failed.first()?;
        Some((self.failed.len(), format!("0x{at:x}: {why}")))
    }
}

/// A copy of the analysis starts with an empty cache.
impl Clone for DecompSwitch {
    fn clone(&self) -> Self {
        DecompSwitch::default()
    }
}

/// The image as the decompiler takes it: the sections, with the language.
fn decomp_arch(img: &Image) -> Result<crate::decomp::Arch, String> {
    let lang = img.lang;
    let CallRules::Cspec(cspec) = lang.call_rules else {
        return Err(format!("{}: no compiler spec text", lang.id));
    };
    let sleigh = lang.load_sleigh(&lang.sla_path())?;
    let section = |s: &super::Section| super::Section {
        name: s.name.clone(),
        exec: s.exec,
        readonly: s.readonly,
        zero_tail: s.zero_tail,
        addr: s.addr,
        data: s.data.clone(),
    };
    let sections = img.sections.iter().map(section).collect();
    let image = Image { sections, lang, format: img.format, ..Image::default() };
    crate::decomp::Arch::new(sleigh, image, cspec).map_err(|e| e.to_string())
}

/// PowerPC: the cases of an indirect jump as the decompiler recovers them, which is where Java
/// has them from (Decompiler Switch Analysis: DecompilerSwitchAnalysisCmd decompiles the
/// function and reads its jump tables). The function is taken to start at the last FDE at or
/// before the jump.
// lean: Java's analyzer is a task of its own priority and works on functions; here the table is
// asked for when the flow reaches the jump, and the function is found by the exception table.
// The address of the table is not kept (the port of JumpTable has no `loadpoints`): it is
// given as 0, outside the code the pattern search owns, as PowerPC's tables in `.rodata` are.
// Upgrade: the analyzer as a task of the queue, on function bodies, with `loadpoints`
pub(crate) fn decompiler_switch(
    an: &mut Analysis,
    img: &Image,
    at: u32,
    _before: &[u32],
    _recent: &[u32],
) -> Option<SwitchTable> {
    let state = &mut an.decomp_switch;
    let starts = state.starts.get_or_insert_with(|| {
        crate::gccexcept::frames(img).starts.iter().filter_map(|&s| u32::try_from(s).ok()).collect()
    });
    let start = *starts.range(..=at).next_back()?;
    if !state.tables.contains_key(&start) {
        if state.arch.is_none() {
            let made = decomp_arch(img);
            if let Err(e) = &made {
                state.failed.push((start, e.clone()));
            }
            state.arch = Some(made.ok().map(Box::new));
        }
        let arch = state.arch.as_mut().and_then(|a| a.as_deref_mut())?;
        let found = crate::decomp::jump_tables(arch, u64::from(start)).unwrap_or_else(|e| {
            state.failed.push((start, e.to_string()));
            Vec::new()
        });
        let narrow = |(jump, cases): (u64, Vec<u64>)| {
            let cases: Option<Vec<u32>> = cases.into_iter().map(|c| u32::try_from(c).ok()).collect();
            Some((u32::try_from(jump).ok()?, cases?))
        };
        state.tables.insert(start, found.into_iter().filter_map(narrow).collect());
    }
    let cases = state.tables.get(&start)?.get(&at)?.clone();
    // a table of code addresses only
    let code = |c: &u32| {
        c.is_multiple_of(img.lang.insn_align)
            && img.sections.iter().any(|s| s.exec && (s.addr..s.addr + s.data.len() as u32).contains(c))
    };
    (!cases.is_empty() && cases.iter().all(code)).then_some(SwitchTable { table: 0, cases, width: img.ptr_size() })
}
