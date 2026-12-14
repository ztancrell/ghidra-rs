//! MIPS: the PSP's Allegrex:LE:32:default (the spec is ghidra-allegrex's, in
//! `rust/processors/Allegrex`), the language of a PSP PRX, and Ghidra's stock
//! MIPS:LE:32:default, which `disasm` gives any other little-endian MIPS file.

use super::{CallRules, Language, Pspec, StartSearch};
use crate::analysis::hooks;
use object::elf;

pub static ALLEGREX: Language = Language {
    id: "Allegrex:LE:32:default",
    desc: "Allegrex 32-bit processor, little endian",
    sla: "../processors/Allegrex/data/languages/allegrex.sla",
    cspec: "allegrex.cspec",
    arch: Some(object::Architecture::Mips),
    prx: true,
    bad_step: 4,
    delay_slot: true,
    decompiler: true,
    stage: "a PSP PRX (MIPS-4)",
    sp: "sp",
    // the `<killedbycall>` registers of the default prototype of allegrex.cspec; its `f0` and
    // `f1` are float registers, which hold no address
    call_rules: CallRules::Named(&["at", "v0", "v1"]),
    not_ported: Some("not ported for MIPS: the decompiler's jump-table recovery (a pattern stands in), the gp value and the t9 assumption of the MIPS address analyzer (gp stays unknown, so a gp-relative reference is not made), Function ID"),
    start_search: StartSearch::Pairs(crate::analysis::ALLEGREX_PATTERNS),
    // no callee purge: the stack shift of a call is the prototype's (0)
    stack_purges: false,
    const_analyzer: true,
    self_branch_jumps: true,
    skip_jumps: true,
    switch_table: Some(hooks::mips_switch),
    switch_history: true,
    ..Language::BASE
};

/// Decoded only (`disasm`): no loader is ported, so `analyze` does not take its files.
pub static MIPS32LE: Language = Language {
    id: "MIPS:LE:32:default",
    sla: "../../Ghidra/Processors/MIPS/data/languages/mips32le.sla",
    pspec: Pspec::Fallback("mips32.pspec"),
    cspec: "mips32le.cspec",
    arch: Some(object::Architecture::Mips),
    elf: Some((elf::EM_MIPS, false)),
    bad_step: 4,
    delay_slot: true,
    sp: "sp",
    ..Language::BASE
};
