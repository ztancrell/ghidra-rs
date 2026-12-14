//! AArch64: AARCH64:LE:64:v8A of AARCH64.ldefs, the language of a little-endian AArch64 ELF.

use super::{CallRules, Language, StartSearch};
use crate::analysis::elf::{ElfMachine, Reloc, RelocCx, Table, Tables};
use crate::analysis::hooks;
use object::elf;

pub static AARCH64: Language = Language {
    id: "AARCH64:LE:64:v8A",
    sla: "../../Ghidra/Processors/AARCH64/data/languages/AARCH64.sla",
    cspec: "AARCH64.cspec",
    arch: Some(object::Architecture::Aarch64),
    elf: Some((elf::EM_AARCH64, true)),
    elf_machine: Some(&Aarch64Elf),
    ptr_size: 8,
    reg_size: 8,
    insn_align: 4,
    bad_step: 4,
    stage: "an AArch64 file (AArch64, step 2)",
    sp: "sp",
    call_rules: CallRules::Cspec(crate::analysis::AARCH64_CSPEC),
    not_ported: Some("not ported for AArch64: the constant analyzer's references and computed calls (`adrp` pairs, `blr`), the GCC exception tables but the disassembly at each FDE's PcBegin, Function ID, DWARF"),
    start_search: StartSearch::Patterns(crate::analysis::AARCH64_PATTERNS),
    plt_code: Some(16),
    plt_thunks: Some(hooks::aarch64_plt_thunks),
    plt_slot: Some(hooks::aarch64_plt_slot),
    eh_frame_code: true,
    switch_table: Some(hooks::aarch64_switch),
    switch_history: true,
    ..Language::BASE
};

/// AARCH64_ElfRelocationHandler (AARCH64_ElfRelocationHandler.java:80-86, 103-113, 389-413):
/// RELATIVE writes the image base adjustment plus the addend, ABS64 and GLOB_DAT the symbol's
/// value plus the addend, JUMP_SLOT the symbol's value; the packed form (RELR) is applied.
// lean: JUMP_SLOT adds the addend here (Java does not; a linker writes 0), and every other
// type is counted as not applied. Upgrade: the handler's own cases
pub struct Aarch64Elf;

impl ElfMachine for Aarch64Elf {
    fn tables(&self) -> Tables {
        Tables { rela: Table::Applied, rel: Table::Skipped, relr: Table::Applied }
    }

    fn relocate(&self, cx: &mut RelocCx, r: &Reloc) -> Result<bool, String> {
        let addend = r.addend.unwrap_or(0);
        Ok(match r.kind {
            elf::R_AARCH64_JUMP_SLOT | elf::R_AARCH64_GLOB_DAT | elf::R_AARCH64_ABS64 => {
                cx.bind(r, addend as u64, r.kind != elf::R_AARCH64_ABS64, 0)?
            }
            elf::R_AARCH64_RELATIVE => cx.put(r.at, (cx.adjust as i64).wrapping_add(addend) as u64),
            _ => false,
        })
    }
}
