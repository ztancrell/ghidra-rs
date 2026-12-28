//! AArch64: AARCH64:LE:64:v8A of AARCH64.ldefs, the language of a little-endian AArch64 ELF, and
//! AARCH64:LE:64:AppleSilicon of AppleSilicon.ldefs, the language of an arm64 Mach-O file.

use super::{CallRules, Language, Pspec};
use crate::analysis::elf::{ElfMachine, Reloc, RelocCx, Table, Tables};
use crate::analysis::hooks;
use object::elf;

/// The columns of AARCH64:LE:64:v8A, which AARCH64:LE:64:AppleSilicon takes over
const V8A: Language = Language {
    id: "AARCH64:LE:64:v8A",
    desc: "Generic ARM64 v8.5-A LE instructions, LE data, missing some 8.5 vector",
    sla: "../../Ghidra/Processors/AARCH64/data/languages/AARCH64.sla",
    cspec: "AARCH64.cspec",
    arch: Some(object::Architecture::Aarch64),
    elf: Some((elf::EM_AARCH64, true)),
    elf_machine: Some(&Aarch64Elf),
    ptr_size: 8,
    reg_size: 8,
    insn_align: 4,
    bad_step: 4,
    decompiler: true,
    stage: "an AArch64 file (docs/ports/aarch64.md: no facts)",
    sp: "sp",
    call_rules: CallRules::Cspec(crate::analysis::AARCH64_CSPEC),
    not_ported: Some("not ported for AArch64: the functions behind the constant analyzer's computed calls (it runs after the queue), the decompiler's jump-table recovery (switch tables are a pattern), GCC Exception Handlers' call sites and landing pads (the disassembly at the FDEs and the references to code are made), Apply Data Archives (the purge 0 of the thunks of an import with a prototype), Function ID, DWARF"),
    plt_code: Some(16),
    plt_thunks: Some(hooks::aarch64_plt_thunks),
    plt_slot: Some(hooks::aarch64_plt_slot),
    eh_frame_refs: true,
    shared_returns_noreturn: true,
    switch_table: Some(hooks::aarch64_switch),
    constant_evaluator: Some(&crate::analysis::constprop::Basic),
    switch_history: true,
    ..Language::BASE
};

pub static AARCH64: Language = V8A;

/// AARCH64:LE:64:AppleSilicon (AppleSilicon.ldefs), the language Java's opinion file gives an
/// arm64 Mach-O file (AARCH64.opinion, loader "Mac OS X Mach-O", primary 16777228): its own
/// `.sla` (the AMX instructions), AARCH64.pspec and the compiler spec `default`,
/// AARCH64_apple.cspec. The columns of the analysis are v8A's, measured on ELF files only
/// (docs/ports/macho.md). It is no ELF's and no architecture's language: an arm64 ELF and any
/// other arm64 file `disasm` takes are v8A's.
pub static AARCH64_APPLE: Language = Language {
    id: "AARCH64:LE:64:AppleSilicon",
    desc: "AppleSilicon ARM v8.5-A LE instructions, LE data, AMX extensions",
    sla: "../../Ghidra/Processors/AARCH64/data/languages/AARCH64_AppleSilicon.sla",
    pspec: Pspec::Named("AARCH64.pspec"),
    cspec: "AARCH64_apple.cspec",
    arch: None,
    elf: None,
    elf_machine: None,
    macho_cpu: Some(crate::analysis::macho::CPU_TYPE_ARM64),
    decompiler: false,
    stage: "an arm64 Mach-O file (docs/ports/macho.md: loaded and analyzed, no facts)",
    call_rules: CallRules::Cspec(include_str!(
        "../../../../Ghidra/Processors/AARCH64/data/languages/AARCH64_apple.cspec"
    )),
    ..V8A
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
