//! x86: x86:LE:32:default with the windows compiler spec (the 32-bit PE) and
//! x86:LE:64:default with gcc's (the ELF).

use super::{CallRules, Language};
use crate::analysis::elf::{ElfMachine, Reloc, RelocCx, Table, Tables};
use crate::analysis::hooks;
use object::elf;

pub static X86: Language = Language {
    id: "x86:LE:32:default",
    desc: "Intel/AMD 32-bit x86",
    sla: "../../Ghidra/Processors/x86/data/languages/x86.sla",
    cspec: "x86win.cspec",
    arch: Some(object::Architecture::I386),
    pe_machine: Some(object::pe::IMAGE_FILE_MACHINE_I386),
    decompiler: true,
    facts: true,
    store: true,
    fid: true,
    sp: "ESP",
    call_rules: CallRules::X86Win,
    compiler: "windows",
    trap_byte: Some(0xcc),
    callee_purge: true,
    switch_table: Some(hooks::x86_switch),
    constant_evaluator: Some(&crate::analysis::constprop::X86),
    ..Language::BASE
};

pub static X86_64: Language = Language {
    id: "x86:LE:64:default",
    desc: "Intel/AMD 64-bit x86",
    sla: "../../Ghidra/Processors/x86/data/languages/x86-64.sla",
    cspec: "x86-64-gcc.cspec",
    arch: Some(object::Architecture::X86_64),
    elf: Some((elf::EM_X86_64, true)),
    elf_machine: Some(&X64Elf),
    macho_cpu: Some(crate::analysis::macho::CPU_TYPE_X86_64),
    ptr_size: 8,
    reg_size: 8,
    decompiler: true,
    facts: true,
    sp: "RSP",
    call_rules: CallRules::Cspec(crate::analysis::X86_64_GCC_CSPEC),
    not_ported: Some("not ported for x86-64: Function ID, the PLT markup, the EXTERNAL block (in the facts only), DWARF; the X86 Function Callee Purge analyzer does not run on 64-bit (Java's canAnalyze)"),
    compiler: "gcc",
    plt_code: Some(16),
    trap_byte: Some(0xcc),
    switch_table: Some(hooks::x86_64_switch),
    constant_evaluator: Some(&crate::analysis::constprop::X86),
    switch_history: true,
    ..Language::BASE
};

/// X86_64_ElfRelocationHandler, the dynamic relocations: JUMP_SLOT, GLOB_DAT and R_X86_64_64
/// write the symbol's address plus the addend, the EXTERNAL-block entry of an undefined symbol
/// (X86_64_ElfRelocationHandler.java:119-121, 168-171; a JUMP_SLOT or GLOB_DAT slot of one is
/// an import); RELATIVE, RELATIVE64 and IRELATIVE write the image base adjustment plus the
/// addend, a prelinked RELATIVE the adjustment plus the word in place (:76-93); the packed
/// form (RELR) is applied. Others are counted, not applied: COPY, which Java does not apply
/// either, among them.
pub struct X64Elf;

impl ElfMachine for X64Elf {
    fn tables(&self) -> Tables {
        Tables { rela: Table::Applied, rel: Table::Skipped, relr: Table::Applied }
    }

    fn relocate(&self, cx: &mut RelocCx, r: &Reloc) -> Result<bool, String> {
        let addend = r.addend.unwrap_or(0);
        Ok(match r.kind {
            elf::R_X86_64_JUMP_SLOT | elf::R_X86_64_GLOB_DAT | elf::R_X86_64_64 => {
                cx.bind(r, addend as u64, r.kind != elf::R_X86_64_64, 0)?
            }
            elf::R_X86_64_RELATIVE | elf::R_X86_64_RELATIVE64 if cx.prelinked => cx.add_in_place(r.at, cx.adjust),
            elf::R_X86_64_RELATIVE | elf::R_X86_64_RELATIVE64 | elf::R_X86_64_IRELATIVE => {
                cx.put(r.at, (cx.adjust as i64).wrapping_add(addend) as u64)
            }
            _ => false,
        })
    }
}

/// x86:LE:64:default as a 64-bit PE has it, with the compiler spec `windows` (Visual Studio:
/// x86-64-win.cspec, the patterns of x86-64win_patterns.xml). A PE32+ of gcc is [`X86_64`]'s,
/// with gcc's compiler spec and patterns, as x86.opinion gives it. The two entries here are not
/// in [`super::LANGUAGES`], whose ids are unique: `analysis/pe.rs` picks them by the compiler.
const WIN64: Language = Language {
    id: "x86:LE:64:default",
    desc: "Intel/AMD 64-bit x86",
    sla: "../../Ghidra/Processors/x86/data/languages/x86-64.sla",
    cspec: "x86-64-win.cspec",
    ptr_size: 8,
    reg_size: 8,
    stage: "a 64-bit PE (loaded and analyzed: docs/ports/pe64.md)",
    sp: "RSP",
    call_rules: CallRules::Cspec(include_str!("../../../../Ghidra/Processors/x86/data/languages/x86-64-win.cspec")),
    not_ported: Some("not ported for a 64-bit PE: Function ID, RTTI, the references of the exception directory's unwind info, the TEB, the data types of the headers and directories; the X86 Function Callee Purge analyzer does not run on 64-bit (Java's canAnalyze)"),
    compiler: "windows",
    trap_byte: Some(0xcc),
    switch_table: Some(hooks::x86_64_switch),
    constant_evaluator: Some(&crate::analysis::constprop::X86),
    switch_history: true,
    ..Language::BASE
};
pub static X86_64_WIN: Language = WIN64;

/// The same with the compiler spec `clangwindows` (clang: x86-64-win.cspec too), for which
/// patternconstraints.xml names no pattern file.
pub static X86_64_CLANG: Language = Language { compiler: "clangwindows", ..WIN64 };

/// x86:LE:32:default as an i386 ELF has it, with gcc's compiler spec (x86gcc.cspec) and the
/// patterns of x86gcc_patterns.xml: loaded and analyzed, no more.
pub static X86_ELF: Language = Language {
    id: "x86:LE:32:default",
    desc: "Intel/AMD 32-bit x86",
    sla: "../../Ghidra/Processors/x86/data/languages/x86.sla",
    cspec: "x86gcc.cspec",
    elf: Some((elf::EM_386, false)),
    elf_machine: Some(&X86Elf),
    stage: "an i386 ELF (loaded and analyzed: docs/ports/pe64.md)",
    sp: "ESP",
    call_rules: CallRules::Cspec(include_str!("../../../../Ghidra/Processors/x86/data/languages/x86gcc.cspec")),
    not_ported: Some("not ported for an i386 ELF: Function ID, the PLT markup, the EXTERNAL block, DWARF, the decompiler's switch recovery"),
    compiler: "gcc",
    plt_code: Some(16),
    trap_byte: Some(0xcc),
    callee_purge: true,
    switch_table: Some(hooks::x86_switch),
    constant_evaluator: Some(&crate::analysis::constprop::X86),
    ..Language::BASE
};

/// X86_32_ElfRelocationHandler, the dynamic relocations (X86_32_ElfRelocationHandler.java,
/// `relocate`). The tables are `SHT_REL`: the addend is the word in place. R_386_32 writes the
/// symbol's address plus the addend; GLOB_DAT and JMP_SLOT the symbol's address, the
/// EXTERNAL-block entry of an undefined symbol (such a slot is an import); RELATIVE the image
/// base plus the addend, a prelinked one the adjustment plus the word in place; the packed form
/// (RELR) is applied. Others are counted, not applied: IRELATIVE, COPY and the TLS ones, which
/// Java does not apply either, and those of an object file (PC32, PLT32, GOT32, GOTOFF, GOTPC).
// lean: RELATIVE adds what the image base was moved by, where Java adds the image base itself:
// the same for a file linked at 0, as a PIE or a shared object is. Upgrade: the image base
pub struct X86Elf;

impl ElfMachine for X86Elf {
    fn tables(&self) -> Tables {
        Tables { rela: Table::Counted, rel: Table::Applied, relr: Table::Applied }
    }

    fn relocate(&self, cx: &mut RelocCx, r: &Reloc) -> Result<bool, String> {
        let in_place = cx.word(r.at).unwrap_or(0);
        let addend = r.addend.map_or(in_place, |a| a as u64);
        Ok(match r.kind {
            elf::R_386_RELATIVE if cx.prelinked => cx.add_in_place(r.at, cx.adjust),
            elf::R_386_RELATIVE => cx.put(r.at, cx.adjust.wrapping_add(addend)),
            elf::R_386_32 => cx.bind(r, addend, false, 0)?,
            elf::R_386_GLOB_DAT | elf::R_386_JMP_SLOT => cx.bind(r, 0, true, 0)?,
            _ => false,
        })
    }
}
