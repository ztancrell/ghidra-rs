//! PowerPC: PowerPC:BE:32:default of ppc.ldefs, which PowerPC.opinion gives a big-endian ELF32
//! of machine 20. The first big-endian language.

use super::{CallRules, Language, Pspec, StartSearch};
use crate::analysis::elf::{ElfMachine, Reloc, RelocCx, Table, Tables};
use object::elf;

pub static PPC32BE: Language = Language {
    id: "PowerPC:BE:32:default",
    sla: "../../Ghidra/Processors/PowerPC/data/languages/ppc_32_be.sla",
    pspec: Pspec::Fallback("ppc_32.pspec"),
    cspec: "ppc_32.cspec",
    arch: Some(object::Architecture::PowerPc),
    elf: Some((elf::EM_PPC, false)),
    elf_machine: Some(&Ppc32Elf),
    big_endian: true,
    insn_align: 4,
    bad_step: 4,
    stage: "a PowerPC file (PowerPC, step 1)",
    // lean: on, as before the registry (the check that turned Function ID off named x86-64 and
    // MIPS only); the databases are x86:LE:32's, so nothing can match. Upgrade: off
    fid: true,
    sp: "r1",
    call_rules: CallRules::Cspec(crate::analysis::PPC32_CSPEC),
    not_ported: Some("not ported for PowerPC: Function Start Search's `<pattern>`s (PPC_BE_patterns.xml: `after=\"defined\"`, the `blrl` label, the PLT thunks; its two `<patternpairs>` are searched), the decompiler's jump-table recovery (the cases of a `bctr` are not followed), the PowerPC address analyzer's references and computed calls (`lis`/`addi` pairs, `bctrl`) with the code Java disassembles at a pointer they lead to, the thunks of the PLT call stubs (a stub is a function only where a call names it), Repair Flow Damage after a non-returning function is found (not run: the references from pointer data are missing), Create Address Tables (runs of 2+ code pointers stand in), PowerPC_ElfExtension's `get_pc_thunk_lr` function at the `blrl` of `.got`, the GCC exception tables, Function ID, DWARF"),
    start_search: StartSearch::Pairs(crate::analysis::PPC_BE_PATTERNS),
    repair_flow_damage: false,
    ..Language::BASE
};

/// DT_PPC_GOT (PowerPC_ElfExtension.java:44): its presence is the handler's sign of the old ABI
const DT_PPC_GOT: u64 = 0x7000_0000;

/// PowerPC_ElfRelocationHandler (PowerPC_ElfRelocationHandler.java:83-86, 118-128, 198-207):
/// RELATIVE writes the image base adjustment plus the addend; ADDR32, UADDR32 and GLOB_DAT the
/// symbol's address plus the addend; JMP_SLOT the same in a file of the old ABI (one with
/// DT_PPC_GOT). An undefined symbol's address is its EXTERNAL entry.
// lean: JMP_SLOT without DT_PPC_GOT (Java writes a branch instruction into the slot) and every
// other type are counted, not applied. Upgrade: the handler's other cases
pub struct Ppc32Elf;

impl ElfMachine for Ppc32Elf {
    fn tables(&self) -> Tables {
        Tables { rela: Table::Applied, rel: Table::Skipped, relr: Table::Skipped }
    }

    fn relocate(&self, cx: &mut RelocCx, r: &Reloc) -> Result<bool, String> {
        let addend = r.addend.unwrap_or(0) as u64;
        Ok(match r.kind {
            elf::R_PPC_RELATIVE => cx.put(r.at, cx.adjust.wrapping_add(addend)),
            elf::R_PPC_JMP_SLOT if cx.dynamic(DT_PPC_GOT).is_none() => false,
            elf::R_PPC_ADDR32 | elf::R_PPC_UADDR32 | elf::R_PPC_GLOB_DAT | elf::R_PPC_JMP_SLOT => {
                cx.bind(r, addend, matches!(r.kind, elf::R_PPC_GLOB_DAT | elf::R_PPC_JMP_SLOT), 0)?
            }
            _ => false,
        })
    }
}
