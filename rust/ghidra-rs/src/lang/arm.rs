//! ARM: ARM:LE:32:v8 of ARM.ldefs (ARM and Thumb, little endian), Ghidra's choice for an ARM ELF.

use super::{CallRules, Language, Pspec};
use crate::analysis::elf::{ElfMachine, ElfSym, Reloc, RelocCx, Table, Tables};
use crate::analysis::Image;
use object::elf;

pub static ARM: Language = Language {
    id: "ARM:LE:32:v8",
    sla: "../../Ghidra/Processors/ARM/data/languages/ARM8_le.sla",
    // TMode 0, LRset 0
    pspec: Pspec::Named("ARMt.pspec"),
    cspec: "ARM.cspec",
    arch: Some(object::Architecture::Arm),
    elf: Some((elf::EM_ARM, false)),
    elf_machine: Some(&ArmElf),
    insn_align: 2,
    bad_step: 4,
    short_step: Some(("TMode", 1, 2)),
    context_by_address: true,
    stage: "an ARM file (ARM, step 1)",
    sp: "sp",
    call_rules: CallRules::Cspec(crate::analysis::ARM_CSPEC),
    not_ported: Some("not ported for ARM: Function Start Search (ARM_LE_patterns.xml, ARM_switch_patterns.xml), the ARM constant analyzer (ArmAnalyzer: the TMode of a `bx`/`blx` through a register, `ldr pc`, the `tbb`/`tbh` and `add pc` switch tables), the thunk patterns of the PLT stubs (a stub is a function only where a call names it, and no thunk), code pointers in data with the Thumb bit, the GCC exception tables, Function ID, DWARF"),
    // ElfDefaultGotPltMarkup.processPLTSection skips no pointers for EM_ARM
    plt_code: Some(0),
    self_branch_jumps: true,
    skip_jumps: true,
    skip_returns: true,
    ..Language::BASE
};

/// ARM_ElfExtension and ARM_ElfRelocationHandler. The relocations come in `SHT_REL` tables, so
/// the addend is the word in place: RELATIVE (ARM_ElfRelocationHandler.java:76-83) adds the
/// image base adjustment; ABS32 (:119-127) and GLOB_DAT (:272-282) write the symbol plus the
/// addend, with the low bit for a Thumb function; JUMP_SLOT (:285-297) writes the symbol, the
/// EXTERNAL entry of an undefined one. Others are counted, not applied, and so is each RELA or
/// RELR section.
pub struct ArmElf;

impl ElfMachine for ArmElf {
    fn tables(&self) -> Tables {
        Tables { rela: Table::Counted, rel: Table::Applied, relr: Table::Counted }
    }

    fn relocate(&self, cx: &mut RelocCx, r: &Reloc) -> Result<bool, String> {
        let old = cx.img.read_u32(r.at).unwrap_or(0);
        let slot = r.kind == elf::R_ARM_JUMP_SLOT;
        let addend = if slot { 0 } else { old };
        Ok(match r.kind {
            elf::R_ARM_RELATIVE => cx.put(r.at, u64::from(old).wrapping_add(cx.adjust)),
            elf::R_ARM_JUMP_SLOT | elf::R_ARM_GLOB_DAT | elf::R_ARM_ABS32 => {
                let thumb = cx.defined(r).is_some_and(|d| d.kind == elf::STT_FUNC && d.value & 1 != 0);
                cx.bind(r, addend.into(), r.kind != elf::R_ARM_ABS32, u64::from(thumb && !slot))?
            }
            _ => false,
        })
    }

    /// ARM_ElfExtension.evaluateElfSymbol: `$t` and `$a` store TMode and are no symbols, as
    /// `$d` and `$b`; a function symbol with the low bit set is Thumb code at the address
    /// without it.
    fn evaluate_symbol(
        &self,
        img: &mut Image,
        s: &ElfSym,
        moved: &dyn Fn(u64) -> Result<u32, String>,
    ) -> Result<Option<u64>, String> {
        let mapping = |c: &str| s.name == c || s.name.starts_with(&format!("{c}."));
        if mapping("$t") || mapping("$a") {
            img.context_marks.push((moved(s.value)?, "TMode", mapping("$t").into()));
        }
        if ["$t", "$a", "$d", "$b"].iter().any(|c| mapping(c)) {
            return Ok(None);
        }
        let thumb = s.kind == elf::STT_FUNC && s.value & 1 != 0;
        let value = s.value & !u64::from(thumb);
        if thumb {
            img.context_marks.push((moved(value)?, "TMode", 1));
        }
        Ok(Some(value))
    }

    /// ARM_ElfExtension.creatingFunction: an entry with the low bit set is Thumb code at the
    /// address without it, and so is one at 2 past a multiple of 4.
    fn creating_function(&self, img: &mut Image, v: u32) -> u32 {
        let a = v & !1;
        if v & 1 != 0 || a % 4 == 2 {
            img.context_marks.push((a, "TMode", 1));
        }
        a
    }
}
