//! ARM: ARM:LE:32:v8 of ARM.ldefs (ARM and Thumb, little endian), Ghidra's choice for an ARM ELF.

use super::{CallRules, Language, Pspec, StartSearch};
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
    desc: "Generic ARM/Thumb v8 little endian",
    decompiler: true,
    stage: "an ARM file (ARM, step 2)",
    sp: "sp",
    call_rules: CallRules::Cspec(crate::analysis::ARM_CSPEC),
    not_ported: Some("not ported for ARM: of the ARM constant analyzer (ArmAnalyzer) all but the data its READ and WRITE references define, the `bx pc` veneers and the code behind the pointers in data (the mode of another `bx`/`blx` through a register, `ldr pc`, the LR-set calls, the flow overrides, its references to code as constants); the decompiler's jump-table recovery (a `tbb`/`tbh` pattern stands in; ARM_switch_patterns.xml is not read); the GCC exception tables, Function ID, DWARF"),
    start_search: StartSearch::Patterns(crate::analysis::arm::ARM_LE_PATTERNS),
    // no `plt_code`: ElfDefaultGotPltMarkup.processLinkageTable does not disassemble `.plt`
    // where the low bit of an address is a mode (PseudoDisassembler.hasLowBitCodeModeInAddrValues;
    // ElfDefaultGotPltMarkup.java:487-489), and Java 12.3's listing has no instruction there
    // after the import
    plt_slot: Some(plt_slot),
    mode_bit: Some("TMode"),
    // ARMt.pspec: enableContiguousFunctionsOnly is false
    contiguous_functions: false,
    constants: Some(crate::analysis::arm::constants),
    switch_table: Some(crate::analysis::arm::switch),
    switch_history: true,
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
        let old = cx.img.read_u32(r.at.into()).unwrap_or(0);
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
            img.context_marks.push((moved(s.value)?.into(), "TMode", mapping("$t").into()));
        }
        if ["$t", "$a", "$d", "$b"].iter().any(|c| mapping(c)) {
            return Ok(None);
        }
        let thumb = s.kind == elf::STT_FUNC && s.value & 1 != 0;
        let value = s.value & !u64::from(thumb);
        if thumb {
            img.context_marks.push((moved(value)?.into(), "TMode", 1));
        }
        Ok(Some(value))
    }

    /// ARM_ElfExtension.creatingFunction: an entry with the low bit set is Thumb code at the
    /// address without it, and so is one at 2 past a multiple of 4.
    fn creating_function(&self, img: &mut Image, v: u32) -> u32 {
        let a = v & !1;
        if v & 1 != 0 || a % 4 == 2 {
            img.context_marks.push((a.into(), "TMode", 1));
        }
        a
    }

    /// ElfDefaultGotPltMarkup.processGOTSections, processGOT and createPointer (the default
    /// processGotPlt): every 4-byte entry of an initialized block named `.got*` becomes a
    /// pointer, and keeps its reference where the value is an address of the image
    /// (isValidPointer): `Image::elf_pointers`, the value as the entry has it (a Thumb
    /// function's with the low bit).
    // lean: as `Ppc32Elf::process_got_plt` has it, per machine. Upgrade: in the loader
    fn process_got_plt(&self, cx: &mut RelocCx) -> Result<(), String> {
        let img = &mut *cx.img;
        let in_image = |img: &Image, v: u32| {
            img.sections.iter().any(|s| u64::from(v) >= s.addr && ((u64::from(v) - s.addr) as usize) < s.data.len())
                || img.external_block.is_some_and(|(lo, hi)| (lo..=hi).contains(&u64::from(v)))
        };
        let mut pointers = Vec::new();
        for s in img.sections.iter().filter(|s| s.name.starts_with(".got") && s.zero_tail == 0) {
            for (i, w) in s.data.as_chunks::<4>().0.iter().enumerate() {
                let v = u32::from_le_bytes(*w);
                if in_image(img, v) {
                    pointers.push((s.addr + 4 * i as u64, v.into()));
                }
            }
        }
        img.elf_pointers = pointers;
        Ok(())
    }
}

/// The GOT slot a PLT stub of the GNU linker jumps through: `add ip, pc, #a; add ip, ip, #b;
/// ldr pc, [ip, #c]!`, the three instructions of the thunk pattern of ARM_LE_patterns.xml.
// lean: read from the three words; Java's CreateThunkFunctionCmd follows the stub's p-code.
// Upgrade: the fold's value of `ip` at the `ldr pc`
fn plt_slot(img: &Image, f: u64) -> Option<u64> {
    let f = u32::try_from(f).ok()?;
    let (add_pc, add_ip, ldr) = (img.read_u32(f.into())?, img.read_u32((f + 4).into())?, img.read_u32((f + 8).into())?);
    if add_pc & 0xffff_f000 != 0xe28f_c000 || add_ip & 0xffff_f000 != 0xe28c_c000 || ldr & 0xffff_f000 != 0xe5bc_f000 {
        return None;
    }
    // a modified immediate: 8 bits rotated right by twice the 4 bits above them
    let imm = |w: u32| (w & 0xff).rotate_right(2 * (w >> 8 & 0xf));
    Some(f.wrapping_add(8).wrapping_add(imm(add_pc)).wrapping_add(imm(add_ip)).wrapping_add(ldr & 0xfff).into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::Section;

    // `adr r12, .+8; add r12, r12, #0x2d000; ldr pc, [r12, #0xfbc]!`, the first stub of the sample
    #[test]
    fn plt_slot_of_a_stub() {
        let data = vec![0x00, 0xc6, 0x8f, 0xe2, 0x2d, 0xca, 0x8c, 0xe2, 0xbc, 0xff, 0xbc, 0xe5];
        let plt = Section { name: ".plt".into(), exec: true, readonly: true, zero_tail: 0, addr: 0x11dec, data };
        let img = Image { sections: vec![plt], lang: &ARM, ..Image::default() };
        assert_eq!(plt_slot(&img, 0x11dec), Some(0x3fdb0));
        assert_eq!(plt_slot(&img, 0x11df0), None);
    }
}
