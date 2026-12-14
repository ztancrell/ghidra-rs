//! RISC-V: RISCV:LE:64:default and RISCV:LE:32:default of riscv.ldefs, which riscv.opinion gives
//! a little-endian ELF of machine 243 by its class. Decode and load: docs/ports/riscv.md.

use super::{CallRules, Language, Pspec};
use crate::analysis::elf::{ElfMachine, Reloc, RelocCx, Table, Tables};
use crate::analysis::Image;
use object::elf;

/// The warning of `analyze` on a RISC-V file: the loader and the flow are all that is ported.
const NOT_PORTED: &str = "not ported for RISC-V: Function Start Search (riscv_gc_patterns.xml), the RISC-V address analyzer (RISCVAddressAnalyzer.java), the thunks of the PLT stubs, the pointers of `.got`, switch tables, GCC Exception Handlers' call sites and landing pads (the disassembly at the FDEs and the references to code are made), Function ID, DWARF";

pub static RV64: Language = Language {
    id: "RISCV:LE:64:default",
    sla: "../../Ghidra/Processors/RISCV/data/languages/riscv.lp64d.sla",
    pspec: Pspec::Named("RV64.pspec"),
    cspec: "riscv64-fp.cspec",
    arch: Some(object::Architecture::Riscv64),
    elf: Some((elf::EM_RISCV, true)),
    elf_machine: Some(&RiscvElf),
    ptr_size: 8,
    reg_size: 8,
    insn_align: 2,
    bad_step: 2,
    stage: "a RISC-V file (docs/ports/riscv.md: decode and load)",
    sp: "sp",
    call_rules: CallRules::Cspec(include_str!("../../../../Ghidra/Processors/RISCV/data/languages/riscv64-fp.cspec")),
    not_ported: Some(NOT_PORTED),
    // processPLTSection skips an assumed head of 16 bytes (ElfDefaultGotPltMarkup.java:443-456)
    plt_code: Some(16),
    eh_frame_refs: true,
    ..Language::BASE
};

pub static RV32: Language = Language {
    id: "RISCV:LE:32:default",
    sla: "../../Ghidra/Processors/RISCV/data/languages/riscv.ilp32d.sla",
    pspec: Pspec::Named("RV32.pspec"),
    cspec: "riscv32-fp.cspec",
    arch: Some(object::Architecture::Riscv32),
    elf: Some((elf::EM_RISCV, false)),
    elf_machine: Some(&RiscvElf),
    insn_align: 2,
    bad_step: 2,
    stage: "a RISC-V file (docs/ports/riscv.md: decode and load)",
    sp: "sp",
    call_rules: CallRules::Cspec(include_str!("../../../../Ghidra/Processors/RISCV/data/languages/riscv32-fp.cspec")),
    not_ported: Some(NOT_PORTED),
    plt_code: Some(16),
    eh_frame_refs: true,
    ..Language::BASE
};

/// RISCV_ElfRelocationHandler.relocate (RISCV_ElfRelocationHandler.java:138-497), every case it
/// has, with RISCV_ElfRelocationContext.getHi20Relocation (59-83). RISCV_ElfExtension adds no
/// rule to the loader (a data type suffix only).
// lean: an undefined symbol's word (JUMP_SLOT; R_RISCV_64 or R_RISCV_32, the word of the file's
// class) is an import of `<EXTERNAL>` whatever section holds it: RISC-V has no GLOB_DAT, and a
// link editor writes the same type for a GOT entry and for a pointer in data. Upgrade: by the
// section, once an analyzer reads the difference
pub struct RiscvElf;

impl ElfMachine for RiscvElf {
    /// A table without addends is read and each entry counted: the handler takes Elf_Rela only
    /// (RISCV_ElfRelocationHandler.java:143-146). The packed form is not applied either: Java
    /// gives its entries to the handler as R_RISCV_RELATIVE (getRelrRelocationType, 75-77) without an
    /// addend, so the words stay as the file has them.
    fn tables(&self) -> Tables {
        Tables { rela: Table::Applied, rel: Table::Applied, relr: Table::Counted }
    }

    /// An entry alone: a PCREL_LO12 finds no HI20 entry and fails.
    fn relocate(&self, cx: &mut RelocCx, r: &Reloc) -> Result<bool, String> {
        self.relocate_in(cx, r, std::slice::from_ref(r))
    }

    fn relocate_in(&self, cx: &mut RelocCx, r: &Reloc, table: &[Reloc]) -> Result<bool, String> {
        let Some(addend) = r.addend else { return Ok(false) };
        let (at, addend) = (r.at, addend as u64);
        let word = cx.img.lang.ptr_size as usize;
        let class_word = if word == 8 { elf::R_RISCV_64 } else { elf::R_RISCV_32 };
        // the types that read no symbol of their own (167-220)
        match r.kind {
            // skipped, as ElfProgramBuilder.processRelocationTableEntries passes type 0 by
            elf::R_RISCV_NONE => return Ok(true),
            elf::R_RISCV_RELATIVE => return Ok(cx.put(at, cx.adjust.wrapping_add(addend))),
            elf::R_RISCV_PCREL_LO12_I | elf::R_RISCV_PCREL_LO12_S => {
                let Some(target) = hi20_target(cx, r, table) else { return Ok(false) };
                return Ok(patch(cx.img, at, 4, |w| match r.kind {
                    elf::R_RISCV_PCREL_LO12_I => (target & 0xfff) << 20 | w & 0xf_ffff,
                    // as Java has it ("untested", 182-196): not the S-type fields of R_RISCV_LO12_S
                    _ => (target & 0x7f) << 25 | target & 0xf80 | w & 0x1ff_f07f,
                }));
            }
            elf::R_RISCV_COPY => return Ok(false),
            _ => {}
        }
        // handleUnresolvedSymbol (223; AbstractElfRelocationHandler.java:160-184): a symbol with
        // no address fails
        let Some(sym) = cx.symbol_value(r) else { return Ok(false) };
        if sym != 0 && cx.defined(r).is_none() && (r.kind == elf::R_RISCV_JUMP_SLOT || r.kind == class_word) {
            // an undefined symbol's word: its EXTERNAL entry, and an import (the `lean:` above)
            return cx.bind(r, if r.kind == class_word { addend } else { 0 }, true, 0);
        }
        // symbolValue + addend, and (int) (addend + symbolValue - offset)
        let sa = sym.wrapping_add(addend);
        let pc = u64::from(sa.wrapping_sub(u64::from(at)) as u32);
        let img = &mut *cx.img;
        Ok(match r.kind {
            elf::R_RISCV_32 => patch(img, at, 4, |_| sa),
            elf::R_RISCV_64 => patch(img, at, 8, |_| sa),
            // the symbol without the addend (255-266)
            elf::R_RISCV_JUMP_SLOT => patch(img, at, word, |_| sym),
            elf::R_RISCV_BRANCH => patch(img, at, 4, |w| sb_imm(pc) | w & !sb_imm(!0)),
            elf::R_RISCV_JAL => patch(img, at, 4, |w| uj_imm(pc) | w & !uj_imm(!0)),
            // an `auipc` and the `jalr` after it
            elf::R_RISCV_CALL | elf::R_RISCV_CALL_PLT => {
                patch(img, at, 4, |w| hi20(pc) | w & 0xfff)
                    && at.checked_add(4).is_some_and(|a| patch(img, a, 4, |w| (pc & 0xfff) << 20 | w & 0xf_ffff))
            }
            // the GOT entry is not looked for: GOT_HI20 is the symbol's own offset (314-321)
            elf::R_RISCV_GOT_HI20 | elf::R_RISCV_PCREL_HI20 => patch(img, at, 4, |w| hi20(pc) | w & 0xfff),
            elf::R_RISCV_HI20 => patch(img, at, 4, |w| sa.wrapping_add(0x800) & 0xffff_f000 | w & 0xfff),
            elf::R_RISCV_LO12_I => patch(img, at, 4, |w| (sa & 0xfff) << 20 | w & 0xf_ffff),
            elf::R_RISCV_LO12_S => patch(img, at, 4, |w| (sa & 0x1f) << 7 | (sa & 0xfe0) << 20 | w & 0x1ff_f07f),
            elf::R_RISCV_ADD8..=elf::R_RISCV_ADD64 => {
                patch(img, at, 1 << (r.kind - elf::R_RISCV_ADD8), |w| w.wrapping_add(sa))
            }
            elf::R_RISCV_SUB8..=elf::R_RISCV_SUB64 => {
                patch(img, at, 1 << (r.kind - elf::R_RISCV_SUB8), |w| w.wrapping_sub(sa))
            }
            elf::R_RISCV_RVC_BRANCH => patch(img, at, 2, |w| cb_imm(pc) | w & !cb_imm(!0)),
            elf::R_RISCV_RVC_JUMP => patch(img, at, 2, |w| cj_imm(pc) | w & !cj_imm(!0)),
            // skipped: a mark for the link editor (451-453)
            elf::R_RISCV_RELAX => true,
            elf::R_RISCV_SUB6 => patch(img, at, 1, |w| w & 0xc0 | (w & 0x3f).wrapping_sub(sa) & 0x3f),
            elf::R_RISCV_SET6 => patch(img, at, 1, |w| w & 0xc0 | sa & 0x3f),
            elf::R_RISCV_SET8 => patch(img, at, 1, |_| sa),
            // Java writes its `value8`, which is 0 in these cases, not the value it computed
            // (477-488): the import has zeros there, and so has this one
            elf::R_RISCV_SET16 => patch(img, at, 2, |_| 0),
            elf::R_RISCV_32_PCREL | elf::R_RISCV_SET32 => patch(img, at, 4, |_| 0),
            // the TLS types, IRELATIVE, ALIGN, the GP- and TP-relative ones: unsupported (489-493)
            _ => false,
        })
    }

    /// ElfDefaultGotPltMarkup.processGOT (ElfDefaultGotPltMarkup.java:373-398), on each
    /// initialized block named `.got*` (processGOTSections, 78): a first entry that holds the
    /// address of the dynamic table as the file has it (the link editor's `_DYNAMIC`, which has
    /// no relocation) moves with the image. Java's import of an lld shared object has that
    /// word changed, as an artificial relocation.
    // lean: the table is the section named `.dynamic` (Java: the dynamic table of the header),
    // and the entry is read after the relocations (Java reads the file's bytes, getOriginalValue).
    // Not ported: the pointers the same method makes of the entries (`Image::elf_pointers`, as
    // `Aarch64Elf` has them). Upgrade: both in the loader, for every machine
    fn process_got_plt(&self, cx: &mut RelocCx) -> Result<(), String> {
        let dynamic = cx.img.sections.iter().find(|s| s.name == ".dynamic").map(|s| s.addr);
        let Some(dynamic) = dynamic.filter(|_| cx.adjust != 0) else { return Ok(()) };
        let gots = cx.img.sections.iter().filter(|s| s.name.starts_with(".got") && s.zero_tail == 0);
        for at in gots.filter_map(|s| u32::try_from(s.addr).ok()).collect::<Vec<_>>() {
            if cx.word(at).is_some_and(|v| v.wrapping_add(cx.adjust) == dynamic) {
                cx.put(at, dynamic);
            }
        }
        Ok(())
    }
}

/// getSymbolValueIndirect (115-135) with RISCV_ElfRelocationContext.getHi20Relocation (59-83):
/// what the PCREL_HI20 or GOT_HI20 entry computes that the symbol of the PCREL_LO12 entry `r`
/// labels: its symbol plus its addend less its own address, as 32 bits. None where the table
/// has no such entry at the label, and where the result is 0 (Java fails both alike). As in
/// Java, the search takes the table to be in the order of its offsets.
// lean: a label that is no defined symbol finds nothing; Java searches with its st_value, 0
fn hi20_target(cx: &RelocCx, r: &Reloc, table: &[Reloc]) -> Option<u64> {
    let label = cx.moved(cx.defined(r)?.value).ok()?;
    let first = table.partition_point(|t| t.at < label);
    let hi = table[first..]
        .iter()
        .take_while(|t| t.at == label)
        .find(|t| matches!(t.kind, elf::R_RISCV_PCREL_HI20 | elf::R_RISCV_GOT_HI20))?;
    // getSymbolValue: 0 for a symbol with no address
    let sym = cx.symbol_value(hi).unwrap_or(0);
    let target = sym.wrapping_add(hi.addend.unwrap_or(0) as u64).wrapping_sub(u64::from(hi.at)) as u32;
    (target != 0).then_some(u64::from(target))
}

/// Memory's getInt and setInt and their kin: the `n` bytes at `at`, little endian, become `f`
/// of what they are. False where no block holds them all (Java's accessors throw, and the
/// relocation fails).
fn patch(img: &mut Image, at: u32, n: usize, f: impl FnOnce(u64) -> u64) -> bool {
    let holds = |s: &&mut crate::analysis::Section| {
        u64::from(at) >= s.addr && (u64::from(at) - s.addr) as usize + n <= s.data.len()
    };
    let Some(s) = img.sections.iter_mut().find(holds) else { return false };
    let (o, mut b) = ((u64::from(at) - s.addr) as usize, [0u8; 8]);
    b[..n].copy_from_slice(&s.data[o..o + n]);
    let v = f(u64::from_le_bytes(b));
    s.data[o..o + n].copy_from_slice(&v.to_le_bytes()[..n]);
    true
}

/// getHi20 (86-93): the upper 20 bits of a 32-bit offset, one more where the 12 bits below,
/// which the next instruction adds sign-extended, are negative.
fn hi20(target: u64) -> u64 {
    (target & 0xffff_f000).wrapping_add((target & 0x800) << 1) & 0xffff_ffff
}

/// getBitField (499-501)
fn bits(v: u64, shift: u32, n: u32) -> u64 {
    v >> shift & ((1 << n) - 1)
}

/// encodeSBTypeImm (503-506): the offset of a conditional branch
fn sb_imm(v: u64) -> u64 {
    bits(v, 1, 4) << 8 | bits(v, 5, 6) << 25 | bits(v, 11, 1) << 7 | bits(v, 12, 1) << 31
}

/// encodeUJTypeImm (508-511): the offset of a `jal`
fn uj_imm(v: u64) -> u64 {
    bits(v, 1, 10) << 21 | bits(v, 11, 1) << 20 | bits(v, 12, 8) << 12 | bits(v, 20, 1) << 31
}

/// encodeCBTypeImm (513-517): the offset of a compressed branch
fn cb_imm(v: u64) -> u64 {
    bits(v, 1, 2) << 3 | bits(v, 3, 2) << 10 | bits(v, 5, 1) << 2 | bits(v, 6, 2) << 5 | bits(v, 8, 1) << 12
}

/// encodeCJTypeImm (519-524): the offset of a compressed jump
fn cj_imm(v: u64) -> u64 {
    bits(v, 1, 3) << 3
        | bits(v, 4, 1) << 11
        | bits(v, 5, 1) << 2
        | bits(v, 6, 1) << 7
        | bits(v, 7, 1) << 6
        | bits(v, 8, 2) << 9
        | bits(v, 10, 1) << 8
        | bits(v, 11, 1) << 12
}
