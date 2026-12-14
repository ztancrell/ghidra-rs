//! PowerPC: PowerPC:BE:32:default of ppc.ldefs, which PowerPC.opinion gives a big-endian ELF32
//! of machine 20. The first big-endian language. See rust/README.md, "PowerPC, step 1" and
//! "PowerPC, step 2", and docs/ports/ppc.md (step 3: the decompiler, the switch cases).

use super::{CallRules, Language, Pspec, StartSearch};
use crate::analysis::elf::{ElfMachine, Reloc, RelocCx, Table, Tables};
use crate::analysis::Image;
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
    decompiler: true,
    desc: "PowerPC 32-bit big endian w/Altivec, G2",
    insn_align: 4,
    bad_step: 4,
    stage: "a PowerPC file (PowerPC, step 1)",
    // lean: on, as before the registry (the check that turned Function ID off named x86-64 and
    // MIPS only); the databases are x86:LE:32's, so nothing can match. Upgrade: off
    fid: true,
    sp: "r1",
    call_rules: CallRules::Cspec(crate::analysis::PPC32_CSPEC),
    not_ported: Some("not ported for PowerPC: Function Start Search's `<pattern>`s (PPC_BE_patterns.xml: `after=\"defined\"`, the `blrl` label, the PLT thunks; its two `<patternpairs>` are searched), Decompiler Switch Analysis as a task of its own (the cases of a `bctr` are the decompiler's, asked for when the flow reaches it), the PowerPC address analyzer's references and computed calls (`lis`/`addi` pairs, `bctrl`) with the code Java disassembles at a pointer they lead to, the thunks of the PLT call stubs (a stub is a function only where a call names it), the pointers and references the Reference analyzer and Create Address Tables make in data (runs of 2+ code pointers stand in for the tables' disassembly), PowerPC_ElfExtension's `get_pc_thunk_lr` function at the `blrl` of `.got`, GCC Exception Handlers' call sites and landing pads (their disassembly and protected locations; the disassembly at the FDEs and the references to code are made), Function ID, DWARF"),
    start_search: StartSearch::Pairs(crate::analysis::PPC_BE_PATTERNS),
    eh_frame_refs: true,
    pairs_in_code: true,
    switch_table: Some(crate::analysis::hooks::decompiler_switch),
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

    /// PowerPC_ElfExtension.processGotPlt (89-99). processDynamicPpcGotEntry (101-131): the
    /// first entry of the GOT that DT_PPC_GOT names, which the link editor points at the
    /// dynamic table, moves with the image. Then ElfDefaultGotPltMarkup.processGOTSections,
    /// processGOT and createPointer: every 4-byte entry of an initialized block named `.got*`
    /// becomes a pointer, and keeps its reference where the value is an address of the image
    /// (isValidPointer): `Image::elf_pointers`.
    // lean: Java keeps the reference to an address outside the image that has a non-default
    // symbol too; no such symbol is held here. Not ported: processGOT's `_DYNAMIC` fix of a
    // first entry without relocation, and markupGotBLRL (`get_pc_thunk_lr`). Upgrade: both,
    // with a sample that has them.
    // lean: the `.got*` pointers are made for PowerPC only; Java's markup is every ELF's.
    // Upgrade: in the loader, for every machine, measured on their samples
    fn process_got_plt(&self, cx: &mut RelocCx) -> Result<(), String> {
        if let Some(got) = cx.dynamic(DT_PPC_GOT) {
            let at = cx.moved(got)?;
            if let Some(v) = cx.img.read_u32(at) {
                cx.put(at, u64::from(v).wrapping_add(cx.adjust));
            }
        }
        let img = &mut *cx.img;
        let in_image = |img: &Image, v: u32| {
            img.sections.iter().any(|s| v >= s.addr && ((v - s.addr) as usize) < s.data.len())
                || img.external_block.is_some_and(|(lo, hi)| (lo..=hi).contains(&v))
        };
        let mut pointers = Vec::new();
        for s in img.sections.iter().filter(|s| s.name.starts_with(".got") && s.zero_tail == 0) {
            for (i, w) in s.data.as_chunks::<4>().0.iter().enumerate() {
                let v = u32::from_be_bytes(*w);
                if in_image(img, v) {
                    pointers.push((s.addr + 4 * i as u32, v));
                }
            }
        }
        img.elf_pointers = pointers;
        Ok(())
    }
}
