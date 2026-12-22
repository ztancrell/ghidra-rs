//! PowerPC: PowerPC:BE:32:default of ppc.ldefs, which PowerPC.opinion gives a big-endian ELF32
//! of machine 20. The first big-endian language. See rust/README.md, "PowerPC, step 1" and
//! "PowerPC, step 2", and docs/ports/ppc.md (step 3: the decompiler, the switch cases).
//! PowerPC:LE:64:A2ALT and PowerPC:BE:64:A2ALT, of an ELF64 of machine 21, are at the end of
//! the file: docs/ports/ppc64.md.

use super::{CallRules, Language, Pspec, StartSearch};
use crate::analysis::elf::{ElfMachine, ElfSym, Reloc, RelocCx, Table, Tables};
use crate::analysis::Image;
use object::elf;
use std::collections::{HashMap, HashSet};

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

    /// PowerPC_ElfExtension.java:44
    fn address_tags(&self) -> &[(u64, &str)] {
        &[(DT_PPC_GOT, "DT_PPC_GOT")]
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
            if let Some(v) = cx.img.read_u32(at.into()) {
                cx.put(at, u64::from(v).wrapping_add(cx.adjust));
            }
        }
        let img = &mut *cx.img;
        let in_image = |img: &Image, v: u32| {
            img.sections.iter().any(|s| u64::from(v) >= s.addr && ((u64::from(v) - s.addr) as usize) < s.data.len())
                || img.external_block.is_some_and(|(lo, hi)| (lo..=hi).contains(&u64::from(v)))
        };
        let mut pointers = Vec::new();
        for s in img.sections.iter().filter(|s| s.name.starts_with(".got") && s.zero_tail == 0) {
            for (i, w) in s.data.as_chunks::<4>().0.iter().enumerate() {
                let v = u32::from_be_bytes(*w);
                if in_image(img, v) {
                    pointers.push((s.addr + 4 * i as u64, v.into()));
                }
            }
        }
        img.elf_pointers = pointers;
        Ok(())
    }
}

/// The compiler specs of PowerPC:LE:64:A2ALT and PowerPC:BE:64:A2ALT (`default` in
/// ppc.ldefs), and the pattern file of a little-endian PowerPC (patternconstraints.xml), read as
/// data at build time
const PPC64_LE_CSPEC: &str = include_str!("../../../../Ghidra/Processors/PowerPC/data/languages/ppc_64_le.cspec");
const PPC64_BE_CSPEC: &str = include_str!("../../../../Ghidra/Processors/PowerPC/data/languages/ppc_64_be.cspec");
const PPC_LE_PATTERNS: &str = include_str!("../../../../Ghidra/Processors/PowerPC/data/patterns/PPC_LE_patterns.xml");

/// What PowerPC:LE:64:A2ALT and PowerPC:BE:64:A2ALT share. PowerPC.opinion gives both an
/// ELF64 of machine 21, as it does every 64-bit PowerPC language of the file's byte order; these
/// two are the ones the import of Java 12.3 takes where none is asked for (docs/ports/ppc64.md).
const PPC64: Language = Language {
    pspec: Pspec::Fallback("ppc_64.pspec"),
    arch: Some(object::Architecture::PowerPc64),
    elf: Some((elf::EM_PPC64, true)),
    elf_machine: Some(&Ppc64Elf),
    ptr_size: 8,
    reg_size: 8,
    insn_align: 4,
    bad_step: 4,
    stage: "a 64-bit PowerPC file (docs/ports/ppc64.md: decode and load)",
    sp: "r1",
    not_ported: Some("not ported for 64-bit PowerPC (docs/ports/ppc64.md): the register values PowerPC64_ElfExtension gives the code (r2 as TOC_BASE, r12 at a global entry) and with them the PowerPC address analyzer's references and computed calls (loads through the TOC, `bctrl`) and the thunks of the PLT call stubs, the thunk from an ELFv2 global entry to its local entry, Function Start Search's `<pattern>`s (the two `<patternpairs>` of the pattern file are searched), switch recovery (the cases of a `bctr` are not followed), the pointers and references the Reference analyzer and Create Address Tables make in data, GCC Exception Handlers' call sites and landing pads, Function ID, DWARF, the decompiler"),
    eh_frame_refs: true,
    pairs_in_code: true,
    ..Language::BASE
};

pub static PPC64LE: Language = Language {
    id: "PowerPC:LE:64:A2ALT",
    sla: "../../Ghidra/Processors/PowerPC/data/languages/ppc_64_isa_altivec_le.sla",
    cspec: "ppc_64_le.cspec",
    call_rules: CallRules::Cspec(PPC64_LE_CSPEC),
    start_search: StartSearch::Pairs(PPC_LE_PATTERNS),
    ..PPC64
};

pub static PPC64BE: Language = Language {
    id: "PowerPC:BE:64:A2ALT",
    sla: "../../Ghidra/Processors/PowerPC/data/languages/ppc_64_isa_altivec_be.sla",
    cspec: "ppc_64_be.cspec",
    big_endian: true,
    call_rules: CallRules::Cspec(PPC64_BE_CSPEC),
    start_search: StartSearch::Pairs(crate::analysis::PPC_BE_PATTERNS),
    ..PPC64
};

/// EF_PPC64_ABI (PowerPC64_ElfExtension.java:54): the ABI version in e_flags
const EF_PPC64_ABI: u32 = 3;

/// PowerPC64_ElfExtension.getPpc64ElfABIVersion (772-785): 1 (ELFv1, with function descriptors)
/// for a file with a `.opd` section, else the ABI bits of e_flags (2: ELFv2; 0: not given).
// lean: Java asks the section headers; a `.opd` that is empty or not allocated is no section of
// the image and is not seen here. Upgrade: with a file that has one
fn abi_version(img: &Image) -> u32 {
    if img.section(".opd").is_some() {
        1
    } else {
        img.elf_flags & EF_PPC64_ABI
    }
}

/// The address of the symbol TOC_BASE, PowerPC64_ElfExtension.findTocBase (213-243): the start
/// of `.toc`, else 0x8000 past the start of `.got`.
fn toc_base(img: &Image) -> Option<u32> {
    let base = match img.section(".toc") {
        Some(toc) => Some(toc.addr),
        None => img.section(".got").and_then(|got| got.addr.checked_add(0x8000)),
    };
    base.and_then(|a| u32::try_from(a).ok())
}

/// The 8 bytes at `a`, in the byte order of the image.
fn word64(img: &Image, a: u32) -> Option<u64> {
    let s = img.block_of(a.into())?;
    let o = (u64::from(a) - s.addr) as usize;
    let b: [u8; 8] = s.data.get(o..o + 8)?.try_into().ok()?;
    Some(if img.lang.big_endian { u64::from_be_bytes(b) } else { u64::from_le_bytes(b) })
}

/// `v` where it is an address of a block: of a section or of the EXTERNAL block.
fn in_image(img: &Image, v: u64) -> Option<u32> {
    let v = u32::try_from(v).ok()?;
    (img.block_of(v.into()).is_some() || img.external_block.is_some_and(|(lo, hi)| (lo..=hi).contains(&u64::from(v))))
        .then_some(v)
}

/// The data of PowerPC64_ElfExtension.markupDescriptorEntry (587-647): the two or three words
/// of the function descriptor at `a` become pointers. Returns the address of the code, where
/// the descriptor names code in a block and a TOC.
// lean: a pointer is kept where its value is an address of the image, as the `.got*` ones;
// Java's createData keeps the reference of any value. Upgrade: with a use for the others
fn descriptor(img: &Image, a: u32, three: bool, pointers: &mut Vec<(u64, u64)>) -> Option<u32> {
    let toc_at = a.checked_add(8)?;
    let (code, toc) = (word64(img, a)?, word64(img, toc_at)?);
    let env = if three { a.checked_add(16).and_then(|e| Some((e, word64(img, e)?))) } else { None };
    for (slot, v) in [(a, code), (toc_at, toc)].into_iter().chain(env) {
        pointers.extend(in_image(img, v).map(|v| (slot.into(), v.into())));
    }
    let code = in_image(img, code).filter(|&c| c != 0)?;
    (toc != 0).then_some(code)
}

/// PowerPC64_ElfExtension.processOPDSection (449-524) with processOPDEntry (531-585), on a file
/// that is not of ELFv2: each entry of `.opd` is a function descriptor, and the code it names
/// is a function. The function the loader made of a symbol in `.opd` goes, and the symbols of
/// the descriptor name the code instead; code no symbol names is `.opd.FUN_<address>`. The
/// block is read-only from then on. Returns whether a descriptor has three words
/// (hasELFv1ThreePointerFnDescriptor, 178-211: two where the word after the second holds the
/// TOC of the first again), None where no `.opd` was read.
// lean: not ported: the `.opd` of a file without section names, which Java finds from e_entry
// (456-475); and the test that keeps a descriptor whose target has a RELATIVE relocation from
// making a function (625-630: the handler keeps no list of the relocations). Upgrade: both,
// with a file that has them
fn opd_section(img: &mut Image, pointers: &mut Vec<(u64, u64)>) -> Option<bool> {
    let i = img.sections.iter().position(|s| s.name == ".opd")?;
    let (start, len) = (img.sections[i].addr, img.sections[i].data.len() as u64);
    if img.sections[i].zero_tail != 0 || img.sections[i].exec {
        return None;
    }
    img.sections[i].readonly = true;
    let toc = word64(img, u32::try_from(start.checked_add(8)?).ok()?)?;
    let three = start.checked_add(24).and_then(|a| word64(img, u32::try_from(a).ok()?)) != Some(toc);
    let entry = if three { 24 } else { 16 };
    let mut funcs: HashMap<u64, usize> = HashMap::new();
    for (k, f) in img.elf_funcs.iter().enumerate() {
        funcs.entry(f.0).or_insert(k);
    }
    let (mut moves, mut gone) = (HashMap::new(), HashSet::new());
    // (Java: while the address is below the last one of the block)
    for off in (0..len.saturating_sub(1)).step_by(entry) {
        let opd = start + off;
        let Some(code) = u32::try_from(opd).ok().and_then(|o| descriptor(img, o, three, pointers)).map(u64::from)
        else {
            continue;
        };
        match (funcs.remove(&opd), funcs.contains_key(&code)) {
            (Some(k), true) => {
                moves.insert(opd, code);
                gone.insert(k);
            }
            (Some(k), false) => {
                moves.insert(opd, code);
                img.elf_funcs[k].0 = code;
                funcs.insert(code, k);
            }
            (None, false) if img.block_of(code).is_some() => {
                funcs.insert(code, img.elf_funcs.len());
                img.elf_funcs.push((code, format!(".opd.FUN_{code:08x}")));
            }
            (None, _) => {}
        }
    }
    let mut k = 0;
    img.elf_funcs.retain(|_| {
        k += 1;
        !gone.contains(&(k - 1))
    });
    for a in img.elf_symbols.iter_mut().chain(img.exports.iter_mut()).map(|s| &mut s.0) {
        if let Some(&code) = moves.get(a) {
            *a = code;
        }
    }
    img.elf_named = img.elf_named.iter().map(|a| *moves.get(a).unwrap_or(a)).collect();
    Some(three)
}

/// PowerPC64_ElfRelocationHandler and PowerPC64_ElfExtension, for both ABIs: ELFv2 (a
/// little-endian file as a rule: local entries, `.plt` a table of pointers) and ELFv1 (a
/// big-endian one: the function descriptors of `.opd`).
///
/// The relocations (PowerPC64_ElfRelocationHandler.java:101-120, 212-262): RELATIVE writes the
/// image base adjustment plus the addend; TOC the address of TOC_BASE; ADDR64, UADDR64 and
/// GLOB_DAT the symbol's address plus the addend; JMP_SLOT the symbol's address, or in an ELFv1
/// file the three words of the function descriptor a defined symbol names. An undefined
/// symbol's address is its EXTERNAL entry. The packed form (RELR) is applied.
// lean: COPY and every other type are counted, not applied: the 16-, 24-, 26- and 32-bit types
// of the handler (134-211, 242-250) are those of an object file, which the loader refuses, and
// `RelocCx` gives the value of a defined symbol only. Upgrade: the handler's other cases, with
// a linked file that has them
pub struct Ppc64Elf;

impl ElfMachine for Ppc64Elf {
    fn tables(&self) -> Tables {
        Tables { rela: Table::Applied, rel: Table::Skipped, relr: Table::Applied }
    }

    /// PowerPC64_ElfExtension.java:44-49 (DT_PPC64_OPDSZ, a size, is an address there too)
    fn address_tags(&self) -> &[(u64, &str)] {
        &[(0x7000_0000, "DT_PPC64_GLINK"), (0x7000_0001, "DT_PPC64_OPD"), (0x7000_0002, "DT_PPC64_OPDSZ")]
    }

    fn relocate(&self, cx: &mut RelocCx, r: &Reloc) -> Result<bool, String> {
        // ElfProgramBuilder.java:1023-1030, before the handler is asked: the block of a
        // relocation becomes an initialized one, of zeros. ELFv2's `.plt` is SHT_NOBITS.
        // lean: here and not in the loader, so on this machine only. Upgrade: in `RelocCx`
        if let Some(s) = cx
            .img
            .sections
            .iter_mut()
            .find(|s| u64::from(r.at) >= s.addr && ((u64::from(r.at) - s.addr) as usize) < s.data.len())
        {
            s.zero_tail = 0;
        }
        let addend = r.addend.unwrap_or(0) as u64;
        Ok(match r.kind {
            elf::R_PPC64_RELATIVE => cx.put(r.at, cx.adjust.wrapping_add(addend)),
            elf::R_PPC64_TOC => toc_base(cx.img).is_some_and(|toc| cx.put(r.at, u64::from(toc))),
            elf::R_PPC64_ADDR64 | elf::R_PPC64_UADDR64 => cx.bind(r, addend, false, 0)?,
            elf::R_PPC64_GLOB_DAT => cx.bind(r, addend, true, 0)?,
            elf::R_PPC64_JMP_SLOT => match cx.defined(r).map(|d| d.addr) {
                // ELFv1 (227-236): the slot is a function descriptor, a copy of the symbol's
                Some(desc) if abi_version(cx.img) == 1 => {
                    let words = u32::try_from(desc).ok().and_then(|d| {
                        Some([
                            word64(cx.img, d)?,
                            word64(cx.img, d.checked_add(8)?)?,
                            word64(cx.img, d.checked_add(16)?)?,
                        ])
                    });
                    let Some(words) = words else { return Ok(false) };
                    (0u32..).zip(words).all(|(i, w)| cx.put(r.at.wrapping_add(8 * i), w))
                }
                _ => cx.bind(r, 0, true, 0)?,
            },
            _ => false,
        })
    }

    /// PowerPC64_ElfExtension.evaluateElfSymbol (700-759): a function symbol of an ELFv2 file
    /// names the global entry of its function. The three high bits of st_other give the local
    /// entry, that many instructions further (PPC64_ABIV2_GLOBAL_ENTRY_OFFSET): a function of
    /// its own, `.<name>`.
    // lean: Java makes the global entry a thunk of the local one; the image keeps no thunk of
    // the loader. The search for a function made before is linear. Upgrade: a thunk list on
    // `Image`, and the loader's set of the functions it made
    fn evaluate_symbol(
        &self,
        img: &mut Image,
        s: &ElfSym,
        moved: &dyn Fn(u64) -> Result<u32, String>,
    ) -> Result<Option<u64>, String> {
        if s.kind == elf::STT_FUNC && abi_version(img) == 2 {
            let insns = [0u64, 0, 1, 2, 4, 8, 16, 0][usize::from(s.other >> 5)];
            if insns != 0 {
                let local = moved(s.value.wrapping_add(4 * insns))?;
                if img.elf_funcs.iter().all(|f| f.0 != local.into()) {
                    let name = if s.name.trim().is_empty() { String::new() } else { format!(".{}", s.name) };
                    img.elf_named.insert(local.into());
                    img.elf_funcs.push((local.into(), name));
                }
            }
        }
        Ok(Some(s.value))
    }

    /// PowerPC64_ElfExtension.processGotPlt (103-128), with the symbol of processElf (93-101):
    /// TOC_BASE; the function descriptors of `.opd` where the file is not of ELFv2
    /// (`opd_section`); ElfDefaultGotPltMarkup's pointers of the `.got*` blocks, as on AArch64;
    /// and the pointers of the table of the PLT, which is no code on this machine.
    // lean: not ported: setEntryPointContext and setPpc64ELFv2TocBase (r12 at the global
    // entries, r2 over the code: the image keeps no register value), and processGOT's
    // `_DYNAMIC` fix. Upgrade: with the PowerPC address analyzer, which reads them
    fn process_got_plt(&self, cx: &mut RelocCx) -> Result<(), String> {
        let dynamic = [elf::DT_PLTGOT, elf::DT_PLTRELSZ, elf::DT_PLTREL].map(|tag| cx.dynamic(u64::from(tag)));
        let adjust = cx.adjust;
        let img = &mut *cx.img;
        if let Some(toc) = toc_base(img) {
            img.elf_named.insert(toc.into());
            img.elf_symbols.push((toc.into(), "TOC_BASE".to_string()));
        }
        let v2 = abi_version(img) == 2;
        let mut pointers = Vec::new();
        let three = if v2 { None } else { opd_section(img, &mut pointers) };
        for s in img.sections.iter().filter(|s| s.name.starts_with(".got") && s.zero_tail == 0) {
            for (i, w) in s.data.as_chunks::<8>().0.iter().enumerate() {
                let v = if img.lang.big_endian { u64::from_be_bytes(*w) } else { u64::from_le_bytes(*w) };
                pointers.extend(in_image(img, v).map(|v| (s.addr + 8 * i as u64, v.into())));
            }
        }
        // processPpc64DynamicPltPointerTable (262-302): the table DT_PLTGOT names, with an entry
        // per relocation of DT_PLTRELSZ, where its block is no code. Else
        // processPpc64PltSectionPointerTable (245-260): all of a `.plt` that is no code, which
        // is read-only from then on (the count 0: by the size of the block).
        let by_dynamic = match dynamic {
            [Some(at), Some(size), Some(kind)] => u32::try_from(at.wrapping_add(adjust))
                .ok()
                .filter(|&at| img.block_of(at.into()).is_some_and(|b| !b.exec))
                .map(|at| (at, size / if kind == u64::from(elf::DT_RELA) { 24 } else { 16 })),
            _ => None,
        };
        let table = by_dynamic.or_else(|| {
            let plt = img.sections.iter_mut().find(|s| s.name == ".plt").filter(|s| !s.exec)?;
            plt.readonly = true;
            Some((u32::try_from(plt.addr).ok()?, 0))
        });
        if let Some((at, count)) = table {
            let size = img.block_of(at.into()).map_or(0, |b| b.data.len() as u64);
            if v2 {
                // markupELFv2PltGot (304-334): past a head of 16 bytes, a pointer per entry
                let count = if count == 0 { size.saturating_sub(16) / 8 } else { count };
                for i in 0..count {
                    let slot = u32::try_from(u64::from(at) + 16 + 8 * i).ok();
                    let Some((slot, v)) = slot.and_then(|s| Some((s, word64(img, s)?))) else { break };
                    pointers.extend(in_image(img, v).map(|v| (slot.into(), v.into())));
                }
            } else if let Some(three) = three {
                // markupELFv1PltPointerTable (336-402): past the first entry, a function
                // descriptor per entry; code no function names yet is `.plt.FUN_<address>`
                let entry = if three { 24 } else { 16 };
                let count = if count == 0 { size / entry } else { count };
                let mut funcs: HashSet<u64> = img.elf_funcs.iter().map(|f| f.0).collect();
                for i in 1..=count {
                    let a = u32::try_from(u64::from(at) + entry * i).ok().filter(|&a| img.block_of(a.into()).is_some());
                    let Some(a) = a else { break };
                    let code = descriptor(img, a, three, &mut pointers);
                    let code = code.filter(|&c| img.block_of(c.into()).is_some() && funcs.insert(c.into()));
                    img.elf_funcs.extend(code.map(|c| (c.into(), format!(".plt.FUN_{c:08x}"))));
                }
            }
        }
        pointers.sort_unstable();
        pointers.dedup();
        img.elf_pointers = pointers;
        Ok(())
    }
}
