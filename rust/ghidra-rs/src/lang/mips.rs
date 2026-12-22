//! MIPS: the PSP's Allegrex:LE:32:default (the spec is ghidra-allegrex's, in
//! `rust/processors/Allegrex`), the language of a PSP PRX, and the stock languages a MIPS ELF
//! is loaded as: MIPS:LE:32:default, MIPS:BE:32:default and MIPS:LE:64:default of mips.ldefs,
//! with the ELF machine of the three (`MipsElf`: MIPS_ElfRelocationHandler and
//! MIPS_ElfExtension). See docs/ports/mips-elf.md.

use super::{CallRules, Language, Pspec, StartSearch};
use crate::analysis::elf::{ElfMachine, ElfSym, Reloc, RelocCx, Table, Tables};
use crate::analysis::{hooks, Analysis, Image};
use object::elf;
use std::collections::{BTreeSet, HashMap};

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

/// MIPS_LE_patterns.xml and MIPS_BE_patterns.xml, which patternconstraints.xml gives every
/// little-endian and every big-endian MIPS language.
const LE_PATTERNS: &str = include_str!("../../../../Ghidra/Processors/MIPS/data/patterns/MIPS_LE_patterns.xml");
const BE_PATTERNS: &str = include_str!("../../../../Ghidra/Processors/MIPS/data/patterns/MIPS_BE_patterns.xml");

/// What the stock languages share: the files (a MIPS ELF), the decoding, and the analysis of
/// step 1, which is the PSP's (`ALLEGREX`) with the stock pattern files.
const STOCK: Language = Language {
    arch: Some(object::Architecture::Mips),
    elf_machine: Some(&MipsElf),
    elf_check: Some(elf_flags),
    // mips.sinc:177, `define alignment=2` (mips16 and micromips are 2 bytes)
    insn_align: 2,
    bad_step: 4,
    delay_slot: true,
    stage: "a MIPS ELF (MIPS ELF, step 1)",
    sp: "sp",
    not_ported: Some("not ported for a MIPS ELF: the gp value and the t9 assumption of the MIPS address analyzer (gp stays unknown, so the calls and the references position-independent code makes through the GOT are not followed), Decompiler Switch Analysis (the PSP's pattern stands in; a table of gp-relative entries is not read), Function Start Search's `<pattern>`s (the `<patternpairs>` are searched), the thunk of a PLT entry (a file that is not position independent), the mips16 and micromips modes (`ISA_MODE` is stored at a function with the low bit set, and not followed), MipsPreAnalyzer's `lwl`/`lwr` pairs, MipsSymbolAnalyzer, GCC Exception Handlers, Function ID, DWARF"),
    plt_thunks: Some(stub_thunks),
    // no callee purge: the stack shift of a call is the prototype's (0)
    stack_purges: false,
    const_analyzer: true,
    self_branch_jumps: true,
    skip_jumps: true,
    switch_table: Some(hooks::mips_switch),
    switch_history: true,
    ..Language::BASE
};

pub static MIPS32LE: Language = Language {
    id: "MIPS:LE:32:default",
    sla: "../../Ghidra/Processors/MIPS/data/languages/mips32le.sla",
    pspec: Pspec::Fallback("mips32.pspec"),
    cspec: "mips32le.cspec",
    elf: Some((elf::EM_MIPS, false)),
    call_rules: CallRules::Cspec(include_str!("../../../../Ghidra/Processors/MIPS/data/languages/mips32le.cspec")),
    start_search: StartSearch::Pairs(LE_PATTERNS),
    ..STOCK
};

pub static MIPS32BE: Language = Language {
    id: "MIPS:BE:32:default",
    sla: "../../Ghidra/Processors/MIPS/data/languages/mips32be.sla",
    pspec: Pspec::Fallback("mips32.pspec"),
    cspec: "mips32be.cspec",
    elf: Some((elf::EM_MIPS, false)),
    big_endian: true,
    call_rules: CallRules::Cspec(include_str!("../../../../Ghidra/Processors/MIPS/data/languages/mips32be.cspec")),
    start_search: StartSearch::Pairs(BE_PATTERNS),
    ..STOCK
};

/// The n64 ABI: an ELF64, with 64-bit addresses (the `64-32addr` ids of an ELF32 with 64-bit
/// registers need `<truncate_space>` and are not in the registry).
pub static MIPS64LE: Language = Language {
    id: "MIPS:LE:64:default",
    sla: "../../Ghidra/Processors/MIPS/data/languages/mips64le.sla",
    pspec: Pspec::Fallback("mips64.pspec"),
    cspec: "mips64le.cspec",
    arch: Some(object::Architecture::Mips64),
    elf: Some((elf::EM_MIPS, true)),
    ptr_size: 8,
    reg_size: 8,
    call_rules: CallRules::Cspec(include_str!("../../../../Ghidra/Processors/MIPS/data/languages/mips64le.cspec")),
    start_search: StartSearch::Pairs(LE_PATTERNS),
    ..STOCK
};

/// ODK_REGINFO (MIPS_ElfExtension.java:302): the option of `.MIPS.options` that holds the
/// register information
const ODK_REGINFO: u8 = 1;

/// MIPS_ElfRelocationHandler and MIPS_ElfExtension, for a file the loader takes (an executable
/// or a shared object):
/// - `relocate`: R_MIPS_REL32 (the image base adjustment, or the symbol's address, plus the
///   addend), R_MIPS_32 and R_MIPS_64 (the symbol's address plus the addend) and
///   R_MIPS_JUMP_SLOT (the symbol's address); R_MIPS_NONE is skipped. An entry of a 64-bit file
///   packs three types and two symbols (MIPS_Elf64Relocation;
///   MIPS_ElfRelocationContext.processRelocation): each takes the value of the one before as
///   its addend, and the last one writes.
/// - `evaluate_symbol` and `creating_function`: a function at an address with the low bit set
///   is mips16 or micromips code at the address without it (`ISA_MODE` 1).
/// - `process_got_plt`: processElf's `_mips_gp0_value` and `_mips_gp_value`, then fixupGot and
///   fixupMipsGot on the GOT the dynamic table describes (DT_PLTGOT, DT_MIPS_LOCAL_GOTNO,
///   DT_MIPS_GOTSYM, DT_MIPS_PLTGOT), the functions of the lazy binding stubs (`stub_thunks`
///   makes them thunks), and the `.got*` pointers.
// lean: not applied, and counted: R_MIPS_COPY and the TLS types (Java applies neither), and the
// types only a relocatable object has, which the loader refuses (HI16, LO16, GOT16 and CALL16
// with their deferred lists and the section GOT, 26, the PC- and GP-relative types, the mips16
// and micromips types with their shuffle). Not ported: a relocation that leaves its value to
// the next entry at the same offset (nextRelocationHasSameOffset), `_gp_disp` and
// `__gnu_local_gp`, the STO_MIPS_PLT and the STO_MIPS16 marks of `st_other`, the SHN_MIPS_*
// sections of a symbol. Upgrade: with relocatable objects in the loader, on a sample of each
pub struct MipsElf;

impl ElfMachine for MipsElf {
    fn tables(&self) -> Tables {
        Tables { rela: Table::Applied, rel: Table::Applied, relr: Table::Counted }
    }

    /// MIPS_ElfExtension.java:182-289
    fn address_tags(&self) -> &[(u64, &str)] {
        &[
            (0x7000_0006, "DT_MIPS_BASE_ADDRESS"),
            (0x7000_0008, "DT_MIPS_CONFLICT"),
            (0x7000_0009, "DT_MIPS_LIBLIST"),
            (0x7000_0016, "DT_MIPS_RLD_MAP"),
            (0x7000_001b, "DT_MIPS_DELTA_RELOC"),
            (0x7000_001d, "DT_MIPS_DELTA_SYM"),
            (0x7000_0029, "DT_MIPS_OPTIONS"),
            (0x7000_002a, "DT_MIPS_INTERFACE"),
            (0x7000_002d, "DT_MIPS_RLD_TEXT_RESOLVE_ADDR"),
            (0x7000_0030, "DT_MIPS_GP_VALUE"),
            (0x7000_0031, "DT_MIPS_AUX_DYNAMIC"),
            (0x7000_0032, "DT_MIPS_PLTGOT"),
            (0x7000_0034, "DT_MIPS_RWPLT"),
        ]
    }

    fn relocate(&self, cx: &mut RelocCx, r: &Reloc) -> Result<bool, String> {
        if !wide(cx.img) {
            return Ok(r.kind == elf::R_MIPS_NONE || step(cx, r, None, false)?.is_some());
        }
        // MIPS_Elf64Relocation.initElfRelocation: `r_info` is r_sym (4 bytes), r_ssym, r_type3,
        // r_type2 and r_type, in this order in the file; the loader read it as one number, a
        // symbol in its high half and a type in its low half
        let big = cx.img.lang.big_endian;
        let read = (r.symbol() as u64) << 32 | u64::from(r.kind);
        let info = if big { read } else { read.swap_bytes() };
        let sym = if big { (info >> 32) as u32 } else { ((info >> 32) as u32).swap_bytes() };
        let (kinds, mut saved) = (info & 0xff_ffff, None);
        // the second type takes the symbol r_ssym names, the third none
        for (n, symbol) in [sym as usize, (info >> 24 & 0xff) as usize, 0].into_iter().enumerate() {
            let (kind, next) = ((kinds >> (8 * n) & 0xff) as u32, (kinds >> (8 * (n + 1)) & 0xff) as u32);
            let save = next != elf::R_MIPS_NONE;
            if kind != elf::R_MIPS_NONE {
                match step(cx, &r.with(kind, symbol), saved, save)? {
                    Some(v) => saved = save.then_some(v),
                    None => return Ok(false),
                }
            }
            if !save {
                break;
            }
        }
        Ok(true)
    }

    /// MIPS_ElfExtension.evaluateElfSymbol (applyIsaMode): a named function symbol with the low
    /// bit set is mips16 or micromips code at the address without it.
    fn evaluate_symbol(
        &self,
        img: &mut Image,
        s: &ElfSym,
        moved: &dyn Fn(u64) -> Result<u32, String>,
    ) -> Result<Option<u64>, String> {
        if s.kind != elf::STT_FUNC || s.value & 1 == 0 || s.name.trim().is_empty() {
            return Ok(Some(s.value));
        }
        img.context_marks.push((moved(s.value & !1)?.into(), "ISA_MODE", 1));
        Ok(Some(s.value & !1))
    }

    /// MIPS_ElfExtension.creatingFunction: an entry with the low bit set, the same.
    fn creating_function(&self, img: &mut Image, a: u32) -> u32 {
        if a & 1 != 0 {
            img.context_marks.push(((a & !1).into(), "ISA_MODE", 1));
        }
        a & !1
    }

    /// MIPS_ElfExtension.processElf and processGotPlt.
    fn process_got_plt(&self, cx: &mut RelocCx) -> Result<(), String> {
        gp_symbols(cx)?;
        let word: usize = if wide(cx.img) { 8 } else { 4 };
        let (shift, syms) = (cx.adjust, dynsyms(cx.img));
        // adjustTableEntryIfNonZero: an entry that is not 0 moves with the image
        let adjust = |img: &mut Image, at: u32| match get(img, at, word) {
            Some(v) if v != 0 && shift != 0 => put(img, at, word, v.wrapping_add(shift)),
            _ => false,
        };
        let entry = |table: u32, i: u64| {
            u32::try_from(u64::from(table) + i * word as u64).map_err(|_| format!("GOT entry {i} is past 32 bits"))
        };
        // fixupGot, on the GOT at DT_PLTGOT (getGOTValue): DT_MIPS_LOCAL_GOTNO local entries,
        // then one entry per dynamic symbol from DT_MIPS_GOTSYM on
        // lean: Java takes the GOT of a file without DT_PLTGOT from `_GLOBAL_OFFSET_TABLE_`
        let got = (
            cx.dynamic(elf::DT_PLTGOT.into()),
            cx.dynamic(elf::DT_MIPS_LOCAL_GOTNO.into()),
            cx.dynamic(elf::DT_MIPS_GOTSYM.into()),
        );
        if let (Some(got), Some(local), Some(first)) = got {
            let got = cx.moved(got)?;
            let globals = || syms.iter().enumerate().skip(first as usize).map(|(i, s)| (local + i as u64 - first, s));
            let img = &mut *cx.img;
            let externals: HashMap<String, u32> =
                img.externals.iter().filter_map(|x| Some((x.name.clone(), u32::try_from(x.addr).ok()?))).collect();
            // updateNonRelocatebleGotEntries, which Java runs as it reads each dynamic symbol: an
            // entry that is 0 gets the address of its symbol, as the file would have it (of an
            // undefined symbol, its entry in the EXTERNAL block)
            for (i, s) in globals() {
                let address = match s.shndx {
                    _ if matches!(s.kind, elf::STT_TLS | elf::STT_FILE) => None,
                    elf::SHN_UNDEF => externals.get(&s.name).map(|&e| u64::from(e).wrapping_sub(shift)),
                    x if x < elf::SHN_LORESERVE => Some(s.value),
                    _ => None,
                };
                let at = entry(got, i)?;
                if let Some(v) = address.filter(|&v| v != 0 && get(img, at, word) == Some(0)) {
                    put(img, at, word, v);
                }
            }
            for i in 0..local {
                adjust(img, entry(got, i)?);
            }
            for (i, s) in globals() {
                let at = entry(got, i)?;
                adjust(img, at);
                let to = get(img, at, word).and_then(|v| u32::try_from(v).ok());
                let (Some(to), true) = (to, s.shndx == elf::SHN_UNDEF && !s.name.trim().is_empty()) else { continue };
                let import = ("<EXTERNAL>".to_string(), s.name.clone());
                if externals.get(&s.name) == Some(&to) {
                    // the entry of an undefined symbol in the EXTERNAL block: an import, as a
                    // GLOB_DAT slot of another machine (`RelocCx::bind`)
                    img.imports.insert(at.into(), import);
                    img.got_external.insert(at.into(), to.into());
                } else if s.kind == elf::STT_FUNC && img.block_of(to.into()).is_some_and(|b| b.exec) {
                    // createExternalFunctionLinkage at the lazy binding stub of an undefined
                    // function (`.MIPS.stubs`), which the entry names: a function there, which
                    // `stub_thunks` makes a thunk of the import the entry is
                    img.imports.insert(at.into(), import);
                    if img.elf_funcs.iter().all(|f| f.0 != to.into()) {
                        img.elf_funcs.push((to.into(), s.name.clone()));
                    }
                }
            }
        }
        // fixupMipsGot: the entries of the GOT at DT_MIPS_PLTGOT (a file with a PLT), from the
        // third on, one per undefined global function below DT_MIPS_GOTSYM
        if let (Some(table), Some(first)) =
            (cx.dynamic(elf::DT_MIPS_PLTGOT.into()), cx.dynamic(elf::DT_MIPS_GOTSYM.into()))
        {
            let table = cx.moved(table)?;
            let plt = |s: &&DynSym| s.kind == elf::STT_FUNC && s.bind == elf::STB_GLOBAL && s.shndx == elf::SHN_UNDEF;
            for (i, _) in syms.iter().take(first as usize).filter(plt).enumerate() {
                adjust(cx.img, entry(table, i as u64 + 2)?);
            }
        }
        // ElfDefaultGotPltMarkup.processGOTSections, processGOT and createPointer: every entry of
        // an initialized block named `.got*` becomes a pointer, and keeps its reference where
        // the value is an address of the image (isValidPointer): `Image::elf_pointers`
        // lean: as `Ppc32Elf::process_got_plt` has it, per machine. Upgrade: in the loader
        let img = &mut *cx.img;
        let in_image = |v: u32| {
            img.block_of(v.into()).is_some()
                || img.external_block.is_some_and(|(lo, hi)| (lo..=hi).contains(&u64::from(v)))
        };
        let mut pointers = Vec::new();
        for s in img.sections.iter().filter(|s| s.name.starts_with(".got") && s.zero_tail == 0) {
            for (i, w) in s.data.chunks_exact(word).enumerate() {
                if let Some(v) = u32::try_from(number(w, img.lang.big_endian)).ok().filter(|&v| in_image(v)) {
                    pointers.push((s.addr + (i * word) as u64, v.into()));
                }
            }
        }
        img.elf_pointers = pointers;
        Ok(())
    }
}

/// The thunks MIPS_ElfExtension.fixupGot makes at load (createExternalFunctionLinkage): the
/// function at a lazy binding stub is a thunk of the external function whose GOT entry names
/// the stub. The loader made the functions and the imports (`MipsElf::process_got_plt`: an
/// import entry that does not hold an address of the EXTERNAL block); no function is made here.
fn stub_thunks(an: &mut Analysis, img: &Image) -> Result<BTreeSet<u64>, String> {
    let stub = |p: &&(u64, u64)| img.imports.contains_key(&p.0) && !img.got_external.contains_key(&p.0);
    an.ext_thunks.extend(img.elf_pointers.iter().filter(stub).map(|&(slot, stub)| (stub, slot)));
    Ok(BTreeSet::new())
}

/// An ELF64 (the n64 ABI): 8-byte GOT entries and packed relocations.
fn wide(img: &Image) -> bool {
    img.lang.elf.is_some_and(|e| e.1)
}

/// MIPS_ElfRelocationHandler.relocate on one type. `saved` is the value the type before it left
/// as its addend (`useSavedAddend`); with `save` it leaves its own to the next instead of
/// writing it (`saveValueForNextReloc`). None where the type is not applied, else the value
/// left.
fn step(cx: &mut RelocCx, r: &Reloc, saved: Option<u64>, save: bool) -> Result<Option<u64>, String> {
    let wide = wide(cx.img);
    // extractAddend: without an addend of the entry or of the type before, the word in place
    let given = saved.or(r.addend.map(|a| a as u64));
    let extract = |cx: &RelocCx, bytes: usize| match given {
        Some(a) => Some(a),
        None if bytes == 4 => get(cx.img, r.at, 4).map(|v| v as u32 as i32 as u64),
        None => get(cx.img, r.at, 8),
    };
    // ElfRelocationContext.getSymbolValue: 0 for a symbol without an address
    let symbol = cx.symbol_address(r).unwrap_or(0);
    let (value, bytes) = match r.kind {
        elf::R_MIPS_REL32 => {
            let base = if r.symbol() == 0 { cx.adjust } else { symbol };
            // the addend of a packed entry that goes on to R_MIPS_64 is the 8 bytes in place
            let Some(addend) = extract(cx, if save && wide { 8 } else { 4 }) else { return Ok(None) };
            (base.wrapping_add(addend), 4)
        }
        elf::R_MIPS_32 | elf::R_MIPS_64 => {
            let bytes = if r.kind == elf::R_MIPS_64 { 8 } else { 4 };
            let Some(addend) = extract(cx, bytes) else { return Ok(None) };
            (symbol.wrapping_add(addend), bytes)
        }
        // the slot of a PLT entry: an import of `<EXTERNAL>` where the symbol is undefined
        elf::R_MIPS_JUMP_SLOT if !save => {
            let bytes = if wide { 8 } else { 4 };
            return Ok((cx.bind(r, 0, true, 0)? || put(cx.img, r.at, bytes, 0)).then_some(0));
        }
        elf::R_MIPS_JUMP_SLOT => (symbol, 0),
        _ => return Ok(None),
    };
    Ok(if save { Some(value) } else { put(cx.img, r.at, bytes, value).then_some(0) })
}

/// MIPS_ElfExtension.processElf. processMipsHeaders: `_mips_gp0_value` at the `ri_gp_value` of
/// the register information, as the file has it (the gp of the file where it is linked): the
/// ODK_REGINFO option of `.MIPS.options` (processMipsOptions), else `.reginfo`
/// (processMipsRegInfo). processMipsDyanmics: `_mips_gp_value` at DT_MIPS_GP_VALUE, moved with
/// the image.
// lean: the two sections by their names; Java finds them by their section or segment type
fn gp_symbols(cx: &mut RelocCx) -> Result<(), String> {
    let gp = cx.dynamic(elf::DT_MIPS_GP_VALUE.into()).map(|v| cx.moved(v)).transpose()?;
    let wide = wide(cx.img);
    let img = &mut *cx.img;
    let mut info = None;
    if let Some(s) = img.section(".MIPS.options") {
        // an option: kind, size (with this header of 8 bytes), section, info; then its data
        let (mut o, mut data) = (0, 0);
        while let Some(&[kind, size]) = s.data.get(o + data..o + data + 2).filter(|h| h[0] != 0 && h[1] >= 8) {
            o += data + 8;
            if kind == ODK_REGINFO && info.is_none() {
                info = Some(s.addr + o as u64);
            }
            data = usize::from(size) - 8;
            data += data % 8;
        }
    }
    let info = info.or(img.section(".reginfo").map(|s| s.addr));
    // Elf32_RegInfo: ri_gprmask, ri_cprmask[4], ri_gp_value; Elf64_RegInfo has ri_pad after the first
    let gp0 = info.and_then(|at| {
        if wide {
            get(img, u32::try_from(at + 24).ok()?, 8)
        } else {
            get(img, u32::try_from(at + 20).ok()?, 4)
        }
    });
    let labels = [(gp0.and_then(|v| u32::try_from(v).ok()), "_mips_gp0_value"), (gp, "_mips_gp_value")];
    for (at, name) in labels {
        if let Some(at) = at {
            img.elf_named.insert(at.into());
            img.elf_symbols.push((at.into(), name.to_string()));
        }
    }
    Ok(())
}

/// A symbol of the dynamic symbol table, as fixupGot reads it.
struct DynSym {
    name: String,
    value: u64,
    /// `st_type` and `st_bind`
    kind: u8,
    bind: u8,
    shndx: u16,
}

/// The symbols of `.dynsym`, with their names from `.dynstr`.
// lean: the two sections by their names, read from the image; Java reads the table DT_SYMTAB
// names. Upgrade: the loader hands the machine the dynamic symbols it read
fn dynsyms(img: &Image) -> Vec<DynSym> {
    let (Some(table), Some(names)) = (img.section(".dynsym"), img.section(".dynstr")) else { return Vec::new() };
    let big = img.lang.big_endian;
    // Elf32_Sym: st_name, st_value, st_size, st_info, st_other, st_shndx; Elf64_Sym: st_name,
    // st_info, st_other, st_shndx, st_value, st_size
    let (size, value, info, shndx) = if wide(img) { (24, 8..16, 4, 6) } else { (16, 4..8, 12, 14) };
    let sym = |e: &[u8]| {
        let name = names.data.get(number(&e[..4], big) as usize..).unwrap_or_default();
        let name = &name[..name.iter().position(|&c| c == 0).unwrap_or(name.len())];
        DynSym {
            name: String::from_utf8_lossy(name).into_owned(),
            value: number(&e[value.clone()], big),
            kind: e[info] & 0xf,
            bind: e[info] >> 4,
            shndx: number(&e[shndx..shndx + 2], big) as u16,
        }
    };
    table.data.chunks_exact(size).map(sym).collect()
}

/// The bytes `b` (8 at most) as a number.
fn number(b: &[u8], big: bool) -> u64 {
    match big {
        true => b.iter().fold(0, |v, &c| v << 8 | u64::from(c)),
        false => b.iter().rev().fold(0, |v, &c| v << 8 | u64::from(c)),
    }
}

/// The `n` bytes at `at` as a number, in the byte order of the image; None where no section
/// holds them all.
fn get(img: &Image, at: u32, n: usize) -> Option<u64> {
    let s = img.block_of(at.into())?;
    let o = (u64::from(at) - s.addr) as usize;
    Some(number(s.data.get(o..o + n)?, img.lang.big_endian))
}

/// Write the low `n` bytes of `v` at `at`; false where no section holds them all.
fn put(img: &mut Image, at: u32, n: usize, v: u64) -> bool {
    let big = img.lang.big_endian;
    let Some(s) = img
        .sections
        .iter_mut()
        .find(|s| u64::from(at) >= s.addr && (u64::from(at) - s.addr) as usize + n <= s.data.len())
    else {
        return false;
    };
    let o = (u64::from(at) - s.addr) as usize;
    match big {
        true => s.data[o..o + n].copy_from_slice(&v.to_be_bytes()[8 - n..]),
        false => s.data[o..o + n].copy_from_slice(&v.to_le_bytes()[..n]),
    }
    true
}

/// MIPS.opinion: the rows by which Java picks the MIPS language of an ELF from its `e_flags`.
const OPINION: &str = include_str!("../../../../Ghidra/Processors/MIPS/data/languages/MIPS.opinion");

/// The value of the attribute `name` of an XML tag.
fn attr<'a>(tag: &'a str, name: &str) -> Option<&'a str> {
    let named =
        |&(i, _): &(usize, &str)| tag[..i].ends_with(char::is_whitespace) && tag[i + name.len()..].starts_with('=');
    let at = tag.match_indices(name).find(named)?.0 + name.len() + 1;
    tag[at..].trim_start().strip_prefix('"')?.split('"').next()
}

/// The registry's `elf_check` of the stock languages: Java's choice of the language by the
/// `e_flags` of the header. The rows are MIPS.opinion's, of the ELF loader; of those the flags
/// match, an ELF32 takes the ones of a 32-bit language, which a `64-32addr` one is, and an
/// ELF64 the others (ElfLoader.findSupportedLoadSpecs). A file whose flags pick another
/// language than the registry's row (`micro`, `R6`, `64-32addr` and its kin) is refused: it
/// would be decoded as `default`. Flags no row matches are taken, as before: Java has no choice
/// there and asks for a language. The mips16 flag is none the rows read.
fn elf_flags(lang: &Language, header: &[u8]) -> Result<(), String> {
    let wide = lang.elf.is_some_and(|e| e.1);
    let at = if wide { 48 } else { 36 };
    let flags: [u8; 4] = header.get(at..at + 4).and_then(|f| f.try_into().ok()).ok_or("no ELF header")?;
    let flags = if lang.big_endian { u32::from_be_bytes(flags) } else { u32::from_le_bytes(flags) };
    let rows = OPINION.split("loader=\"Executable and Linking Format (ELF)\"").nth(1).unwrap_or_default();
    let rows = rows.split("</constraint>").next().unwrap_or_default().split("<constraint").skip(1);
    // a row: `size`, `variant`, and `secondary`, the flags as 32 binary digits with a `.` for a
    // bit that is not read
    let pick = |row: &'static str| {
        let row = row.split("/>").next()?;
        let bits = attr(row, "secondary")?.strip_prefix("0b")?.chars().filter(|&c| !matches!(c, ' ' | '_'));
        let (mask, value) =
            bits.fold((0u32, 0u32), |(m, v), c| (m << 1 | u32::from(c != '.'), v << 1 | u32::from(c == '1')));
        let size: u32 = attr(row, "size")?.parse().ok()?;
        let variant = attr(row, "variant")?;
        (flags & mask == value && (size > 32) == wide).then_some(variant)
    };
    let picks: Vec<&str> = rows.filter_map(pick).collect();
    match picks.first() {
        Some(variant) if !picks.contains(&"default") => Err(format!(
            "MIPS ELF with e_flags {flags:#x}: Java takes it as the `{variant}` variant (MIPS.opinion), which is no language of the processor registry ({})",
            super::ids()
        )),
        _ => Ok(()),
    }
}
