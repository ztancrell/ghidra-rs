//! The ELF loader: ElfProgramBuilder's layout of a 32- or 64-bit file of either byte order
//! (`Image::from_elf`), with the relocations and the symbol rules of the file's machine
//! ([`ElfMachine`]: Java's ElfRelocationHandler and ElfExtension), which the language's entry
//! in the processor registry names (`lang::Language::elf_machine`).

use super::{is_cold, External, Format, Image, Section};
use crate::lang::{self, Language};
use object::elf;
use object::read::elf::{Dyn, FileHeader, ProgramHeader, Rel, Rela, SectionHeader, Sym};
use object::Endianness;
use std::collections::{HashMap, HashSet};

/// How a machine's port takes the relocation tables of one section type.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Table {
    /// each entry goes to `ElfMachine::relocate`; an `SHT_RELR` table's words get the image
    /// base adjustment added in place
    Applied,
    /// not read: the section counts as one relocation that is not applied
    Counted,
    /// not read and not counted
    Skipped,
}

/// The relocation tables a machine's port reads.
// lean: Java reads every table of every machine; each port here reads what its files were
// seen to have. Upgrade: `Applied` for all three everywhere, then this goes
pub struct Tables {
    pub rela: Table,
    pub rel: Table,
    pub relr: Table,
}

/// A defined symbol of a symbol table, as `ElfMachine::evaluate_symbol` gets it.
pub struct ElfSym<'a> {
    pub name: &'a str,
    /// `st_value`, as the file has it
    pub value: u64,
    /// `st_type`
    pub kind: u8,
    /// `st_other`
    pub other: u8,
}

/// A defined symbol a relocation names.
pub struct Defined {
    /// its address in the image: what `evaluate_symbol` gave, moved with the image base
    pub addr: u64,
    /// `st_value`, as the file has it
    pub value: u64,
    /// `st_type`
    pub kind: u8,
}

/// One relocation of a table.
pub struct Reloc {
    /// where it applies, in the image
    pub at: u64,
    /// its type
    pub kind: u32,
    /// its addend; None in an `SHT_REL` table, where the word in place is the addend
    pub addend: Option<i64>,
    /// the symbol it names: (symbol table, index)
    key: (usize, usize),
}

impl Reloc {
    /// The index of the symbol it names, in its symbol table.
    pub fn symbol(&self) -> usize {
        self.key.1
    }

    /// The same relocation with another type and another symbol of the same table: an entry of
    /// a 64-bit MIPS file packs three types and two symbols (MIPS_Elf64Relocation).
    pub fn with(&self, kind: u32, symbol: usize) -> Reloc {
        Reloc { at: self.at, kind, addend: self.addend, key: (self.key.0, symbol) }
    }
}

/// What a machine's port adds to the loader: Java's ElfRelocationHandler (`relocate`) and
/// ElfExtension (the rest).
pub trait ElfMachine: Sync {
    /// The relocation tables the port reads.
    fn tables(&self) -> Tables;

    /// ElfRelocationHandler.relocate: apply `r`. False where it is not applied (a type that is
    /// not ported, a slot in no section, a symbol with no address): the loader counts those.
    fn relocate(&self, cx: &mut RelocCx, r: &Reloc) -> Result<bool, String>;

    /// `relocate` for an entry of an `SHT_RELA` table, with the table (its entries as the file
    /// has them): for a machine whose relocations read other entries, as Java's handlers do
    /// through ElfRelocationContext.relocationTable (RISC-V: the HI20 entry a PCREL_LO12 names).
    fn relocate_in(&self, cx: &mut RelocCx, r: &Reloc, _table: &[Reloc]) -> Result<bool, String> {
        self.relocate(cx, r)
    }

    /// One entry of a packed table (RELR), the word at `at`. Java applies it as the relocation
    /// type the machine names (ElfRelocationContext.getRelrRelocationType,
    /// ElfProgramBuilder.java:972-975), its RELATIVE. Here what the image base was moved by is
    /// added in place; a machine whose RELATIVE writes something else has its own (i386).
    fn relr(&self, cx: &mut RelocCx, at: u64) -> bool {
        cx.add_in_place(at, cx.adjust)
    }

    /// ElfExtension.evaluateElfSymbol on a defined symbol: the value it stands for, or None for
    /// one that is no symbol of the program. `moved` gives an address of the file its address
    /// in the image.
    fn evaluate_symbol(
        &self,
        _img: &mut Image,
        s: &ElfSym,
        _moved: &dyn Fn(u64) -> u64,
    ) -> Result<Option<u64>, String> {
        Ok(Some(s.value))
    }

    /// Whether Java's loader disassembles an instruction of the image that the port's does not:
    /// the program has code before the analyzers run (AutoAnalysisManager.reAnalyzeAll).
    fn code_at_load(&self, _img: &Image) -> bool {
        false
    }

    /// ElfExtension.creatingFunction: the address of the code an entry point names.
    fn creating_function(&self, _img: &mut Image, a: u64) -> u64 {
        a
    }

    /// ElfDynamicValueType.ADDRESS of the machine's own dynamic tags (the ElfDynamicType fields of
    /// its ElfExtension): the tags whose value is an address, and their names.
    fn address_tags(&self) -> &[(u64, &str)] {
        &[]
    }

    /// ElfExtension.processGotPlt, after the relocations: the machine's fixes of the GOT and of
    /// the PLT, and the pointers it makes of their entries (`Image::elf_pointers`).
    /// By default ElfDefaultGotPltMarkup's pointers alone (`got_pointers`).
    fn process_got_plt(&self, cx: &mut RelocCx) -> Result<(), String> {
        got_pointers(cx.img);
        Ok(())
    }
}

/// ElfDefaultGotPltMarkup.processGOTSections, processGOT and createPointer: every entry of an initialized
/// block named `.got*` becomes a pointer, and keeps its reference where the value is an address of the
/// image (isValidPointer): `Image::elf_pointers`, which Repair Flow Damage and Function Start Search
/// read as references from pointer data.
// lean: Java keeps the reference to an address outside the image that has a non-default symbol too; no
// such symbol is held here. Upgrade: with a sample that has one
pub(crate) fn got_pointers(img: &mut Image) {
    let in_image =
        |v: u64| img.block_of(v).is_some() || img.external_block.is_some_and(|(lo, hi)| (lo..=hi).contains(&v));
    let w = img.ptr_size() as usize;
    let mut pointers = Vec::new();
    for s in img.sections.iter().filter(|s| s.name.starts_with(".got") && s.zero_tail == 0) {
        for (i, b) in s.data.chunks_exact(w).enumerate() {
            if let Some(v) = super::ptr_value(b, img.lang.big_endian).filter(|&v| in_image(v)) {
                pointers.push((s.addr + (w * i) as u64, v));
            }
        }
    }
    img.elf_pointers = pointers;
}

/// What `ElfMachine::relocate` works with: the image, and the symbols and the dynamic table of
/// the file.
pub struct RelocCx<'a> {
    pub img: &'a mut Image,
    /// what the image base was moved by (`Image::elf_adjust`)
    pub adjust: u64,
    /// the image base of the program (ElfHeader.findImageBase: the lowest PT_LOAD, moved)
    pub image_base: u64,
    /// ElfHeader.isPreLinked (ElfHeader.java:1582-1626): "PRE" at the file's end, or DT_GNU_PRELINKED
    pub prelinked: bool,
    /// the bytes of a word of the file's class
    word: usize,
    dynamic: &'a [(u64, u64)],
    undefined: &'a HashMap<(usize, usize), String>,
    defined: &'a HashMap<(usize, usize), Defined>,
    ext_of: &'a HashMap<(usize, usize), usize>,
}

impl RelocCx<'_> {
    fn slot(&self, at: u64) -> Option<(usize, usize)> {
        self.img.span(at, self.word)
    }

    /// The word at `at`, of the file's class and byte order; None where no section holds it whole.
    pub fn word(&self, at: u64) -> Option<u64> {
        let (i, o) = self.slot(at)?;
        let (sec, mut b) = (&self.img.sections[i], [0u8; 8]);
        Some(if self.img.lang.big_endian {
            b[8 - self.word..].copy_from_slice(&sec.data[o..o + self.word]);
            u64::from_be_bytes(b)
        } else {
            b[..self.word].copy_from_slice(&sec.data[o..o + self.word]);
            u64::from_le_bytes(b)
        })
    }

    /// Write the word at `at` (the low bytes of `v`); false where no section holds it whole.
    pub fn put(&mut self, at: u64, v: u64) -> bool {
        let Some((i, o)) = self.slot(at) else { return false };
        let (w, big) = (self.word, self.img.lang.big_endian);
        let sec = &mut self.img.sections[i];
        match big {
            true => sec.data[o..o + w].copy_from_slice(&v.to_be_bytes()[8 - w..]),
            false => sec.data[o..o + w].copy_from_slice(&v.to_le_bytes()[..w]),
        }
        true
    }

    /// Add `delta` to the word at `at`; false where no section holds it whole.
    pub fn add_in_place(&mut self, at: u64, delta: u64) -> bool {
        self.word(at).is_some_and(|v| self.put(at, v.wrapping_add(delta)))
    }

    /// The address in the image of an address of the file: moved with the image base.
    pub fn moved(&self, a: u64) -> u64 {
        moved_by(self.adjust, a, self.word as u64)
    }

    /// The value of the first entry of the dynamic table with this tag.
    pub fn dynamic(&self, tag: u64) -> Option<u64> {
        self.dynamic.iter().find(|x| x.0 == tag).map(|x| x.1)
    }

    /// The symbol `r` names, where the file defines it.
    pub fn defined(&self, r: &Reloc) -> Option<&Defined> {
        self.defined.get(&r.key)
    }

    /// The address the symbol `r` names stands for: of a defined symbol its address in the
    /// image, of an undefined one its entry in the EXTERNAL block. None where it has neither
    /// (ElfRelocationContext.getSymbolValue gives 0 there).
    pub fn symbol_address(&self, r: &Reloc) -> Option<u64> {
        let external = || self.ext_of.get(&r.key).map(|x| self.img.externals[*x].addr);
        self.defined.get(&r.key).map(|d| d.addr).or_else(external)
    }

    /// ElfRelocationContext.getSymbolValue for the symbol `r` names, as a handler reads it past
    /// handleUnresolvedSymbol (AbstractElfRelocationHandler.java:160-184): its address in the
    /// image, of an undefined symbol its entry in the EXTERNAL block; 0 for symbol 0; None for
    /// another symbol with no address, whose relocation fails.
    pub fn symbol_value(&self, r: &Reloc) -> Option<u64> {
        if r.key.1 == 0 {
            return Some(0);
        }
        self.symbol_address(r)
    }

    /// Write the address of the symbol `r` names plus `addend` at its slot: of a defined symbol
    /// its address in the image (with the bits of `low` set: ARM's Thumb bit), of an undefined
    /// one its entry in the EXTERNAL block (no entry: Java leaves the word as the file has it
    /// and marks the relocation unhandled, AbstractElfRelocationHandler.java:160-183). With
    /// `import`, the slot of an undefined symbol is an import of `<EXTERNAL>` and its value is
    /// kept in `got_external` (a GLOB_DAT or JUMP_SLOT slot).
    pub fn bind(&mut self, r: &Reloc, addend: u64, import: bool, low: u64) -> Result<bool, String> {
        if let Some(d) = self.defined.get(&r.key) {
            return Ok(self.put(r.at, d.addr.wrapping_add(addend) | low));
        }
        let Some(name) = self.undefined.get(&r.key).filter(|n| !n.is_empty()) else { return Ok(false) };
        let entry = self.ext_of.get(&r.key).map(|x| self.img.externals[*x].addr);
        let v = entry.map(|a| fit(a.wrapping_add(addend), self.word as u64));
        if import {
            self.img.imports.insert(r.at, ("<EXTERNAL>".to_string(), name.clone()));
            if let Some(v) = v {
                self.img.got_external.insert(r.at, v);
            }
        }
        Ok(v.is_some_and(|v| self.put(r.at, v)))
    }
}

/// `a` moved by `adj`, where the image base was moved, in the address space of a file with words of
/// `word` bytes: it wraps there, as AddressSpace.getTruncatedAddress does (getDefaultAddress,
/// ElfProgramBuilder.java:2901-2904).
fn moved_by(adj: u64, a: u64, word: u64) -> u64 {
    fit(a.wrapping_add(adj), word)
}

/// `v` as a word of `word` bytes holds it.
fn fit(v: u64, word: u64) -> u64 {
    if word == 4 {
        v & 0xffff_ffff
    } else {
        v
    }
}

impl Image {
    /// An ELF file as Ghidra's ElfLoader loads it, what analysis reads of it
    /// (ElfProgramBuilder.load), for the language its header names in the processor registry
    /// (`lang::for_elf`: machine, class and byte order):
    /// - a memory block per allocated section (processSectionHeaders; `.tbss` left out, it
    ///   overlaps the next section), with the permissions of the segment that holds it, the
    ///   `.got` blocks read-only (processGOTSections), and those of PT_GNU_RELRO after the
    ///   relocations (`protect_relro`);
    /// - a block `segment_<n>` or `segment_<n>.<k>` of the bytes of a PT_LOAD that no section
    ///   holds (`segment_gaps`): the file's headers are one;
    /// - the labels of the dynamic table, `_DYNAMIC` and `__DT_<tag>` (markupDynamicTable);
    /// - the image base of a shared object linked at 0: 0x100000, 0x10000 for a 32-bit file
    ///   (ElfLoaderOptionsFactory.IMAGE64_BASE_DEFAULT, ElfLoadAdapter.getDefaultImageBase),
    ///   kept in `elf_adjust`;
    /// - a one-byte function at each STT_FUNC symbol of the symbol tables (evaluateElfSymbol,
    ///   with the machine's rules, `ElfMachine::evaluate_symbol`; `.cold` parts are none), at
    ///   the entry point and at DT_INIT, DT_FINI and the entries of the init, preinit and fini
    ///   arrays (processEntryPoints): `elf_funcs`;
    /// - the dynamic relocations of the machine (`ElfMachine::relocate`); those not applied are
    ///   counted (`unapplied_relocs`). GOT slots they bind to an undefined symbol are imports
    ///   of `<EXTERNAL>` (Library.UNKNOWN), as the IAT slots of a PE: Ghidra points them at its
    ///   EXTERNAL block, which only the facts writer has as a block (`external_block`,
    ///   `externals`, `got_external`); the slots hold the entry's address as in Java, an
    ///   address in no section here.
    ///
    /// Addresses are those of the file's class: 32 bits, where they wrap, or 64.
    pub fn from_elf(bytes: &[u8]) -> Result<Image, String> {
        let lang = lang::for_elf(bytes)?;
        let machine = lang.elf_machine.ok_or(format!("{}: no ELF loader is ported (decoded only)", lang.id))?;
        match lang.elf {
            Some((_, true)) => load::<elf::FileHeader64<Endianness>>(bytes, lang, machine),
            _ => load::<elf::FileHeader32<Endianness>>(bytes, lang, machine),
        }
    }
}

/// The dynamic tags of every machine whose value is an address (ElfDynamicType.java:40-220).
const ADDRESS_TAGS: &[(u64, &str)] = &[
    (3, "DT_PLTGOT"),
    (4, "DT_HASH"),
    (5, "DT_STRTAB"),
    (6, "DT_SYMTAB"),
    (7, "DT_RELA"),
    (12, "DT_INIT"),
    (13, "DT_FINI"),
    (17, "DT_REL"),
    (23, "DT_JMPREL"),
    (25, "DT_INIT_ARRAY"),
    (26, "DT_FINI_ARRAY"),
    (32, "DT_PREINIT_ARRAY"),
    (36, "DT_RELR"),
    (0x6000_000f, "DT_ANDROID_REL"),
    (0x6000_0011, "DT_ANDROID_RELA"),
    (0x6fff_e000, "DT_ANDROID_RELR"),
    (0x6fff_fef4, "DT_GNU_XHASH"),
    (0x6fff_fef5, "DT_GNU_HASH"),
    (0x6fff_fef8, "DT_GNU_CONFLICT"),
    (0x6fff_fefe, "DT_MOVETAB"),
    (0x6fff_feff, "DT_SYMINFO"),
    (0x6fff_fff0, "DT_VERSYM"),
    (0x6fff_fffc, "DT_VERDEF"),
    (0x6fff_fffe, "DT_VERNEED"),
];

/// The largest gap between the sections of a segment that is dropped where it is all zeros
/// (ElfLoaderOptionsFactory.DEFAULT_DISCARDABLE_SEGMENT_SIZE)
const MAX_FILLER: usize = 0xff;

/// The ranges of the segment `seg` that none of `blocks` holds, each with its number among the
/// ranges the segment falls into: from 1, a range a block holds counted as well. 0, no number,
/// where no block cuts the segment (MemorySectionResolver.allocateSectionMemory and
/// processSectionRanges). Every range is (start, end), the end not in it.
fn segment_gaps(seg: (u64, u64), blocks: &[(u64, u64)]) -> Vec<(usize, u64, u64)> {
    let mut held: Vec<_> = blocks.iter().filter(|b| b.0 < seg.1 && b.1 > seg.0).collect();
    if held.is_empty() {
        return vec![(0, seg.0, seg.1)];
    }
    held.sort_unstable();
    let (mut at, mut n, mut gaps) = (seg.0, 0, Vec::new());
    for &&(lo, hi) in &held {
        if at < lo {
            n += 1;
            gaps.push((n, at, lo));
        }
        n += 1;
        at = at.max(hi);
    }
    if at < seg.1 {
        gaps.push((n + 1, at, seg.1));
    }
    gaps
}

/// ElfProgramBuilder.setReadOnlyMemory on the range from `lo` up to `hi` of a PT_GNU_RELRO: each
/// initialized block it overlaps becomes read-only, from the block's start even where the range
/// starts inside it (setReadOnlyBlockRange compares the block's start with itself).
// lean: a writable block the end of the range cuts stays writable; Java splits it there. No
// sample has one (docs/ports/elf-loader.md). Upgrade: the split, with a file that has one
fn protect_relro(img: &mut Image, lo: u64, hi: u64) {
    for s in img.sections.iter_mut().filter(|s| s.zero_tail == 0) {
        let end = s.addr + s.data.len() as u64;
        s.readonly |= s.addr < hi && end > lo && end <= hi;
    }
}

/// ElfProgramBuilder.allocateLinkageBlock (1401-1498) without a size, as for the EXTERNAL block:
/// where it may lie in a space whose last address is `top`, given the first and last address of
/// each block. The last free range that has 0x20000 bytes (getPreferredExternalBlockSize) from a
/// multiple of 0x1000 on (getLinkageBlockAlignment), or the largest one where that comes later;
/// the first 0x1000 bytes are never free.
fn linkage_block(mut held: Vec<(u64, u64)>, top: u64) -> Option<(u64, u64)> {
    const ALIGN: u64 = 0x1000;
    held.sort_unstable();
    let (mut free, mut next) = (Vec::new(), Some(ALIGN));
    for (lo, hi) in held {
        let Some(at) = next else { break };
        if lo > at {
            free.push((at, lo - 1));
        }
        next = hi.checked_add(1).map(|a| a.max(at));
    }
    free.extend(next.filter(|&at| at <= top).map(|at| (at, top)));
    let aligned = |r: (u64, u64)| Some((r.0.checked_next_multiple_of(ALIGN)?, r.1)).filter(|r| r.0 <= r.1);
    let largest = free.iter().copied().reduce(|a, b| if b.1 - b.0 > a.1 - a.0 { b } else { a })?;
    let big = free.iter().copied().rfind(|&r| aligned(r).is_some_and(|(lo, hi)| hi - lo >= 0x20000 - 1));
    aligned(big.filter(|r| r.0 > largest.0).unwrap_or(largest))
}

/// ElfDynamicTable: the entries (tag, value) from file offset `off` up to DT_NULL; `None` where the
/// file ends before one.
fn dynamic_entries<Elf: FileHeader<Endian = Endianness>>(
    bytes: &[u8],
    off: u64,
    e: Endianness,
) -> Option<Vec<(u64, u64)>> {
    let mut rest = bytes.get(usize::try_from(off).ok()?..)?;
    let mut out = Vec::new();
    loop {
        let (x, after) = object::pod::from_bytes::<Elf::Dyn>(rest).ok()?;
        let (tag, value): (u64, u64) = (x.d_tag(e).into(), x.d_val(e).into());
        // Java keeps the tag as an int
        if tag as u32 == elf::DT_NULL {
            return Some(out);
        }
        out.push((u64::from(tag as u32), value));
        rest = after;
    }
}

fn load<Elf: FileHeader<Endian = Endianness>>(
    bytes: &[u8],
    lang: &'static Language,
    machine: &dyn ElfMachine,
) -> Result<Image, String> {
    let hdr = Elf::parse(bytes).map_err(|e| e.to_string())?;
    let e = hdr.endian().map_err(|e| e.to_string())?;
    let u = |w: Elf::Word| -> u64 { w.into() };
    let word: u64 = if hdr.is_class_64() { 8 } else { 4 };
    let kind = hdr.e_type(e);
    if kind == elf::ET_REL {
        // ElfProgramBuilder.java:3490-3500 packs an object's sections (all at 0) one after another
        return Err("ELF relocatable object (ET_REL) is not ported: Java packs its sections".into());
    }
    let segs = hdr.program_headers(e, bytes).map_err(|e| e.to_string())?;
    // ElfHeader.findImageBase (ElfHeader.java:1515-1539): the lowest PT_LOAD of the first 20; a
    // PIE linked at 0 goes to ElfLoadAdapter.getDefaultImageBase
    let min_load =
        segs.iter().take(20).filter(|p| p.p_type(e) == elf::PT_LOAD).map(|p| u(p.p_vaddr(e))).min().unwrap_or(0);
    let adj: u64 = match (min_load == 0 && kind == elf::ET_DYN, word) {
        (false, _) => 0,
        (true, 8) => 0x10_0000,
        (true, _) => 0x1_0000,
    };
    let moved = |a: u64| moved_by(adj, a, word);
    let mut img = Image { lang, format: Format::Elf, elf_adjust: adj, elf_flags: hdr.e_flags(e), ..Image::default() };
    let sections = hdr.sections(e, bytes).map_err(|e| e.to_string())?;
    // the last address of the file's space
    let top = if word == 8 { u64::MAX } else { u32::MAX.into() };
    // the address of a block in the image. One that does not lie in the space as a whole is left
    // out, with a note, as Java skips it (isValidRange, 3301 and 3533)
    // lean: one that reaches the last 0x1000 bytes of a 64-bit space is left out too, where Java
    // has it: the analyzers add an instruction's length or a pointer's size to an address of a
    // block unchecked. Upgrade: checked sums there, with a file that has such a block
    let last = if word == 8 { top - 0x1000 } else { top };
    let place = |name: &str, at: u64, size: u64| -> Result<u64, String> {
        let addr = moved(at);
        let fits = addr.checked_add(size - 1).is_some_and(|end| end <= last);
        fits.then_some(addr)
            .ok_or(format!("{name} is not loaded: {size:#x} bytes at {addr:#x} leave the address space"))
    };
    // lean: the blocks of a file have less than 4 GiB together, so that a size in a crafted one
    // allocates no more; Java takes 16 GiB (checkBlockLimit, 3668-3692). Upgrade: a block without
    // bytes for a `.bss`
    let mut room = u64::from(u32::MAX);
    let mut take = |name: &str, size: u64| -> Result<(), String> {
        room = room.checked_sub(size).ok_or(format!("{name}, {size:#x} bytes: the blocks have more than 4 GiB"))?;
        Ok(())
    };
    for s in sections.iter() {
        let (flags, size) = (u(s.sh_flags(e)), u(s.sh_size(e)));
        let name = String::from_utf8_lossy(sections.section_name(e, s).unwrap_or_default()).into_owned();
        // a section without SHF_ALLOC (`.comment`, `.debug_*`) is no part of the image: Java puts
        // it in the OTHER space, not in ram (ElfProgramBuilder.java:2948-2957), and the
        // reference skips it as well (`notInImage`, tools/decomp-ref.patch)
        if flags & u64::from(elf::SHF_ALLOC) == 0 || size == 0 || name == ".tbss" {
            continue;
        }
        let nobits = s.sh_type(e) == elf::SHT_NOBITS;
        let at = u(s.sh_addr(e));
        let addr = match place(&format!("section {name}"), at, size) {
            Ok(addr) => addr,
            Err(why) => {
                img.elf_notes.push(why);
                continue;
            }
        };
        // checked before a `.bss` is allocated
        take(&name, size)?;
        let size = size as usize;
        let data = if nobits { vec![0; size] } else { s.data(e, bytes).map_err(|e| e.to_string())?.to_vec() };
        // ElfProgramBuilder.processSectionHeader (3508, 3551-3562): the permissions are those of
        // the first PT_LOAD that holds the section's start, the section's own where none does
        let holds = |p: &&Elf::ProgramHeader| {
            p.p_type(e) == elf::PT_LOAD && at.checked_sub(u(p.p_vaddr(e))).is_some_and(|o| o < u(p.p_memsz(e)))
        };
        let segment = segs.iter().find(holds).map(|p| p.p_flags(e));
        if let Some(f) = segment {
            img.segment_exec.insert(addr, f & elf::PF_X != 0);
        }
        let writable = segment.map_or(flags & u64::from(elf::SHF_WRITE) != 0, |f| f & elf::PF_W != 0);
        img.sections.push(Section {
            exec: flags & u64::from(elf::SHF_EXECINSTR) != 0,
            readonly: !writable || name.starts_with(".got"),
            zero_tail: if nobits { size as u32 } else { 0 },
            addr,
            data,
            name,
        });
    }
    // the bytes of a PT_LOAD that no section holds (the file's headers, what lies between two
    // sections) are blocks too, the last segment first, as MemorySectionResolver.resolve takes
    // them (processProgramHeader, 3276-3333); a short one of zeros is dropped
    // (isDiscardableFillerSegment, 318-342)
    // lean: of a file without section headers the zeros past `p_filesz` are no part of the block
    // (expandProgramHeaderBlocks). Upgrade: extend it, with the analysis of such a file
    for (n, p) in segs.iter().enumerate().rev().filter(|(_, p)| p.p_type(e) == elf::PT_LOAD) {
        let file = usize::try_from(u(p.p_offset(e))).ok().and_then(|o| bytes.get(o..)).unwrap_or_default();
        let file = &file[..file.len().min(usize::try_from(u(p.p_filesz(e))).unwrap_or(usize::MAX))];
        if file.is_empty() || u(p.p_memsz(e)) == 0 {
            continue;
        }
        let start = match place(&format!("segment {n}"), u(p.p_vaddr(e)), file.len() as u64) {
            Ok(start) => start,
            Err(why) => {
                img.elf_notes.push(why);
                continue;
            }
        };
        let held: Vec<_> = img.sections.iter().map(|s| (s.addr, s.addr + s.data.len() as u64)).collect();
        for (k, lo, hi) in segment_gaps((start, start + file.len() as u64), &held) {
            let data = &file[(lo - start) as usize..(hi - start) as usize];
            if !sections.is_empty() && data.len() <= MAX_FILLER && data.iter().all(|&b| b == 0) {
                continue;
            }
            take("a segment", data.len() as u64)?;
            img.segment_exec.insert(lo, p.p_flags(e) & elf::PF_X != 0);
            img.sections.push(Section {
                exec: false,
                readonly: p.p_flags(e) & elf::PF_W == 0,
                zero_tail: 0,
                addr: lo,
                data: data.to_vec(),
                name: if k == 0 { format!("segment_{n}") } else { format!("segment_{n}.{k}") },
            });
        }
    }
    // the file's headers, where they are loaded: Java defines their structures there
    // (markupElfHeader, markupProgramHeaders, markupSectionHeaders, 1156-1340), in a section that
    // holds the whole table in the file, else in a PT_LOAD (findLoadAddress, 3060-3100)
    let loaded_at = |off: u64, size: u64| {
        let within = |start: u64, len: u64| off.checked_sub(start).filter(|&o| o < len && size <= len - o);
        let section = sections.iter().find_map(|s| {
            let loaded = u(s.sh_flags(e)) & u64::from(elf::SHF_ALLOC) != 0 && s.sh_type(e) != elf::SHT_NOBITS;
            let o = within(u(s.sh_offset(e)), u(s.sh_size(e))).filter(|_| loaded)?;
            u(s.sh_addr(e)).checked_add(o)
        });
        let mut segment = segs.iter().filter(|p| p.p_type(e) == elf::PT_LOAD).filter_map(|p| {
            let o = within(u(p.p_offset(e)), u(p.p_filesz(e)))?;
            u(p.p_vaddr(e)).checked_add(o)
        });
        section.or_else(|| segment.next()).map(moved)
    };
    let tables = [
        (0, size_of::<Elf>()),
        (u(hdr.e_phoff(e)), size_of_val(segs)),
        (u(hdr.e_shoff(e)), sections.len() * size_of::<Elf::SectionHeader>()),
    ];
    for (off, size) in tables.map(|(off, size)| (off, size as u64)).into_iter().filter(|t| t.1 != 0) {
        img.elf_headers.extend(loaded_at(off, size).map(|a| (a, a.saturating_add(size))));
    }
    let exec_at = |img: &Image, a: u64| img.block_of(a).is_some_and(|s| s.exec);
    // the symbol tables, .symtab first as the section order has it
    let mut undefined = HashMap::new(); // (table, index) -> name, for the relocations
    let mut defined = HashMap::new(); // (table, index) -> the symbol, for the relocations
    let mut made = HashSet::new(); // the entries of `elf_funcs`

    // Java's EXTERNAL block (ElfProgramBuilder.getNextExternalBlockEntryAddress,
    // ElfProgramBuilder.java:1511-1540), in the free range `linkage_block` picks
    let held = img.sections.iter().map(|s| (s.addr, s.addr + (s.data.len() as u64 - 1))).collect();
    let (ext_start, ext_top) = linkage_block(held, top).unwrap_or((1, 0));
    // no more than 4 GiB of entries, whatever the sizes of the symbols (as `take` has it)
    let ext_top = ext_top.min(ext_start.saturating_add(u32::MAX.into()));
    let (mut next_ext, mut ext_last) = (Some(ext_start), ext_start);
    let mut ext_of = HashMap::new(); // (table, index) -> EXTERNAL entry, for the relocations
    let mut ext_by_name: HashMap<String, usize> = HashMap::new();
    for (ti, table) in sections.iter().enumerate() {
        if !matches!(table.sh_type(e), elf::SHT_SYMTAB | elf::SHT_DYNSYM) {
            continue;
        }
        let Some(syms) = table.symbols(e, bytes, &sections, object::SectionIndex(ti)).map_err(|e| e.to_string())?
        else {
            continue;
        };
        for (i, s) in syms.iter().enumerate() {
            let name = String::from_utf8_lossy(s.name(e, syms.strings()).unwrap_or_default()).into_owned();
            let value = u(s.st_value(e));
            if s.st_shndx(e) == elf::SHN_UNDEF {
                // ElfProgramBuilder.processSymbols (1685-1713) with calculateSymbolAddress
                // (1731-1900): NO_ADDRESS for an undefined symbol but the first, a TLS or
                // a file one; not the GOT symbol nor a blank name
                let external = i != 0
                    && !matches!(s.st_type(), elf::STT_TLS | elf::STT_FILE)
                    && !name.trim().is_empty()
                    && name != "_GLOBAL_OFFSET_TABLE_"
                    && (s.st_bind() != elf::STB_LOCAL || value == 0 || value == 1);
                if external {
                    // a versioned name of an entry made before is its comment (processVersionedExternal);
                    // a name made before is that entry (processDuplicateExternal)
                    let real = name.find("@@").filter(|&i| i > 0).or(name.find('@')).map(|i| &name[..i]);
                    if let Some(&x) = real.and_then(|r| ext_by_name.get(r)) {
                        img.externals[x].versions.push(name.clone());
                        ext_of.insert((ti, i), x);
                    } else if let Some(&x) = ext_by_name.get(&name) {
                        ext_of.insert((ti, i), x);
                    } else {
                        // allocateExternalSymbol (1945-1960): a sized object its size aligned to
                        // a word (getDefaultAlignment: 8 of a 64-bit file, 4 of a 32-bit one),
                        // anything else one word
                        let size = u(s.st_size(e));
                        let size = if s.st_type() == elf::STT_OBJECT && size > 0 && size < i32::MAX as u64 {
                            size.next_multiple_of(word)
                        } else {
                            word
                        };
                        let last = next_ext.and_then(|a| a.checked_add(size - 1)).filter(|&last| last <= ext_top);
                        let (Some(addr), Some(last)) = (next_ext, last) else {
                            return Err(format!("EXTERNAL block entry {name}: no room below {ext_top:#x}"));
                        };
                        (next_ext, ext_last) = (last.checked_add(1), last);
                        ext_by_name.insert(name.clone(), img.externals.len());
                        ext_of.insert((ti, i), img.externals.len());
                        img.externals.push(External {
                            addr,
                            name: name.clone(),
                            func: s.st_type() == elf::STT_FUNC,
                            versions: Vec::new(),
                        });
                    }
                }
                undefined.insert((ti, i), name);
                continue;
            }
            let sym = ElfSym { name: &name, value, kind: s.st_type(), other: s.st_other() };
            let Some(at) = machine.evaluate_symbol(&mut img, &sym, &moved)? else { continue };
            if s.st_shndx(e) < elf::SHN_LORESERVE {
                defined.insert((ti, i), Defined { addr: moved(at), value, kind: s.st_type() });
                if !name.is_empty() && !matches!(s.st_type(), elf::STT_SECTION | elf::STT_FILE) {
                    img.elf_named.insert(moved(at));
                    img.elf_symbols.push((moved(at), name.clone()));
                }
            }
            if s.st_type() != elf::STT_FUNC || name.is_empty() || is_cold(&name) || s.st_shndx(e) >= elf::SHN_LORESERVE
            {
                continue;
            }
            let a = moved(at);
            if made.insert(a) {
                img.elf_funcs.push((a, name.clone()));
            }
            if matches!(s.st_bind(), elf::STB_GLOBAL | elf::STB_WEAK) {
                img.exports.push((a, name));
            }
        }
    }
    if let Some(first) = img.externals.first() {
        img.external_block = Some((first.addr, ext_last));
    }
    // the dynamic table (the first one), for the relocations and the entry points
    let dynamic: Vec<(u64, u64)> = match sections.iter().find(|s| s.sh_type(e) == elf::SHT_DYNAMIC) {
        Some(d) => {
            let dyns = d.data_as_array::<Elf::Dyn, _>(e, bytes).map_err(|e| e.to_string())?;
            dyns.iter().map(|x| (u(x.d_tag(e)), u(x.d_val(e)))).collect()
        }
        None => Vec::new(),
    };
    let prelinked = bytes.len() >= 8 && String::from_utf8_lossy(&bytes[bytes.len() - 4..]).trim() == "PRE"
        || sections.iter().filter(|s| s.sh_type(e) == elf::SHT_DYNAMIC).any(|d| {
            d.data_as_array::<Elf::Dyn, _>(e, bytes)
                .is_ok_and(|ds| ds.iter().any(|x| u(x.d_tag(e)) == u64::from(elf::DT_GNU_PRELINKED)))
        });
    // the dynamic relocations, by the machine's handler: those it does not apply are counted,
    // and so are those at no whole word of a section
    let tables = machine.tables();
    let mut other = 0;
    let mut cx = RelocCx {
        img: &mut img,
        adjust: adj,
        image_base: moved(min_load),
        prelinked,
        word: word as usize,
        dynamic: &dynamic,
        undefined: &undefined,
        defined: &defined,
        ext_of: &ext_of,
    };
    for s in sections.iter() {
        if u(s.sh_flags(e)) & u64::from(elf::SHF_ALLOC) == 0 {
            continue;
        }
        let how = match s.sh_type(e) {
            elf::SHT_RELA => tables.rela,
            elf::SHT_REL => tables.rel,
            elf::SHT_RELR => tables.relr,
            _ => continue,
        };
        match how {
            Table::Applied => {}
            Table::Counted => other += 1,
            Table::Skipped => {}
        }
        if how != Table::Applied {
            continue;
        }
        let link = s.sh_link(e) as usize;
        match s.sh_type(e) {
            // RELR, the packed form of RELATIVE: an address, or a bitmap of the words after the last one
            elf::SHT_RELR => {
                let data = s.data(e, bytes).map_err(|e| e.to_string())?;
                if data.len() % word as usize != 0 {
                    return Err("Invalid ELF section size or offset".into());
                }
                let (bits, mut next) = (8 * word, 0u64);
                for c in data.chunks_exact(word as usize) {
                    let mut b = [0u8; 8];
                    let w = if lang.big_endian {
                        b[8 - c.len()..].copy_from_slice(c);
                        u64::from_be_bytes(b)
                    } else {
                        b[..c.len()].copy_from_slice(c);
                        u64::from_le_bytes(b)
                    };
                    let at = if w & 1 == 0 {
                        vec![w]
                    } else {
                        (1..bits).filter(|b| w >> b & 1 != 0).map(|b| next.wrapping_add(word * (b - 1))).collect()
                    };
                    for &a in &at {
                        if !machine.relr(&mut cx, moved(a)) {
                            other += 1;
                        }
                    }
                    next = if w & 1 == 0 { w.wrapping_add(word) } else { next.wrapping_add((bits - 1) * word) };
                }
            }
            elf::SHT_RELA => {
                let relas = s.data_as_array::<Elf::Rela, _>(e, bytes).map_err(|e| e.to_string())?;
                let mut table = Vec::with_capacity(relas.len());
                for r in relas {
                    table.push(Reloc {
                        at: moved(u(r.r_offset(e))),
                        kind: r.r_type(e, false),
                        addend: Some(r.r_addend(e).into()),
                        key: (link, r.r_sym(e, false) as usize),
                    });
                }
                // the whole table first: a machine may read another entry of it (`relocate_in`)
                for r in &table {
                    if !machine.relocate_in(&mut cx, r, &table)? {
                        other += 1;
                    }
                }
            }
            _ => {
                for r in s.data_as_array::<Elf::Rel, _>(e, bytes).map_err(|e| e.to_string())? {
                    let r = Reloc {
                        at: moved(u(r.r_offset(e))),
                        kind: r.r_type(e),
                        addend: None,
                        key: (link, r.r_sym(e) as usize),
                    };
                    if !machine.relocate(&mut cx, &r)? {
                        other += 1;
                    }
                }
            }
        }
    }
    machine.process_got_plt(&mut cx)?;
    // adjustReadOnlyMemoryRegions (570-590)
    for p in segs.iter().filter(|p| p.p_type(e) == elf::PT_GNU_RELRO) {
        let lo = moved(u(p.p_vaddr(e)));
        protect_relro(&mut img, lo, lo.saturating_add(u(p.p_memsz(e))));
    }
    // markupDynamicTable (2713-2812): `_DYNAMIC` where the file has the dynamic table loaded, and
    // `__DT_<tag>` at each address its entries hold, in a block or not. Java makes them before it
    // reads the symbol tables, so only another of these labels keeps one from being made; here they
    // come last, as Ppc64Elf moves the symbols of `.opd` and Java leaves these where they are.
    // The table is ElfHeader.parseDynamicTable's: of the one PT_DYNAMIC, unless it was stripped,
    // else of the one SHT_DYNAMIC section, at its address in the PT_LOAD that holds it. The
    // `p_offset` of a PT_DYNAMIC counts only where no PT_LOAD does
    let heads: Vec<_> = segs.iter().filter(|p| p.p_type(e) == elf::PT_DYNAMIC).collect();
    let tables: Vec<_> = sections.iter().filter(|s| s.sh_type(e) == elf::SHT_DYNAMIC).collect();
    let in_load = |a: u64| {
        let mut loads = segs.iter().filter(|p| p.p_type(e) == elf::PT_LOAD);
        let (p, o) = loads.find_map(|p| Some((p, a.checked_sub(u(p.p_vaddr(e))).filter(|&o| o < u(p.p_memsz(e)))?)))?;
        u(p.p_offset(e)).checked_add(o)
    };
    let offset = match (&heads[..], &tables[..]) {
        ([p], _) if u(p.p_vaddr(e)) == 0 || u(p.p_filesz(e)) == 0 => None,
        ([p], _) => in_load(u(p.p_vaddr(e))).or(Some(u(p.p_offset(e)))),
        (_, [s]) => in_load(u(s.sh_addr(e))),
        _ => None,
    };
    let table = offset.and_then(|off| Some((loaded_at(off, 1)?, dynamic_entries::<Elf>(bytes, off, e)?)));
    if let Some((at, entries)) = table {
        let tag_name = |tag: u64| ADDRESS_TAGS.iter().chain(machine.address_tags()).find(|t| t.0 == tag);
        let tagged = entries.iter().filter(|x| x.1 != 0);
        let tagged = tagged.filter_map(|&(tag, v)| Some((moved(v), format!("__{}", tag_name(tag)?.1))));
        let mut labeled = HashSet::new();
        for (a, name) in std::iter::once((at, "_DYNAMIC".to_string())).chain(tagged) {
            if !labeled.insert(a) {
                continue;
            }
            img.elf_named.insert(a);
            if !img.elf_symbols.iter().any(|s| s.0 == a && s.1 == name) {
                img.elf_symbols.push((a, name));
            }
        }
    }
    img.unapplied_relocs = other;
    // the entry point (ElfProgramBuilder.processEntryPoints; of an executable or a shared
    // object it is a function, `entry`), then the dynamic table's DT_INIT, DT_FINI and arrays
    // (createDynamicEntryPoints)
    let mut entries = Vec::new();
    let entry = u(hdr.e_entry(e));
    if entry != 0 {
        let a = machine.creating_function(&mut img, moved(entry));
        img.entry = Some(a);
        if matches!(kind, elf::ET_EXEC | elf::ET_DYN) {
            entries.push((a, "entry".to_string()));
            if matches!(hdr.e_ident().os_abi, elf::ELFOSABI_NONE | elf::ELFOSABI_LINUX) {
                img.elf_process_entry = Some(a);
            }
        }
    }
    let dyn_val = |tag: u32| dynamic.iter().find(|x| x.0 == u64::from(tag)).map(|x| x.1);
    for (tag, name) in [(elf::DT_INIT, "_DT_INIT"), (elf::DT_FINI, "_DT_FINI")] {
        if let Some(v) = dyn_val(tag) {
            entries.push((machine.creating_function(&mut img, moved(v)), name.to_string()));
        }
    }
    for (at, size, base) in [
        (elf::DT_INIT_ARRAY, elf::DT_INIT_ARRAYSZ, "_INIT_"),
        (elf::DT_PREINIT_ARRAY, elf::DT_PREINIT_ARRAYSZ, "_PREINIT_"),
        (elf::DT_FINI_ARRAY, elf::DT_FINI_ARRAYSZ, "_FINI_"),
    ] {
        let (Some(at), Some(size)) = (dyn_val(at), dyn_val(size)) else { continue };
        for i in 0..size / word {
            // as it is: a pointer to the EXTERNAL block does not end the array (`exec_at` below)
            match img.read_word(moved(at.wrapping_add(word * i))) {
                Some(0) => {}
                // relocated above where the array has RELATIVE relocations
                Some(f) => entries.push((machine.creating_function(&mut img, f), format!("{base}{i}"))),
                None => break,
            }
        }
    }
    for (a, name) in entries {
        if !exec_at(&img, a) {
            continue;
        }
        if made.insert(a) {
            img.elf_funcs.push((a, name.clone()));
        }
        if img.exports.iter().all(|x| x.0 != a) {
            img.exports.push((a, name));
        }
    }
    Ok(img)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The numbers of MemorySectionResolver: none for a segment in one range; else every range
    /// counts, those of the blocks too, a block that reaches past the segment among them.
    #[test]
    fn segment_gap_numbers() {
        assert_eq!(segment_gaps((0x100, 0x200), &[(0x200, 0x300)]), [(0, 0x100, 0x200)]);
        let blocks = [(0x180, 0x240), (0x110, 0x120), (0x120, 0x130)];
        assert_eq!(segment_gaps((0x100, 0x200), &blocks), [(1, 0x100, 0x110), (4, 0x130, 0x180)]);
        assert_eq!(segment_gaps((0x100, 0x200), &[(0x100, 0x1f0)]), [(2, 0x1f0, 0x200)]);
        assert_eq!(segment_gaps((0x100, 0x200), &[(0x100, 0x200)]), []);
    }

    #[test]
    fn linkage_blocks() {
        use super::linkage_block;
        let top = u64::from(u32::MAX);
        // past the last block, as on every sample
        assert_eq!(linkage_block(vec![(0x4000, 0x5fff), (0x1_0000, 0x1_2345)], top), Some((0x1_3000, top)));
        // too little room there: the range before the block
        assert_eq!(linkage_block(vec![(0x1_0000, 0x1_2345), (0xffff_0000, top)], top), Some((0x1_3000, 0xfffe_ffff)));
        // no range of 0x20000 bytes: the largest
        let held = vec![(0x2_0000, 0xffff_7fff), (0xffff_9000, 0xffff_efff)];
        assert_eq!(linkage_block(held, top), Some((0x1000, 0x1_ffff)));
        // a whole 64-bit space, and none left
        assert_eq!(linkage_block(vec![(0x4000, u64::from(u32::MAX))], u64::MAX), Some((1 << 32, u64::MAX)));
        assert_eq!(linkage_block(vec![(0, top)], top), None);
    }

    /// An address moved with the image base wraps in the space of the file's class
    /// (AddressSpace.getTruncatedAddress).
    #[test]
    fn moved_addresses_wrap() {
        assert_eq!(moved_by(0x1_0000, 0xffff_8000, 4), 0x8000);
        assert_eq!(moved_by(0x10_0000, 0xffff_8000, 8), 0x1_000f_8000);
        assert_eq!(moved_by(0x10_0000, u64::MAX, 8), 0xf_ffff);
    }

    /// PT_GNU_RELRO from the middle of the first block to the middle of the fourth: a block is
    /// marked from its start, not a `.bss`, and not one the end of the range cuts.
    #[test]
    fn relro_blocks() {
        let block = |addr, zero_tail| Section {
            name: String::new(),
            exec: false,
            readonly: false,
            zero_tail,
            addr,
            data: vec![0; 0x10],
        };
        let sections = vec![block(0x100, 0), block(0x110, 0), block(0x120, 0x10), block(0x130, 0)];
        let mut img = Image { sections, ..Image::default() };
        protect_relro(&mut img, 0x108, 0x138);
        assert_eq!(img.sections.iter().map(|s| s.readonly).collect::<Vec<_>>(), [true, true, false, false]);
    }
}

#[cfg(test)]
mod got_tests {
    use crate::analysis::{Image, Section};

    /// ElfDefaultGotPltMarkup: the entries of a `.got*` block that are addresses of the image.
    #[test]
    fn got_entries_are_pointers() {
        let data = [0x1004u32, 0x9999, 0x1000].iter().flat_map(|v| v.to_le_bytes()).collect::<Vec<u8>>();
        let section = |name: &str, addr| Section {
            name: name.into(),
            exec: false,
            readonly: false,
            zero_tail: 0,
            addr,
            data: data.clone(),
        };
        let sections = vec![section(".got.plt", 0x1000), section(".data", 0x2000)];
        let mut img = Image { sections, ..Image::default() };
        super::got_pointers(&mut img);
        assert_eq!(img.elf_pointers, [(0x1000, 0x1004), (0x1008, 0x1000)]);
    }
}
