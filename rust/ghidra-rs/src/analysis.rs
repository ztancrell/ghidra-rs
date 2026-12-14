//! Function discovery, bodies and references for 32-bit x86 PE images (and ELF x86-64 ones,
//! `Image::from_elf`, and PSP PRX ones, MIPS, `Image::from_prx`), modelled on what
//! Ghidra's auto-analysis produces for the scripts in `main.rs` (ExportFunctions, ExportGaps).
//! Every executable section is disassembled; results are reported for `.text`. See rust/README.md "Analysis" for what is and isn't covered.

use crate::queue::{priority, Analyzer, Kind, Manager};

mod ppc;
mod repair;
use crate::sleigh::Sleigh;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

pub struct Section {
    pub name: String,
    pub exec: bool,
    /// not writable (no `IMAGE_SCN_MEM_WRITE`): bfd's `SEC_READONLY`, which the decompiler reads as constant
    pub readonly: bool,
    /// how many bytes at the end of `data` lie past the section as bfd loads it (its `size`: the
    /// raw size when that is smaller than the virtual size, else the virtual size), which the
    /// decompiler treats as unmapped (`LoadImageBfd`)
    pub zero_tail: u32,
    pub addr: u32,
    pub data: Vec<u8>, // virtual size, zero filled past the raw data
}

#[derive(Default)]
pub struct Image {
    pub sections: Vec<Section>, // first entry: the "Headers" block, as Ghidra names it
    pub entry: Option<u32>,
    pub exports: Vec<(u32, String)>,
    pub imports: HashMap<u32, (String, String)>, // IAT slot -> (library, function)
    pub export_dir: (u32, u32), // export directory (address, size): its tables hold RVAs, not addresses
    pub eat: Vec<(u32, u32)>,   // export address table: (slot, function it names)
    /// An ELF x86-64 image (`from_elf`): pointers are 8 bytes, the language x86:LE:64:default
    pub elf64: bool,
    /// A little-endian MIPS32 image (`from_prx`: a PSP PRX, Allegrex): 4-byte instructions,
    /// branches with a delay slot
    pub mips: bool,
    /// A little-endian AArch64 ELF image (`from_elf_aarch64`, with `elf64`): 4-byte
    /// instructions at 4-byte alignment, the language AARCH64:LE:64:v8A
    pub aarch64: bool,
    /// A big-endian 32-bit PowerPC ELF image (`from_elf_ppc32`): 4-byte instructions at 4-byte
    /// alignment, 4-byte pointers, the words of the image big endian; the language
    /// PowerPC:BE:32:default
    pub ppc: bool,
    /// A little-endian ARM ELF32 image (`from_elf_arm`, with `elf64` for the ELF paths of the
    /// analysis, though its pointers are 4 bytes): ARM and Thumb, the language ARM:LE:32:v8
    pub arm: bool,
    /// ARM: the TMode the loader stores at an address (true: Thumb), as ARM_ElfExtension does
    /// for a function symbol or an entry with the low bit set and for the `$t`/`$a` symbols
    pub arm_tmode: Vec<(u32, bool)>,
    /// ELF: the functions the loader makes, in its order (ElfProgramBuilder: the symbol-table
    /// STT_FUNC symbols, then the entry point and the dynamic entries); the exports hold the
    /// global and weak ones and the entries
    pub elf_funcs: Vec<(u32, String)>,
    /// ELF: dynamic relocations `from_elf` does not apply (Ghidra applies them)
    pub unapplied_relocs: usize,
    /// ELF (PowerPC): the entries of the `.got*` blocks, which ElfDefaultGotPltMarkup makes
    /// pointers of, that keep their reference: (slot, value), the value an address of the image
    /// (processGOT, createPointer, isValidPointer)
    pub elf_pointers: Vec<(u32, u32)>,
    /// ELF: what the image base was moved by (ElfHeader.findImageBase: 0x100000 for a PIE linked
    /// at 0); bfd loads the file where it is linked, so the prelude moves it (`adjust vma`)
    pub elf_adjust: u32,
    /// ELF: Java's EXTERNAL block, first and last address (ElfProgramBuilder.createExternalBlock,
    /// ElfProgramBuilder.java:1546-1568: uninitialized, writable). Not a section here: only the
    /// facts writer reads it, the analysis and the decompiler see no block there
    pub external_block: Option<(u32, u32)>,
    /// ELF: the entries of the EXTERNAL block, in allocation order
    pub externals: Vec<External>,
    /// ELF: GOT slots a GLOB_DAT or JUMP_SLOT relocation binds to an EXTERNAL entry, and the
    /// value Java writes there (X86_64_ElfRelocationHandler.java:168-171: the entry plus the
    /// addend), which the slot holds here too
    pub got_external: HashMap<u32, u32>,
    /// ELF: the addresses of the named symbols the symbol tables define (Java's labels there)
    pub elf_named: HashSet<u32>,
    /// ELF: every named symbol the symbol tables define at an address, of any type but a
    /// section's or a file's: Java's labels and function names there
    /// (ApplyFunctionDataTypesCmd looks a function definition up among them)
    pub elf_symbols: Vec<(u32, String)>,
    /// ELF: the entry function, which Java gives the `processEntry` calling convention
    /// (ElfProgramBuilder.processEntryPoints, ElfProgramBuilder.java:651-668: an executable or
    /// shared object whose OS/ABI is Linux or none)
    pub elf_process_entry: Option<u32>,
    /// PRX: why `sceModuleInfo` was not read, or the notes of its tables (`psp::Module::notes`)
    pub psp_notes: Vec<String>,
}

/// An entry of Java's EXTERNAL block (ElfProgramBuilder.allocateExternalSymbol).
pub struct External {
    pub addr: u32,
    pub name: String,
    /// an STT_FUNC symbol: Java makes a one-byte thunk to the external function there
    /// (evaluateElfSymbol, ElfProgramBuilder.java:2140-2152)
    pub func: bool,
    /// the versioned names (`puts@GLIBC_2.2.5`) that make its PRE comment
    /// (processVersionedExternal, ElfProgramBuilder.java:2031-2041)
    pub versions: Vec<String>,
}

impl Image {
    pub fn from_pe(bytes: &[u8]) -> Result<Image, String> {
        use object::read::pe::{ImageNtHeaders, ImageOptionalHeader, PeFile32};
        use object::{LittleEndian as LE, Object};
        let pe = PeFile32::parse(bytes).map_err(|e| e.to_string())?;
        let opt = pe.nt_headers().optional_header();
        let base = opt.image_base() as u32;
        let hdr = opt.size_of_headers() as usize;
        let mut img = Image::default();
        img.sections.push(Section {
            name: "Headers".into(),
            exec: false,
            readonly: false, // not a section of the file, so not in bfd's list
            zero_tail: 0,
            addr: base,
            data: bytes[..hdr.min(bytes.len())].to_vec(),
        });
        for s in pe.section_table().iter() {
            let name = String::from_utf8_lossy(s.raw_name()).trim_end_matches('\0').to_string();
            let mut data = s.pe_data(bytes).map_err(|e| e.to_string())?.to_vec();
            data.resize(s.virtual_size.get(LE) as usize, 0);
            let exec =
                s.characteristics.get(LE) & (object::pe::IMAGE_SCN_CNT_CODE | object::pe::IMAGE_SCN_MEM_EXECUTE) != 0;
            let flags = s.characteristics.get(LE);
            let readonly = flags & object::pe::IMAGE_SCN_MEM_WRITE == 0;
            // bfd (_bfd_XXi_swap_scnhdr_in) takes the virtual size when the raw size is larger, or
            // for uninitialized data without raw bytes; else the raw size
            let (raw, virt) = (s.size_of_raw_data.get(LE), s.virtual_size.get(LE));
            let uninit = flags & object::pe::IMAGE_SCN_CNT_UNINITIALIZED_DATA != 0;
            let bfd_size = if raw > virt || uninit && raw == 0 { virt } else { raw };
            let zero_tail = virt.saturating_sub(bfd_size);
            let addr = base + s.virtual_address.get(LE);
            img.sections.push(Section { name, exec, readonly, zero_tail, addr, data });
        }
        let entry = opt.address_of_entry_point();
        img.entry = (entry != 0).then_some(base + entry);
        for x in pe.exports().map_err(|e| e.to_string())? {
            img.exports.push((x.address() as u32, String::from_utf8_lossy(x.name()).into_owned()));
        }
        // The loader types the export address table as image-base offsets (ibo32): each slot
        // references base + RVA.
        if let Some(d) = pe.data_directory(object::pe::IMAGE_DIRECTORY_ENTRY_EXPORT) {
            let at = base + d.virtual_address.get(LE);
            img.export_dir = (at, d.size.get(LE));
            let (n, funcs) = (img.read_u32(at + 0x14).unwrap_or(0), img.read_u32(at + 0x1c).unwrap_or(0));
            for i in 0..n.min(0x10000) {
                if let Some(rva) = img.read_u32(base + funcs + 4 * i).filter(|&r| r != 0) {
                    img.eat.push((base + funcs + 4 * i, base + rva));
                }
            }
        }
        // Import descriptors, read through the loaded image: names and thunks may lie in other
        // sections than the directory (the mercs2 image keeps its IAT in .rdata and the
        // directory in .securom), which object's section-bound ImportTable cannot read.
        let dir = pe.data_directory(object::pe::IMAGE_DIRECTORY_ENTRY_IMPORT).map_or(0, |d| d.virtual_address.get(LE));
        // A zero directory means no imports; otherwise the table ends at an all-zero descriptor.
        let mut d = base + dir;
        while dir != 0 && d < base + dir + 20 * 0x10000 {
            let f = |i: u32| img.read_u32(d + 4 * i).unwrap_or(0);
            let (orig, name, first) = (f(0), f(3), f(4));
            if name == 0 || first == 0 {
                break;
            }
            let lib = img.c_string(base + name).to_uppercase();
            let mut i = 0;
            let names = if orig != 0 { orig } else { first };
            while let Some(th) = img.read_u32(base + names + 4 * i).filter(|&t| t != 0) {
                let name = if th & 0x8000_0000 != 0 {
                    format!("Ordinal_{}", th & 0xffff)
                } else {
                    img.c_string(base + th + 2)
                };
                img.imports.insert(base + first + 4 * i, (lib.clone(), name));
                i += 1;
            }
            d += 20;
        }
        Ok(img)
    }

    /// An ELF x86-64 file as Ghidra's ElfLoader loads it, what analysis reads of it
    /// (ElfProgramBuilder.load): a memory block per allocated section (processSectionHeaders;
    /// `.tbss` left out, it overlaps the next section), the `.got` blocks read-only
    /// (processGOTSections), the image base 0x100000 for a shared object linked at 0
    /// (ElfLoaderOptionsFactory.IMAGE64_BASE_DEFAULT), a one-byte function at each STT_FUNC
    /// symbol of the symbol tables (evaluateElfSymbol; `.cold` parts are none), at the entry
    /// point and at DT_INIT, DT_FINI and the entries of the init, preinit and fini arrays
    /// (processEntryPoints). GOT slots the dynamic relocations bind to an undefined symbol are
    /// imports of `<EXTERNAL>` (Library.UNKNOWN), as the IAT slots of a PE: Ghidra points them
    /// at its EXTERNAL block, which only the facts writer has as a block (`external_block`,
    /// `externals`, `got_external`); the slots hold the entry's address as in Java, an address
    /// in no section here. Addresses must fit in 32 bits.
    pub fn from_elf(bytes: &[u8]) -> Result<Image, String> {
        Self::elf(bytes, false)
    }

    /// A little-endian AArch64 ELF, loaded as `from_elf` loads an x86-64 one (the loader is
    /// ElfProgramBuilder for both); the relocations are AARCH64_ElfRelocationHandler's.
    pub fn from_elf_aarch64(bytes: &[u8]) -> Result<Image, String> {
        Self::elf(bytes, true)
    }

    fn elf(bytes: &[u8], aarch64: bool) -> Result<Image, String> {
        use object::elf;
        use object::read::elf::{Dyn, ElfFile64, FileHeader, ProgramHeader, Rela, SectionHeader, Sym};
        use object::LittleEndian as LE;
        let file = ElfFile64::<LE>::parse(bytes).map_err(|e| e.to_string())?;
        let (hdr, e) = (file.elf_header(), LE);
        if aarch64 {
            // AARCH64:LE:64:v8A only (a 32-bit, ILP32, file is no `ElfFile64`)
            if hdr.e_machine(e) != elf::EM_AARCH64 || hdr.e_ident().data != elf::ELFDATA2LSB {
                return Err(format!("ELF machine {} is not little-endian AArch64", hdr.e_machine(e)));
            }
        } else if hdr.e_machine(e) != elf::EM_X86_64 {
            return Err(format!("ELF machine {} is not x86-64", hdr.e_machine(e)));
        }
        let kind = hdr.e_type(e);
        if kind == elf::ET_REL {
            // ElfProgramBuilder.java:3490-3500 packs an object's sections (all at 0) one after another
            return Err("ELF relocatable object (ET_REL) is not ported: Java packs its sections".into());
        }
        let segs = hdr.program_headers(e, bytes).map_err(|e| e.to_string())?;
        // ElfHeader.findImageBase (ElfHeader.java:1515-1539): the lowest PT_LOAD of the first 20
        let min_load =
            segs.iter().take(20).filter(|p| p.p_type(e) == elf::PT_LOAD).map(|p| p.p_vaddr(e)).min().unwrap_or(0);
        let adj = if min_load == 0 && kind == elf::ET_DYN { 0x10_0000 } else { 0 };
        let addr32 = |a: u64| {
            a.checked_add(adj)
                .and_then(|a| u32::try_from(a).ok())
                .ok_or(format!("address {a:#x} + {adj:#x} is past 32 bits"))
        };
        let mut img = Image { elf64: true, aarch64, elf_adjust: adj as u32, ..Image::default() };
        let sections = hdr.sections(e, bytes).map_err(|e| e.to_string())?;
        for s in sections.iter() {
            let flags = s.sh_flags(e);
            let name = String::from_utf8_lossy(sections.section_name(e, s).unwrap_or_default()).into_owned();
            // a section without SHF_ALLOC (`.comment`, `.debug_*`) is no part of the image: Java puts
            // it in the OTHER space, not in ram (ElfProgramBuilder.java:2948-2957), and the
            // reference skips it as well (`notInImage`, tools/decomp-ref.patch)
            if flags & u64::from(elf::SHF_ALLOC) == 0 || s.sh_size(e) == 0 || name == ".tbss" {
                continue;
            }
            let nobits = s.sh_type(e) == elf::SHT_NOBITS;
            // the whole section must lie below 4 GiB (`Analysis` keeps u32 addresses), checked
            // before a `.bss` is allocated
            let addr = addr32(s.sh_addr(e))?;
            if u64::from(addr) + s.sh_size(e) > 1 << 32 {
                return Err(format!("section {name} at {addr:#x}, {:#x} bytes, ends past 32 bits", s.sh_size(e)));
            }
            let size = s.sh_size(e) as usize;
            let data = if nobits { vec![0; size] } else { s.data(e, bytes).map_err(|e| e.to_string())?.to_vec() };
            img.sections.push(Section {
                exec: flags & u64::from(elf::SHF_EXECINSTR) != 0,
                readonly: flags & u64::from(elf::SHF_WRITE) == 0 || name.starts_with(".got"),
                zero_tail: if nobits { size as u32 } else { 0 },
                addr,
                data,
                name,
            });
        }
        let exec_at = |img: &Image, a: u32| img.block_of(a).is_some_and(|s| s.exec);
        // the symbol tables, .symtab first as the section order has it
        let mut undefined = HashMap::new(); // (table, index) -> name, for the relocations
        let mut defined = HashMap::new(); // (table, index) -> address
        let mut made = HashSet::new(); // the entries of `elf_funcs`

        // Java's EXTERNAL block (ElfProgramBuilder.getNextExternalBlockEntryAddress,
        // ElfProgramBuilder.java:1511-1540): allocateLinkageBlock (1401-1498) with alignment
        // 0x1000 (ElfLoadAdapter.getLinkageBlockAlignment) takes the last free range of at least
        // 0x20000 bytes (getPreferredExternalBlockSize), the one past the highest block
        let ext_base = img.sections.iter().map(|s| u64::from(s.addr) + s.data.len() as u64).max().unwrap_or(0);
        let mut next_ext = ext_base.next_multiple_of(0x1000);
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
                if s.st_shndx(e) == elf::SHN_UNDEF {
                    // ElfProgramBuilder.processSymbols (1685-1713) with calculateSymbolAddress
                    // (1731-1900): NO_ADDRESS for an undefined symbol but the first, a TLS or
                    // a file one; not the GOT symbol nor a blank name
                    let external = i != 0
                        && !matches!(s.st_type(), elf::STT_TLS | elf::STT_FILE)
                        && !name.trim().is_empty()
                        && name != "_GLOBAL_OFFSET_TABLE_"
                        && (s.st_bind() != elf::STB_LOCAL || s.st_value(e) == 0 || s.st_value(e) == 1);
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
                            // allocateExternalSymbol (1945-1960): a sized object its size aligned
                            // to 8 (getDefaultAlignment of a 64-bit file), anything else 8 bytes
                            let size = s.st_size(e);
                            let size = if s.st_type() == elf::STT_OBJECT && size > 0 && size < i32::MAX as u64 {
                                size.next_multiple_of(8)
                            } else {
                                8
                            };
                            let addr = u32::try_from(next_ext)
                                .ok()
                                .filter(|a| u64::from(*a) + size <= 1 << 32)
                                .ok_or(format!("EXTERNAL block entry {name} at {next_ext:#x} is past 32 bits"))?;
                            next_ext += size;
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
                if s.st_shndx(e) < elf::SHN_LORESERVE {
                    defined.insert((ti, i), s.st_value(e) + adj);
                    if !name.is_empty() && !matches!(s.st_type(), elf::STT_SECTION | elf::STT_FILE) {
                        if let Ok(a) = addr32(s.st_value(e)) {
                            img.elf_named.insert(a);
                            img.elf_symbols.push((a, name.clone()));
                        }
                    }
                }
                if s.st_type() != elf::STT_FUNC
                    || name.is_empty()
                    || is_cold(&name)
                    || s.st_shndx(e) >= elf::SHN_LORESERVE
                {
                    continue;
                }
                let a = addr32(s.st_value(e))?;
                if made.insert(a) {
                    img.elf_funcs.push((a, name.clone()));
                }
                if matches!(s.st_bind(), elf::STB_GLOBAL | elf::STB_WEAK) {
                    img.exports.push((a, name));
                }
            }
        }
        if let (Some(first), Some(last)) = (img.externals.first(), u32::try_from(next_ext - 1).ok()) {
            img.external_block = Some((first.addr, last));
        }
        img.entry = (hdr.e_entry(e) != 0).then(|| addr32(hdr.e_entry(e))).transpose()?;
        // the dynamic relocations (X86_64_ElfRelocationHandler): GOT slots bound to undefined
        // symbols by JUMP_SLOT and GLOB_DAT are imports, and hold Java's EXTERNAL-block entry
        // plus the addend (X86_64_ElfRelocationHandler.java:168-171), an address in no block of
        // this image; to a defined symbol they and R_X86_64_64 write its address plus the addend; RELATIVE,
        // RELATIVE64 and IRELATIVE write the image base adjustment plus the addend, a prelinked
        // RELATIVE plus the word in place (X86_64_ElfRelocationHandler.java:76-93; RELR, the
        // packed form, the word in place). Others are counted, not applied (COPY, which Java
        // does not apply either, among them), and so are those at no 8 bytes of a section.
        // ElfHeader.isPreLinked (ElfHeader.java:1582-1626): "PRE" at the file's end, or DT_GNU_PRELINKED
        let prelinked = bytes.len() >= 8 && String::from_utf8_lossy(&bytes[bytes.len() - 4..]).trim() == "PRE"
            || sections.iter().filter(|s| s.sh_type(e) == elf::SHT_DYNAMIC).any(|d| {
                d.data_as_array::<elf::Dyn64<LE>, _>(e, bytes)
                    .is_ok_and(|ds| ds.iter().any(|x| x.d_tag(e) == u64::from(elf::DT_GNU_PRELINKED)))
            });
        let mut other = 0;
        let put = |img: &mut Image, at: u32, f: &dyn Fn(u64) -> u64| {
            let sec = img.sections.iter_mut().find(|s| at >= s.addr && (at - s.addr) as usize + 8 <= s.data.len());
            sec.map(|sec| {
                let o = (at - sec.addr) as usize;
                let old = u64::from_le_bytes(sec.data[o..o + 8].try_into().unwrap());
                sec.data[o..o + 8].copy_from_slice(&f(old).to_le_bytes());
            })
            .is_some()
        };
        for s in sections.iter() {
            if s.sh_flags(e) & u64::from(elf::SHF_ALLOC) == 0 {
                continue;
            }
            if s.sh_type(e) == elf::SHT_RELR {
                let words: &[object::U64<LE>] = s.data_as_array(e, bytes).map_err(|e| e.to_string())?;
                let mut next = 0u64;
                for w in words.iter().map(|w| w.get(e)) {
                    let at = if w & 1 == 0 {
                        vec![w]
                    } else {
                        (1..64).filter(|b| w >> b & 1 != 0).map(|b| next + 8 * (b - 1)).collect()
                    };
                    for &a in &at {
                        if !put(&mut img, addr32(a)?, &|v| v.wrapping_add(adj)) {
                            other += 1;
                        }
                    }
                    next = if w & 1 == 0 { w + 8 } else { next + 63 * 8 };
                }
                continue;
            }
            if s.sh_type(e) != elf::SHT_RELA {
                continue;
            }
            let link = s.sh_link(e) as usize;
            let relas: &[elf::Rela64<LE>] = s.data_as_array(e, bytes).map_err(|e| e.to_string())?;
            for r in relas {
                let (at, sym) = (addr32(r.r_offset(e))?, r.r_sym(e, false) as usize);
                let addend = r.r_addend(e);
                // AArch64 (AARCH64_ElfRelocationHandler.java:80-86, 103-113, 389-413): RELATIVE
                // writes the image base adjustment plus the addend, ABS64 and GLOB_DAT the
                // symbol's value plus the addend, JUMP_SLOT the symbol's value: x86-64's rules
                // for its types of the same names.
                // lean: JUMP_SLOT adds the addend here (Java does not; a linker writes 0), and
                // every other type is counted as not applied. Upgrade: the handler's own cases
                let kind = match (aarch64, r.r_type(e, false)) {
                    (false, t) => t,
                    (true, elf::R_AARCH64_JUMP_SLOT) => elf::R_X86_64_JUMP_SLOT,
                    (true, elf::R_AARCH64_GLOB_DAT) => elf::R_X86_64_GLOB_DAT,
                    (true, elf::R_AARCH64_ABS64) => elf::R_X86_64_64,
                    (true, elf::R_AARCH64_RELATIVE) => elf::R_X86_64_RELATIVE,
                    (true, _) => elf::R_X86_64_NONE,
                };
                let applied = match kind {
                    elf::R_X86_64_JUMP_SLOT | elf::R_X86_64_GLOB_DAT | elf::R_X86_64_64 => {
                        if let Some(&v) = defined.get(&(link, sym)) {
                            put(&mut img, at, &|_| v.wrapping_add(addend as u64))
                        } else if let Some(name) = undefined.get(&(link, sym)).filter(|n| !n.is_empty()) {
                            // the EXTERNAL entry plus the addend (X86_64_ElfRelocationHandler.java:119-121,
                            // 168-171); no entry: Java leaves the word as the file has it and marks
                            // the relocation unhandled (AbstractElfRelocationHandler.java:160-183)
                            let ext = ext_of.get(&(link, sym));
                            let v = ext.map(|x| u64::from(img.externals[*x].addr).wrapping_add(addend as u64));
                            if kind != elf::R_X86_64_64 {
                                img.imports.insert(at, ("<EXTERNAL>".to_string(), name.clone()));
                                if let Some(v) = v {
                                    let v32 = u32::try_from(v)
                                        .map_err(|_| format!("GOT slot {at:#x}: {v:#x} is past 32 bits"))?;
                                    img.got_external.insert(at, v32);
                                }
                            }
                            v.is_some_and(|v| put(&mut img, at, &|_| v))
                        } else {
                            false
                        }
                    }
                    elf::R_X86_64_RELATIVE | elf::R_X86_64_RELATIVE64 if prelinked && !aarch64 => {
                        put(&mut img, at, &|v| v.wrapping_add(adj))
                    }
                    elf::R_X86_64_RELATIVE | elf::R_X86_64_RELATIVE64 | elf::R_X86_64_IRELATIVE => {
                        put(&mut img, at, &|_| (adj as i64).wrapping_add(addend) as u64)
                    }
                    _ => false,
                };
                if !applied {
                    other += 1;
                }
            }
        }
        img.unapplied_relocs = other;
        let mut entries = Vec::new();
        if hdr.e_entry(e) != 0 && matches!(kind, elf::ET_EXEC | elf::ET_DYN) {
            entries.push((addr32(hdr.e_entry(e))?, "entry".to_string()));
            if matches!(hdr.e_ident().os_abi, elf::ELFOSABI_NONE | elf::ELFOSABI_LINUX) {
                img.elf_process_entry = Some(addr32(hdr.e_entry(e))?);
            }
        }
        // the dynamic table: DT_INIT, DT_FINI and the arrays (createDynamicEntryPoints)
        let dynamic = sections.iter().find(|s| s.sh_type(e) == elf::SHT_DYNAMIC);
        if let Some(d) = dynamic {
            let dyns: &[elf::Dyn64<LE>] = d.data_as_array(e, bytes).map_err(|e| e.to_string())?;
            let val = |tag: u32| dyns.iter().find(|x| x.d_tag(e) == u64::from(tag)).map(|x| x.d_val(e));
            for (tag, name) in [(elf::DT_INIT, "_DT_INIT"), (elf::DT_FINI, "_DT_FINI")] {
                if let Some(v) = val(tag) {
                    entries.push((addr32(v)?, name.to_string()));
                }
            }
            for (at, size, base) in [
                (elf::DT_INIT_ARRAY, elf::DT_INIT_ARRAYSZ, "_INIT_"),
                (elf::DT_PREINIT_ARRAY, elf::DT_PREINIT_ARRAYSZ, "_PREINIT_"),
                (elf::DT_FINI_ARRAY, elf::DT_FINI_ARRAYSZ, "_FINI_"),
            ] {
                let (Some(at), Some(size)) = (val(at), val(size)) else { continue };
                for i in 0..size / 8 {
                    match img.read_ptr(addr32(at + 8 * i)?) {
                        Some(0) => {}
                        // relocated above where the array has RELATIVE relocations
                        Some(f) => entries.push((f, format!("{base}{i}"))),
                        None => break,
                    }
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

    /// A PSP PRX as `psp::load` lays it out at `psp::DEFAULT_BASE`, its relocations applied: the
    /// loaded sections as blocks, the ELF entry point as the entry. The module's tables
    /// (`psp::Module`) give the exports (each exported function, `module_start` among them, an
    /// entry point with its name) and the imports: an import is keyed by its stub, the two
    /// instructions the firmware fills in, where x86 has the slot of the import table.
    pub fn from_prx(bytes: &[u8]) -> Result<Image, String> {
        use object::read::elf::{FileHeader, SectionHeader};
        let prx = crate::psp::load(bytes, crate::psp::DEFAULT_BASE)?;
        let le = object::Endianness::Little;
        let head = object::elf::FileHeader32::<object::Endianness>::parse(bytes).map_err(|e| e.to_string())?;
        let heads = head.sections(le, bytes).map_err(|e| e.to_string())?;
        // (link address, size) of the sections that are writable, and of those without file bytes
        let with = |f: &dyn Fn(&object::elf::SectionHeader32<object::Endianness>) -> bool| -> HashSet<(u32, u32)> {
            heads.iter().filter(|h| f(h)).map(|h| (h.sh_addr(le), h.sh_size(le))).collect()
        };
        let writable = with(&|h| h.sh_flags(le) & object::elf::SHF_WRITE != 0);
        let nobits = with(&|h| h.sh_type(le) == object::elf::SHT_NOBITS);
        let sections = prx
            .sections
            .iter()
            .map(|s| {
                let at = (s.addr - prx.base) as usize;
                let key = (s.addr - prx.base, s.size);
                Section {
                    name: s.name.clone(),
                    exec: s.exec,
                    readonly: !writable.contains(&key),
                    zero_tail: if nobits.contains(&key) { s.size } else { 0 },
                    addr: s.addr,
                    data: prx.mem[at..at + s.size as usize].to_vec(),
                }
            })
            .collect();
        let mut img = Image { sections, entry: Some(prx.entry), mips: true, ..Image::default() };
        match &prx.module {
            Ok(m) => {
                for s in m.exports.iter().filter(|s| !s.var) {
                    img.exports.push((s.addr, s.name.clone()));
                }
                for s in m.imports.iter().filter(|s| !s.var) {
                    img.imports.insert(s.addr, (s.library.clone(), s.name.clone()));
                }
                img.psp_notes = m.notes.clone();
            }
            Err(e) => img.psp_notes.push(format!("sceModuleInfo not read, so no exports and no imports: {e}")),
        }
        Ok(img)
    }

    /// ARM: make `sl` keep the context by address (`Sleigh::use_program_context`) and store the
    /// loader's TMode marks in it. `Analysis::run` needs it done for an ARM image; nothing
    /// for any other.
    pub fn arm_context(&self, sl: &mut Sleigh) -> Result<(), String> {
        if !self.arm {
            return Ok(());
        }
        sl.use_program_context();
        self.arm_tmode.iter().try_for_each(|&(a, thumb)| sl.set_context_at(a.into(), "TMode", thumb.into()))
    }

    /// A little-endian ARM ELF32 (ARM:LE:32:v8), loaded as `elf` loads an x86-64 file
    /// (ElfProgramBuilder for both), with 4-byte words, `SHT_REL` relocations and
    /// ARM_ElfExtension's Thumb marks.
    /// lean: a second loader beside `elf`, which is written on the 64-bit structures; the parts
    /// they share (blocks, symbols, EXTERNAL entries, entry points) are repeated here, RELR and
    /// the prelink case are left out. Upgrade: `elf` generic over the ELF class.
    pub fn from_elf_arm(bytes: &[u8]) -> Result<Image, String> {
        use object::elf;
        use object::read::elf::{Dyn, FileHeader, ProgramHeader, Rel, SectionHeader, Sym};
        use object::LittleEndian as LE;
        let e = LE;
        let hdr = elf::FileHeader32::<LE>::parse(bytes).map_err(|e| e.to_string())?;
        if hdr.e_machine(e) != elf::EM_ARM || hdr.e_ident().data != elf::ELFDATA2LSB {
            return Err(format!("ELF machine {} is not little-endian ARM", hdr.e_machine(e)));
        }
        let kind = hdr.e_type(e);
        if kind == elf::ET_REL {
            return Err("ELF relocatable object (ET_REL) is not ported: Java packs its sections".into());
        }
        let segs = hdr.program_headers(e, bytes).map_err(|e| e.to_string())?;
        let min_load =
            segs.iter().take(20).filter(|p| p.p_type(e) == elf::PT_LOAD).map(|p| p.p_vaddr(e)).min().unwrap_or(0);
        // ElfLoadAdapter.getDefaultImageBase: a 32-bit PIE linked at 0 goes to 0x10000
        let adj: u32 = if min_load == 0 && kind == elf::ET_DYN { 0x1_0000 } else { 0 };
        let addr32 = |a: u32| a.checked_add(adj).ok_or(format!("address {a:#x} + {adj:#x} is past 32 bits"));
        let mut img = Image { elf64: true, arm: true, elf_adjust: adj, ..Image::default() };
        let sections = hdr.sections(e, bytes).map_err(|e| e.to_string())?;
        for s in sections.iter() {
            let flags = s.sh_flags(e);
            let name = String::from_utf8_lossy(sections.section_name(e, s).unwrap_or_default()).into_owned();
            if flags & elf::SHF_ALLOC == 0 || s.sh_size(e) == 0 || name == ".tbss" {
                continue;
            }
            let nobits = s.sh_type(e) == elf::SHT_NOBITS;
            let addr = addr32(s.sh_addr(e))?;
            if u64::from(addr) + u64::from(s.sh_size(e)) > 1 << 32 {
                return Err(format!("section {name} at {addr:#x}, {:#x} bytes, ends past 32 bits", s.sh_size(e)));
            }
            let size = s.sh_size(e) as usize;
            let data = if nobits { vec![0; size] } else { s.data(e, bytes).map_err(|e| e.to_string())?.to_vec() };
            img.sections.push(Section {
                exec: flags & elf::SHF_EXECINSTR != 0,
                readonly: flags & elf::SHF_WRITE == 0 || name.starts_with(".got"),
                zero_tail: if nobits { size as u32 } else { 0 },
                addr,
                data,
                name,
            });
        }
        let exec_at = |img: &Image, a: u32| img.block_of(a).is_some_and(|s| s.exec);
        let mut undefined = HashMap::new(); // (table, index) -> name, for the relocations
        let mut defined = HashMap::new(); // (table, index) -> (address, a Thumb function)
        let mut made = HashSet::new(); // the entries of `elf_funcs`
                                       // the EXTERNAL block, as in `elf`; an entry is 4 bytes, a sized object its size aligned
                                       // to 4 (ElfLoadAdapter.getDefaultAlignment of a 32-bit file)
        let ext_base = img.sections.iter().map(|s| u64::from(s.addr) + s.data.len() as u64).max().unwrap_or(0);
        let mut next_ext = ext_base.next_multiple_of(0x1000);
        let mut ext_of = HashMap::new();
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
                if s.st_shndx(e) == elf::SHN_UNDEF {
                    let external = i != 0
                        && !matches!(s.st_type(), elf::STT_TLS | elf::STT_FILE)
                        && !name.trim().is_empty()
                        && name != "_GLOBAL_OFFSET_TABLE_"
                        && (s.st_bind() != elf::STB_LOCAL || s.st_value(e) == 0 || s.st_value(e) == 1);
                    if external {
                        let real = name.find("@@").filter(|&i| i > 0).or(name.find('@')).map(|i| &name[..i]);
                        if let Some(&x) = real.and_then(|r| ext_by_name.get(r)) {
                            img.externals[x].versions.push(name.clone());
                            ext_of.insert((ti, i), x);
                        } else if let Some(&x) = ext_by_name.get(&name) {
                            ext_of.insert((ti, i), x);
                        } else {
                            let size = u64::from(s.st_size(e));
                            let size = if s.st_type() == elf::STT_OBJECT && size > 0 && size < i32::MAX as u64 {
                                size.next_multiple_of(4)
                            } else {
                                4
                            };
                            let addr = u32::try_from(next_ext)
                                .ok()
                                .filter(|a| u64::from(*a) + size <= 1 << 32)
                                .ok_or(format!("EXTERNAL block entry {name} at {next_ext:#x} is past 32 bits"))?;
                            next_ext += size;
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
                // ARM_ElfExtension.evaluateElfSymbol (ARM_ElfExtension.java): `$t` and `$a` store
                // TMode and are no symbols, as `$d` and `$b`; a function symbol with the low
                // bit set is Thumb code at the address without it
                let mapping = |c: &str| name == c || name.starts_with(&format!("{c}."));
                if mapping("$t") || mapping("$a") {
                    img.arm_tmode.push((addr32(s.st_value(e))?, mapping("$t")));
                }
                if ["$t", "$a", "$d", "$b"].iter().any(|c| mapping(c)) {
                    continue;
                }
                let thumb = s.st_type() == elf::STT_FUNC && s.st_value(e) & 1 != 0;
                let value = s.st_value(e) & !u32::from(thumb);
                if thumb {
                    img.arm_tmode.push((addr32(value)?, true));
                }
                if s.st_shndx(e) < elf::SHN_LORESERVE {
                    defined.insert((ti, i), (value.wrapping_add(adj), thumb));
                    if !name.is_empty() && !matches!(s.st_type(), elf::STT_SECTION | elf::STT_FILE) {
                        if let Ok(a) = addr32(value) {
                            img.elf_named.insert(a);
                            img.elf_symbols.push((a, name.clone()));
                        }
                    }
                }
                if s.st_type() != elf::STT_FUNC
                    || name.is_empty()
                    || is_cold(&name)
                    || s.st_shndx(e) >= elf::SHN_LORESERVE
                {
                    continue;
                }
                let a = addr32(value)?;
                if made.insert(a) {
                    img.elf_funcs.push((a, name.clone()));
                }
                if matches!(s.st_bind(), elf::STB_GLOBAL | elf::STB_WEAK) {
                    img.exports.push((a, name));
                }
            }
        }
        if let (Some(first), Some(last)) = (img.externals.first(), u32::try_from(next_ext - 1).ok()) {
            img.external_block = Some((first.addr, last));
        }
        // the dynamic relocations (ARM_ElfRelocationHandler.java): `SHT_REL`, so the addend is
        // the word in place. RELATIVE (:76-83) adds the image base adjustment; ABS32 (:119-127)
        // and GLOB_DAT (:272-282) write the symbol plus the addend, with the low bit for a Thumb
        // function; JUMP_SLOT (:285-297) writes the symbol, the EXTERNAL entry of an undefined
        // one. Others are counted, not applied, and so is each RELA or RELR section.
        let mut other = 0;
        let put = |img: &mut Image, at: u32, v: u32| {
            let sec = img.sections.iter_mut().find(|s| at >= s.addr && (at - s.addr) as usize + 4 <= s.data.len());
            sec.map(|sec| {
                let o = (at - sec.addr) as usize;
                sec.data[o..o + 4].copy_from_slice(&v.to_le_bytes());
            })
            .is_some()
        };
        for s in sections.iter() {
            if s.sh_flags(e) & elf::SHF_ALLOC == 0 {
                continue;
            }
            if matches!(s.sh_type(e), elf::SHT_RELA | elf::SHT_RELR) {
                other += 1;
            }
            if s.sh_type(e) != elf::SHT_REL {
                continue;
            }
            let link = s.sh_link(e) as usize;
            let rels: &[elf::Rel32<LE>] = s.data_as_array(e, bytes).map_err(|e| e.to_string())?;
            for r in rels {
                let (at, sym, kind) = (addr32(r.r_offset(e))?, r.r_sym(e) as usize, r.r_type(e));
                let old = img.read_u32(at).unwrap_or(0);
                let slot = kind == elf::R_ARM_JUMP_SLOT;
                let addend = if slot { 0 } else { old };
                let applied = match kind {
                    elf::R_ARM_RELATIVE => put(&mut img, at, old.wrapping_add(adj)),
                    elf::R_ARM_JUMP_SLOT | elf::R_ARM_GLOB_DAT | elf::R_ARM_ABS32 => {
                        if let Some(&(v, thumb)) = defined.get(&(link, sym)) {
                            put(&mut img, at, v.wrapping_add(addend) | u32::from(thumb && !slot))
                        } else if let Some(name) = undefined.get(&(link, sym)).filter(|n| !n.is_empty()) {
                            let v = ext_of.get(&(link, sym)).map(|x| img.externals[*x].addr.wrapping_add(addend));
                            if kind != elf::R_ARM_ABS32 {
                                img.imports.insert(at, ("<EXTERNAL>".to_string(), name.clone()));
                                if let Some(v) = v {
                                    img.got_external.insert(at, v);
                                }
                            }
                            v.is_some_and(|v| put(&mut img, at, v))
                        } else {
                            false
                        }
                    }
                    _ => false,
                };
                if !applied {
                    other += 1;
                }
            }
        }
        img.unapplied_relocs = other;
        // ARM_ElfExtension.creatingFunction: an entry with the low bit set is Thumb code at the
        // address without it, and so is one at 2 past a multiple of 4
        let code_addr = |img: &mut Image, v: u32| {
            let a = v & !1;
            if v & 1 != 0 || a % 4 == 2 {
                img.arm_tmode.push((a, true));
            }
            a
        };
        let mut entries = Vec::new();
        if hdr.e_entry(e) != 0 && matches!(kind, elf::ET_EXEC | elf::ET_DYN) {
            let a = code_addr(&mut img, addr32(hdr.e_entry(e))?);
            img.entry = Some(a);
            entries.push((a, "entry".to_string()));
            if matches!(hdr.e_ident().os_abi, elf::ELFOSABI_NONE | elf::ELFOSABI_LINUX) {
                img.elf_process_entry = Some(a);
            }
        }
        if let Some(d) = sections.iter().find(|s| s.sh_type(e) == elf::SHT_DYNAMIC) {
            let dyns: &[elf::Dyn32<LE>] = d.data_as_array(e, bytes).map_err(|e| e.to_string())?;
            let val = |tag: u32| dyns.iter().find(|x| x.d_tag(e) == tag).map(|x| x.d_val(e));
            for (tag, name) in [(elf::DT_INIT, "_DT_INIT"), (elf::DT_FINI, "_DT_FINI")] {
                if let Some(v) = val(tag) {
                    entries.push((code_addr(&mut img, addr32(v)?), name.to_string()));
                }
            }
            for (at, size, base) in [
                (elf::DT_INIT_ARRAY, elf::DT_INIT_ARRAYSZ, "_INIT_"),
                (elf::DT_PREINIT_ARRAY, elf::DT_PREINIT_ARRAYSZ, "_PREINIT_"),
                (elf::DT_FINI_ARRAY, elf::DT_FINI_ARRAYSZ, "_FINI_"),
            ] {
                let (Some(at), Some(size)) = (val(at), val(size)) else { continue };
                for i in 0..size / 4 {
                    match img.read_u32(addr32(at + 4 * i)?) {
                        Some(0) => {}
                        Some(f) => entries.push((code_addr(&mut img, f), format!("{base}{i}"))),
                        None => break,
                    }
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

    /// A pointer of the image: 4 bytes, or 8 for an ELF64 image (None past 32 bits).
    pub fn read_ptr(&self, a: u32) -> Option<u32> {
        if !self.elf64 || self.arm {
            return self.read_u32(a);
        }
        let s = self.block_of(a)?;
        let o = (a - s.addr) as usize;
        ptr_value(s.data.get(o..o + 8)?)
    }

    /// The value the walk loads from the image at `a`: a pointer, and None for a zero, as
    /// VarnodeContext.getValue trusts no zero loaded out of memory (VarnodeContext.java:581-584).
    fn loaded_value(&self, a: u64) -> Option<u32> {
        u32::try_from(a).ok().and_then(|a| self.read_ptr(a)).filter(|&v| v != 0)
    }

    /// The pointer size in bytes.
    pub fn ptr_size(&self) -> u32 {
        if self.elf64 && !self.arm {
            8
        } else {
            4
        }
    }

    pub fn c_string(&self, a: u32) -> String {
        let Some(s) = self.block_of(a) else { return String::new() };
        let b = &s.data[(a - s.addr) as usize..];
        String::from_utf8_lossy(&b[..b.iter().position(|&c| c == 0).unwrap_or(b.len())]).into_owned()
    }

    pub fn section(&self, name: &str) -> Option<&Section> {
        self.sections.iter().find(|s| s.name == name)
    }

    pub fn block_of(&self, a: u32) -> Option<&Section> {
        self.sections.iter().find(|s| a >= s.addr && ((a - s.addr) as usize) < s.data.len())
    }

    pub fn read_u32(&self, a: u32) -> Option<u32> {
        let s = self.block_of(a)?;
        let o = (a - s.addr) as usize;
        let b = s.data.get(o..o + 4)?.try_into().ok()?;
        Some(if self.ppc { u32::from_be_bytes(b) } else { u32::from_le_bytes(b) })
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Flow {
    Fall,
    Jump,     // unconditional, direct
    CondJump, // conditional, direct
    JumpInd,
    Call,
    CallInd,
    Return,
}

#[derive(Clone, Debug)]
pub struct Ins {
    pub len: u8,
    pub flow: Flow,
    pub target: Option<u32>,   // direct flow target
    pub slot: Option<u32>,     // memory operand of an indirect call/jump through a constant address
    pub computed: Option<u32>, // code target of another indirect call/jump, from the local fold
    pub refs: Vec<u32>,        // data references: constant addresses inside the image
    pub rw: Vec<u32>,          // a memory operand's READ and WRITE references: `refs` (the rest are DATA) or `load`'s
    pub code_imms: Vec<u32>,   // immediates that point into an executable section
    pub nop: bool,             // no p-code (ENDBR64), which getThunkedAddr steps over
    pub inner: bool,           // a p-code branch inside the instruction (MINSS, CMOVcc): it splits a basic block
    pub load: u8,              // bytes of a LOAD, not a pointer's size, through a folded address: READ in `rw` only
}

/// The references `Analysis::disassemble` goes by: every destination, and the destinations in
/// executable blocks that a memory operand reads or writes (Ghidra's READ and WRITE references).
#[derive(Default)]
struct Refs {
    dests: BTreeSet<u32>,
    reads: HashSet<u32>,
}

/// A value of the local fold: a constant, or what a 4-byte register held where the fold
/// began (or before the last call that clobbered it) plus an offset, as Ghidra's
/// SymbolicPropogator keeps unknown registers as symbols.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Val {
    C(u64),
    S(u64, u32),
}

/// How the fold came by a value. `suspect` is VarnodeContext's suspect constant: a 0 or -1
/// read from a register (VarnodeContext.java:466-471), and what arithmetic makes of one
/// (`Mark::of`). A LOAD or STORE through a suspect address is no known reference
/// (SymbolicPropogator.java:932, 954).
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct Mark {
    computed: bool, // not a plain immediate
    suspect: bool,
}

const COMPUTED: Mark = Mark { computed: true, suspect: false };

impl Mark {
    /// The mark of the value `v` read from the fold's state: a constant 0 or -1 that a
    /// register holds is suspect (VarnodeContext.getValue, java:466-471); temporaries and
    /// memory keep the mark they were written with.
    fn read(self, register: bool, v: Val) -> Mark {
        Mark { suspect: self.suspect || register && matches!(v, Val::C(0 | u64::MAX)), ..self }
    }

    /// Whether the constant that the p-code `opc` makes of the constants `x` and `y` is
    /// suspect, as VarnodeContext's `add`, `subtract`, `and`, `or` and `left` carry the
    /// suspect space (VarnodeContext.java:1446, 1680, 1541, 1597, 1630; equal values make a
    /// plain constant, SymbolicPropogator.java:1301-1305). None where Java has no value: an
    /// AND whose second operand is suspect, as the suspect space is no symbol space
    /// (java:2141). Every other operation makes a plain constant (`createConstantVarnode`).
    fn of(opc: u64, (x, mx): (u64, Mark), (y, my): (u64, Mark)) -> Option<bool> {
        let (sx, sy) = (mx.suspect, my.suspect);
        let same = x == y && sx == sy;
        Some(match opc {
            19 | 20 => (sx || sy) && !same,
            27 if !same && sy => return None,
            27 | 29 => sx,
            28 if same => sx,
            28 => sy || x == 0 && sx,
            _ => false,
        })
    }
}

/// The call fixups of the facts' walks: function entry -> (installed before Constant
/// Propagation, the fixup's p-code). The Call-Fixup Installer (301) sets one when the function
/// gets its name: Function ID's names (799) come after Constant Propagation (596).
pub type Fixups = HashMap<u32, (bool, Vec<crate::sleigh::PcodeOp>)>;

/// State of the local fold: (space, offset, size, value or unknown, computed rather than a
/// plain immediate) of registers and temporaries, and memory written through a folded
/// address (address, value or unknown, computed).
#[derive(Clone, Default)]
pub struct Fold {
    regs: Vec<(u32, u64, u32, Option<Val>, Mark)>,
    mem: Vec<(Val, Option<Val>, Mark)>,
    whole: bool, // a whole-function walk (`propagate`): keeps more memory
    /// the stack slots the last instruction read or wrote through a folded address: (offset
    /// from ESP at the entry, bytes, written)
    pub stack: Vec<(u32, u32, bool)>,
    /// for each of `stack`: the registers of the pointer's width that held a stack address
    /// when it was made (register offset, offset from ESP at the entry), for
    /// `NewFunctionStackAnalysisCmd.getStackOpIndex`
    pub stack_regs: Vec<Vec<(u64, u32)>>,
    /// bytes of the last LOAD or STORE of the last instruction, 0 without one
    pub mem_size: u32,
    /// the memory the last instruction read or wrote through an address the fold knows (a
    /// constant a register holds): (address, bytes, written, known: a reference of Java's
    /// even outside every memory block)
    pub data: Vec<(u32, u32, bool, bool)>,
    /// `AND ESP,mask` keeps a stack address (the mask applies to its offset), as Ghidra's
    /// stack analysis has it; off for the walks of `propagate`
    stack_and: bool,
    /// the walk came here through a case of a jump table (`flow_walk`)
    pub via_table: bool,
    /// the index of the last instruction's p-code CBRANCH to the next instruction (CMOVcc's
    /// `if (!cc) goto inst_next`), where it has no branch to its own start (REP)
    to_next: Option<usize>,
}

impl Fold {
    /// The offset from the stack pointer at the entry that the `w`-byte register at `reg` of
    /// the register space `rs` holds, where it holds a stack address; `sp` is the stack
    /// pointer's offset (ESP 0x10, RSP 0x20).
    pub fn stack_offset(&self, rs: u32, sp: u64, w: u32, reg: u64) -> Option<u32> {
        match self.regs.iter().find(|f| f.0 == rs && f.1 < reg + w as u64 && reg < f.1 + f.2 as u64) {
            Some(&(_, at, size, Some(Val::S(b, d)), _)) if at == reg && size == w && b == sp => Some(d),
            Some(_) => None,
            None => (reg == sp).then_some(0),
        }
    }
}

impl Ins {
    pub fn falls_through(&self) -> bool {
        !matches!(self.flow, Flow::Jump | Flow::JumpInd | Flow::Return)
    }
}

#[derive(Clone)]
pub struct Analysis {
    pub text_start: u32,
    pub text_end: u32,
    code_lo: u32, // span of the executable sections, which `owner` covers
    code_hi: u32,
    pub insns: BTreeMap<u32, Ins>,
    pub tables: HashMap<u32, Vec<u32>>, // switch jump -> case targets
    pub funcs: BTreeSet<u32>,
    pub noreturn: HashSet<u32>, // functions and IAT slots that do not return
    /// Calls of a non-returning function that keep their fallthrough: Java's setNoFallThru
    /// overrides only the calls of the address the no-return analyzer found, so the calls made
    /// before the mark to another thunk of the same function, or to the thunked function, fall
    /// through still (the disassembler overrides the calls it makes later: isNoReturnCall).
    pub fallthru: HashSet<u32>,
    /// Jumps through a slot past a function's entry, which Java's Reference analyzer may make
    /// a thunk (CreateThunkFunctionCmd.isThunk on the holding function, not ported).
    slot_jumps_inside: HashSet<u32>,
    /// PIC switch jumps (`pic_switch_table`) whose table, bound or cases were not found.
    pub pic_switch_misses: BTreeSet<u32>,
    /// MIPS: computed jumps (`jr` of a register other than `ra`) `mips_switch_table` found no
    /// table and bound for.
    pub mips_switch_misses: BTreeSet<u32>,
    /// AArch64: the `br` of a switch whose table or bound `aarch64_switch_table` did not find.
    pub aarch64_switch_misses: BTreeSet<u32>,
    /// MIPS: every code address a walk of `propagate` found a `jalr` to call. An instruction
    /// has one `computed`; Java makes a COMPUTED_CALL reference for each value a flow brings
    /// (cases of a switch that set a register and share one `jalr`).
    computed_calls: BTreeSet<u32>,
    /// The `<possiblefuncstart/>` matches of the last Function Start Search, for its delayed
    /// task (MIPS, and x86 with x86win_patterns.xml).
    possible_starts: BTreeSet<u32>,
    /// Function Start Search on x86-64: undefined bytes after something defined where a
    /// `<funcstart after="defined"/>` pattern matches (`start_search_gcc64`; none is applied).
    start_after_defined: BTreeSet<u32>,
    pub bodies: BTreeMap<u32, Vec<u32>>, // function -> sorted instruction addresses
    /// Pointer data, slot -> pointer: Create Address Tables' (`disassemble` with constants) and,
    /// on PowerPC, the ELF loader's `.got*` pointers (`Image::elf_pointers`)
    pub table_slots: BTreeMap<u32, u32>,
    /// GCC Exception Handlers' references to code (PowerPC; `gccexcept::frames`), (from, to,
    /// flow): the INDIRECTION references of `.eh_frame_hdr`'s table, a flow type, and the DATA
    /// references of the FDEs' PcBegin fields
    pub frame_refs: Vec<(u32, u32, bool)>,
    pub vf_slots: BTreeMap<u32, u32>, // the RTTI analyzer's vftables (`vf_tables`): slot -> virtual function
    fpu_ip: Option<(u32, u64)>,       // FPUInstructionPointer, which x87 constructors set to inst_start
    purge: HashMap<u32, u32>,         // function -> bytes its RETs pop (RET n), where they agree
    /// The purge X86 Function Callee Purge set, by function (`callee_purge`); none is unknown.
    pub callee_purges: HashMap<u32, u32>,
    /// The call fixups of the facts' walks (`call_fixups`; empty otherwise): a direct call to
    /// one runs it in place of the CALL.
    fixups: Fixups,
    reg_space: u32,
    /// the local fold: register and pointer width, the stack pointer's offset, and the
    /// registers a call kills besides it (the default prototype's `<killedbycall>`)
    width: u32,
    sp: u64,
    killed: Vec<u64>,
    /// the default prototype's stackshift where its extrapop is known (x86-64-gcc.cspec: 8); the
    /// PE's `__stdcall` has an unknown one
    stackshift: Option<u32>,
    /// Flow overrides of the project store (`store.rs`), by instruction: CALL_RETURN (true) or
    /// none (false) in place of what `call_return` derives. Empty without a store.
    pub overrides: HashMap<u32, bool>,
    /// Bodies the store sets (inclusive address ranges) in place of the flow from the entry.
    pub fixed_bodies: BTreeMap<u32, Vec<(u32, u32)>>,
    /// Thunk marks of the store: the thunked function, or `None` for "not a thunk".
    pub thunks: HashMap<u32, Option<u32>>,
    /// The thunks CreateFunctionCmd made (`resolve_thunk`): thunk -> thunked function.
    pub thunk_of: BTreeMap<u32, u32>,
    /// AArch64: the thunks of an external function that `plt_thunks` and `pattern_thunk` made:
    /// thunk -> the import slot its PLT entry jumps through.
    pub ext_thunks: HashMap<u32, u32>,
    /// During `run`: the function whose body holds each instruction (Ghidra's bodies do not
    /// overlap); emptied when `run` ends.
    body_owner: HashMap<u32, u32>,
    /// What `run` met that is not ported, one line each, for the caller to print.
    pub warnings: Vec<String>,
    /// decodes of a direct flow whose target is past 32 bits (out of the image), for a warning
    wide_flows: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

const MAX_STACK: [usize; 2] = [16, 1024]; // local fold, whole-function walk
const MAX_MEM: [usize; 2] = [64, 1024];
/// PseudoDisassembler.MAX_REPEAT_BYTES_LIMIT: the instructions in a row that may be one repeated
/// byte, the same one, in a subroutine `valid_subroutine` accepts.
const MAX_REPEAT_BYTES_LIMIT: u32 = 4;

/// Ghidra's list for ELF (noReturnFunctionConstraints.xml), read as data at build time
const ELF_NORETURN: &str = include_str!("../../../Ghidra/Features/Base/data/ElfFunctionsThatDoNotReturn");
/// The x86-64 System V compiler spec of x86:LE:64:default:gcc, read as data at build time
pub const X86_64_GCC_CSPEC: &str = include_str!("../../../Ghidra/Processors/x86/data/languages/x86-64-gcc.cspec");

/// The compiler spec of AARCH64:LE:64:v8A (`default` in AARCH64.ldefs), read as data at build time
/// The compiler spec of ARM:LE:32:v8 (`default` in ARM.ldefs), read as data at build time
const ARM_CSPEC: &str = include_str!("../../../Ghidra/Processors/ARM/data/languages/ARM.cspec");
const AARCH64_CSPEC: &str = include_str!("../../../Ghidra/Processors/AARCH64/data/languages/AARCH64.cspec");

/// The compiler spec of PowerPC:BE:32:default (`default` in ppc.ldefs), read as data at build time
const PPC32_CSPEC: &str = include_str!("../../../Ghidra/Processors/PowerPC/data/languages/ppc_32.cspec");

const KNOWN_NORETURN: [&str; 9] = [
    "ExitProcess",
    "ExitThread",
    "exit",
    "_exit",
    "abort",
    "_amsg_exit",
    "RaiseException",
    "_CxxThrowException",
    "FatalAppExitA",
];

// x86win_patterns.xml, the two <patternpairs> whose matches are definite function starts.
// Pattern bytes are (value, mask); prepatterns end right before the candidate.
type Pat = &'static [(u8, u8)];
const PRE_FILL: [Pat; 6] = [
    &[(0xcc, 0xff)],
    &[(0xcc, 0xff), (0xcc, 0xff)],
    &[(0x90, 0xff)],
    &[(0xc3, 0xff)],
    &[(0xc9, 0xff), (0xc3, 0xff)],
    &[(0xc2, 0xff), (0, 0x03), (0, 0xff)],
];
const PRE_JMP: [Pat; 2] = [&[(0xe9, 0xff), (0, 0), (0, 0), (0, 0), (0, 0)], &[(0xeb, 0xff), (0, 0)]];
const POST_FILL: [Pat; 19] = [
    &[(0x55, 0xff), (0x8b, 0xff), (0xec, 0xff)],
    &[(0x55, 0xff), (0x89, 0xff), (0xe5, 0xff)],
    &[(0x83, 0xff), (0xec, 0xff), (0x00, 0x83)],
    &[
        (0x6a, 0xff),
        (0xff, 0xff),
        (0x68, 0xff),
        (0, 0),
        (0, 0),
        (0, 0),
        (0, 0),
        (0x64, 0xff),
        (0xa1, 0xff),
        (0, 0xff),
        (0, 0xff),
        (0, 0xff),
        (0, 0xff),
    ],
    &[(0x56, 0xff), (0x8b, 0xff), (0xf1, 0xff)],
    &[(0xb8, 0xff), (0, 0), (0, 0), (0, 0), (0, 0), (0xe8, 0xff)],
    &[(0x8b, 0xff), (0xff, 0xff), (0x55, 0xff), (0x8b, 0xff), (0xec, 0xff)],
    &[(0x53, 0xff), (0x8b, 0xff), (0xd8, 0xfc)],
    &[(0x53, 0xff), (0x56, 0xff), (0x57, 0xff)],
    &[(0x53, 0xff), (0x55, 0xff), (0x56, 0xff)],
    &[(0x53, 0xff), (0x56, 0xff), (0x51, 0xff)],
    &[(0x53, 0xff), (0x56, 0xff), (0x8b, 0xff), (0xf2, 0xff)],
    &[(0x53, 0xff), (0x56, 0xff), (0x8b, 0xff), (0xd8, 0xff)],
    &[(0x53, 0xff), (0x56, 0xff), (0x8b, 0xff), (0xf1, 0xff)],
    &[(0x53, 0xff), (0x56, 0xff), (0x8b, 0xff), (0xda, 0xff)],
    &[(0x53, 0xff), (0x56, 0xff), (0x8b, 0xff), (0xf0, 0xff)],
    &[(0x56, 0xff), (0x57, 0xff), (0x8b, 0xff), (0xf9, 0xff)],
    &[(0x56, 0xff), (0x57, 0xff), (0x8b, 0xff), (0xf1, 0xff)],
    &[(0x55, 0xff), (0x57, 0xff), (0x56, 0xff), (0x53, 0xff)],
];
const POST_JMP: [Pat; 4] = [POST_FILL[0], POST_FILL[4], POST_FILL[5], POST_FILL[6]];
// x86win_patterns.xml, the two <patternpairs> of <possiblefuncstart/>: `PUSH imm8 : PUSH imm32 :
// CALL` after `CC` filler, and (`after="defined"`) `PUSH reg : MOV reg,[ESP + small]` after
// filler, a return or a jump.
const PRE_CC: [Pat; 3] = [&[(0xcc, 0xff); 2], &[(0xcc, 0xff); 3], &[(0xcc, 0xff); 4]];
const POST_PUSH_CALL: [Pat; 1] = [&[(0x6a, 0xff), (0, 0), (0x68, 0xff), (0, 0), (0, 0), (0, 0), (0, 0), (0xe8, 0xff)]];
const PRE_DEFINED: [Pat; 8] =
    [PRE_FILL[0], PRE_FILL[1], PRE_FILL[2], PRE_FILL[3], PRE_FILL[4], PRE_FILL[5], PRE_JMP[0], PRE_JMP[1]];
const POST_PUSH_MOV: [Pat; 1] = [&[(0x50, 0xf8), (0x8b, 0xff), (0x44, 0xc7), (0x24, 0x3f), (0x00, 0xe3)]];

/// What one search of Function Start Search found (FunctionStartAnalyzer's `funcResult`,
/// `potentialFuncResult` and `disassemResult`, FunctionStartAnalyzer.java:86-89).
#[derive(Default, Debug, PartialEq, Eq)]
struct StartHits {
    /// `<funcstart/>` matches to make a function at
    funcs: BTreeSet<u32>,
    /// `<possiblefuncstart/>` matches, for the delayed creator; none is in `funcs`
    possible: BTreeSet<u32>,
    /// the matches of both at undefined bytes: to disassemble
    disassemble: BTreeSet<u32>,
}

fn matches(bytes: &[u8], pat: &[(u8, u8)]) -> bool {
    bytes.len() >= pat.len() && pat.iter().zip(bytes).all(|(&(v, m), &b)| b & m == v & m)
}

/// The labelled `<pattern>`s of x86win_patterns.xml (lines 94-156): the `<data>`, the `label`
/// of its `<funcstart>` and its `noreturn`. The last two have `validcode="function"`.
const START_LABELS: [(&str, &str, bool); 7] = [
    (
        "0x518d4c24042bc81bc0f7d023c88bc42500f0ffff3bc8720a8bc159948b00890424c32d001000008500ebe9",
        "__alloca_probe",
        false,
    ),
    ("0x518d4c24082bc883e10f03c11bc90bc159e9........", "__alloca_probe_16", false),
    ("0x518d4c24082bc883e10703c11bc90bc159e9........", "__alloca_probe_8", false),
    ("0x8b4df4 0x64890d 0x00000000 0x59 0x5f 0x5f 0x5e 0x5b 0x8be5 0x5d 0x51 0xc3", "__EH_epilog3", false),
    ("0x8b4df0 0x64890d 0x00000000 0x59 0x5f 0x5f 0x5e 0x5b 0x8be5 0x5d 0x51 0xc3", "__SEH_epilog4", false),
    ("0xcc", "__break", true),
    ("0x3b 0x0d 0x.. 0x.. 0x.. 0x.. 0x75 0x01 0xc3 0xe9", "__security_check_cookie", false),
];

/// The label the Function Start analyzer gives the function at `a` and whether it marks it as
/// not returning (`FunctionStartAction.applyActionToSet` and `setFunctionLabel`,
/// FunctionStartAnalyzer.java:288-366): the first labelled pattern of x86win_patterns.xml whose
/// bytes are at `a`. The label is made primary there (java:363-368), so it stays the function's
/// name when Function ID adds its own as a second label (`ApplyFidEntriesCommand`,
/// ApplyFidEntriesCommand.java:479-483).
// lean: for the entry of a function there is at the end of the analysis. Java applies a label
// where its search comes by, at code in no function too, and the five patterns without
// `validcode="function"` are function starts as well; `start_hits_x86` does not search them,
// and the `noreturn` of `__break` does not reach the flow of its callers.
// Upgrade: the labelled patterns in `start_hits_x86`, their labels and `noreturn` in `Analysis`.
pub(crate) fn start_label(img: &Image, a: u32) -> Option<(&'static str, bool)> {
    if img.elf64 || img.mips || img.aarch64 || img.ppc {
        return None;
    }
    let s = img.block_of(a).filter(|s| s.exec)?;
    start_label_at(s.data.get((a - s.addr) as usize..)?)
}

/// A labelled start pattern: its bytes (value, mask), its label and its `noreturn`.
type LabelPattern = (Vec<(u8, u8)>, &'static str, bool);

/// `start_label` on the bytes at an address.
fn start_label_at(bytes: &[u8]) -> Option<(&'static str, bool)> {
    static PATTERNS: std::sync::OnceLock<Vec<LabelPattern>> = std::sync::OnceLock::new();
    let patterns = PATTERNS.get_or_init(|| {
        START_LABELS.iter().filter_map(|&(data, label, noreturn)| Some((ditted(data).ok()?, label, noreturn))).collect()
    });
    // lean: `__break` (one `CC`, `validcode="function"`) is not applied. Java labels a function
    // of one INT3 only where it was a function when the analyzer came by: 2 of the 5 of mercs2
    // (0x407653, 0x41509e), which this end-state rule cannot tell from the other 3.
    // Upgrade: with the patterns in `start_hits_x86`, the potential matches Java keeps
    // (FunctionStartAnalyzer.java:236-242).
    let hit = patterns.iter().find(|(p, ..)| matches(bytes, p)).map(|&(_, label, noreturn)| (label, noreturn));
    hit.filter(|h| h.0 != "__break")
}

/// PatternPairSet.createFinalPatterns: a prepattern/postpattern pair of `<patternpairs
/// totalbits="32" postbits="16">` is a pattern only when the postpattern has 16 fixed bits and
/// both together 32 (`getNumFixedBits`); e.g. `CC` + `SUB ESP,small` (8 + 19 bits) is none.
/// True when such a pair matches with the postpattern at `d[o]`.
fn pair_hit(d: &[u8], o: usize, pres: &[Pat], posts: &[Pat]) -> bool {
    let bits = |p: Pat| p.iter().map(|&(_, m)| m.count_ones()).sum::<u32>();
    pres.iter().filter(|p| o >= p.len() && matches(&d[o - p.len()..o], p)).any(|&pre| {
        posts.iter().any(|&post| bits(post) >= 16 && bits(pre) + bits(post) >= 32 && matches(&d[o..], post))
    })
}

/// x86-64gcc_patterns.xml, the pattern file of x86:LE:64 with the gcc compiler spec
/// (patternconstraints.xml), read as Java reads it.
const GCC64_PATTERNS: &str = include_str!("../../../Ghidra/Processors/x86/data/patterns/x86-64gcc_patterns.xml");

/// The function start patterns of ghidra-allegrex (`rust/processors/Allegrex/NOTICE`), read as
/// data at build time
const ALLEGREX_PATTERNS: &str = include_str!("../../processors/Allegrex/data/patterns/Allegrex_patterns.xml");

/// The function start patterns of PowerPC:BE:*:* (patternconstraints.xml), read as data at build time
const PPC_BE_PATTERNS: &str = include_str!("../../../Ghidra/Processors/PowerPC/data/patterns/PPC_BE_patterns.xml");

/// What a pattern of a Function Start Search file does where it matches (FunctionStartAnalyzer's
/// match actions): `<funcstart/>`, `<funcstart after="defined" .../>`, `<codeboundary/>`,
/// `<possiblefuncstart/>`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum StartAct {
    Func,
    FuncAfterDefined,
    Boundary,
    PossibleFunc,
    /// `<possiblefuncstart after="defined" .../>` (AARCH64_LE_patterns.xml)
    PossibleFuncAfterDefined,
    /// no action: the patterns of aarch64-pltThunks.xml, which their analyzer applies itself
    Nothing,
}

/// The actions of one pattern, in the file's order: an optional `<codeboundary/>`, then at most
/// one `<funcstart/>` or `<possiblefuncstart/>` with its attributes
/// (FunctionStartAction.restoreXmlAttributes, FunctionStartAnalyzer.java:564-679).
#[derive(Clone, Copy, Debug)]
struct StartActs {
    kind: StartAct,
    /// a `<codeboundary/>` stands before the function action
    boundary: bool,
    /// `validcode="N"`: that many instructions must decode in a row from the match
    /// (validCodeMin, and validCodeMax with it); 0 for none
    validcode: u32,
    /// `validcode="function"`: only at the entry of a function (validFunction)
    valid_function: bool,
    /// `thunk="true"`: the function there becomes a thunk (isThunk)
    thunk: bool,
}

/// AARCH64_LE_patterns.xml, the pattern file of AARCH64:*:64:* (patternconstraints.xml), read as
/// data at build time
const AARCH64_PATTERNS: &str = include_str!("../../../Ghidra/Processors/AARCH64/data/patterns/AARCH64_LE_patterns.xml");

/// aarch64-pltThunks.xml, the patterns of AARCH64PltThunkAnalyzer, read as data at build time
const AARCH64_PLT_PATTERNS: &str = include_str!("../../../Ghidra/Processors/AARCH64/data/aarch64-pltThunks.xml");

/// A `<patternpairs>` set (prepatterns end right before the candidate), or a `<pattern>`: no
/// prepatterns and no bit counts.
#[derive(Debug)]
struct StartSet {
    total: u32,
    post: u32,
    pres: Vec<Vec<(u8, u8)>>,
    posts: Vec<Vec<(u8, u8)>>,
    act: StartActs,
}

impl StartSet {
    /// PatternPairSet.createFinalPatterns (PatternPairSet.java:73-91): a prepattern and a
    /// postpattern make a pattern when the postpattern has `post` fixed bits and both `total`.
    fn hit(&self, d: &[u8], o: usize) -> bool {
        let bits = |p: &[(u8, u8)]| p.iter().map(|&(_, m)| m.count_ones()).sum::<u32>();
        let posts = || self.posts.iter().filter(|p| matches(&d[o..], p) && bits(p) >= self.post);
        if self.pres.is_empty() {
            return posts().next().is_some();
        }
        self.pres
            .iter()
            .filter(|p| o >= p.len() && matches(&d[o - p.len()..o], p))
            .any(|pre| posts().any(|post| bits(pre) + bits(post) >= self.total))
    }
}

/// DittedBitSequence.initFromDittedStringData (DittedBitSequence.java:365-460): words of hex
/// digits after `0x`, or of bits; a `.` is a nibble or a bit that is not tested.
fn ditted(text: &str) -> Result<Vec<(u8, u8)>, String> {
    let bad = || format!("bad ditted bit sequence: {text}");
    let mut out = Vec::new();
    for word in text.split_whitespace() {
        let (digits, width) = match word.strip_prefix("0x") {
            Some(hex) => (hex, 4),
            None => (word, 1),
        };
        let per_byte = 8 / width;
        if digits.len() % per_byte != 0 {
            return Err(bad());
        }
        for chunk in digits.as_bytes().chunks(per_byte) {
            let (mut value, mut mask) = (0u8, 0u8);
            for &c in chunk {
                let (v, m) = match c {
                    b'.' => (0, 0),
                    _ => ((c as char).to_digit(1 << width).ok_or_else(bad)? as u8, (1u8 << width) - 1),
                };
                (value, mask) = (value << width | v, mask << width | m);
            }
            out.push((value, mask));
        }
    }
    Ok(out)
}

/// Pattern.readPatterns on a pattern file: its `<patternpairs>` and `<pattern>` elements. An
/// action or a rule other than the three of `StartAct` is an error (not ported).
fn start_patterns(xml: &str) -> Result<Vec<StartSet>, String> {
    // without the comments
    let mut text = String::new();
    let mut rest = xml;
    while let Some((before, after)) = rest.split_once("<!--") {
        text.push_str(before);
        rest = after.split_once("-->").ok_or("pattern file: a comment does not end")?.1;
    }
    text.push_str(rest);
    // a `#` starts a comment to the end of its line (aarch64-pltThunks.xml)
    let datas = |s: &str| -> Result<Vec<Vec<(u8, u8)>>, String> {
        s.split("<data>")
            .skip(1)
            .map(|d| {
                let d = d.split_once("</data>").map_or(d, |(d, _)| d);
                ditted(&d.lines().map(|l| l.split_once('#').map_or(l, |(l, _)| l)).collect::<Vec<_>>().join(" "))
            })
            .collect()
    };
    let attr = |tag: &str, name: &str| -> Option<u32> {
        tag.split_once(&format!("{name}=\""))?.1.split_once('"')?.0.parse().ok()
    };
    let act = |s: &str| -> Result<StartActs, String> {
        let tags: Vec<&str> = s.split('<').skip(1).filter(|t| !t.starts_with("data>") && !t.starts_with('/')).collect();
        let bad = || format!("pattern file: not ported: the actions {tags:?}");
        let boundary = tags.iter().any(|t| t.starts_with("codeboundary"));
        let funcs: Vec<&str> = tags.iter().copied().filter(|t| !t.starts_with("codeboundary")).collect();
        let mut acts = StartActs {
            kind: if boundary { StartAct::Boundary } else { StartAct::Nothing },
            boundary,
            validcode: 0,
            valid_function: false,
            thunk: false,
        };
        let tag = match funcs.as_slice() {
            [] => return Ok(acts),
            [t] => t.trim_end().trim_end_matches('>').trim_end().trim_end_matches('/'),
            _ => return Err(bad()),
        };
        let (name, attrs) = tag.split_once(char::is_whitespace).unwrap_or((tag, ""));
        let mut after = false;
        for kv in attrs.split_whitespace() {
            let (k, v) = kv.split_once('=').ok_or_else(bad)?;
            match (k, v.trim_matches('"')) {
                ("after", "defined") => after = true,
                ("validcode", "function") => acts.valid_function = true,
                ("validcode", n) => acts.validcode = n.parse().map_err(|_| bad())?,
                // the default (FunctionStartAnalyzer.java:209)
                ("contiguous", "true") => {}
                ("thunk", _) => acts.thunk = true,
                // PPC_BE_patterns.xml: the label of a `<possiblefuncstart/>` with
                // `validcode="function"`; not applied (`start_search_mips`)
                ("label", _) => {}
                _ => return Err(bad()),
            }
        }
        acts.kind = match (name, after) {
            ("funcstart", false) => StartAct::Func,
            ("funcstart", true) => StartAct::FuncAfterDefined,
            ("possiblefuncstart", false) => StartAct::PossibleFunc,
            ("possiblefuncstart", true) => StartAct::PossibleFuncAfterDefined,
            _ => return Err(bad()),
        };
        Ok(acts)
    };
    let mut sets = Vec::new();
    let mut rest = text.as_str();
    loop {
        let pairs = rest.find("<patternpairs");
        let single = rest.find("<pattern>");
        match (pairs, single) {
            (Some(p), s) if s.is_none_or(|s| p < s) => {
                let (block, after) =
                    rest[p..].split_once("</patternpairs>").ok_or("pattern file: <patternpairs> does not end")?;
                let head = block.split_once('>').map_or("", |(h, _)| h);
                let (pre, post) = block.split_once("<postpatterns>").ok_or("pattern file: no <postpatterns>")?;
                let post = post.split_once("</postpatterns>").map_or(post, |(p, _)| p);
                sets.push(StartSet {
                    total: attr(head, "totalbits").ok_or("pattern file: no totalbits")?,
                    post: attr(head, "postbits").ok_or("pattern file: no postbits")?,
                    pres: datas(pre)?,
                    posts: datas(post)?,
                    act: act(post)?,
                });
                rest = after;
            }
            (_, Some(s)) => {
                let (block, after) =
                    rest[s + 9..].split_once("</pattern>").ok_or("pattern file: <pattern> does not end")?;
                sets.push(StartSet { total: 0, post: 0, pres: Vec::new(), posts: datas(block)?, act: act(block)? });
                rest = after;
            }
            _ => return Ok(sets),
        }
    }
}

impl Analysis {
    pub fn is_text(&self, a: u32) -> bool {
        a >= self.text_start && a < self.text_end
    }

    fn is_code(&self, img: &Image, a: u32) -> bool {
        a >= self.code_lo && a < self.code_hi && img.block_of(a).is_some_and(|s| s.exec)
    }

    /// Discover code and functions from exports, the entry point, RTTI vftables, call targets,
    /// prologue patterns and far jumps, then compute function bodies. `extra` entries are
    /// disassembled and made functions too; with `exact`, they are the whole function set.
    pub fn run(img: &Image, sl: &Sleigh, extra: &[u32], exact: bool) -> Result<Analysis, String> {
        let text = img.section(".text").ok_or("no .text section")?;
        let exec = || img.sections.iter().filter(|s| s.exec);
        let mut an = Analysis {
            text_start: text.addr,
            text_end: text.addr + text.data.len() as u32,
            code_lo: exec().map(|s| s.addr).min().unwrap_or(0),
            code_hi: exec().map(|s| s.addr + s.data.len() as u32).max().unwrap_or(0),
            insns: BTreeMap::new(),
            tables: HashMap::new(),
            funcs: BTreeSet::new(),
            noreturn: HashSet::new(),
            fallthru: HashSet::new(),
            slot_jumps_inside: HashSet::new(),
            pic_switch_misses: BTreeSet::new(),
            mips_switch_misses: BTreeSet::new(),
            aarch64_switch_misses: BTreeSet::new(),
            computed_calls: BTreeSet::new(),
            possible_starts: BTreeSet::new(),
            start_after_defined: BTreeSet::new(),
            bodies: BTreeMap::new(),
            table_slots: BTreeMap::new(),
            frame_refs: Vec::new(),
            vf_slots: BTreeMap::new(),
            fpu_ip: None,
            purge: HashMap::new(),
            callee_purges: HashMap::new(),
            fixups: HashMap::new(),
            reg_space: 0,
            width: 4,
            sp: 0x10,
            killed: vec![0, 4, 8],
            stackshift: None,
            overrides: HashMap::new(),
            fixed_bodies: BTreeMap::new(),
            thunks: HashMap::new(),
            thunk_of: BTreeMap::new(),
            ext_thunks: HashMap::new(),
            body_owner: HashMap::new(),
            warnings: Vec::new(),
            wide_flows: Default::default(),
        };
        let (rs, list) = sl.registers();
        an.fpu_ip = list.iter().find(|r| r.0 == "FPUInstructionPointer").map(|r| (rs, r.1));
        an.reg_space = rs;
        if img.elf64 || img.ppc {
            // the fold of x86-64: 8-byte registers, RSP, and the `<killedbycall>` registers of
            // x86-64-gcc.cspec's default prototype (x86win.cspec's EAX, ECX, EDX for the PE)
            let reg = |n: &str| list.iter().find(|r| r.0 == n).map(|r| r.1).ok_or(format!("no register {n}"));
            // ARM: the same fold with 4-byte registers, `sp` and ARM.cspec's default prototype
            an.width = if img.ppc || img.arm { 4 } else { 8 };
            // AArch64: the same fold with `sp` and the `<killedbycall>` registers of
            // AARCH64.cspec's default prototype (`__cdecl`: extrapop 0, stackshift 0)
            // PowerPC: the same fold with 4-byte registers, `r1` and the `<killedbycall>`
            // registers of ppc_32.cspec's default prototype (`__stdcall`: extrapop 0, stackshift 0)
            let (cspec, name, sp) = match (img.aarch64, img.ppc) {
                _ if img.arm => (ARM_CSPEC, "ARM.cspec", "sp"),
                (true, _) => (AARCH64_CSPEC, "AARCH64.cspec", "sp"),
                (_, true) => (PPC32_CSPEC, "ppc_32.cspec", "r1"),
                _ => (X86_64_GCC_CSPEC, "x86-64-gcc.cspec", "RSP"),
            };
            an.sp = reg(sp)?;
            let root = crate::xml::parse(cspec).map_err(|e| format!("{name}: {e}"))?;
            let proto = root
                .kid("default_proto")
                .and_then(|d| d.kid("prototype"))
                .ok_or(format!("{name}: no default prototype"))?;
            let killed =
                proto.kid("killedbycall").map(|k| k.kids_named("register").collect::<Vec<_>>()).unwrap_or_default();
            an.stackshift = (proto.attr("extrapop") != Some("unknown"))
                .then(|| proto.attr("stackshift").and_then(|s| s.parse().ok()))
                .flatten();
            an.killed.clear();
            for r in killed {
                let (off, size) = list
                    .iter()
                    .find(|x| Some(x.0) == r.attr("name"))
                    .map(|x| (x.1, x.2))
                    .ok_or(format!("{name}: unknown killedbycall register"))?;
                // the vector registers lie past the integer ones the fold keeps (PowerPC: `f1`
                // is 8 bytes, a float register)
                if size == an.width {
                    an.killed.push(off);
                }
            }
            // NoReturnFunctionAnalyzer with ElfFunctionsThatDoNotReturn: a symbol whose name,
            // leading '_'s stripped, is on the list (or starts with a name ending in '*')
            let names: Vec<&str> =
                ELF_NORETURN.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).collect();
            let listed = |n: &str| {
                let n = n.trim_start_matches('_');
                names.iter().any(|&l| l == n || l.strip_suffix('*').is_some_and(|p| n.starts_with(p)))
            };
            let named = img.imports.iter().map(|(&s, (_, n))| (s, n)).chain(img.elf_funcs.iter().map(|(a, n)| (*a, n)));
            an.noreturn.extend(named.filter(|(_, n)| listed(n)).map(|(a, _)| a).collect::<Vec<_>>());
            an.warnings.push(
                if img.arm {
                    "not ported for ARM: Function Start Search (ARM_LE_patterns.xml, ARM_switch_patterns.xml), the ARM constant analyzer (ArmAnalyzer: the TMode of a `bx`/`blx` through a register, `ldr pc`, the `tbb`/`tbh` and `add pc` switch tables), the thunk patterns of the PLT stubs (a stub is a function only where a call names it, and no thunk), code pointers in data with the Thumb bit, the GCC exception tables, Function ID, DWARF"
                } else if img.ppc {
                    "not ported for PowerPC: Function Start Search's `<pattern>`s (PPC_BE_patterns.xml: `after=\"defined\"`, the `blrl` label, the PLT thunks; its two `<patternpairs>` are searched), the decompiler's jump-table recovery (the cases of a `bctr` are not followed), the PowerPC address analyzer's references and computed calls (`lis`/`addi` pairs, `bctrl`) with the code Java disassembles at a pointer they lead to, the thunks of the PLT call stubs (a stub is a function only where a call names it), the pointers and references the Reference analyzer and Create Address Tables make in data (runs of 2+ code pointers stand in for the tables' disassembly), PowerPC_ElfExtension's `get_pc_thunk_lr` function at the `blrl` of `.got`, GCC Exception Handlers' call sites and landing pads (their disassembly and protected locations; the disassembly at the FDEs and the references to code are made), Function ID, DWARF"
                } else if img.aarch64 {
                    "not ported for AArch64: the constant analyzer's references and computed calls (`adrp` pairs, `blr`), the GCC exception tables but the disassembly at each FDE's PcBegin, Function ID, DWARF"
                } else {
                    "not ported for x86-64: Function ID, the PLT markup, the EXTERNAL block (in the facts only), DWARF; the X86 Function Callee Purge analyzer does not run on 64-bit (Java's canAnalyze)"
                }
                .into(),
            );
            if img.unapplied_relocs > 0 {
                an.warnings.push(format!("not ported: {} ELF dynamic relocations not applied", img.unapplied_relocs));
            }
        }
        if img.mips {
            // the fold of MIPS32: `sp`, and the `<killedbycall>` registers of the default
            // prototype of ghidra-allegrex's allegrex.cspec (`at`, `v0`, `v1`; its `f0` and `f1`
            // are float registers, which hold no address), whose extrapop and stackshift are 0.
            // lean: the three names are written here, the cspec is not in this repo (MIPS-4
            // copies it); then read them from it as x86-64's are
            let reg = |n: &str| list.iter().find(|r| r.0 == n).map(|r| r.1).ok_or(format!("no register {n}"));
            an.sp = reg("sp")?;
            an.killed = vec![reg("at")?, reg("v0")?, reg("v1")?];
            an.stackshift = Some(0);
            an.warnings.push(
                "not ported for MIPS: the decompiler's jump-table recovery (a pattern stands in), the gp value and the t9 assumption of the MIPS address analyzer (gp stays unknown, so a gp-relative reference is not made), Function ID"
                    .into(),
            );
            an.warnings.extend(img.psp_notes.iter().map(|n| format!("PSP module tables: {n}")));
        }
        // not on a PRX: Java reads no import of one, so no stub is no-return there by its name
        for (slot, (_, name)) in img.imports.iter().filter(|_| !img.elf64 && !img.mips && !img.ppc) {
            if KNOWN_NORETURN.contains(&name.as_str()) {
                an.noreturn.insert(*slot);
            }
        }
        // PowerPC: the pointers the ELF loader made of the `.got*` entries are pointer data, and
        // GCC Exception Handlers' references to code are the listing's (Repair Flow Damage goes
        // by both); the analyzer's disassembly is its task below.
        // lean: on PowerPC only. Java has the same markup and analyzer on an x86-64 or AArch64
        // ELF. Upgrade: both there too, measured on their samples
        let frames = if img.ppc { crate::gccexcept::frames(img) } else { Default::default() };
        if img.ppc {
            an.table_slots.extend(img.elf_pointers.iter().copied());
            let narrow = |&(from, to): &(u64, u64)| -> Option<(u32, u32)> {
                Some((u32::try_from(from).ok()?, u32::try_from(to).ok()?))
            };
            an.frame_refs.extend(frames.table.iter().filter_map(narrow).map(|(f, t)| (f, t, true)));
            an.frame_refs.extend(frames.pc_begins.iter().filter_map(narrow).map(|(f, t)| (f, t, false)));
            an.warnings.push(format!(
                "GCC Exception Handlers (GccExceptionAnalyzer): {} FDEs to disassemble at, {} entries in `.eh_frame_hdr`'s table, {} `.got*` pointers of the loader{}",
                frames.starts.len(),
                frames.table.len(),
                img.elf_pointers.len(),
                frames.stopped.as_ref().map(|e| format!("; the reading stopped: {e}")).unwrap_or_default()
            ));
        }
        let mut seeds: Vec<u32> = img
            .elf_funcs
            .iter()
            .chain(&img.exports)
            .map(|e| e.0)
            .chain(img.entry)
            .chain(extra.iter().copied())
            .collect();
        seeds.retain(|&a| an.is_code(img, a));
        // RTTI vftable slots: the RTTI analyzer (599) makes a function of each
        // (`EHDataTypeUtilities.createFunctionIfNeeded`); MSVC's, so not on ELF
        let mut rtti = Vec::new();
        let tables = if img.elf64 || img.mips || img.ppc { BTreeMap::new() } else { crate::scripts::vftables(img) };
        for &v in tables.keys() {
            for i in 0..4096 {
                match img.read_u32(v + 4 * i) {
                    Some(t) if an.is_code(img, t) && (i == 0 || !tables.contains_key(&(v + 4 * i))) => rtti.push(t),
                    _ => break,
                }
            }
        }
        let mut p = sl.new_parse();
        // 1: instruction start, 2: inside an instruction, 3: switch table
        let mut owner = vec![0u8; (an.code_hi - an.code_lo) as usize];
        let mut queue: Vec<u32> = Vec::new();
        let mut tables_queue: Vec<u32> = Vec::new();
        // Create Address Tables on x86-64 and MIPS (x86-32: `address_tables`, in its task):
        // runs of 2+ code pointers in data are disassembled after
        // everything else, without making functions. (Making functions of lone pointers or of
        // referenced tables matched Ghidra worse: more extra functions than found ones.)
        let w = img.ptr_size() as usize;
        for sec in img.sections.iter().filter(|s| !s.exec && s.name != "Headers") {
            let mut run = Vec::new();
            for o in (0..sec.data.len().saturating_sub(w - 1) + w).step_by(w) {
                let word = sec.data.get(o..o + w);
                // a PowerPC image's words are big endian
                let t = match img.ppc {
                    true => word.and_then(|b| b.try_into().ok()).map(u32::from_be_bytes),
                    false => word.and_then(ptr_value),
                };
                let t = t.unwrap_or(0);
                if an.is_code(img, t) {
                    run.push(t);
                    continue;
                }
                if run.len() >= 2 {
                    tables_queue.extend(&run);
                }
                run.clear();
            }
        }
        // Discovery's analyzers, run by Ghidra's task queue at Ghidra's priorities. Disassembly
        // and Subroutine References (a function at each call target) are `descend`, inside the
        // analyzer that brings the code.
        #[derive(Clone, Copy)]
        enum Task {
            EhFrames,
            EntryPoints,
            StartSearch,
            Rtti,
            AddressTables,
            StartSearchAfterData,
            StartSearchAfterCode,
            SharedReturns,
            SlotJumps,
            Purge,
            StartDelayed,
            Constants,
            Reference,
        }
        let analyzer = |name, kind, priority, id| Analyzer { name, kind, priority, id };
        let mut analyzers = vec![
            // Not Java's analyzers, the old discovery at their priorities (to port):
            // - Disassemble Entry Points: EntryPointAnalyzer's do-later set (suspect entries,
            //   REFERENCE_ANALYSIS.before()) is not modelled; all seeds go in at 200.
            // - Function Start Search (402): one search, disassembly inline, skipping covered
            //   bytes and repeating until nothing is new; Java searches once and queues
            //   DisassembleCommand and CreateFunctionCmd at priority - 2 and - 1.
            // - Function Start Search After Data (898): the same full sweep, ignoring its set;
            //   Java's FunctionStartDataPostAnalyzer searches only the added data for the
            //   after="data" patterns, and its notify set here is the table targets, not new data.
            // with External Entry References: the seeds
            analyzer("Disassemble Entry Points", Kind::Byte, priority::BLOCK_ANALYSIS, Task::EntryPoints),
            analyzer("Function Start Search", Kind::Byte, priority::CODE_ANALYSIS + 2, Task::StartSearch),
            analyzer("RTTI Analyzer", Kind::Byte, priority::REFERENCE_ANALYSIS - 1, Task::Rtti),
            analyzer("Create Address Tables", Kind::Byte, priority::DATA_TYPE_PROPOGATION - 1, Task::AddressTables),
            analyzer(
                "Function Start Search After Data",
                Kind::Data,
                priority::DATA_TYPE_PROPOGATION - 2,
                Task::StartSearchAfterData,
            ),
            // CODE_ANALYSIS.before().before(): on each batch of functions added or with a changed body
            analyzer("Shared Return Calls", Kind::Function, priority::CODE_ANALYSIS - 2, Task::SharedReturns),
            analyzer("X86 Function Callee Purge", Kind::Function, priority::FUNCTION_ANALYSIS, Task::Purge),
            // ConstantPropagationAnalyzer (REFERENCE_ANALYSIS.before() x4) on each batch: only its
            // jumps through a pointer, with the thunks the Reference analyzer makes of them
            analyzer("Constant Reference Analyzer", Kind::Function, priority::REFERENCE_ANALYSIS - 4, Task::SlotJumps),
            // PossibleDelayedFunctionCreator (DATA_ANALYSIS.after(), FunctionStartAnalyzer.java:
            // 986-1010), which a Function Start Search schedules once on its
            // `<possiblefuncstart/>` matches (MIPS, and x86 with x86win_patterns.xml)
            analyzer("Function Start Search delayed", Kind::OneTime, priority::DATA_ANALYSIS + 1, Task::StartDelayed),
        ];
        // FunctionStartPostAnalyzer (FunctionStartPostAnalyzer.java:28-30,
        // DATA_TYPE_PROPOGATION.before().before()): the search again, over the instructions
        // added. It runs where a pattern must follow code (canAnalyze, hasCodeConstraints):
        // x86win_patterns.xml has `after="defined"`.
        // lean: not on x86-64, whose `<funcstart after="defined"/>` patterns are not applied
        // (`start_search_gcc64`). Upgrade: with those patterns
        let after_code = !img.elf64 && !img.mips && !img.ppc;
        // AArch64: AARCH64_LE_patterns.xml has `after="defined"` too; the instructions added
        // are tracked for it (`told`), the x86-32 Reference analyzer below does not run
        let told_code = after_code || img.aarch64;
        if told_code {
            analyzers.push(analyzer(
                "Function Start Search After Code",
                Kind::Instruction,
                priority::DATA_TYPE_PROPOGATION - 2,
                Task::StartSearchAfterCode,
            ));
        }
        if after_code {
            // OperandReferenceAnalyzer ("Reference", an INSTRUCTION_ANALYZER at
            // REFERENCE_ANALYSIS, OperandReferenceAnalyzer.java:133-138): on the instructions
            // each task added.
            // lean: not on x86-64, where the instructions added are not tracked (`told`) and
            // the pass after the queue (`disassemble` with constants) stands in. Upgrade: there too
            analyzers.push(analyzer("Reference", Kind::Instruction, priority::REFERENCE_ANALYSIS, Task::Reference));
        }
        // the Reference task's: the references of the instructions it has seen, and the code
        // pointers in data it has asked about
        let (mut op_refs, mut asked) = (Refs::default(), HashSet::new());
        // the instruction starts the instruction analyzers were told of (codeDefined)
        let mut told = vec![false; if told_code { (an.code_hi - an.code_lo) as usize } else { 0 }];
        if img.mips {
            // the Reference and Data Reference analyzers (REFERENCE_ANALYSIS, after the constants
            // of the address analyzer): on each batch of functions
            analyzers.push(analyzer("Reference", Kind::Function, priority::REFERENCE_ANALYSIS, Task::Constants));
        }
        if img.ppc {
            // GccExceptionAnalyzer, a byte analyzer at FORMAT_ANALYSIS.after().after()
            // (GccExceptionAnalyzer.java:63-68)
            analyzers.push(analyzer(
                "GCC Exception Handlers",
                Kind::Byte,
                priority::FORMAT_ANALYSIS + 2,
                Task::EhFrames,
            ));
        }
        let mut mgr = Manager::new(analyzers);
        // ElfDefaultGotPltMarkup.processPLTSection at load: `.plt` past its first 16 bytes is
        // disassembled, following flows, from each byte no instruction covers yet; the first
        // address that decodes nothing ends it (processLinkageTable). No function is made.
        if let Some(plt) = img.section(".plt").filter(|s| img.elf64 && s.exec && s.data.len() > 16) {
            // ARM: the whole section (processPLTSection: no pointers skipped for EM_ARM)
            let (mut a, end) = (plt.addr + if img.arm { 0 } else { 16 }, plt.addr + plt.data.len() as u32);
            while a < end {
                queue.push(a);
                an.descend(img, sl, &mut p, &mut owner, &mut queue, &mut Vec::new());
                if owner[(a - an.code_lo) as usize] == 0 {
                    break;
                }
                while a < end && owner[(a - an.code_lo) as usize] != 0 {
                    a += 1;
                }
            }
        }
        // AARCH64 ELF PLT Thunks (a byte analyzer at FORMAT_ANALYSIS: the first to run), and
        // the patterns of Function Start Search
        // PcBegin of each FDE, for `start_hits_aarch64`
        let mut eh_starts: HashSet<u32> = HashSet::new();
        let a64_sets = if img.aarch64 { start_patterns(AARCH64_PATTERNS)? } else { Vec::new() };
        if img.aarch64 {
            let made = an.plt_thunks(img)?;
            mgr.notify(Kind::Function, &made);
            // GCC Exception Handlers (FORMAT_ANALYSIS.after().after()): the code at each FDE's
            // PcBegin is disassembled where no function is (FrameDescriptionEntry.java:471-477);
            // no function is made there.
            // lean: only this of the analyzer, and only on AArch64 (x86-64: gccexcept.rs, "Not
            // ported"); the call sites and landing pads of an LSDA are not disassembled
            // (GccExceptionAnalyzer.java:226, 232). Upgrade: on x86-64 too, with those
            match crate::gccexcept::pc_begins(img) {
                Ok(starts) => {
                    for a in starts.into_iter().filter_map(|a| u32::try_from(a).ok()) {
                        eh_starts.insert(a);
                        if !an.bodies.contains_key(&a) {
                            queue.push(a);
                            an.descend(img, sl, &mut p, &mut owner, &mut queue, &mut Vec::new());
                        }
                    }
                }
                Err(e) => an.warnings.push(format!("GCC exception tables: {e}")),
            }
        }
        mgr.notify(Kind::Byte, &exec().map(|s| s.addr).collect());
        // with `exact`, only the given functions are made (CreateFunctionCmd)
        let allowed: Option<HashSet<u32>> = exact.then(|| extra.iter().copied().collect());
        // the non-returning functions the bodies go by (FindNoReturnFunctionsAnalyzer's side);
        // discovery's disassembly goes by `an.noreturn`, the imports'
        let mut body_noreturn = an.noreturn.clone();
        // the instructions the no-return analyzer looked at, and INT3 (checkNonReturningIndicators)
        let mut noreturn_seen = HashSet::new();
        let int3 = |a: u32| {
            !img.mips
                && !img.aarch64
                && !img.ppc
                && !img.arm
                && img.block_of(a).is_some_and(|s| s.data[(a - s.addr) as usize] == 0xcc)
        };
        let mut repair = repair::RepairCounts::default();
        while let Some((task, set)) = mgr.next_task() {
            let mut data = BTreeSet::new();
            // (thunk, target) of SlotJumps: the target is made with the task's new functions
            let mut slot_thunks = Vec::new();
            match task {
                Task::EntryPoints => {
                    for &s in &seeds {
                        an.funcs.insert(s);
                        queue.push(s);
                    }
                    an.descend(img, sl, &mut p, &mut owner, &mut queue, &mut Vec::new());
                }
                // FrameDescriptionEntry.create (467-477): AutoAnalysisManager.disassemble at each
                // FDE's PcBegin where the loader made no function. No function is made there
                // (Subroutine References makes one at each call of the new code).
                // lean: one descent over all of them; Java queues a DisassembleCommand an FDE,
                // run in `.eh_frame`'s order after the analyzer. Upgrade: background commands
                Task::EhFrames => {
                    let code = frames.starts.iter().filter_map(|&a| u32::try_from(a).ok());
                    let mut starts: Vec<u32> =
                        code.filter(|&a| an.is_code(img, a) && img.elf_funcs.iter().all(|f| f.0 != a)).collect();
                    // `descend` takes the last first
                    starts.reverse();
                    queue.append(&mut starts);
                    an.descend(img, sl, &mut p, &mut owner, &mut queue, &mut Vec::new());
                }
                Task::Rtti => {
                    for &s in &rtti {
                        an.funcs.insert(s);
                        queue.push(s);
                    }
                    an.descend(img, sl, &mut p, &mut owner, &mut queue, &mut Vec::new());
                }
                // x86-32: AddressTableAnalyzer.added and processAddressTable
                // (AddressTableAnalyzer.java:147-300) over every block: each table
                // (`address_tables`: AddressTable.getEntry, checkTable) becomes pointers, and
                // the entries of a table that is all valid code are disassembled
                // (getFunctionEntries, mgr.disassemble). The pointers are data the Data
                // Reference analyzer sees (DataOperandReferenceAnalyzer): the code one points
                // to is disassembled where isValidSubroutine(target, true) accepts it
                // (`pointer_targets`), so a table of name and function pairs reaches its
                // functions' code. No function is made at either ("Never make functions from
                // address tables"); the calls in the new code make theirs.
                // lean: one pass over all tables, then the disassembly; Java makes one table a
                // turn, queues its disassembly at 899 and comes back for the rest of its set
                // (scheduleOneTimeAnalysis), and Data Reference runs at 602 in between.
                // Upgrade: background commands in the queue, and one table a turn
                Task::AddressTables if after_code => {
                    op_refs.dests.extend(an.table_slots.values());
                    let mut targets = an.address_tables(img, sl, &mut p, &mut owner, &mut op_refs);
                    targets.extend(an.pointer_targets(img, sl, &mut p, &owner, &op_refs, &BTreeSet::new(), &mut asked));
                    targets.retain(|&t| owner[(t - an.code_lo) as usize] == 0);
                    data.extend(&targets);
                    queue.append(&mut targets);
                    an.descend(img, sl, &mut p, &mut owner, &mut queue, &mut Vec::new());
                }
                // x86-64 and MIPS, not Java's (to port): the runs of 2+ code pointers. The
                // tables come after everything the seeds reach, so stray pointers cannot
                // claim their bytes
                Task::AddressTables => {
                    data.extend(&tables_queue);
                    queue.append(&mut tables_queue);
                    an.descend(img, sl, &mut p, &mut owner, &mut queue, &mut Vec::new());
                }
                // AArch64, AARCH64_LE_patterns.xml. Function Start Search (402): one search of the
                // executable blocks, as the program is then. After Code (898,
                // FunctionStartPostAnalyzer: the file has `after="defined"`): the search again
                // at the instructions added.
                // lean: After Data (FunctionStartDataPostAnalyzer, on data added) does not run:
                // no analyzer here defines data in an AArch64 executable block
                Task::StartSearchAfterData if img.aarch64 => {}
                Task::StartSearch | Task::StartSearchAfterCode if img.aarch64 => {
                    let (addrs, pure): (Vec<u32>, _) = match task {
                        Task::StartSearch => {
                            (exec().flat_map(|s| s.addr..s.addr + s.data.len() as u32).collect(), HashSet::new())
                        }
                        _ => (set.iter().copied().collect(), an.pure_data_refs()),
                    };
                    let hits =
                        an.start_hits_aarch64(img, sl, &mut p, &owner, &a64_sets, addrs.into_iter(), &pure, &eh_starts);
                    an.start_apply(img, sl, &mut p, &mut owner, &mut queue, hits, false);
                    mgr.notify(Kind::OneTime, &an.possible_starts);
                }
                // PPC_BE_patterns.xml has no after="data" pattern either
                Task::StartSearchAfterData if img.ppc => {}
                // PowerPC: the two `<patternpairs>` of PPC_BE_patterns.xml (`<possiblefuncstart/>`);
                // its `<pattern>`s are not applied (`start_search_mips`)
                Task::StartSearch if img.ppc => {
                    an.start_search_mips(PPC_BE_PATTERNS, img, sl, &mut p, &mut owner, &mut queue)?;
                    mgr.notify(Kind::OneTime, &an.possible_starts);
                }
                // ARM: ARM_LE_patterns.xml is not ported
                Task::StartSearch | Task::StartSearchAfterData if img.arm => {}
                // x86win_patterns.xml is the PE's, x86-64gcc_patterns.xml the ELF's
                Task::StartSearch | Task::StartSearchAfterData if img.elf64 => {
                    an.start_search_gcc64(img, sl, &mut p, &mut owner, &mut queue)?
                }
                Task::StartSearchAfterData if img.elf64 => {}
                // Allegrex_patterns.xml has no after="data" pattern
                Task::StartSearchAfterData if img.mips => {}
                Task::StartSearch if img.mips => {
                    an.start_search_mips(ALLEGREX_PATTERNS, img, sl, &mut p, &mut owner, &mut queue)?;
                    mgr.notify(Kind::OneTime, &an.possible_starts);
                }
                Task::StartSearchAfterCode if !after_code => {}
                // MIPS: the code Java disassembles at the code addresses instructions make
                // (`lui`/`addiu` pairs: callbacks) and at pointers in data, by `disassemble`'s
                // rules; no function is made there, but its calls make theirs. Then the functions
                // at the `jalr` targets the constants of the whole functions give.
                // lean: each turn runs `disassemble` and its constant propagation over the whole
                // program, not over the task's set; a few turns on BOOT.BIN. Upgrade: the walks
                // of `propagate` on the batch's functions only
                Task::Constants => {
                    an.disassemble(img, sl, &[], true);
                    for (&a, i) in &an.insns {
                        let o = (a - an.code_lo) as usize;
                        owner[o] = 1;
                        owner[o + 1..o + i.len as usize].fill(2);
                    }
                    for t in std::mem::take(&mut an.computed_calls) {
                        an.funcs.insert(t);
                        queue.push(t);
                    }
                    an.descend(img, sl, &mut p, &mut owner, &mut queue, &mut Vec::new());
                }
                // x86-32: OperandReferenceAnalyzer.added (OperandReferenceAnalyzer.java:
                // 236-520) over the instructions added. The code at a code constant is
                // disassembled where `operand_targets` accepts it; a data word an instruction
                // refers to is a pointer whose code is disassembled where `pointer_targets`
                // accepts it (checkForPointer, then DataOperandReferenceAnalyzer). No function
                // is made there (`createFunctions` does nothing); the calls in the new code
                // make theirs, and the new instructions come back to the instruction analyzers
                // (this one, After Code).
                // lean: Java queues the disassembly and the Data Reference analyzer at
                // REFERENCE_ANALYSIS.after().after(); both run inside this task, since the
                // queue has no background commands and no analyzer here lies between 600 and
                // 602. The references are the local fold's: the constant analyzer's
                // (`propagate`) and `address_tables` still come after the queue, in
                // `disassemble`. Upgrade: background commands; `propagate` in the queue
                Task::Reference => {
                    op_refs.dests.extend(an.table_slots.values());
                    let log: Vec<u32> = set.iter().copied().collect();
                    // checkedTargets is the call's own
                    let targets =
                        an.operand_targets(img, sl, &mut p, &mut owner, &mut op_refs, &mut HashSet::new(), &log);
                    let slots: BTreeSet<u32> =
                        log.iter().filter_map(|a| an.insns.get(a)).flat_map(|i| i.refs.iter().copied()).collect();
                    // `descend` takes the last first: the code constants' targets in the order
                    // found, then the pointers'
                    queue.extend(an.pointer_targets(img, sl, &mut p, &owner, &op_refs, &slots, &mut asked));
                    queue.extend(targets.into_iter().rev());
                    an.descend(img, sl, &mut p, &mut owner, &mut queue, &mut Vec::new());
                }
                Task::StartDelayed => {
                    // no function where a conditional reference comes in, or inside a function
                    let cond: HashSet<u32> =
                        an.insns.values().filter(|i| i.flow == Flow::CondJump).filter_map(|i| i.target).collect();
                    let new: Vec<u32> = set
                        .iter()
                        .copied()
                        .filter(|a| an.insns.contains_key(a) && !an.body_owner.contains_key(a) && !cond.contains(a))
                        .collect();
                    an.funcs.extend(new);
                }
                // x86win_patterns.xml. Function Start Search: one search of the executable
                // blocks, as the program is before any of its matches is disassembled
                Task::StartSearch => {
                    let all = exec().flat_map(|s| s.addr..s.addr + s.data.len() as u32);
                    let hits = an.start_hits_x86(img, &owner, all, &HashSet::new());
                    an.start_apply(img, sl, &mut p, &mut owner, &mut queue, hits, true);
                    mgr.notify(Kind::OneTime, &an.possible_starts);
                }
                Task::StartSearchAfterCode => {
                    let hits = an.start_hits_x86(img, &owner, set.iter().copied(), &an.pure_data_refs());
                    an.start_apply(img, sl, &mut p, &mut owner, &mut queue, hits, false);
                    mgr.notify(Kind::OneTime, &an.possible_starts);
                }
                Task::StartSearchAfterData => an.start_search(img, sl, &mut p, &mut owner, &mut queue),
                Task::SharedReturns => an.shared_returns(&set),
                Task::SlotJumps => slot_thunks = an.slot_jumps(img, sl, &mut p, &mut owner, &set),
                // X86FunctionPurgeAnalyzer.canAnalyze: 32-bit only
                Task::Purge if img.elf64 || img.mips || img.ppc => {}
                Task::Purge => an.callee_purge(img, &set, &body_noreturn),
            }
            mgr.notify(Kind::Data, &data);
            // CreateFunctionCmd on the functions the task found, in address order, then the
            // no-return repairs. AutoAnalysisManager sends FUNCTION_ADDED and
            // FUNCTION_BODY_CHANGED alike to functionDefined: the function analyzers get the
            // functions made and the ones whose body was set (the purge sets none)
            if !matches!(task, Task::Purge) {
                let known = std::mem::replace(&mut an.noreturn, std::mem::take(&mut body_noreturn));
                let mut defined = BTreeSet::new();
                let new: Vec<u32> = an.funcs.iter().copied().filter(|f| !an.bodies.contains_key(f)).collect();
                for f in new {
                    if an.create_function(f, allowed.as_ref(), &mut Vec::new(), &mut defined) && img.aarch64 {
                        an.pattern_thunk(img, &a64_sets, f);
                    }
                }
                // CreateFunctionCmd again on the function, now a thunk (functionDefined)
                for (f, t) in slot_thunks {
                    if an.bodies.contains_key(&t) && an.thunked_end(t) != f {
                        an.thunk_of.insert(f, t);
                        defined.insert(f);
                    }
                }
                let mut found = an.find_noreturn(&mut defined, &mut noreturn_seen, &int3);
                // Repair Flow Damage, then what its disassembly feeds: Subroutine References'
                // functions at the new calls, the no-return analyzer on the instructions
                // cleared, re-disassembled or handed to codeDefined
                let mut cx =
                    repair::Repair::new(img, sl, &mut p, &mut owner, allowed.as_ref(), &mut defined, &mut repair);
                while !found.is_empty() {
                    let before = an.funcs.clone();
                    let again = an.repair_flow_damage(&mut cx, &found)?;
                    if again.is_empty() {
                        break;
                    }
                    noreturn_seen.retain(|a| !again.contains(a));
                    let new: Vec<u32> =
                        an.funcs.difference(&before).copied().filter(|f| !an.bodies.contains_key(f)).collect();
                    for f in new {
                        an.create_function(f, allowed.as_ref(), &mut Vec::new(), cx.changed);
                    }
                    found = an.find_noreturn(cx.changed, &mut noreturn_seen, &int3);
                }
                body_noreturn = std::mem::replace(&mut an.noreturn, known);
                mgr.notify(Kind::Function, &defined);
            }
            // AutoAnalysisManager.codeDefined: the instructions the task added
            if told_code {
                let mut added = BTreeSet::new();
                for (o, (&b, t)) in owner.iter().zip(told.iter_mut()).enumerate() {
                    if b == 1 && !*t {
                        added.insert(an.code_lo + o as u32);
                    }
                    *t = b == 1;
                }
                mgr.notify(Kind::Instruction, &added);
            }
        }
        if exact {
            an.funcs = extra.iter().copied().filter(|a| an.insns.contains_key(a)).collect();
            an.bodies.retain(|f, _| an.funcs.contains(f));
        }
        an.noreturn = body_noreturn;
        if repair.runs > 0 {
            an.warnings.push(format!(
                "Repair Flow Damage (ClearFlowAndRepairCmd): {} runs, {} instructions cleared, {} functions removed, {} instructions disassembled again",
                repair.runs, repair.cleared, repair.removed, repair.redisassembled
            ));
        }
        if !repair.data.is_empty() {
            an.warnings.push(format!(
                "not ported: Repair Flow Damage clearing data (addDereferencedInstructionStarts): {} pointer data addresses (Create Address Tables, switch tables) only cleared code refers to, which Java clears",
                repair.data.len()
            ));
        }
        if !repair.data_refs.is_empty() {
            an.warnings.push(format!(
                "not modelled: Repair Flow Damage: {} addresses where a reference from a code pointer in data (outside Create Address Tables' runs; Java has it where it made pointer data) would change a prune, a dereferenced start or a block start",
                repair.data_refs.len()
            ));
        }
        if repair.unordered > 0 {
            an.warnings.push(format!(
                "not ported: Repair Flow Damage: {} subroutines whose new functions Java makes in a treeified HashSet bucket's order (address order here)",
                repair.unordered
            ));
        }
        if !repair.stale.is_empty() {
            an.warnings.push(format!(
                "Repair Flow Damage: {} function bodies keep the cleared bytes in Java (no repaired subroutine reaches them); here they lose them",
                repair.stale.len()
            ));
        }
        if repair.overlap > 0 {
            an.warnings.push(format!(
                "Repair Flow Damage: {} repaired bodies overlap another function and stay as they were (OverlappingFunctionException)",
                repair.overlap
            ));
        }
        if !an.slot_jumps_inside.is_empty() {
            an.warnings.push(format!(
                "not ported: CreateThunkFunctionCmd.isThunk for a jump through a slot past the entry: {} such jumps, no thunk made here",
                an.slot_jumps_inside.len()
            ));
        }
        if !an.start_after_defined.is_empty() {
            an.warnings.push(format!(
                "not ported: Function Start Search's `after=\"defined\"` patterns (x86-64gcc_patterns.xml): {} matches at undefined bytes after something defined, no function made, first at 0x{:x}",
                an.start_after_defined.len(),
                an.start_after_defined.first().copied().unwrap_or(0)
            ));
        }
        if !an.aarch64_switch_misses.is_empty() {
            an.warnings.push(format!(
                "not ported: the decompiler's jump-table recovery (DecompilerSwitchAnalyzer): {} switch jumps (`br` of a table offset added to an `adr`) whose table or bound the AArch64 pattern did not find, first at 0x{:x}",
                an.aarch64_switch_misses.len(),
                an.aarch64_switch_misses.first().copied().unwrap_or(0)
            ));
        }
        if !an.mips_switch_misses.is_empty() {
            an.warnings.push(format!(
                "not ported: the decompiler's jump-table recovery (DecompilerSwitchAnalyzer): {} computed jumps (`jr` of another register than ra) the MIPS table pattern did not resolve, first at 0x{:x}",
                an.mips_switch_misses.len(),
                an.mips_switch_misses.first().copied().unwrap_or(0)
            ));
        }
        if img.mips {
            // a branch and its delay slot are one unit (`decode_ops`): a flow into the slot is lost
            let inside = |t: &u32| an.insns.range(..t).next_back().is_some_and(|(&a, i)| a + i.len as u32 > *t);
            let into: BTreeSet<u32> = an.insns.values().filter_map(|i| i.target).filter(inside).collect();
            if !into.is_empty() {
                an.warnings.push(format!(
                    "not modelled: {} flow targets lie in the delay slot of a branch (Java has the slot instruction on its own), first at 0x{:x}",
                    into.len(),
                    into.first().copied().unwrap_or(0)
                ));
            }
        }
        if !an.pic_switch_misses.is_empty() {
            an.warnings.push(format!(
                "not ported: the decompiler's jump-table recovery (DecompilerSwitchAnalyzer): {} PIC switch jumps (MOVSXD of a table offset) whose table or bound the pattern did not find, first at 0x{:x}",
                an.pic_switch_misses.len(),
                an.pic_switch_misses.first().copied().unwrap_or(0)
            ));
        }
        an.body_owner = HashMap::new();
        // a thunk's purge is its thunked function's (FunctionDB.getStackPurgeSize)
        let thunked: Vec<(u32, u32)> = an.thunk_of.keys().map(|&f| (f, an.thunked_end(f))).collect();
        let long = thunked.iter().filter(|(_, t)| an.thunk_of.contains_key(t)).count();
        if long > 0 {
            an.warnings.push(format!("{long} thunk chains are longer than 16 thunks; their purge is cut short"));
        }
        for (f, t) in thunked {
            if let Some(&n) = an.callee_purges.get(&t) {
                an.callee_purges.insert(f, n);
            }
        }
        // two thunk definitions: the purges go by `thunk_of`, the facts' names and
        // `Project::thunked` by a body of one direct jump to a function
        let (only_made, only_one_jump) = an.bodies.iter().fold((0, 0), |(m, o), (&f, b)| {
            let target = an.thunk_jump(f, b).and_then(|i| match (i.flow, i.slot) {
                (Flow::Jump, _) => i.target,
                // through a pointer that holds a function's entry (the facts' SecuROM slots)
                (Flow::JumpInd, Some(s)) if !img.imports.contains_key(&s) => img.read_ptr(s),
                _ => None,
            });
            let one_jump = target.is_some_and(|t| t != f && an.funcs.contains(&t));
            match (an.thunk_of.contains_key(&f), one_jump) {
                (true, false) => (m + 1, o),
                (false, true) => (m, o + 1),
                _ => (m, o),
            }
        });
        if only_made + only_one_jump > 0 {
            an.warnings.push(format!(
                "thunks disagree: {only_made} made by CreateFunctionCmd (thunk_of, the purges) are no one-jump body (the facts' names), {only_one_jump} one-jump bodies were not made thunks"
            ));
        }
        let wide = an.wide_flows.load(std::sync::atomic::Ordering::Relaxed);
        if wide > 0 {
            an.warnings
                .push(format!("{wide} decodes of a direct flow past 32 bits (out of the image): no target made"));
        }
        an.stack_purges(img);
        Ok(an)
    }

    /// X86 Function Callee Purge (`FunctionPurgeAnalysisCmd`) on the functions added or with a
    /// changed body since its last turn, in address order (`analyzeFunction`). Only a purge
    /// that is unknown (or past 128) is looked for; a thunk's purge is its thunked function's,
    /// read and set (`FunctionDB.getStackPurgeSize`). The purge instruction is searched in the
    /// body, else in the flow from the entry (`locatePurgeInstruction`); its value is the RET's
    /// operand, or for a CALL_RETURN flow the purge the function it reaches has at this moment
    /// (none for a non-returning one). `body_noreturn`: the non-returning functions the
    /// bodies go by.
    // ponytail: the non-returning functions are this analysis's rule on the bodies (Java's
    // analyzer runs at 302 with its own rule)
    fn callee_purge(&mut self, img: &Image, set: &BTreeSet<u32>, body_noreturn: &HashSet<u32>) {
        let known = std::mem::replace(&mut self.noreturn, body_noreturn.clone());
        for &f in set.iter().filter(|f| self.bodies.contains_key(f)) {
            let at = self.thunked_end(f);
            if self.callee_purges.get(&at).is_some_and(|&n| n <= 128) {
                continue;
            }
            let found = self.purge_insn(img, &self.bodies[&f]).or_else(|| {
                let flow = self.walk(f, |a| self.bodies.contains_key(&a));
                self.purge_insn(img, &flow)
            });
            if let Some(n) = found.and_then(|(a, n)| n.or_else(|| self.call_purge(a))) {
                self.callee_purges.insert(at, n);
            }
        }
        self.noreturn = known;
    }

    /// findPurgeInstruction: the first RET or RETF of `body` by address, among its first 2048
    /// instructions, with its operand; else the last CALL_RETURN flow (CALL_TERMINATOR or
    /// COMPUTED_CALL_TERMINATOR), without a value.
    fn purge_insn(&self, img: &Image, body: &[u32]) -> Option<(u32, Option<u32>)> {
        let mut backup = None;
        for &a in body.iter().take(2048) {
            let i = &self.insns[&a];
            if i.flow == Flow::Return {
                let sec = img.block_of(a)?;
                let b = &sec.data[(a - sec.addr) as usize..];
                let b = &b[b.iter().take_while(|&&x| matches!(x, 0xf2 | 0xf3 | 0x66)).count()..];
                // an IRET is no "ret" or "retf": the search goes on
                match b {
                    [0xc2 | 0xca, lo, hi, ..] => return Some((a, Some(u16::from_le_bytes([*lo, *hi]) as u32))),
                    [0xc3 | 0xcb, ..] => return Some((a, Some(0))),
                    _ => continue,
                }
            }
            if matches!(i.flow, Flow::Jump | Flow::Call | Flow::CallInd | Flow::JumpInd) && self.call_return(a, i) {
                backup = Some((a, None));
            }
        }
        backup
    }

    /// getPurgeValue of a CALL_RETURN flow: the purge of the function at its target, unless
    /// that function does not return.
    fn call_purge(&self, a: u32) -> Option<u32> {
        let t = self.insns[&a].target.filter(|t| self.bodies.contains_key(t) && !self.noreturn.contains(t))?;
        self.callee_purges.get(&self.thunked_end(t)).copied()
    }

    /// The function a chain of thunks made by `resolve_thunk` ends at (`f` itself if none).
    fn thunked_end(&self, mut f: u32) -> u32 {
        for _ in 0..16 {
            match self.thunk_of.get(&f) {
                Some(&t) => f = t,
                None => break,
            }
        }
        f
    }

    /// CreateFunctionCmd at `f`, a function with an instruction and no body yet: the flow from
    /// the entry up to the entries of the functions made so far (getFunctionBody), less what
    /// other bodies hold (subtractBodyFromExisting, which also cuts those bodies), made a thunk
    /// where the entry is a jump (resolveThunk); once more when the thunk's target, made
    /// meanwhile, overlaps the body (OverlappingFunctionException). `referring`: the thunks
    /// whose target this is (referringThunkAddresses); a body that holds one is no function.
    /// Bodies made or cut go to `changed`. With `allowed`, only those functions are made.
    fn create_function(
        &mut self,
        f: u32,
        allowed: Option<&HashSet<u32>>,
        referring: &mut Vec<u32>,
        changed: &mut BTreeSet<u32>,
    ) -> bool {
        if self.bodies.contains_key(&f) || !self.insns.contains_key(&f) || allowed.is_some_and(|s| !s.contains(&f)) {
            return false;
        }
        for _ in 0..2 {
            let body = self.walk(f, |a| self.bodies.contains_key(&a));
            let body = self.subtract_existing(f, body, changed);
            if let Some(b) = self.resolve_thunk(f, &body, allowed, referring, changed) {
                self.set_body(f, b, changed);
                return true;
            }
            if referring.iter().any(|r| body.binary_search(r).is_ok()) {
                return false;
            }
            if !body.iter().any(|a| self.body_owner.contains_key(a)) {
                self.set_body(f, body, changed);
                return true;
            }
        }
        false
    }

    /// subtractBodyFromExisting: each function whose body overlaps `body` loses the part from
    /// `f` to the end of `body` (it lies before `f`) or up to its own entry (it lies after);
    /// `body` loses what the function keeps.
    fn subtract_existing(&mut self, f: u32, mut body: Vec<u32>, changed: &mut BTreeSet<u32>) -> Vec<u32> {
        let over: BTreeSet<u32> =
            body.iter().filter_map(|a| self.body_owner.get(a).copied()).filter(|&g| g != f).collect();
        for g in over {
            let Some(&max) = body.last() else { break };
            let end = if g < f { max } else { g - 1 };
            if let Some(gb) = self.bodies.get_mut(&g) {
                let n = gb.len();
                gb.retain(|&a| {
                    let cut = (f..=end).contains(&a);
                    if cut {
                        self.body_owner.remove(&a);
                    }
                    !cut
                });
                if gb.len() != n {
                    changed.insert(g);
                }
            }
            body.retain(|a| self.body_owner.get(a) != Some(&g));
        }
        body
    }

    /// CreateFunctionCmd.resolveThunk with CreateThunkFunctionCmd: a function whose first
    /// instruction is a direct JMP (getSimpleFlow) is a thunk of the function at the target,
    /// made first where there is none (getReferencedFunction), but not where the target lies in
    /// another function's body, has no instruction, or is a thunk on the way. The thunk's body
    /// is `body` less the target's body; where `body` held the target, that must leave one
    /// range from the entry, else it must not overlap the target. Returns the thunk's body.
    fn resolve_thunk(
        &mut self,
        f: u32,
        body: &[u32],
        allowed: Option<&HashSet<u32>>,
        referring: &mut Vec<u32>,
        changed: &mut BTreeSet<u32>,
    ) -> Option<Vec<u32>> {
        let t = self.thunk_insn(f).filter(|i| i.flow == Flow::Jump)?.target.filter(|&t| t != f)?;
        if referring.contains(&f) {
            return None;
        }
        if !self.bodies.contains_key(&t) {
            if self.body_owner.contains_key(&t) || !self.insns.contains_key(&t) || referring.contains(&t) {
                return None;
            }
            referring.push(f);
            let made = self.create_function(t, allowed, referring, changed);
            referring.pop();
            // getFunctionContaining(entry): the target's body may hold the entry now
            if !made || self.body_owner.contains_key(&f) {
                return None;
            }
        }
        let thunk: Vec<u32> = body.iter().copied().filter(|a| self.body_owner.get(a) != Some(&t)).collect();
        // createThunkFunction throws OverlappingFunctionException where the body holds a third
        // function's code (made with the target); CreateFunctionCmd tries again
        if thunk.iter().any(|a| self.body_owner.get(a).is_some_and(|&g| g != f)) {
            return None;
        }
        let one_range =
            thunk.first() == Some(&f) && thunk.windows(2).all(|w| w[0] + self.insns[&w[0]].len as u32 == w[1]);
        let held = body.binary_search(&t).is_ok();
        if held && !one_range || !held && thunk.len() != body.len() {
            return None;
        }
        self.thunk_of.insert(f, t);
        Some(thunk)
    }

    /// The target of a jump through a pointer (`JMP [slot]`, SecuROM's slots) as
    /// ConstantPropagationAnalyzer finds it: the slot's value (VarnodeContext reads writable
    /// memory, as the analyzer's "trust writable memory" default; an import slot is external),
    /// non-zero, in an executable block, not inside an instruction nor inside a function but at
    /// its entry (evaluatePureDataRef).
    fn slot_jump(&self, img: &Image, owner: &[u8], a: u32) -> Option<u32> {
        let i = self.insns.get(&a).filter(|i| i.flow == Flow::JumpInd)?;
        let s = i.slot.filter(|s| !img.imports.contains_key(s))?;
        let t = img.read_ptr(s).filter(|&t| t != 0 && self.is_code(img, t))?;
        let inside = owner[(t - self.code_lo) as usize] >= 2 || self.body_owner.get(&t).is_some_and(|&g| g != t);
        (!inside).then_some(t)
    }

    /// Constant propagation's computed jumps through a pointer on the functions of `set`: the
    /// COMPUTED_JUMP reference's target is disassembled (evaluateReference), and a function
    /// whose entry is such a jump becomes a thunk of it, its target made a function, as the
    /// Reference analyzer does (OperandReferenceAnalyzer: a computed jump of a function that
    /// is no thunk but CreateThunkFunctionCmd.isThunk, CreateFunctionCmd again). Returns
    /// (thunk, target); the targets are in `funcs`, for CreateFunctionCmd after the task.
    // ponytail: only jumps through a direct slot, with the slot's value as the image holds it
    // (Java's propagation would see a store to the slot earlier in the flow); and the thunk
    // step runs here, at 596, where Java's Reference analyzer (600) runs on code added.
    fn slot_jumps(
        &mut self,
        img: &Image,
        sl: &Sleigh,
        p: &mut crate::sleigh::Parse,
        owner: &mut [u8],
        set: &BTreeSet<u32>,
    ) -> Vec<(u32, u32)> {
        let jumps: Vec<(u32, u32)> = set
            .iter()
            .filter_map(|f| self.bodies.get(f))
            .flatten()
            .filter_map(|&a| self.slot_jump(img, owner, a).map(|t| (a, t)))
            .collect();
        let mut queue: Vec<u32> =
            jumps.iter().map(|&(_, t)| t).filter(|&t| owner[(t - self.code_lo) as usize] == 0).collect();
        self.descend(img, sl, p, owner, &mut queue, &mut Vec::new());
        let mut thunks = Vec::new();
        for (a, t) in jumps {
            // memRefs.length <= 2: the read of the slot and the COMPUTED_JUMP
            if self.insns[&a].refs.len() > 1 {
                continue;
            }
            // CreateThunkFunctionCmd.isThunk on the function holding a jump past its entry is
            // not ported (counted, `slot_jumps_inside`)
            if !set.contains(&a) {
                self.slot_jumps_inside.insert(a);
                continue;
            }
            if self.thunk_of.contains_key(&a) || t == a || !self.insns.contains_key(&t) {
                continue;
            }
            // getReferencedFunction: a function at the target, or none containing it
            if !self.bodies.contains_key(&t) {
                if self.body_owner.contains_key(&t) {
                    continue;
                }
                self.funcs.insert(t);
            }
            thunks.push((a, t));
        }
        thunks
    }

    /// Function.setBody (FUNCTION_BODY_CHANGED; a new function's body with FUNCTION_ADDED).
    fn set_body(&mut self, f: u32, body: Vec<u32>, changed: &mut BTreeSet<u32>) {
        for a in self.bodies.get(&f).into_iter().flatten() {
            if self.body_owner.get(a) == Some(&f) {
                self.body_owner.remove(a);
            }
        }
        for &a in &body {
            self.body_owner.insert(a, f);
        }
        self.bodies.insert(f, body);
        self.funcs.insert(f);
        changed.insert(f);
    }

    /// CreateFunctionCmd.fixupFunctionBody: the flow from the entry, as at creation; a
    /// function that is no thunk and whose entry jumps to a function becomes its thunk
    /// (resolveThunk); a body that overlaps others cuts them as at creation.
    // ponytail: the thunk case takes a target that is a function already and a body that
    // overlaps none; Java's would make the target and set the thunk even where the body then
    // fails (CreateThunkFunctionCmd.applyTo on an existing function)
    fn fixup_body(&mut self, f: u32, changed: &mut BTreeSet<u32>) {
        let new = self.walk(f, |a| self.bodies.contains_key(&a));
        let overlaps = new.iter().any(|a| self.body_owner.get(a).is_some_and(|&g| g != f));
        if !self.thunk_of.contains_key(&f) && !overlaps {
            if let Some(t) = self
                .thunk_insn(f)
                .and_then(|i| i.target.filter(|_| i.flow == Flow::Jump))
                .filter(|t| *t != f && self.bodies.contains_key(t) && self.thunked_end(*t) != f)
            {
                self.thunk_of.insert(f, t);
                if self.bodies.get(&f) != Some(&new) {
                    self.set_body(f, new, changed);
                }
                return;
            }
        }
        if new.is_empty() || self.bodies.get(&f) == Some(&new) {
            return;
        }
        let new = if overlaps { self.subtract_existing(f, new, changed) } else { new };
        self.set_body(f, new, changed);
    }

    /// FindNoReturnFunctionsAnalyzer.added: the call sites of `seen`'s complement (the
    /// instructions this analyzer has not looked at, its `set`) give evidence that a target does
    /// not return (`checkNonReturningIndicators`); a target with 3 callers that do (the evidence
    /// threshold) or that only calls non-returning functions (`targetOnlyCallsNoReturn`) is
    /// marked, again once more if some stayed suspicious. A mark on a thunk is its thunked
    /// function's (FunctionDB.setNoReturn), and so on every thunk of it. The calls of an address
    /// found lose their fallthrough (`setNoFallThru`) and the functions holding them get their
    /// bodies fixed up (`fixCallingFunctionBody`); the calls of the other addresses marked keep
    /// theirs (`fallthru`). Bodies set go to `changed`. `int3`: the instruction at an address is
    /// INT3.
    // ponytail: run after each batch of functions made, where Java's instruction analyzer runs
    // on instructions added (DISASSEMBLY + 2), so the functions it sees may differ;
    // "Repair Flow Damage" follows (`repair_flow_damage`, on the addresses returned); not
    // ported: a function made at a target that is none (setFunctionNonReturning), nor the
    // call-fixup exception
    fn find_noreturn(
        &mut self,
        changed: &mut BTreeSet<u32>,
        seen: &mut HashSet<u32>,
        int3: &dyn Fn(u32) -> bool,
    ) -> BTreeSet<u32> {
        // the references the analyzer reads: calls (with computed ones) and reads or writes
        let mut calls_to: HashMap<u32, Vec<u32>> = HashMap::new();
        let mut data_to: HashMap<u32, Vec<u32>> = HashMap::new();
        for (&a, i) in &self.insns {
            if let Some(t) = self.call_flows(i) {
                calls_to.entry(t).or_default().push(a);
            }
            for &t in i.refs.iter().filter(|&&t| self.insns.contains_key(&t)) {
                data_to.entry(t).or_default().push(a);
            }
        }
        let set: Vec<u32> = self.insns.keys().copied().filter(|a| !seen.contains(a)).collect();
        seen.extend(&set);
        let mut found = BTreeSet::new();
        for _ in 0..2 {
            if !self.detect_noreturn(&set, &calls_to, &data_to, &mut found, int3) {
                break;
            }
        }
        if found.is_empty() {
            return found;
        }
        let ends: HashSet<u32> = found.iter().map(|&t| self.thunked_end(t)).collect();
        let marked: Vec<u32> =
            self.bodies.keys().chain(&found).copied().filter(|&f| ends.contains(&self.thunked_end(f))).collect();
        // setNoFallThru on the calls of the addresses found; the calls of the other addresses
        // marked (FunctionDB's flag is the thunked function's) keep their fallthrough
        for m in marked.iter().filter(|m| !found.contains(m) && !self.noreturn.contains(m)) {
            self.fallthru.extend(calls_to.get(m).into_iter().flatten().filter(|c| self.insns[c].flow == Flow::Call));
        }
        for t in &found {
            for c in calls_to.get(t).into_iter().flatten() {
                self.fallthru.remove(c);
            }
        }
        self.noreturn.extend(&marked);
        // fixCallingFunctionBody: the functions holding a call of an address found
        let callers: BTreeSet<u32> = found
            .iter()
            .flat_map(|t| calls_to.get(t).into_iter().flatten())
            .filter_map(|a| self.body_owner.get(a).copied())
            .collect();
        for g in callers {
            self.fixup_body(g, changed);
        }
        found
    }

    /// The call targets of an instruction (Instruction.getFlows, getAllFlows): the direct one,
    /// or the computed one of an indirect call.
    fn call_flows(&self, i: &Ins) -> Option<u32> {
        match i.flow {
            Flow::Call => i.target,
            Flow::CallInd => i.computed,
            _ => None,
        }
    }

    /// A function that does not return: marked, or a thunk of one (Function.hasNoReturn).
    pub fn is_noreturn(&self, f: u32) -> bool {
        let t = self.thunked_end(f);
        self.noreturn.contains(&f) || self.noreturn.contains(&t) || self.width == 8 && self.import_thunk_noreturn(t)
    }

    /// A function of one `JMP [slot]` through a non-returning import's slot: Ghidra makes it a
    /// thunk of the external function (CreateThunkFunctionCmd.getThunkedExternalFunction),
    /// whose no-return flag it takes. ELF only (a PLT entry); the PE path keeps its rule.
    fn import_thunk_noreturn(&self, f: u32) -> bool {
        self.slot_thunk(f).is_some_and(|s| self.noreturn.contains(&s))
    }

    /// The instruction getThunkedAddr tests first: the entry's, or, where that has no p-code
    /// (`ENDBR64`, `NOP`), the next instruction in address order (getInstructionAfter,
    /// CreateThunkFunctionCmd.java:565-572).
    fn thunk_insn(&self, f: u32) -> Option<&Ins> {
        let i = self.insns.get(&f)?;
        if i.nop {
            self.insns.range(f + 1..).next().map(|(_, i)| i)
        } else {
            Some(i)
        }
    }

    /// The jump of a body that is one jump, or one jump after an entry instruction without
    /// p-code (`thunk_insn`): the body the facts name a thunk by.
    pub fn thunk_jump(&self, f: u32, body: &[u32]) -> Option<&Ins> {
        let first = self.insns.get(&f)?;
        match (first.nop, body) {
            (false, [_]) => Some(first),
            (true, [_, a]) => self.insns.get(a),
            _ => None,
        }
    }

    /// The slot of a function whose body is one `JMP [slot]`; on x86-64 also one after an
    /// entry instruction without p-code (`ENDBR64; BND JMP [slot]` of `.plt.sec`), which
    /// CreateThunkFunctionCmd.getThunkedAddr steps over (CreateThunkFunctionCmd.java:568-572).
    /// The PE path keeps the one-instruction body.
    pub fn slot_thunk(&self, f: u32) -> Option<u32> {
        if let Some(&slot) = self.ext_thunks.get(&f) {
            return Some(slot);
        }
        let (body, first) = (self.bodies.get(&f)?, self.insns.get(&f)?);
        let (jmp, n) = match first.nop && self.width == 8 {
            true => (self.insns.get(&(f + first.len as u32))?, 2),
            false => (first, 1),
        };
        (body.len() == n && jmp.flow == Flow::JumpInd).then_some(jmp.slot).flatten()
    }

    /// detectNoReturn: one pass over the calls of `set`; true if a suspicious target stayed
    /// under the threshold.
    fn detect_noreturn(
        &self,
        set: &[u32],
        calls_to: &HashMap<u32, Vec<u32>>,
        data_to: &HashMap<u32, Vec<u32>>,
        found: &mut BTreeSet<u32>,
        int3: &dyn Fn(u32) -> bool,
    ) -> bool {
        const THRESHOLD: usize = 3;
        let mut checked = HashSet::new();
        let mut suspicious = false;
        for &a in set {
            if !checked.insert(a) {
                continue;
            }
            let i = &self.insns[&a];
            // a call with a fallthrough (a CALL_RETURN override has none)
            if !matches!(i.flow, Flow::Call | Flow::CallInd) || self.call_return(a, i) {
                continue;
            }
            if !self.noreturn_indicators(a, data_to, calls_to, int3) {
                continue;
            }
            let Some(t) = self.call_flows(i) else { continue };
            let mut count = 1;
            for &from in calls_to.get(&t).into_iter().flatten() {
                if !checked.insert(from) || found.contains(&t) {
                    continue;
                }
                if !self.noreturn_indicators(from, data_to, calls_to, int3) {
                    continue;
                }
                count += 1;
                if count >= THRESHOLD {
                    found.insert(t);
                    break;
                }
            }
            if count < THRESHOLD {
                if self.only_calls_noreturn(t, found) {
                    found.insert(t);
                    continue;
                }
                suspicious = true;
            }
        }
        suspicious
    }

    /// checkNonReturningIndicators: from the call's fallthrough on, while instructions fall
    /// through: a function starts there or inside the instruction, no instruction is there
    /// (data), a read or write from earlier in the calling function (or from anywhere, outside
    /// a function) or a call refers to it (hasInconsistentRefsTo), an address table is there,
    /// or it is an INT3.
    fn noreturn_indicators(
        &self,
        call: u32,
        data_to: &HashMap<u32, Vec<u32>>,
        calls_to: &HashMap<u32, Vec<u32>>,
        int3: &dyn Fn(u32) -> bool,
    ) -> bool {
        // getFallThrough is null under a CALL_RETURN override: nothing to check
        if self.call_return(call, &self.insns[&call]) {
            return false;
        }
        let caller = self.body_owner.get(&call).copied();
        let mut fall = call + self.insns[&call].len as u32;
        let next = self.bodies.range(fall..).next().map(|(&f, _)| f);
        loop {
            if next == Some(fall) {
                return true;
            }
            let Some(i) = self.insns.get(&fall) else { return true };
            if next.is_some_and(|n| n < fall + i.len as u32) {
                return true;
            }
            let data = data_to.get(&fall).into_iter().flatten().any(|&from| match caller {
                Some(g) => from < fall && self.body_owner.get(&from) == Some(&g),
                None => true,
            });
            if data || calls_to.contains_key(&fall) || self.table_slots.contains_key(&fall) || int3(fall) {
                return true;
            }
            if i.flow != Flow::Fall {
                return false;
            }
            fall += i.len as u32;
        }
    }

    /// targetOnlyCallsNoReturn: every path from `t` (SimpleBlockModel's blocks, calls not
    /// followed, computed jumps followed as their COMPUTED_JUMP destinations: switch cases and a
    /// computed target) ends in a call or jump to a non-returning function.
    fn only_calls_noreturn(&self, t: u32, found: &BTreeSet<u32>) -> bool {
        let nr = |d: u32| found.contains(&d) || self.is_noreturn(d);
        let mut todo = vec![t];
        let mut visited = HashSet::new();
        let mut hit = false;
        while let Some(mut a) = todo.pop() {
            if !visited.insert(a) {
                continue;
            }
            // the block from `a`: to its first instruction that is not a plain fallthrough
            let i = loop {
                let Some(i) = self.insns.get(&a) else { return false };
                if i.flow != Flow::Fall {
                    break i;
                }
                a += i.len as u32;
            };
            let ret = self.call_return(a, i);
            let fall = a + i.len as u32;
            match i.flow {
                Flow::Return => return false,
                Flow::Call | Flow::Jump => {
                    let Some(d) = i.target else { return false };
                    if nr(d) {
                        hit = true;
                    } else if ret {
                        // CALL_TERMINATOR: a call or a jump to a function that returns
                        return false;
                    } else if i.flow == Flow::Jump {
                        todo.push(d);
                    }
                    if i.flow == Flow::Call && !ret {
                        todo.push(fall);
                    }
                }
                Flow::CondJump => {
                    let d = i.target.unwrap_or(fall);
                    if nr(d) {
                        hit = true;
                    } else {
                        todo.push(d);
                    }
                    todo.push(fall);
                }
                Flow::CallInd | Flow::JumpInd => {
                    let slot = i.slot.is_some_and(|s| self.noreturn.contains(&s));
                    let cases = self.tables.get(&a).map_or(&[][..], Vec::as_slice);
                    let dests = slot || i.computed.is_some() || !cases.is_empty();
                    if !dests && (ret || i.flow == Flow::JumpInd) {
                        return false;
                    }
                    if slot || i.computed.is_some_and(nr) {
                        hit = true;
                    } else if ret {
                        return false;
                    }
                    if i.flow == Flow::CallInd {
                        if !ret {
                            todo.push(fall);
                        }
                    } else {
                        // COMPUTED_JUMP destinations (switch cases, a computed target) are
                        // followed: only an INDIRECTION one (isIndirect) is not
                        for &d in cases.iter().chain(i.computed.iter().filter(|&&d| !nr(d))) {
                            if nr(d) {
                                hit = true;
                            } else {
                                todo.push(d);
                            }
                        }
                    }
                }
                Flow::Fall => unreachable!(),
            }
        }
        hit
    }

    /// Function Start Search on x86-64 with the gcc compiler spec (FunctionStartAnalyzer with
    /// x86-64gcc_patterns.xml), at undefined bytes, as `start_search`: a `<funcstart/>` pair
    /// makes a function and disassembles it (FunctionStartAction.applyActionToSet, an undefined
    /// code unit), the `ENDBR64` pair of `<codeboundary/>` disassembles only
    /// (CodeBoundaryAction.apply).
    // ponytail: the `<funcstart after="defined" .../>` patterns are not applied: their matches
    // at undefined bytes right after something defined (or at a block's start) are counted in
    // a warning (`start_after_defined`). Upgrade: checkAfterName with its reference tests and
    // `validcode` (PseudoDisassembler.checkValidSubroutine with an instruction limit),
    // FunctionStartAnalyzer.java:214-283, 337-383. Nor is a match at an instruction outside
    // every function (checkAlreadyInFunctionAbove).
    fn start_search_gcc64(
        &mut self,
        img: &Image,
        sl: &Sleigh,
        p: &mut crate::sleigh::Parse,
        owner: &mut [u8],
        queue: &mut Vec<u32>,
    ) -> Result<(), String> {
        let sets = start_patterns(GCC64_PATTERNS)?;
        loop {
            let mut changed = false;
            self.start_after_defined.clear();
            for sec in img.sections.iter().filter(|s| s.exec) {
                let d = &sec.data;
                for o in 0..d.len() {
                    let a = sec.addr + o as u32;
                    let at = (a - self.code_lo) as usize;
                    if owner[at] != 0 {
                        continue;
                    }
                    let Some(set) = sets.iter().find(|s| s.hit(d, o)) else { continue };
                    match set.act.kind {
                        StartAct::FuncAfterDefined => {
                            if o == 0 || owner[at - 1] != 0 {
                                self.start_after_defined.insert(a);
                            }
                            continue;
                        }
                        StartAct::Func => drop(self.funcs.insert(a)),
                        // none in x86-64gcc_patterns.xml
                        StartAct::Boundary
                        | StartAct::PossibleFunc
                        | StartAct::PossibleFuncAfterDefined
                        | StartAct::Nothing => {}
                    }
                    queue.push(a);
                    self.descend(img, sl, p, owner, queue, &mut Vec::new());
                    changed |= owner[at] != 0;
                }
            }
            if !changed {
                return Ok(());
            }
        }
    }

    /// The slot a PLT entry at or right after `f` jumps through: `adrp x16, page` then
    /// `ldr x17, [x16, #off]` among its first instructions (the value AARCH64PltThunkAnalyzer's
    /// propagation has in x17 at the `br x17` is this slot's word).
    fn plt_slot(img: &Image, f: u32) -> Option<u32> {
        (0..3).map(|k| f + 4 * k).find_map(|a| {
            let (adrp, ldr) = (img.read_u32(a)?, img.read_u32(a + 4)?);
            if adrp & 0x9f00_001f != 0x9000_0010 || ldr & 0xffc0_03ff != 0xf940_0211 {
                return None;
            }
            let imm = i64::from((adrp >> 5 & 0x7_ffff) << 2 | adrp >> 29 & 3);
            let page = (i64::from(a) & !0xfff) + ((imm << 43 >> 43) << 12);
            u32::try_from(page + i64::from(ldr >> 10 & 0xfff) * 8).ok()
        })
    }

    /// AARCH64PltThunkAnalyzer.added (AARCH64PltThunkAnalyzer.java:118-160) on `.plt`, which
    /// the loader disassembled: each match of aarch64-pltThunks.xml outside every function is a
    /// thunk of the external function its slot names, its body the pattern's four instructions
    /// (analyzePltThunk, CreateThunkFunctionCmd with thunkBody). Returns the thunks made.
    // lean: the slot is read from the `adrp` and `ldr` words (`plt_slot`), where Java runs its
    // SymbolicPropogator over the four instructions; only a slot that is an import makes a
    // thunk (Java: any destination in memory, made a function first), the others are counted.
    // Upgrade: the fold's value of x17 at the `br`, and createDestinationFunction
    fn plt_thunks(&mut self, img: &Image) -> Result<BTreeSet<u32>, String> {
        let mut made = BTreeSet::new();
        let Some(plt) = img.section(".plt") else { return Ok(made) };
        let sets = start_patterns(AARCH64_PLT_PATTERNS)?;
        let mut unresolved = 0;
        for o in (0..plt.data.len()).step_by(4) {
            let a = plt.addr + o as u32;
            if self.body_owner.contains_key(&a) || !sets.iter().any(|s| s.hit(&plt.data, o)) {
                continue;
            }
            let body: Vec<u32> = (0..4).map(|k| a + 4 * k).collect();
            let slot = Self::plt_slot(img, a).filter(|s| img.imports.contains_key(s));
            match slot.filter(|_| body.iter().all(|b| self.insns.contains_key(b))) {
                Some(slot) => {
                    self.ext_thunks.insert(a, slot);
                    self.set_body(a, body, &mut made);
                }
                None => unresolved += 1,
            }
        }
        if unresolved > 0 {
            self.warnings.push(format!(
                "not ported: AARCH64 ELF PLT Thunks: {unresolved} PLT entries whose slot is no import, no thunk made"
            ));
        }
        Ok(made)
    }

    /// FunctionStartAction's `thunk="true"` on the function at `f` (FunctionStartAnalyzer.java:
    /// 331-335, CreateThunkFunctionCmd(addr, false)): where a thunk pattern of
    /// AARCH64_LE_patterns.xml matches at its entry and the PLT slot it jumps through is an
    /// import, the function is a thunk of that external function; its body stays.
    // lean: applied when CreateFunctionCmd makes the function; Java applies it in the search at
    // 402 to a function there already, and in FunctionStartFuncAnalyzer (498) to one made
    // later. The slot is `plt_slot`'s, as in `plt_thunks`
    fn pattern_thunk(&mut self, img: &Image, sets: &[StartSet], f: u32) {
        let Some(s) = img.block_of(f) else { return };
        if !sets.iter().any(|x| x.act.thunk && x.hit(&s.data, (f - s.addr) as usize)) {
            return;
        }
        if let Some(slot) = Self::plt_slot(img, f).filter(|s| img.imports.contains_key(s)) {
            self.ext_thunks.insert(f, slot);
        }
    }

    /// PseudoDisassembler.checkValidSubroutine(entry, context, true, false, true) with
    /// setMaxInstructions(max) (PseudoDisassembler.java:609-842), as FunctionStartAction asks
    /// for `validcode="N"` (FunctionStartAnalyzer.java:271-281): at most `max` instructions
    /// from `entry`, following fallthroughs, then jump targets. Returns the instructions in one
    /// run from the entry (getLastCheckValidInstructionCount), or `None` where the code is not
    /// valid: an instruction that does not decode, a conditional jump to its own fallthrough,
    /// a call out of the executable blocks, a jump into the middle of an instruction, defined
    /// data in the body.
    // lean: checkPseudoBody's offcut references are not tested (no reference store).
    // Upgrade: with `valid_subroutine`'s `dests`
    fn valid_code_run(
        &self,
        img: &Image,
        sl: &Sleigh,
        p: &mut crate::sleigh::Parse,
        owner: &[u8],
        entry: u32,
        max: u32,
    ) -> Option<u32> {
        if img.read_u32(entry) == Some(0) && img.read_u32(entry + 4) == Some(0) {
            return None;
        }
        let mut body: BTreeMap<u32, u8> = BTreeMap::new();
        let inside = |body: &BTreeMap<u32, u8>, t: u32| {
            body.range(..=t).next_back().is_some_and(|(&s, &l)| t < s + u32::from(l))
        };
        // getNextTarget: the first untried target outside the body
        let next_untried = |body: &BTreeMap<u32, u8>, untried: &mut Vec<u32>| {
            while !untried.is_empty() {
                let t = untried.remove(0);
                if !inside(body, t) {
                    return Some(t);
                }
            }
            None
        };
        let (mut targets, mut untried) = (Vec::new(), Vec::new());
        let mut fold = Fold::default();
        let (mut count, mut run_end) = (0, entry);
        let mut target = Some(entry);
        for _ in 0..max {
            let Some(a) = target else { break };
            if !self.is_code(img, a) || img.aarch64 && !a.is_multiple_of(4) {
                return None;
            }
            let i = self.decode(img, sl, p, a, &mut fold)?;
            let next = a + u32::from(i.len);
            if a == run_end {
                run_end = next;
                count += 1;
            }
            body.insert(a, i.len);
            let jump = matches!(i.flow, Flow::Jump | Flow::CondJump).then_some(i.target).flatten();
            let (mut new_target, mut fall) = (None, None);
            if i.falls_through() {
                // checkNonReturning
                if i.flow == Flow::Call && i.target.is_some_and(|t| self.bodies.contains_key(&t) && self.is_noreturn(t))
                {
                    target = next_untried(&body, &mut untried);
                    continue;
                }
                (new_target, fall) = (Some(next), Some(next));
            } else {
                if targets.contains(&next) {
                    new_target = Some(next);
                } else if let Some(t) = jump.filter(|&t| !inside(&body, t)) {
                    new_target = Some(t);
                }
                if new_target.is_none() {
                    new_target = next_untried(&body, &mut untried);
                }
            }
            if let Some(t) = jump {
                if fall == Some(t) {
                    return None;
                }
                if self.bodies.contains_key(&t) {
                    new_target = next_untried(&body, &mut untried);
                } else {
                    targets.push(t);
                    untried.push(t);
                }
            }
            if i.flow == Flow::Call && i.target.is_some_and(|t| !self.is_code(img, t) && img.block_of(t).is_some()) {
                return None;
            }
            target = new_target;
        }
        if targets.iter().any(|&t| inside(&body, t) && !body.contains_key(&t)) {
            return None;
        }
        // checkPseudoBody: no defined data in the body
        let data = |(&s, &l): (&u32, &u8)| {
            let o = (s - self.code_lo) as usize;
            owner.get(o..o + l as usize).is_none_or(|b| b.iter().any(|&b| b >= 3))
        };
        (!body.iter().any(data)).then_some(count)
    }

    /// The search of FunctionStartAnalyzer.added (FunctionStartAnalyzer.java:795-833) over
    /// `addrs` with AARCH64_LE_patterns.xml (`sets`), at instruction alignment (applyActionToSet
    /// refuses another address, and nothing disassembles there). Every pattern that matches
    /// applies its actions in order: `<codeboundary/>` schedules undefined bytes for
    /// disassembly (CodeBoundaryAction.apply); the function action goes through
    /// checkPreRequisites (`validcode="function"`: a function there, else nothing;
    /// `after="defined"`: `after_defined`; `validcode="N"`: `valid_code_run`) and
    /// applyActionToSet (undefined bytes: disassemble and take; an instruction in no function:
    /// take unless `in_function_above`; in a function: nothing). `pure_data`: as
    /// `start_hits_x86`.
    // lean: `thunk="true"` is applied by `pattern_thunk` when the function is made
    #[allow(clippy::too_many_arguments)]
    fn start_hits_aarch64(
        &self,
        img: &Image,
        sl: &Sleigh,
        p: &mut crate::sleigh::Parse,
        owner: &[u8],
        sets: &[StartSet],
        addrs: impl Iterator<Item = u32>,
        pure_data: &HashSet<u32>,
        eh_starts: &HashSet<u32>,
    ) -> StartHits {
        let mut flows: HashSet<u32> = self.tables.values().flatten().copied().collect();
        for i in self.insns.values() {
            flows.extend(i.target);
            flows.extend(i.computed);
            flows.extend(&i.rw);
        }
        let mut hits = StartHits::default();
        // lean: measured, not ported. A match at code an FDE started (PcBegin), with no function
        // right above, makes no function in Java 12.3 on arm64 `ls` (39 such starts); here its
        // PcBegin counts as a reference that is no plain data reference
        // (checkAlreadyInFunctionAbove). Java's own reference there is RefType.DATA
        // (FrameDescriptionEntry.java:272), which that check passes over, so the cause in Java is
        // not this one and is not traced. Upgrade: trace it (TraceCreators.java) and port it
        flows.extend(eh_starts);
        for a in addrs.filter(|&a| a >= self.code_lo && a < self.code_hi && a.is_multiple_of(4)) {
            let Some(s) = img.block_of(a).filter(|s| s.exec) else { continue };
            let (d, o) = (&s.data, (a - s.addr) as usize);
            let state = owner[(a - self.code_lo) as usize];
            for set in sets.iter().filter(|x| x.hit(d, o)) {
                if set.act.boundary && state == 0 {
                    hits.disassemble.insert(a);
                }
                let (possible, after) = match set.act.kind {
                    StartAct::Func => (false, false),
                    StartAct::FuncAfterDefined => (false, true),
                    StartAct::PossibleFunc => (true, false),
                    StartAct::PossibleFuncAfterDefined => (true, true),
                    StartAct::Boundary | StartAct::Nothing => continue,
                };
                // checkPreRequisites; at a function (`validcode="function"`) nothing is taken
                if set.act.valid_function
                    || after && !self.after_defined(img, owner, a, &flows, pure_data)
                    || set.act.validcode > 0
                        && self
                            .valid_code_run(img, sl, p, owner, a, set.act.validcode)
                            .is_none_or(|n| n < set.act.validcode)
                {
                    continue;
                }
                let take = match state {
                    0 => {
                        hits.disassemble.insert(a);
                        true
                    }
                    1 => !self.body_owner.contains_key(&a) && !self.in_function_above(owner, a, &flows),
                    _ => false,
                };
                if take {
                    let set = if possible { &mut hits.possible } else { &mut hits.funcs };
                    set.insert(a);
                }
            }
        }
        // potentialFuncResult.subtract(funcResult)
        hits.possible.retain(|a| !hits.funcs.contains(a));
        hits
    }

    /// Function Start Search on MIPS, with ghidra-allegrex's `Allegrex_patterns.xml`, and on
    /// PowerPC, with `PPC_BE_patterns.xml` (`xml`)
    /// (FunctionStartAnalyzer.added): one search of the executable blocks at instruction
    /// alignment. A `<funcstart/>` match at undefined bytes is disassembled and made a function;
    /// a `<possiblefuncstart/>` match there is disassembled (after the others, as Java does at
    /// DISASSEMBLY priority) and left to the delayed task (`possible_starts`).
    /// PowerPC: a `<possiblefuncstart/>` match at an instruction in no function is a possible
    /// start too, unless `in_function_above` (applyActionToSet, FunctionStartAnalyzer.java:
    /// 296-323).
    // lean: on MIPS a match at an instruction outside every function makes no function (Java:
    // unless checkAlreadyInFunctionAbove). Upgrade: the check there too, measured on its samples
    fn start_search_mips(
        &mut self,
        xml: &str,
        img: &Image,
        sl: &Sleigh,
        p: &mut crate::sleigh::Parse,
        owner: &mut [u8],
        queue: &mut Vec<u32>,
    ) -> Result<(), String> {
        let sets = start_patterns(xml)?;
        let (mut starts, mut possible) = (Vec::new(), Vec::new());
        // what a reference that is no plain data reference comes to (`in_function_above`): the
        // flows, the READ and WRITE destinations and the locations of `.eh_frame_hdr`'s table
        let mut flows: HashSet<u32> = HashSet::new();
        if img.ppc {
            flows.extend(self.tables.values().flatten());
            for i in self.insns.values() {
                flows.extend(i.target);
                flows.extend(i.computed);
                flows.extend(&i.rw);
            }
            flows.extend(self.frame_refs.iter().filter(|r| r.2).map(|r| r.1));
        }
        for sec in img.sections.iter().filter(|s| s.exec) {
            for o in (0..sec.data.len()).step_by(4) {
                let a = sec.addr + o as u32;
                let covered = owner[(a - self.code_lo) as usize];
                if covered != 0 && !(img.ppc && covered == 1) {
                    continue;
                }
                match (covered, sets.iter().find(|s| s.hit(&sec.data, o)).map(|s| s.act)) {
                    // PPC_BE_patterns.xml: `thunk`, `validcode`, and `after="defined"` on a
                    // `<possiblefuncstart/>`, are not applied
                    (_, Some(StartActs { thunk: true, .. }))
                    | (_, Some(StartActs { validcode: 1.., .. }))
                    | (_, Some(StartActs { valid_function: true, .. })) => {}
                    (0, Some(StartActs { kind: StartAct::Func, .. })) => starts.push(a),
                    (0, Some(StartActs { kind: StartAct::PossibleFunc, .. })) => possible.push(a),
                    (1, Some(StartActs { kind: StartAct::PossibleFunc, .. }))
                        if !self.body_owner.contains_key(&a) && !self.in_function_above(owner, a, &flows) =>
                    {
                        possible.push(a)
                    }
                    _ => {}
                }
            }
        }
        for &a in &starts {
            self.funcs.insert(a);
            queue.push(a);
            self.descend(img, sl, p, owner, queue, &mut Vec::new());
        }
        for &a in &possible {
            queue.push(a);
            self.descend(img, sl, p, owner, queue, &mut Vec::new());
        }
        self.possible_starts = possible.into_iter().collect();
        Ok(())
    }

    /// A switch of the compilers of PSP games: `lw r,lo(x)` of a word of a table of code
    /// addresses, `x` a constant (`lui`, `addiu`) plus a register (`addu`), then `jr r`. The
    /// entry count is the `slti`/`sltiu flag,index,N` before it whose `beq flag,zero` leaves for
    /// the default case, less the `N` of one whose `bne flag,zero` does (a range that starts
    /// below 0), each moved by an `addiu index,index,-k` after it (`slti a1,a0,9; beq
    /// a1,zero,default; addiu a0,a0,-1`: 8 entries). Every case must be an aligned address of
    /// the jump's own section. `recent` is the straight-line history before the jump, `before`
    /// that of the first jump that reached its run (a comparison tree's branch: its test holds
    /// the other way).
    // lean: a pattern over the instruction words, as `switch_table` on x86. Java recovers the
    // tables with the decompiler (DecompilerSwitchAnalyzer); a `jr` this does not resolve is
    // counted (`mips_switch_misses`). Upgrade: the decompiler's jump-table recovery, once it
    // runs on MIPS (MIPS-4).
    fn mips_switch_table(&self, img: &Image, at: u32, before: &[u32], recent: &[u32]) -> Option<(u32, Vec<u32>)> {
        let sec = img.block_of(at)?;
        let jump = img.read_u32(at)?;
        // jr: SPECIAL, function 8
        if jump >> 26 != 0 || jump & 0x3f != 8 {
            return None;
        }
        // per register: a constant, a constant plus an unknown register, the address of a word loaded
        const NONE: (Option<u32>, Option<u32>, Option<u32>) = (None, None, None);
        let mut regs = [NONE; 32];
        // the last comparison: (flag register, index register, N), and the range it and the
        // branch on its flag leave the index register in: (register, first value, one past the
        // last), until the index is scaled (`sll x,index,2`)
        let mut cmp: Option<(usize, usize, u32)> = None;
        let mut bound: Option<(usize, Option<u32>, Option<u32>)> = None;
        let mut scaled = false;
        // the instructions in address order, with the way their branch was left: the last one
        // of `before` is the jump that reached this run
        let hist = &recent[recent.len().saturating_sub(16)..];
        let insns =
            before.iter().enumerate().map(|(i, &a)| (a, i + 1 == before.len())).chain(hist.iter().map(|&a| (a, false)));
        for (a, taken) in insns {
            let likely = matches!(img.read_u32(a)? >> 26, 20..=23);
            for d in (0..self.insns.get(&a).map_or(0, |i| i.len as u32)).step_by(4) {
                // a branch-likely runs its delay slot only when it is taken
                if d > 0 && likely && !taken {
                    continue;
                }
                let w = img.read_u32(a + d)?;
                let (op, rs, rt, rd) =
                    (w >> 26, (w >> 21 & 31) as usize, (w >> 16 & 31) as usize, (w >> 11 & 31) as usize);
                let imm = w as u16 as i16 as u32;
                // the register the instruction writes, where it is not the index moving along
                let mut wrote = None;
                match op {
                    // sll rd,index,2
                    0 if w & 0x3f == 0 && w >> 6 & 31 == 2 && bound.is_some_and(|b| b.0 == rt) => {
                        scaled = true;
                        regs[rd] = NONE;
                    }
                    // addu rd,rs,rt with one side a constant
                    0 if w & 0x7ff == 0x21 => {
                        regs[rd] = match (regs[rs].0, regs[rt].0) {
                            (Some(c), None) | (None, Some(c)) => (None, Some(c), None),
                            _ => NONE,
                        };
                        wrote = Some(rd);
                    }
                    0 => {
                        regs[rd] = NONE;
                        wrote = Some(rd);
                    }
                    // jal: the callee's registers
                    3 => {
                        regs = [NONE; 32];
                        if !scaled {
                            bound = None;
                        }
                    }
                    // addiu: a constant's low half, or the index moved (to another register too)
                    9 => {
                        regs[rt] = (regs[rs].0.map(|c| c.wrapping_add(imm)), None, None);
                        match bound.filter(|b| b.0 == rs && !scaled) {
                            Some(b) => {
                                bound = Some((rt, b.1.map(|n| n.wrapping_add(imm)), b.2.map(|n| n.wrapping_add(imm))))
                            }
                            None => wrote = Some(rt),
                        }
                    }
                    // slti, sltiu
                    10 | 11 => {
                        cmp = Some((rt, rs, imm));
                        regs[rt] = NONE;
                        wrote = (rt != rs).then_some(rt);
                    }
                    // beq, bne, beql, bnel on the flag of the comparison, against `zero`: index < N
                    // where beq falls through or bne is taken, index >= N otherwise
                    4 | 5 | 20 | 21 if rt == 0 && cmp.is_some_and(|c| c.0 == rs) && !scaled => {
                        let (_, index, n) = cmp.unwrap();
                        let b = bound.filter(|b| b.0 == index).unwrap_or((index, None, None));
                        bound =
                            Some(if (op & 1 == 0) != taken { (index, b.1, Some(n)) } else { (index, Some(n), b.2) });
                    }
                    // lui
                    15 => {
                        regs[rt] = (Some((w & 0xffff) << 16), None, None);
                        wrote = Some(rt);
                    }
                    // lw
                    35 => {
                        regs[rt] = (None, None, regs[rs].1.map(|c| c.wrapping_add(imm)));
                        wrote = Some(rt);
                    }
                    // branches and stores write no integer register
                    1 | 4..=7 | 20..=23 | 40..=43 | 46 => {}
                    _ => {
                        regs[rt] = NONE;
                        wrote = Some(rt);
                    }
                }
                // the index register overwritten before it was scaled: its range is gone
                if !scaled && wrote.is_some_and(|r| bound.is_some_and(|b| b.0 == r)) {
                    bound = None;
                }
                if wrote.is_some_and(|r| cmp.is_some_and(|c| c.1 == r)) {
                    cmp = None;
                }
            }
        }
        let table = regs[(jump >> 21 & 31) as usize].2?;
        // the index starts at 0 without a lower bound (`sltiu`, or a `blez` before the `slti`)
        // and with one below 0 (a wider test of a comparison tree: the compiler takes the
        // lowest case off the index)
        let first = |b: Option<u32>| b.filter(|&n| (n as i32) > 0).unwrap_or(0);
        let n = bound.and_then(|b| Some(b.2?.wrapping_sub(first(b.1)))).filter(|n| (1..=1024).contains(n))?;
        let end = sec.addr + sec.data.len() as u32;
        let cases: Option<Vec<u32>> = (0..n)
            .map(|i| img.read_u32(table.checked_add(4 * i)?).filter(|&t| t % 4 == 0 && t >= sec.addr && t < end))
            .collect();
        Some((table, cases?))
    }

    /// `Listing.getInstructionContaining`, from the bytes' owners: the instruction that holds `a`.
    fn instruction_containing(&self, owner: &[u8], a: u32) -> Option<u32> {
        if a < self.code_lo || a >= self.code_hi {
            return None;
        }
        let mut o = (a - self.code_lo) as usize;
        while o > 0 && owner[o] == 2 {
            o -= 1;
        }
        (owner[o] == 1).then(|| self.code_lo + o as u32)
    }

    /// FunctionStartAction.checkAlreadyInFunctionAbove (FunctionStartAnalyzer.java:475-530).
    /// With a function right above (holding the byte before `a`): whether `a` is in that same
    /// function. Without one: whether the instruction before falls through to `a`, or a
    /// reference that is not a plain data reference comes to `a` (`flows`: every flow, READ and
    /// WRITE destination).
    fn in_function_above(&self, owner: &[u8], a: u32, flows: &HashSet<u32>) -> bool {
        let before = a.checked_sub(1).and_then(|b| self.instruction_containing(owner, b));
        if let Some(above) = before.and_then(|b| self.body_owner.get(&b)) {
            return self.body_owner.get(&a) == Some(above);
        }
        let falls = |b: u32| {
            self.insns.get(&b).is_some_and(|i| i.falls_through() && !self.call_return(b, i) && b + i.len as u32 == a)
        };
        before.is_some_and(falls) || flows.contains(&a)
    }

    /// FunctionStartAction.checkAfterName for `after="defined"` (FunctionStartAnalyzer.java:
    /// 392-447): `a` starts its block, or an instruction holds the byte before (and `a` is not
    /// in the function above), or defined data does (here: the bytes of a switch table), or
    /// only plain data references come to `a` (`pure_data`: their destinations).
    fn after_defined(&self, img: &Image, owner: &[u8], a: u32, flows: &HashSet<u32>, pure_data: &HashSet<u32>) -> bool {
        if img.block_of(a).is_none_or(|s| s.addr == a) {
            return true;
        }
        if self.instruction_containing(owner, a - 1).is_some() {
            return !self.in_function_above(owner, a, flows);
        }
        let data = a > self.code_lo && owner.get((a - 1 - self.code_lo) as usize) == Some(&3);
        data || pure_data.contains(&a) && !flows.contains(&a)
    }

    /// The destinations of the plain data references (pureDataReferencesOnly,
    /// FunctionStartAnalyzer.java:457-473): of the instructions' constants that are no READ or
    /// WRITE, and of the pointers of the address tables.
    // lean: Java's references here are those its Reference, Data Reference and constant
    // analyzers made by then; these are the constants the local fold sees. Upgrade: a reference
    // store kept by the analyzers of the queue
    fn pure_data_refs(&self) -> HashSet<u32> {
        let mut refs: HashSet<u32> = self.table_slots.values().copied().collect();
        for i in self.insns.values() {
            refs.extend(i.refs.iter().filter(|r| !i.rw.contains(r)));
            refs.extend(&i.code_imms);
        }
        refs
    }

    /// The search of FunctionStartAnalyzer.added (FunctionStartAnalyzer.java:795-812) over
    /// `addrs`, with the four `<patternpairs>` of x86win_patterns.xml: each match goes through
    /// its action's prerequisite (checkAfterName) and applyActionToSet
    /// (FunctionStartAnalyzer.java:288-325). A match at undefined bytes is to be disassembled;
    /// a match at an instruction in no function is taken unless `in_function_above`; a match
    /// inside an instruction or in a function does nothing. `pure_data`: `pure_data_refs`, or
    /// none where no analyzer has made a data reference yet.
    // lean: the other patterns of the file are not searched: `<funcstart after="data"/>`, the
    // labelled starts (`__alloca_probe`, `__EH_epilog3`, ...) and `validcode="function"`.
    // Upgrade: read the file with `start_patterns` and port those attributes
    fn start_hits_x86(
        &self,
        img: &Image,
        owner: &[u8],
        addrs: impl Iterator<Item = u32>,
        pure_data: &HashSet<u32>,
    ) -> StartHits {
        let mut flows: HashSet<u32> = self.tables.values().flatten().copied().collect();
        for i in self.insns.values() {
            flows.extend(i.target);
            flows.extend(i.computed);
            flows.extend(&i.rw);
        }
        let mut hits = StartHits::default();
        let mut sec: Option<&Section> = None;
        for a in addrs.filter(|&a| a >= self.code_lo && a < self.code_hi) {
            if sec.is_none_or(|s| a < s.addr || ((a - s.addr) as usize) >= s.data.len()) {
                sec = img.block_of(a);
            }
            let Some(s) = sec.filter(|s| s.exec) else { continue };
            let (d, o) = (&s.data, (a - s.addr) as usize);
            let func = pair_hit(d, o, &PRE_FILL, &POST_FILL) || pair_hit(d, o, &PRE_JMP, &POST_JMP);
            let possible = pair_hit(d, o, &PRE_CC, &POST_PUSH_CALL)
                || pair_hit(d, o, &PRE_DEFINED, &POST_PUSH_MOV) && self.after_defined(img, owner, a, &flows, pure_data);
            if !func && !possible {
                continue;
            }
            let take = match owner[(a - self.code_lo) as usize] {
                0 => hits.disassemble.insert(a),
                1 => !self.body_owner.contains_key(&a) && !self.in_function_above(owner, a, &flows),
                _ => false,
            };
            if take {
                // potentialFuncResult.subtract(funcResult)
                let set = if func { &mut hits.funcs } else { &mut hits.possible };
                set.insert(a);
            }
        }
        hits
    }

    /// What FunctionStartAnalyzer.added does with its search's results
    /// (FunctionStartAnalyzer.java:814-840): the function starts are disassembled now and made
    /// functions (by the caller's CreateFunctionCmd), the possible starts are disassembled
    /// after them and left in `possible_starts` for the delayed creator. With `sweep`, the
    /// function starts at undefined bytes are left to `start_search`, which runs in between.
    #[allow(clippy::too_many_arguments)]
    fn start_apply(
        &mut self,
        img: &Image,
        sl: &Sleigh,
        p: &mut crate::sleigh::Parse,
        owner: &mut [u8],
        queue: &mut Vec<u32>,
        hits: StartHits,
        sweep: bool,
    ) {
        for &a in &hits.funcs {
            let undefined = hits.disassemble.contains(&a);
            if !(undefined && sweep) {
                self.funcs.insert(a);
            }
            if undefined && !sweep {
                queue.push(a);
            }
        }
        self.descend(img, sl, p, owner, queue, &mut Vec::new());
        if sweep {
            self.start_search(img, sl, p, owner, queue);
        }
        queue.extend(hits.disassemble.iter().filter(|a| !hits.funcs.contains(a)));
        self.descend(img, sl, p, owner, queue, &mut Vec::new());
        self.possible_starts = hits.possible;
    }

    /// Function Start Search: functions at prologue patterns in bytes no code covers yet, each
    /// disassembled when found; again while a sweep finds one.
    fn start_search(
        &mut self,
        img: &Image,
        sl: &Sleigh,
        p: &mut crate::sleigh::Parse,
        owner: &mut [u8],
        queue: &mut Vec<u32>,
    ) {
        loop {
            let before = self.funcs.len();
            for sec in img.sections.iter().filter(|s| s.exec) {
                let d = &sec.data;
                for o in 1..d.len() {
                    let a = sec.addr + o as u32;
                    if owner[(a - self.code_lo) as usize] != 0 {
                        continue;
                    }
                    if pair_hit(d, o, &PRE_FILL, &POST_FILL) || pair_hit(d, o, &PRE_JMP, &POST_JMP) {
                        self.funcs.insert(a);
                        queue.push(a);
                        self.descend(img, sl, p, owner, queue, &mut Vec::new());
                    }
                }
            }
            if self.funcs.len() == before {
                return;
            }
        }
    }

    fn decode(&self, img: &Image, sl: &Sleigh, p: &mut crate::sleigh::Parse, a: u32, fold: &mut Fold) -> Option<Ins> {
        self.decode_ops(img, sl, p, a, fold, usize::MAX)
    }

    /// `decode`, running only the first `upto` p-code ops on `fold`.
    fn decode_ops(
        &self,
        img: &Image,
        sl: &Sleigh,
        p: &mut crate::sleigh::Parse,
        a: u32,
        fold: &mut Fold,
        upto: usize,
    ) -> Option<Ins> {
        let sec = img.block_of(a)?;
        let o = (a - sec.addr) as usize;
        let len = sl.decode(p, a as u64, &sec.data[o..]).ok()?;
        // MIPS: a branch and its delay slot instruction are one unit, as its p-code is.
        // lean: Java keeps the slot instruction as an instruction of its own, which a flow may
        // enter; here such a flow is lost (`run` counts them in a warning). Upgrade: slot
        // instructions as their own `Ins`, with the walks stepping through them
        let len = if img.mips { p.fall } else { len };
        if len == 0 || o + len > sec.data.len() {
            return None;
        }
        let ops = sl.pcode(p).ok()?;
        let single = ops.len() == 1; // `Instruction.getPcode`, before any call fixup
        let code = sl.code_space();
        // MIPS: a branch-likely's (and `bc1t`'s) `if (!cond) goto inst_next`
        let mut skips = false;
        // SymbolicPropogator.checkForCallFixup: a direct call to a function with a call fixup
        // runs the fixup's p-code in place of the CALL op, and none of the call's side effects
        // (`ESP = ESP + 4 - EAX;` for `__chkstk`); the CALL's flow stays the instruction's
        let fixup = ops.iter().position(|op| op.opc == 7 && op.ins[0].space == code).and_then(|i| {
            let t = u32::try_from(ops[i].ins[0].offset).ok()?;
            // Constant Propagation (596) runs only the fixups installed before it; the Stack
            // analyzer (903, the `stack_and` walk) runs every one
            self.fixups.get(&t).filter(|f| f.0 || fold.stack_and).map(|f| (i, t, &f.1))
        });
        let ops: Vec<_> = match fixup {
            Some((i, _, f)) => ops[..i].iter().chain(f).chain(&ops[i + 1..]).cloned().collect(),
            None => ops,
        };
        let next = a as u64 + len as u64;
        let (mut flow, mut target, mut slot) = (Flow::Fall, None, None);
        let (mut refs, mut code_imms, mut rw) = (Vec::new(), Vec::new(), Vec::new());
        let mut loaded = 0u8;
        // Local constant fold (a stand-in for Ghidra's constant propagation): 4-byte register
        // and temporary values from immediates, initialised memory, ADD/SUB/XOR/AND/OR. A
        // computed value (not a plain immediate) stored to memory that is code is a code
        // constant, e.g. SecuROM's `MOV EDI,[a]; XOR EDI,[b]; XCHG [ESP],EDI`.
        //
        // Unknown 4-byte registers are symbols (`Val::S`), and values stored through a folded
        // address are kept, as Ghidra's SymbolicPropogator does: `MOV [ESI],vtable; MOV
        // ECX,ESI; MOV EAX,[ECX]; MOV EDX,[EAX+0x14]; CALL EDX` gives a READ reference to the
        // slot vtable+0x14 and the call's target (Ghidra's COMPUTED_CALL reference). The fold
        // follows jumps (`descend` hands it to the target) and a call clobbers EAX/ECX/EDX/ESP.
        let (uniq, rs, w, sp) = (sl.uniq_space(), self.reg_space, self.width, self.sp);
        fold.regs.retain(|f| f.0 != uniq);
        fold.stack.clear();
        fold.stack_regs.clear();
        fold.mem_size = 0;
        fold.data.clear();
        let val = |v: &crate::sleigh::Varnode, fold: &Fold| -> Option<(Val, Mark)> {
            // an address past 32 bits is in no block: memory there is unknown
            let mem = |x: u64| match fold.mem.iter().find(|m| m.0 == Val::C(x)) {
                Some(m) => m.1.map(|v| (v, m.2)),
                // "Don't trust zero values loaded out of memory, even if it is read-only memory"
                // (VarnodeContext.getValue, VarnodeContext.java:581-584): a zero read from the
                // image is no value
                None => img.loaded_value(x).map(|v| (Val::C(v.into()), COMPUTED)),
            };
            match v.space {
                0 => Some((Val::C(mask(v.offset, v.size)), Mark::default())),
                s if s == code => (v.size == w).then(|| mem(v.offset)).flatten(),
                s => match fold
                    .regs
                    .iter()
                    .find(|f| f.0 == s && f.1 < v.offset + v.size as u64 && v.offset < f.1 + f.2 as u64)
                {
                    Some(f) if f.1 == v.offset && f.2 == v.size => f.3.map(|x| (x, f.4.read(s == rs, x))),
                    // a constant's low bytes, `ROL EDX,CL` after `MOV ECX,[a]`
                    Some(f) if f.1 <= v.offset && v.offset + v.size as u64 <= f.1 + f.2 as u64 => match f.3 {
                        Some(Val::C(c)) if v.offset - f.1 < 4 => {
                            let c = Val::C(mask(c >> (8 * (v.offset - f.1)), v.size));
                            Some((c, f.4.read(s == rs, c)))
                        }
                        _ => None,
                    },
                    None if s == rs && v.size == w => Some((Val::S(v.offset, 0), Mark::default())),
                    _ => None,
                },
            }
        };
        let load = |p: Val, fold: &Fold| -> Option<(Val, Mark)> {
            match p {
                Val::C(x) => val(&crate::sleigh::Varnode { space: code, offset: x, size: w }, fold),
                // memory nothing was stored to holds a symbol of its own (its first value), as
                // Ghidra keeps an unknown location: `MOV EBP,[ESP+0xc]` is the third argument
                Val::S(b, d) => match fold.mem.iter().find(|m| m.0 == p) {
                    Some(m) => m.1.map(|v| (v, m.2)),
                    None => Some((
                        Val::S(1 << 63 | (b.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ d as u64) >> 1, 0),
                        Mark::default(),
                    )),
                },
            }
        };
        // a folded value as an address: one past 32 bits is in no block (`from_elf` loads below 4 GiB)
        let addr = |x: u64| u32::try_from(x).ok().filter(|&x| img.block_of(x).is_some());
        let code_at = |x: u64| u32::try_from(x).ok().filter(|&x| self.is_code(img, x));
        // ponytail: at most MAX_STACK stack stores (ESP-relative) and MAX_MEM others, the newest;
        // Ghidra keeps all. Lookups are linear: a map if a body ever stores far more. (16 and 64,
        // the caps of the local fold, lose 7 gate lines on mercs2 now that walks span functions.)
        let stack = fold.mem.iter().filter(|m| matches!(m.0, Val::S(b, _) if b == sp)).count();
        let (max_stack, max_mem) = (MAX_STACK[fold.whole as usize], MAX_MEM[fold.whole as usize]);
        if stack > max_stack {
            let old = fold.mem.iter().position(|m| matches!(m.0, Val::S(b, _) if b == sp)).unwrap();
            fold.mem.remove(old);
        }
        if fold.mem.len() - stack.min(max_stack) > max_mem {
            let old = fold.mem.iter().position(|m| !matches!(m.0, Val::S(b, _) if b == sp)).unwrap();
            fold.mem.remove(old);
        }
        let mut computed = None;
        fold.to_next = None;
        for (i, op) in ops.iter().enumerate().take(upto) {
            if op.opc == 5 && op.ins[0].space == code && op.ins[0].offset == next && fold.to_next.is_none() {
                fold.to_next = Some(i);
            }
            if matches!(op.opc, 2 | 3) {
                // for the stack variables of `stack_uses`; nothing here reads these
                let size = if op.opc == 2 { op.out.as_ref().map_or(0, |o| o.size) } else { op.ins[2].size };
                fold.mem_size = size;
                match op.ins.get(1).and_then(|v| val(v, fold)) {
                    Some((Val::S(b, d), _)) if b == sp => {
                        let mut held: Vec<(u64, u32)> = fold
                            .regs
                            .iter()
                            .filter(|f| f.0 == rs && f.2 == w)
                            .filter_map(|f| fold.stack_offset(rs, sp, w, f.1).map(|d| (f.1, d)))
                            .collect();
                        if !held.iter().any(|h| h.0 == sp) {
                            held.extend(fold.stack_offset(rs, sp, w, sp).map(|d| (sp, d)));
                        }
                        fold.stack.push((d, size, op.opc == 3));
                        fold.stack_regs.push(held);
                    }
                    Some((Val::C(x), m)) if x <= u64::from(u32::MAX) => {
                        // an address that is not suspect is a reference even outside every
                        // memory block (SymbolicPropogator.makeReference, java:2696), but never
                        // address 0 (java:2670), nor one within 4 of either end of the space
                        // unless the instruction is a single p-code op
                        // (ConstantPropagationContextEvaluator.evaluateReference, java:206-215)
                        let ends = x < 4 || w == 4 && u64::from(u32::MAX) - x < 4;
                        let known = !m.suspect && x != 0 && (!ends || single);
                        fold.data.push((x as u32, size, op.opc == 3, known));
                        // SymbolicPropogator's LOAD makes a READ reference through a folded
                        // address whatever the size loaded (Hatred's 0x1d461d0 `MOVUPS XMM0,[RCX]`);
                        // a pointer's size is the LOAD case below
                        if let Some(x) = addr(x).filter(|_| op.opc == 2 && size != w) {
                            if !rw.contains(&x) {
                                rw.push(x);
                            }
                            loaded = size.min(255) as u8;
                        }
                    }
                    _ => {}
                }
            }
            if op.opc == 3 {
                let v = op.ins.get(2).and_then(|v| val(v, fold));
                // a constant stored through a register, `MOV ECX,fn; MOV [EAX*8+t],ECX`: Ghidra's
                // addStoredReferences (a plain immediate is an operand reference already)
                if let (Some((Val::C(x), _)), true) = (v, op.ins.get(2).is_some_and(|v| v.space != 0)) {
                    if let Some(x) = code_at(x).filter(|x| !code_imms.contains(x)) {
                        code_imms.push(x);
                    }
                }
                if let Some((p, _)) = op.ins.get(1).and_then(|v| val(v, fold)) {
                    if let Val::C(x) = p {
                        if let Some(x) = addr(x) {
                            if !refs.contains(&x) {
                                refs.push(x); // WRITE reference through a folded address
                            }
                            if !rw.contains(&x) {
                                rw.push(x);
                            }
                        }
                    }
                    fold.mem.retain(|m| m.0 != p);
                    let size4 = op.ins.get(2).is_some_and(|v| v.size == w);
                    fold.mem.push((p, v.filter(|_| size4).map(|v| v.0), v.map(|v| v.1).unwrap_or_default()));
                }
            }
            if let Some(o) = op.out.as_ref() {
                let r = match (op.opc, op.ins.as_slice()) {
                    (1, [x]) if o.size == w => val(x, fold),
                    // smaller constants, for the carry of `STC; ADC EBP,[a]` (SecuROM)
                    (1, [x]) if o.size < w => val(x, fold).filter(|v| matches!(v.0, Val::C(_))),
                    (17 | 18, [x]) if o.size == w && x.size < w => match val(x, fold) {
                        // `VarnodeContext.extendValue` keeps the value's space, suspect or not
                        Some((Val::C(c), m)) => {
                            let sh = 64 - 8 * x.size;
                            let c = if op.opc == 17 { c } else { ((c << sh) as i64 >> sh) as u64 };
                            Some((Val::C(mask(c, o.size)), Mark { computed: true, ..m }))
                        }
                        _ => None,
                    },
                    (2, [_, x]) if o.size == w => val(x, fold).and_then(|(p, _)| {
                        if let Val::C(x) = p {
                            if let Some(x) = addr(x) {
                                if !refs.contains(&x) {
                                    refs.push(x); // READ reference through a folded address
                                }
                                if !rw.contains(&x) {
                                    rw.push(x);
                                }
                            }
                        }
                        load(p, fold).map(|(v, m)| (v, Mark { computed: true, ..m }))
                    }),
                    (24 | 25, [x]) if o.size == w => match val(x, fold) {
                        Some((Val::C(x), _)) => {
                            Some((Val::C(mask(if op.opc == 24 { x.wrapping_neg() } else { !x }, o.size)), COMPUTED))
                        }
                        _ => None,
                    },
                    (19 | 20 | 26 | 27 | 28 | 29 | 30 | 31 | 32, [x, y])
                        if o.size <= w
                            && y.size <= w
                            && (o.size == w || op.opc != 31)
                            && (o.size <= 4 || !matches!(op.opc, 30 | 31)) =>
                    {
                        val(x, fold).zip(val(y, fold)).and_then(|((x, mx), (y, my))| {
                            let suspect = match (x, y) {
                                (Val::C(x), Val::C(y)) => Mark::of(u64::from(op.opc), (x, mx), (y, my))?,
                                _ => false,
                            };
                            let r = match (op.opc, x, y) {
                                (_, Val::C(x), Val::C(y)) => Val::C(mask(
                                    match op.opc {
                                        19 => x.wrapping_add(y),
                                        20 => x.wrapping_sub(y),
                                        26 => x ^ y,
                                        27 => x & y,
                                        28 => x | y,
                                        29 => u32::try_from(y).ok().and_then(|y| x.checked_shl(y)).unwrap_or(0),
                                        30 => u32::try_from(y).ok().and_then(|y| x.checked_shr(y)).unwrap_or(0),
                                        31 => {
                                            let sh = 64 - 8 * o.size;
                                            let x = (x << sh) as i64 >> sh;
                                            u32::try_from(y).ok().and_then(|y| x.checked_shr(y)).unwrap_or(x >> 63)
                                                as u64
                                        }
                                        _ => x.wrapping_mul(y),
                                    },
                                    o.size,
                                )),
                                _ if o.size < w => return None,
                                // offsets from a symbol stay 32-bit, modulo 2^32
                                (19, Val::S(b, d), Val::C(c)) | (19, Val::C(c), Val::S(b, d)) => {
                                    Val::S(b, d.wrapping_add(c as u32))
                                }
                                (20, Val::S(b, d), Val::C(c)) => Val::S(b, d.wrapping_sub(c as u32)),
                                (27, Val::S(b, d), Val::C(m)) if b == sp && fold.stack_and => Val::S(sp, d & m as u32),
                                (20 | 26, x, y) if x == y => Val::C(0), // `XOR EDI,EDI`
                                (20, Val::S(b, d), Val::S(b2, d2)) if b == b2 => {
                                    Val::C(mask(d.wrapping_sub(d2) as i32 as u64, w))
                                }
                                _ => return None,
                            };
                            Some((r, Mark { computed: true, suspect }))
                        })
                    }
                    _ => None,
                };
                // MIPS: the address a `lui`/`addiu` or `lui`/`ori` pair makes, a register's
                // constant plus an immediate, is a reference of the instruction
                // (SymbolicPropogator's INT_ADD and INT_OR, through the MIPS address analyzer)
                if let (true, Some((Val::C(x), _))) = (
                    img.mips && matches!(op.opc, 19 | 28) && o.space == rs && o.size == w && op.ins[1].space == 0,
                    r.filter(|_| op.ins[0].space == rs),
                ) {
                    match (code_at(x).filter(|x| x % 4 == 0), addr(x)) {
                        (Some(x), _) if !code_imms.contains(&x) => code_imms.push(x),
                        (None, Some(x)) if !refs.contains(&x) => refs.push(x),
                        _ => {}
                    }
                }
                if o.space == code {
                    // a direct store, `MOV [g],reg`
                    let p = Val::C(o.offset);
                    fold.mem.retain(|m| m.0 != p);
                    fold.mem.push((p, r.map(|r| r.0), r.map(|r| r.1).unwrap_or_default()));
                } else {
                    let end = o.offset + o.size as u64;
                    fold.regs.retain(|f| f.0 != o.space || f.1 >= end || f.1 + f.2 as u64 <= o.offset);
                    // a register set to no value gets a symbol of its own, named for the register
                    // and the instruction, as VarnodeContext.putValue makes a `REG-<address>`
                    // space for a bad value (VarnodeContext.java:927-929, 961-972), the symbol a
                    // call's clobber gets. lean: 4-byte registers only (Java: every register
                    // wider than 8 bits, shouldTrackRegister); smaller ones stay without value.
                    let r = r.or_else(|| {
                        (o.space == rs && o.size == w)
                            .then(|| (Val::S(1 << 40 | (a as u64) << 8 | o.offset, 0), Mark::default()))
                    });
                    fold.regs.push((o.space, o.offset, o.size, r.map(|r| r.0), r.map(|r| r.1).unwrap_or_default()));
                }
            }
            if matches!(op.opc, 6 | 8) && op.ins[0].space != code {
                if let Some((Val::C(t), _)) = val(&op.ins[0], fold) {
                    computed = code_at(t);
                }
            }
            if matches!(op.opc, 7 | 8) {
                // EAX, ECX, EDX (offsets 0, 4, 8) and flags are the callee's: each becomes a new
                // symbol of this call, which aliases nothing stored before it. ESP (0x10) pops the
                // return address and the callee's purge (`RET n`), as Ghidra's
                // handleFunctionSideEffects does for __stdcall's unknown extrapop; where the purge
                // is unknown (no body, RETs that disagree, imports) ESP is a new symbol too.
                // a call through a slot with a known purge (an import, where the purges are Ghidra's)
                let through = || {
                    let v = &op.ins[0];
                    let c = ops.iter().rev().find(|c| c.opc == 1 && c.out.as_ref().is_some_and(|o| o == v));
                    let v = c.map_or(v, |c| &c.ins[0]);
                    u32::try_from(v.offset).ok().filter(|s| v.space == code && self.purge.contains_key(s))
                };
                let callee = if op.opc == 7 { u32::try_from(op.ins[0].offset).ok() } else { through().or(computed) };
                let esp = crate::sleigh::Varnode { space: rs, offset: sp, size: w };
                // a default prototype with a known extrapop: every call moves the stack pointer by its
                // stackshift (SymbolicPropogator.getDefaultStackDepthChange), past the pushed return
                let shift = self.stackshift.or_else(|| callee.and_then(|t| self.purge.get(&t).copied()).map(|n| w + n));
                let after = shift.zip(val(&esp, fold)).map(|(n, (v, _))| match v {
                    Val::C(x) => Val::C(mask(x.wrapping_add(u64::from(n)), w)),
                    Val::S(b, d) => Val::S(b, d.wrapping_add(n)),
                });
                let gone = |r: u64| self.killed.iter().chain([&sp]).any(|&k| (k..k + w as u64).contains(&r));
                fold.regs.retain(|f| f.0 != rs || f.1 < 0x200 && !gone(f.1));
                for r in self.killed.iter().copied().chain([sp]) {
                    let new = Val::S(1 << 40 | (a as u64) << 8 | r, 0);
                    fold.regs.push((rs, r, w, Some(if r == sp { after.unwrap_or(new) } else { new }), Mark::default()));
                }
            }
            match op.opc {
                // REP-prefixed string ops branch to their own start or end: no flow change
                // (MIPS: a branch to itself is a jump, `b .`)
                4 | 5
                    if op.ins[0].space == code
                        && (op.ins[0].offset == a as u64 && !img.mips && !img.arm || op.ins[0].offset == next) =>
                {
                    skips |= op.opc == 5;
                }
                4 | 5 | 7 if op.ins[0].space == code => {
                    // a flow past 32 bits leaves the image: no target, counted in a warning
                    target = u32::try_from(op.ins[0].offset).ok();
                    if target.is_none() {
                        self.wide_flows.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    }
                    flow = match op.opc {
                        4 => Flow::Jump,
                        5 => Flow::CondJump,
                        _ => Flow::Call,
                    };
                }
                6 | 8 => {
                    flow = if op.opc == 6 { Flow::JumpInd } else { Flow::CallInd };
                    // through a direct memory operand: `CALL dword ptr [slot]`
                    // (CALL copies the slot to a temporary first, since it pushes the return)
                    let mut v = &op.ins[0];
                    if let Some(c) = ops.iter().rev().find(|c| c.opc == 1 && c.out.as_ref().is_some_and(|o| o == v)) {
                        v = &c.ins[0];
                    }
                    slot = u32::try_from(v.offset).ok().filter(|_| v.space == code);
                }
                10 => flow = Flow::Return,
                _ => {}
            }
            // data references: direct memory operands (ram varnodes), not flow targets
            let skip = usize::from(matches!(op.opc, 4 | 5 | 7));
            // x87 constructors copy inst_start into FPUInstructionPointer: not a reference
            let fpu_ip = op.out.as_ref().is_some_and(|o| Some((o.space, o.offset)) == self.fpu_ip);
            for v in op.ins.iter().skip(skip).chain(op.out.as_ref()) {
                // a value past 32 bits is no address of the image: no reference, as Java makes
                // none outside memory
                let Ok(imm) = u32::try_from(v.offset) else { continue };
                // e.g. PUSH offset callback (not CALL's pushed return address)
                if v.space == 0
                    && (v.size == 4 || v.size == w)
                    && v.offset != next
                    && !fpu_ip
                    && self.is_code(img, imm)
                    && !code_imms.contains(&imm)
                {
                    code_imms.push(imm);
                }
                let is_ref = match v.space {
                    0 => (v.size == 4 || v.size == w) && img.block_of(imm).is_some_and(|s| !s.exec), // immediate pointing at data
                    s => s == code && img.block_of(imm).is_some(),
                };
                if is_ref && !refs.contains(&imm) {
                    refs.push(imm);
                }
                // a memory operand (not an immediate): READ or WRITE
                if is_ref && v.space != 0 && !rw.contains(&imm) {
                    rw.push(imm);
                }
            }
        }
        if let Some((_, t, _)) = fixup {
            (flow, target) = (Flow::Call, Some(t));
        }
        // a jump the instruction may skip is conditional (Java: a fallthrough and a jump)
        if (img.mips || img.arm) && skips && flow == Flow::Jump {
            flow = Flow::CondJump;
        }
        if img.arm {
            // a conditional instruction (`bxeq lr`, `popne {pc}`, one in an IT block) skips to
            // the next when its condition fails: a return or a computed jump it may skip falls
            // through as well.
            // lean: `Flow` has no conditional return, so it is a conditional jump with no
            // target. Upgrade: a fall-through flag on `Ins`
            if skips && matches!(flow, Flow::Return | Flow::JumpInd) {
                (flow, target) = (Flow::CondJump, None);
            }
            // the Disassembler's flow context: the context goes with the flow (TMode from a
            // Thumb instruction to the next and to its target, where no `globalset` stored one)
            if !matches!(flow, Flow::Jump | Flow::JumpInd | Flow::Return) {
                sl.flow_context(a.into(), next);
            }
            if let Some(t) = target {
                sl.flow_context(a.into(), t.into());
            }
        }
        let computed = computed.filter(|_| slot.is_none());
        let inner = ops.iter().any(|op| {
            matches!(op.opc, 4 | 5) && (op.ins[0].space != code || op.ins[0].offset == a as u64 + len as u64)
        });
        if ops.iter().any(|op| matches!(op.opc, 4 | 5) && op.ins[0].space == code && op.ins[0].offset == a as u64) {
            fold.to_next = None;
        }
        Some(Ins {
            len: len as u8,
            flow,
            target,
            slot,
            computed,
            refs,
            rw,
            code_imms,
            nop: ops.is_empty(),
            inner,
            load: loaded,
        })
    }

    /// Ghidra's `disassemble(addr)` after analysis: recursive descent from `addrs` into bytes no
    /// code covers yet, without making functions. With `constants`, also the code Ghidra's
    /// analysis decodes beyond the function bodies, which reference checks see: code reached
    /// through code constants (`PUSH offset callback`, `MOV [g],offset fn`, SecuROM's
    /// `PUSH next; PUSH callee; RET`, values the local fold computes) where
    /// OperandReferenceAnalyzer would disassemble (no table of addresses there, nothing reads or
    /// writes the target, the instruction is no jump or call and does not compute with the
    /// value, `valid_subroutine` accepts it), and the entries of address tables of code
    /// (`address_tables`), repeated over what that reaches. An address table an instruction
    /// refers to becomes pointers (`table_slots`). Bodies stay as they are. Returns the
    /// instructions decoded by the descent from `addrs`.
    // ponytail: the references a check sees are all of the instructions decoded so far, where
    // Ghidra has those of the code it had disassembled when it asked (its analysis works in
    // small steps from the entry points); a faithful order needs its task queue ported
    pub fn disassemble(&mut self, img: &Image, sl: &Sleigh, addrs: &[u32], constants: bool) -> Vec<u32> {
        let mut owner = vec![0u8; (self.code_hi - self.code_lo) as usize];
        for (&a, i) in &self.insns {
            let o = (a - self.code_lo) as usize;
            owner[o] = 1;
            owner[o + 1..o + i.len as usize].fill(2);
        }
        // the pointers of the address tables made before (`make_table`'s mark) stay data: Ghidra
        // disassembles a target only where the listing has undefined data
        // (OperandReferenceAnalyzer.java:544, `getUndefinedDataAt(targetAddr) == null`)
        let w = img.ptr_size() as usize;
        for &slot in self.table_slots.keys().filter(|&&s| self.is_code(img, s)) {
            let o = (slot - self.code_lo) as usize;
            owner[o..].iter_mut().take(w).filter(|b| **b == 0).for_each(|b| *b = 4);
        }
        let funcs = self.funcs.clone();
        let mut queue: Vec<u32> = addrs.iter().copied().filter(|&a| self.is_code(img, a)).collect();
        let mut p = sl.new_parse();
        let mut log: Vec<u32> = if constants { self.insns.keys().copied().collect() } else { Vec::new() };
        let known = log.len();
        self.descend(img, sl, &mut p, &mut owner, &mut queue, &mut log);
        let new = log[known..].to_vec();
        if constants {
            self.propagate(img, sl);
        }
        let mut checked = HashSet::new(); // targets asked once, as Ghidra's checkedTargets
        let mut asked = HashSet::new(); // pointer targets asked once

        // every reference destination so far, and those in executable blocks that a memory
        // operand reads or writes (Ghidra's READ and WRITE references)
        let mut refs = Refs::default();
        // the RTTI analyzer comes before the operand references and the address tables; MSVC's
        if constants && !img.elf64 && !img.mips && !img.ppc && self.vf_slots.is_empty() {
            self.vf_tables(img, sl, &mut p, &owner);
        }
        refs.dests.extend(self.table_slots.values().chain(self.vf_slots.values()));
        while constants && !log.is_empty() {
            let mut queue = self.operand_targets(img, sl, &mut p, &mut owner, &mut refs, &mut checked, &log);
            log.clear();
            self.descend(img, sl, &mut p, &mut owner, &mut queue, &mut log);
            if log.is_empty() {
                // Pointers in referenced data first (the operand analyzer runs before
                // Create Address Tables), then address tables over what is still undefined;
                // code either reaches is checked for code constants again.
                let mut queue = self.pointer_targets(img, sl, &mut p, &owner, &refs, &refs.dests, &mut asked);
                if queue.is_empty() {
                    queue = self.address_tables(img, sl, &mut p, &mut owner, &mut refs);
                    queue.extend(self.pointer_targets(img, sl, &mut p, &owner, &refs, &refs.dests, &mut asked));
                }
                queue.retain(|&t| owner[(t - self.code_lo) as usize] == 0);
                self.descend(img, sl, &mut p, &mut owner, &mut queue, &mut log);
            }
        }
        // MIPS, inside `run` (its Reference task): the call targets in the new code are functions
        if !img.mips {
            self.funcs = funcs;
        }
        new
    }

    /// The reference loop of OperandReferenceAnalyzer.added (OperandReferenceAnalyzer.java:
    /// 266-475) over the instructions `log`, whose references first join `refs`: each
    /// reference or code constant to something undefined, asked once (`checked`, Java's
    /// checkedTargets). An address table there becomes pointers; else the target is one to
    /// disassemble (`disTargets`) where nothing reads or writes it, the instruction is no jump
    /// or call and does not compute with the value, and `valid_subroutine` accepts it. Returns
    /// those targets.
    #[allow(clippy::too_many_arguments)]
    fn operand_targets(
        &mut self,
        img: &Image,
        sl: &Sleigh,
        p: &mut crate::sleigh::Parse,
        owner: &mut [u8],
        refs: &mut Refs,
        checked: &mut HashSet<u32>,
        log: &[u32],
    ) -> Vec<u32> {
        let min_table = Self::min_table(img);
        let mut pairs = Vec::new();
        for &a in log {
            // an instruction Repair Flow Damage cleared after the queue's task was told of it
            // has no references
            let Some(i) = self.insns.get(&a) else { continue };
            refs.dests.extend(i.refs.iter().chain(&i.code_imms).chain(&i.target));
            refs.dests.extend(self.tables.get(&a).into_iter().flatten());
            refs.reads.extend(i.refs.iter().filter(|&&t| self.is_code(img, t)));
            // (MIPS: the constants of a branch and its delay slot are the slot instruction's,
            // which flows nowhere)
            let flows = !img.mips && !matches!(i.flow, Flow::Fall | Flow::Return);
            pairs.extend(i.refs.iter().chain(&i.code_imms).map(|&t| (a, t, flows)));
        }
        let mut queue = Vec::new();
        for (a, t, flows) in pairs {
            let defined = self.is_code(img, t) && owner[(t - self.code_lo) as usize] != 0;
            if defined || !checked.insert(t) {
                continue;
            }
            // OperandReferenceAnalyzer.getAddressTable, createFlowTable: an address table
            // an instruction refers to becomes pointers, and nothing is disassembled there
            if let Some(elems) = self.table_entry(img, owner, &refs.dests, t, 3).filter(|e| e.len() >= min_table) {
                if !flows {
                    self.make_table(img, owner, refs, t, &elems);
                }
                continue;
            }
            // "Subroutine References": not where something reads or writes the target, not
            // from a jump or call, not a value the instruction computes with
            if self.is_code(img, t)
                && !refs.reads.contains(&t)
                && !flows
                && !self.used_for_calculation(img, sl, p, a, t)
                && self.valid_subroutine(img, sl, p, owner, &refs.dests, t, false, true)
            {
                queue.push(t);
            }
        }
        queue
    }

    /// PseudoDisassembler.isValidSubroutine(entry, false), which Ghidra asks before it
    /// disassembles at a code constant ("Found code from operand reference"): the flow from
    /// `entry` (not into calls, nor jumps to functions) decodes without a bad instruction, runs
    /// into no existing code, jumps only to instruction starts, never branches conditionally
    /// to its own fallthrough, and returns, jumps through a register or reaches a function;
    /// a single instruction must reach a function. With `existing` (isValidSubroutine(entry,
    /// true), asked for pointers in data), the flow may run through existing instructions and a
    /// single instruction is enough. With `must_terminate`, more than four instructions in a row
    /// made of one repeated byte (`00 00`, `CC`) are no code (`repeated_byte`).
    /// `checkPseudoBody`: no defined data in the body, no
    /// reference (`dests`) into the middle of an instruction of the body, and without
    /// `existing` no reference to the body but to its entry. Without `must_terminate` this is
    /// PseudoDisassembler.isValidCode, which Create Address Tables asks.
    #[allow(clippy::too_many_arguments)]
    fn valid_subroutine(
        &self,
        img: &Image,
        sl: &Sleigh,
        p: &mut crate::sleigh::Parse,
        owner: &[u8],
        dests: &BTreeSet<u32>,
        entry: u32,
        existing: bool,
        must_terminate: bool,
    ) -> bool {
        if img.read_u32(entry) == Some(0) && img.read_u32(entry + 4) == Some(0) {
            return false;
        }
        let (mut body, mut targets) = (BTreeMap::new(), Vec::new());
        let (mut terminated, mut called) = (false, false);
        let mut work = vec![entry];
        let mut fold = Fold::default();
        while let Some(mut a) = work.pop() {
            // the repeated byte of the last instructions of this block and how many they are
            // (RepeatInstructionByteTracker)
            let mut run = (0u8, 0u32);
            while body.len() < 4000 && !body.contains_key(&a) {
                if !self.is_code(img, a) {
                    return false;
                }
                let Some(i) = self.decode(img, sl, p, a, &mut fold) else { return false };
                // checkValidSubroutine only (PseudoDisassembler.java:673: the block the
                // instruction came from has a conflict). The pseudo-disassembler lets four
                // instructions in a row be one repeated byte (MAX_REPEAT_BYTES_LIMIT,
                // PseudoDisassembler.java:70, 879); the fifth is a parse conflict of its block
                // (Disassembler.java:1068). A block is a run of fallthroughs, ended by a call
                // (endBlockOnCall), so the count starts again there.
                if must_terminate {
                    match Self::repeated_byte(img, a, i.len) {
                        Some(b) if b == run.0 => run.1 += 1,
                        Some(b) => run = (b, 1),
                        None => run.1 = 0,
                    }
                    if run.1 > MAX_REPEAT_BYTES_LIMIT {
                        return false;
                    }
                    if matches!(i.flow, Flow::Call | Flow::CallInd) {
                        run.1 = 0;
                    }
                }
                let o = (a - self.code_lo) as usize;
                let taken = |b: u8| b >= 3 || b != 0 && !existing; // 3, 4: defined data (a switch table, a pointer)
                if owner.get(o..o + i.len as usize).is_none_or(|b| b.iter().any(|&b| taken(b))) {
                    return false;
                }
                body.insert(a, i.len);
                let next = a + i.len as u32;
                match (i.flow, i.target) {
                    (Flow::Return, _) | (Flow::JumpInd, _) => terminated = true,
                    (Flow::Call, Some(t)) => {
                        called |= self.funcs.contains(&t);
                        if self.noreturn.contains(&t) {
                            break;
                        }
                    }
                    (Flow::CondJump, Some(t)) if t == next => return false,
                    (Flow::Jump | Flow::CondJump, Some(t)) if self.funcs.contains(&t) => called = true,
                    (Flow::Jump | Flow::CondJump, Some(t)) => {
                        targets.push(t);
                        work.push(t);
                    }
                    _ => {}
                }
                if !i.falls_through() {
                    break;
                }
                a = next;
            }
        }
        let start_of = |t: u32| body.range(..=t).next_back().map(|(&s, &l)| (s, t < s + l as u32));
        if targets.iter().any(|&t| matches!(start_of(t), Some((s, true)) if s != t)) {
            return false; // a jump into the middle of an instruction of the body
        }
        if must_terminate && !(terminated || called) {
            return false;
        }
        // checkPseudoBody
        if body.iter().any(|(&s, &l)| dests.range(s + 1..s + l as u32).next().is_some()) {
            return false; // an offcut reference
        }
        existing
            || (called || body.len() > 1)
                && !body.iter().any(|(&s, &l)| dests.range(s..s + l as u32).any(|&t| t != entry))
    }

    /// PseudoInstruction.getRepeatedByte (PseudoInstruction.java:154): the byte of an instruction
    /// whose bytes are all the same.
    fn repeated_byte(img: &Image, a: u32, len: u8) -> Option<u8> {
        let s = img.block_of(a)?;
        let o = (a - s.addr) as usize;
        let bytes = s.data.get(o..o + len as usize)?;
        let first = *bytes.first()?;
        bytes.iter().all(|&b| b == first).then_some(first)
    }

    /// OperandReferenceAnalyzer.isUsedForCalculation: the instruction at `a` computes with the
    /// constant `t` (any operation but COPY, LOAD and STORE on it or on a copy of it), or
    /// loads or stores through a copy of it.
    fn used_for_calculation(&self, img: &Image, sl: &Sleigh, p: &mut crate::sleigh::Parse, a: u32, t: u32) -> bool {
        let Some(sec) = img.block_of(a) else { return false };
        if sl.decode(p, a as u64, &sec.data[(a - sec.addr) as usize..]).is_err() {
            return false;
        }
        let Ok(ops) = sl.pcode(p) else { return false };
        let mut target: Option<crate::sleigh::Varnode> = None;
        for op in &ops {
            let through = matches!(op.opc, 2 | 3);
            if through && target.is_some() && op.ins.get(1) == target.as_ref() {
                return true;
            }
            for v in &op.ins {
                if target.as_ref() == Some(v) || v.space == 0 && v.offset == t as u64 {
                    if through {
                        continue;
                    }
                    if op.opc != 1 {
                        return true;
                    }
                    if let Some(o) = &op.out {
                        target = Some(*o);
                    }
                }
            }
        }
        false
    }

    /// AddressTable.getThresholdRunOfValidPointers(BILLION_CASES): the run of pointers that
    /// happens by chance once in a billion, at least 2.
    fn min_table(img: &Image) -> usize {
        let bytes: f64 = img.sections.iter().map(|s| s.data.len() as f64).sum();
        ((1e-9f64).ln() / (bytes / 2f64.powi(32)).ln()).ceil().max(2.0) as usize
    }

    /// Bytes at `a` that hold no instruction and no data but pointers (which a table may take
    /// over, as AddressTable.getEntry and makeTable allow).
    fn undefined(&self, img: &Image, owner: &[u8], a: u32) -> bool {
        !self.is_code(img, a) || matches!(owner[(a - self.code_lo) as usize], 0 | 4)
    }

    /// AddressTable.getEntry(top, checkExisting, `min`, alignment 1, MINIMUM_SAFE_ADDRESS): the
    /// run of words from `top` that are addresses of the image (not below 1024), cut by a
    /// reference to a word after the second, by a word that points into the middle of an
    /// instruction or to one something falls into (checkForCollisionAtTarget), by the next
    /// reference destination and by the next instruction or data that is no pointer.
    fn table_entry(&self, img: &Image, owner: &[u8], dests: &BTreeSet<u32>, top: u32, min: usize) -> Option<Vec<u32>> {
        let s = img.block_of(top)?;
        let end = s.addr + s.data.len() as u32;
        if !self.undefined(img, owner, top) {
            return None;
        }
        let collides = |t: u32| {
            self.is_code(img, t)
                && match owner[(t - self.code_lo) as usize] {
                    2 => true, // into the middle of an instruction
                    1 => self.insns.range(..t).next_back().is_some_and(|(&a, i)| {
                        a + i.len as u32 == t
                            && i.falls_through()
                            && !(i.flow == Flow::Call && i.target.is_some_and(|t| self.noreturn.contains(&t)))
                    }),
                    _ => false,
                }
        };
        // program.getDefaultPointerSize() words (AddressTable.java:1074-1100); an 8-byte value
        // past 32 bits is in no block
        let w = img.ptr_size();
        let mut elems: Vec<u32> = Vec::new();
        let mut cur = top;
        while u64::from(cur) + u64::from(w) <= u64::from(end) {
            let v = ptr_value(&s.data[(cur - s.addr) as usize..][..w as usize]).unwrap_or(0);
            if v < 1024 || img.block_of(v).is_none() || (elems.len() > 1 && dests.contains(&cur)) || collides(v) {
                break;
            }
            elems.push(v);
            cur += w;
        }
        let mut count = elems.len();
        if count >= min {
            let stop = dests.range(top + 1..top + w * count as u32).next().copied();
            let stop = stop.into_iter().chain((top..top + w * count as u32).find(|&a| !self.undefined(img, owner, a)));
            if let Some(at) = stop.min() {
                count = count.min(((at - top) / w) as usize);
            }
        }
        elems.truncate(count);
        (count >= min).then_some(elems)
    }

    /// AddressTable.makeTable: the words from `top` become pointers, each a reference to its
    /// value.
    fn make_table(&mut self, img: &Image, owner: &mut [u8], refs: &mut Refs, top: u32, elems: &[u32]) {
        let w = img.ptr_size();
        for (i, &v) in elems.iter().enumerate() {
            let slot = top + w * i as u32;
            self.table_slots.insert(slot, v);
            refs.dests.insert(v);
            if self.is_code(img, slot) {
                let o = (slot - self.code_lo) as usize;
                owner[o..].iter_mut().take(w as usize).filter(|b| **b == 0).for_each(|b| *b = 4);
            }
        }
    }

    /// `--abi-callers` from Java's function list: the address tables of ghidra-rs's own
    /// discovery (`own`: the `table_slots` of a `run` without seeds, whose task queue makes
    /// them at 899 from the references of the code decoded by then) become pointers here too,
    /// where no table has the slot and no instruction covers it. A run from the list decodes
    /// every function before its first table, so a reference Java did not have yet cuts the
    /// table (`table_entry`). `w` is the pointer size. Returns the slots taken.
    pub fn take_tables(&mut self, own: &BTreeMap<u32, u32>, w: u32) -> usize {
        let free = |an: &Analysis, slot: u32| {
            !an.table_slots.contains_key(&slot)
                && an.insns.range(..slot + w).next_back().is_none_or(|(&a, i)| a + u32::from(i.len) <= slot)
        };
        let taken: Vec<(u32, u32)> = own.iter().map(|(&s, &v)| (s, v)).filter(|&(s, _)| free(self, s)).collect();
        self.table_slots.extend(taken.iter().copied());
        taken.len()
    }

    /// RttiUtil.getVfTableCount: the words from `table` that are virtual function pointers. It
    /// ends at a word that is 0 or no address of the image, at one outside `.text` and `.nep`
    /// (where the image has either block), past the first word at a slot with a reference in
    /// `ends` (referenceIndicatesEndOfTable), and at a target that is no function and that
    /// isValidSubroutine(target, true, false) refuses.
    #[allow(clippy::too_many_arguments)]
    fn vf_table_count(
        &self,
        img: &Image,
        sl: &Sleigh,
        p: &mut crate::sleigh::Parse,
        owner: &[u8],
        dests: &BTreeSet<u32>,
        ends: &HashSet<u32>,
        table: u32,
    ) -> u32 {
        let named = img.section(".text").is_some() || img.section(".nep").is_some();
        let mut count = 0;
        loop {
            let slot = table + 4 * count;
            let Some(v) = img.read_u32(slot).filter(|&v| v != 0) else { break };
            let Some(block) = img.block_of(v) else { break };
            if named && block.name != ".text" && block.name != ".nep" {
                break;
            }
            if count > 0 && ends.contains(&slot) {
                break;
            }
            if !self.funcs.contains(&v) && !self.valid_subroutine(img, sl, p, owner, dests, v, true, false) {
                break;
            }
            count += 1;
        }
        count
    }

    /// The RTTI analyzer's vftables (CreateVfTableBackgroundCmd, VfTableModel): the words of
    /// each vftable `scripts::vftables` finds become pointers (`vf_slots`), each a reference to
    /// its function, `vf_table_count` of them. A reference ends a table
    /// (referenceIndicatesEndOfTable) unless analysis made it and it reads: here a READ or WRITE
    /// reference (`rw`) whose address is not in the instruction's own bytes (constant
    /// propagation's; an operand's own address is the disassembler's, source DEFAULT).
    // lean: the references are those of the instructions decoded when `disassemble` first runs
    // with constants, where Java has those made before the RTTI analyzer ran (priority 599), and
    // a computed WRITE is taken as a READ; the meta pointer before a table and the terminator
    // after it are not made; `--facts`, the store and `run`'s RTTI seeds do not take `vf_slots`.
    // Upgrade: the analyzer in `run`'s task queue, its pointers in `table_slots`.
    fn vf_tables(&mut self, img: &Image, sl: &Sleigh, p: &mut crate::sleigh::Parse, owner: &[u8]) {
        let (mut dests, mut ends) = (BTreeSet::new(), HashSet::new());
        for (&a, i) in &self.insns {
            dests.extend(i.refs.iter().chain(&i.code_imms).chain(&i.target));
            dests.extend(self.tables.get(&a).into_iter().flatten());
            let bytes = img.block_of(a).and_then(|s| s.data.get((a - s.addr) as usize..)?.get(..i.len as usize));
            for &t in &i.refs {
                let operand = bytes.is_some_and(|b| b.windows(4).any(|w| w == t.to_le_bytes()));
                if operand || !i.rw.contains(&t) {
                    ends.insert(t);
                }
            }
        }
        for &table in crate::scripts::vftables(img).keys() {
            let count = self.vf_table_count(img, sl, p, owner, &dests, &ends, table);
            for slot in (0..count).map(|i| table + 4 * i) {
                if let Some(v) = img.read_u32(slot) {
                    self.vf_slots.insert(slot, v);
                }
            }
        }
    }

    /// OperandReferenceAnalyzer (`added`, `checkForPointer`): a data word an instruction
    /// references, holding an address no other reference points into, becomes a pointer; the
    /// pointer's reference into undecoded code is disassembled where isValidSubroutine(target,
    /// true) accepts it. This is how Ghidra reaches functions only a vtable names (deleting
    /// destructors). The pointers of address tables (`table_slots`) go the same way
    /// (DataOperandReferenceAnalyzer), so a table that mixes code and data pointers still
    /// reaches its code. `slots` are the referenced addresses to look at. Returns those
    /// targets; `asked` holds the ones already asked.
    /// ponytail: no string check at the slot (checkForAscii/Unicode) and no pointer chains.
    #[allow(clippy::too_many_arguments)]
    fn pointer_targets(
        &self,
        img: &Image,
        sl: &Sleigh,
        p: &mut crate::sleigh::Parse,
        owner: &[u8],
        refs: &Refs,
        slots: &BTreeSet<u32>,
        asked: &mut HashSet<u32>,
    ) -> Vec<u32> {
        let dests = &refs.dests;
        // checkForPointer: a value of 4096 up, and no reference into the rest of the slot, of
        // getDefaultPointerSize bytes (OperandReferenceAnalyzer.java:961-972)
        let w = img.ptr_size();
        let pointers = slots.iter().filter(|&&t| !self.is_code(img, t)).filter_map(|&t| {
            img.read_ptr(t).filter(|&v| v >= 4096 && dests.range(t + 1..t.saturating_add(w)).next().is_none())
        });
        let mut out = Vec::new();
        for v in pointers.chain(self.table_slots.values().copied()) {
            // hasDataAccessReferences: not where something reads or writes the target
            if self.is_code(img, v)
                && owner[(v - self.code_lo) as usize] == 0
                && asked.insert(v)
                && !refs.reads.contains(&v)
                && self.valid_subroutine(img, sl, p, owner, &refs.dests, v, true, true)
            {
                out.push(v);
            }
        }
        out
    }

    /// Ghidra's Create Address Tables analyzer (AddressTableAnalyzer, AddressTable.getEntry and
    /// checkTable) over the bytes no instruction covers, in every section: runs of at least
    /// `getThresholdRunOfValidPointers` (one in a billion by chance) 4-aligned words that are
    /// addresses (`table_entry`), cut by a pointer into the middle of an instruction, a UTF-16
    /// string, or a jump of more than 0xffffff between neighbours (which drops that entry).
    /// Adds the slots to `table_slots` and returns the entries to disassemble
    /// (`getFunctionEntries`): those of a table whose every entry lies in an executable block
    /// and is the start of an instruction or, where nothing is defined, valid code
    /// (PseudoDisassembler.isValidCode). An entry at defined data (a pointer of this or another
    /// table) is not, so a table of pointers to pointers stays data.
    /// Not modelled: Ghidra's other defined data (strings, structures); the analyzer's
    /// disassembly between one table and the next (here after the whole pass).
    fn address_tables(
        &mut self,
        img: &Image,
        sl: &Sleigh,
        p: &mut crate::sleigh::Parse,
        owner: &mut [u8],
        refs: &mut Refs,
    ) -> Vec<u32> {
        let min = Self::min_table(img);
        let mut code = Vec::new();
        for s in &img.sections {
            let end = s.addr + s.data.len() as u32;
            let mut top = s.addr;
            while top + 4 <= end {
                let Some(elems) = self.table_entry(img, owner, &refs.dests, top, min) else {
                    top += 4;
                    continue;
                };
                let count = elems.len();
                // processAddressTable: checkTable, make the table, carry on one entry past it
                let w = img.ptr_size();
                let mut first = 0;
                while first < count {
                    let at = |i: usize| top + w * i as u32;
                    let strings = utf16_strings(s, at(first), at(count));
                    // checkTable tests `start + 4 * i` and its byte 3 whatever the pointer size
                    // (AddressTableAnalyzer.java:401-407)
                    let chk = |i: usize| at(first) + 4 * (i - first) as u32;
                    let mut len = 0;
                    for i in first..count {
                        let offcut = self.is_code(img, elems[i]) && owner[(elems[i] - self.code_lo) as usize] == 2;
                        let far = i > first && elems[i - 1].abs_diff(elems[i]) > 0xff_ffff;
                        if strings.iter().any(|r| r.contains(&chk(i)) || r.contains(&(chk(i) + 3))) || far || offcut {
                            break;
                        }
                        len += 1;
                    }
                    if len >= min {
                        self.make_table(img, owner, refs, at(first), &elems[first..first + len]);
                        // getFunctionEntries, over the whole table that is left
                        let rest = &elems[first..];
                        let valid: Vec<u32> = rest
                            .iter()
                            .copied()
                            .filter(|&v| {
                                self.is_code(img, v)
                                    && match owner[(v - self.code_lo) as usize] {
                                        0 => self.valid_subroutine(img, sl, p, owner, &refs.dests, v, true, false),
                                        b => b == 1,
                                    }
                            })
                            .collect();
                        if valid.len() >= rest.len() {
                            code.extend(valid);
                        }
                    }
                    first += len + 1;
                }
                // past the table's bytes (AddressTableAnalyzer.java:187-191); the next top is
                // 4-aligned (tableAlignment, 4 whatever the pointer size)
                top += w * count as u32;
            }
        }
        code
    }

    /// Recursive descent from every queued address. Call targets in .text become functions.
    fn descend(
        &mut self,
        img: &Image,
        sl: &Sleigh,
        p: &mut crate::sleigh::Parse,
        owner: &mut [u8],
        queue: &mut Vec<u32>,
        log: &mut Vec<u32>,
    ) {
        let mut pending: HashMap<u32, Fold> = HashMap::new();
        // x86-64 and MIPS: the history of the first jump that reached a run, for
        // `pic_switch_table` and `mips_switch_table`
        let mut reached: HashMap<u32, Vec<u32>> = HashMap::new();
        while let Some(start) = queue.pop() {
            let mut a = start;
            let mut recent: Vec<u32> = Vec::new(); // straight-line history, for switch bounds
                                                   // the fold of the first jump that reached `start` (Ghidra: first flow wins)
            let mut fold = pending.remove(&start).unwrap_or_default();
            let before = reached.remove(&start).unwrap_or_default();
            // AArch64 and PowerPC: an instruction lies at a multiple of 4 (the language's instruction
            // alignment; Java's Disassembler refuses another address)
            // ARM: at a multiple of 2 (Thumb; lean: an ARM-mode start at 2 past a multiple of 4
            // is not refused)
            let aligned =
                |a: u32| if img.arm { a.is_multiple_of(2) } else { !(img.aarch64 || img.ppc) || a.is_multiple_of(4) };
            while self.is_code(img, a) && aligned(a) && owner[(a - self.code_lo) as usize] == 0 {
                let Some(ins) = self.decode(img, sl, p, a, &mut fold) else { break };
                let o = (a - self.code_lo) as usize;
                if owner[o..o + ins.len as usize].iter().any(|&b| b != 0) {
                    break; // would overlap code already there
                }
                owner[o] = 1;
                owner[o + 1..o + ins.len as usize].fill(2);
                if let Some(t) = ins.target.filter(|&t| self.is_code(img, t)) {
                    if ins.flow == Flow::Call {
                        self.funcs.insert(t);
                    }
                    if ins.flow != Flow::Call && owner[(t - self.code_lo) as usize] == 0 {
                        pending.entry(t).or_insert_with(|| fold.clone());
                        if img.elf64 || img.mips {
                            reached.entry(t).or_insert_with(|| {
                                recent[recent.len().saturating_sub(8)..].iter().copied().chain([a]).collect()
                            });
                        }
                    }
                    queue.push(t);
                }
                // MIPS: a `jalr` whose register the fold knows calls a function there (Java: the
                // COMPUTED_CALL reference of the address analyzer, then Subroutine References)
                if let Some(t) = ins.computed.filter(|&t| img.mips && ins.flow == Flow::CallInd && t % 4 == 0) {
                    self.funcs.insert(t);
                    queue.push(t);
                }
                if ins.flow == Flow::JumpInd {
                    let mut found = match img.mips {
                        true => match self.mips_switch_table(img, a, &before, &recent) {
                            Some(t) => Some((t, 4)),
                            None => {
                                self.mips_switch_misses.insert(a);
                                None
                            }
                        },
                        // AArch64: `switch_table` and `pic_switch_table` are x86 byte patterns
                        false if img.aarch64 => {
                            match self.aarch64_switch_table(img, a, &[&before[..], &recent[..]].concat()) {
                                Some(Ok((table, cases, width))) => Some(((table, cases), width)),
                                Some(Err(())) => {
                                    self.aarch64_switch_misses.insert(a);
                                    None
                                }
                                None => None,
                            }
                        }
                        false if img.ppc => None,
                        false if img.arm => None,
                        false => self.switch_table(img, a, &recent).map(|t| (t, img.ptr_size())),
                    };
                    if found.is_none() && img.elf64 && !img.aarch64 && !img.arm {
                        match self.pic_switch_table(img, a, &[&before[..], &recent[..]].concat()) {
                            Some(Ok(t)) => found = Some((t, 4)),
                            Some(Err(())) => drop(self.pic_switch_misses.insert(a)),
                            None => {}
                        }
                    }
                    if let Some(((table, cases), width)) = found {
                        queue.extend(&cases);
                        // the table is data: keep the pattern search out of it
                        if self.is_code(img, table) {
                            let t = (table - self.code_lo) as usize;
                            let e = (t + width as usize * cases.len()).min(owner.len());
                            owner[t..e].iter_mut().filter(|b| **b == 0).for_each(|b| *b = 3);
                        }
                        self.tables.insert(a, cases);
                    }
                }
                let stop = !ins.falls_through()
                    || ins.flow == Flow::Call && ins.target.is_some_and(|t| self.noreturn.contains(&t))
                    // ELF: Java's flow goes on past `CALL [GOT slot]` of a non-returning import (the slot
                    // points into its EXTERNAL block; measured on libtcl, not traced)
                    || ins.flow == Flow::CallInd && !img.elf64 && !img.ppc && ins.slot.is_some_and(|s| self.noreturn.contains(&s));
                recent.push(a);
                let len = ins.len as u32;
                log.push(a);
                self.insns.insert(a, ins);
                if stop {
                    break;
                }
                a += len;
            }
        }
    }

    /// A switch of GCC on AArch64: `ldrb`/`ldrh`/`ldr`/`ldrsw off, [table, index, UXTW #s]`,
    /// `adr base, label`, `add r, base, off, SXTB/SXTH/SXTW/UXTB/UXTH/UXTW #2`, `br r`: the
    /// table holds each case's distance from `label` in instructions. The table is the
    /// `adrp table, page; add table, table, #lo` before the load; the entry count is the
    /// `cmp index, #N` whose `b.hi` (or `b.ls`, where the jump was reached through it) comes
    /// right before, N + 1. Between that branch and the load only the table's `adrp` and `add`
    /// and a `bti` may stand. Every case must lie in the jump's own section. `hist` is the
    /// straight-line history before the jump, after that of the first jump that reached its
    /// run. Returns the table, the cases and the entry width; Err: the jump has the form, but
    /// its table or its bound was not found.
    // lean: a pattern over the instruction words, as `mips_switch_table`. Java recovers the
    // tables with the decompiler (DecompilerSwitchAnalyzer, at CODE_ANALYSIS on each function);
    // a switch this does not resolve (the table's address kept in another register or on the
    // stack, an index that is no plain `cmp`) is counted (`aarch64_switch_misses`). Upgrade:
    // the decompiler's jump-table recovery, once it runs on AArch64
    #[allow(clippy::type_complexity)]
    fn aarch64_switch_table(&self, img: &Image, at: u32, hist: &[u32]) -> Option<Result<(u32, Vec<u32>, u32), ()>> {
        let word = |a: u32| img.read_u32(a);
        let hist: Vec<u32> = hist.iter().copied().filter(|&h| h != at).collect();
        let [.., load_at, adr_at, add_at] = hist[..] else { return None };
        let (br, add, adr, load) = (word(at)?, word(add_at)?, word(adr_at)?, word(load_at)?);
        // add r, base, off, <extend> #2
        let (r, base, off) = (br >> 5 & 31, add >> 5 & 31, add >> 16 & 31);
        let extend = add >> 13 & 7;
        if br & 0xffff_fc1f != 0xd61f_0000
            || add & 0xffe0_1c00 != 0x8b20_0800
            || add & 31 != r
            || adr & 0x9f00_001f != 0x1000_0000 | base
        {
            return None;
        }
        let label = {
            let imm = i64::from((adr >> 5 & 0x7_ffff) << 2 | adr >> 29 & 3);
            i64::from(adr_at) + (imm << 43 >> 43)
        };
        // ldrb/ldrh/ldr/ldrsw off, [table, index, UXTW or LSL #s]
        let width = match load & 0xffe0_0c00 {
            0x3860_0800 => 1,
            0x7860_0800 => 2,
            0xb860_0800 | 0xb8a0_0800 => 4,
            _ => return None,
        };
        if load & 31 != off || !matches!(load >> 13 & 7, 2 | 3) {
            return None;
        }
        let (table_reg, index) = (load >> 5 & 31, load >> 16 & 31);
        let found = (|| {
            let mut k = hist.len() - 3;
            let (mut lo, mut table) = (None, None);
            // back over `bti`, and the table's `add` and `adrp`, to the bound's branch
            let branch = loop {
                k = k.checked_sub(1)?;
                let w = word(hist[k])?;
                if w & 0xffff_ff3f == 0xd503_241f {
                    continue;
                }
                if w & 0xffc0_0000 == 0x9100_0000 && w & 31 == table_reg && w >> 5 & 31 == table_reg && lo.is_none() {
                    lo = Some(w >> 10 & 0xfff);
                } else if w & 0x9f00_001f == 0x9000_0000 | table_reg && table.is_none() {
                    let imm = i64::from((w >> 5 & 0x7_ffff) << 2 | w >> 29 & 3);
                    table = Some((i64::from(hist[k]) & !0xfff) + ((imm << 43 >> 43) << 12) + i64::from(lo?));
                } else {
                    break w;
                }
            };
            // b.hi or b.ls, after cmp index, #N
            let cmp = word(hist[k.checked_sub(1)?])?;
            if !matches!(branch & 0xff00_001f, 0x5400_0008 | 0x5400_0009)
                || cmp & 0x7fc0_001f != 0x7100_001f
                || cmp >> 5 & 31 != index
            {
                return None;
            }
            let (table, n) = (u32::try_from(table?).ok()?, (cmp >> 10 & 0xfff) + 1);
            let sec = img.block_of(at)?;
            let data = img.block_of(table)?;
            let mut cases = Vec::new();
            for i in 0..n {
                let o = (table - data.addr + i * width) as usize;
                let b = data.data.get(o..o + width as usize)?;
                let raw = b.iter().rev().fold(0u64, |v, &x| v << 8 | u64::from(x));
                let bits = match extend & 3 {
                    0 => 8,
                    1 => 16,
                    _ => 32,
                };
                let shift = 64 - bits.min(width * 8);
                // SXTB, SXTH, SXTW (4..=6) sign-extend; a load narrower than the extension
                // zero-extends first, but for `ldrsw`
                let signed = extend >= 4 && (bits <= width * 8 || load & 0xffe0_0c00 == 0xb8a0_0800);
                let v = if signed { ((raw << shift) as i64) >> shift } else { (raw << shift >> shift) as i64 };
                let t = u32::try_from(label + v * 4).ok()?;
                if !t.is_multiple_of(4) || t < sec.addr || (t - sec.addr) as usize >= sec.data.len() {
                    return None;
                }
                cases.push(t);
            }
            Some((table, cases, width))
        })();
        Some(found.ok_or(()))
    }

    /// A PIC switch of GCC and clang on x86-64: `LEA base,[RIP + table]`, `MOVSXD r,dword ptr
    /// [base + index*4]`, `ADD r,base` (or `LEA r,[r + base]`), `JMP r`, the table holding 4-byte
    /// offsets from its own start. The entry count is the `CMP index,imm` before it, the index
    /// followed back through register moves. Every case must lie in the jump's own section.
    /// `hist` is the straight-line history before the jump, after that of the first jump that
    /// reached its run. Err: the jump has the form, but its table, its bound or a case was not
    /// found.
    // ponytail: a byte pattern, as `switch_table`. Java recovers these tables with the
    // decompiler (DecompilerSwitchAnalyzer.java:95-120, DecompilerSwitchAnalysisCmd); a jump of
    // this form the pattern does not resolve stays unresolved and is counted
    // (`pic_switch_misses`). Upgrade: the decompiler's jump-table recovery (decomp/jumptable.rs)
    // on the functions with an unresolved computed jump.
    fn pic_switch_table(&self, img: &Image, at: u32, hist: &[u32]) -> Option<Result<(u32, Vec<u32>), ()>> {
        let bytes = |a: u32| img.block_of(a).map(|s| &s.data[(a - s.addr) as usize..]);
        fn rex(c: &[u8]) -> (u8, &[u8]) {
            match c.first() {
                Some(&x) if (0x40..0x50).contains(&x) => (x, &c[1..]),
                _ => (0, c),
            }
        }
        // `JMP reg`, after a NOTRACK prefix of `-fcf-protection`
        let j = bytes(at)?;
        let (jx, j) = rex(j.strip_prefix(&[0x3e]).unwrap_or(j));
        let jr = match j {
            [0xff, m, ..] if m & 0xf8 == 0xe0 => m & 7 | (jx & 1) << 3,
            _ => return None,
        };
        let [.., movsxd, sum] = hist else { return None };
        // the sum into the jump's register: `ADD jr,x` or `LEA jr,[x + y]`
        let (sx, s) = rex(bytes(*sum)?);
        let pair = match s {
            [0x01, m, ..] if sx & 8 != 0 && m & 0xc0 == 0xc0 && (m & 7 | (sx & 1) << 3) == jr => {
                (jr, (m >> 3) & 7 | (sx & 4) << 1)
            }
            [0x03, m, ..] if sx & 8 != 0 && m & 0xc0 == 0xc0 && ((m >> 3) & 7 | (sx & 4) << 1) == jr => {
                (jr, m & 7 | (sx & 1) << 3)
            }
            [0x8d, m, sib, ..]
                if sx & 8 != 0
                    && m & 0xc7 == 0x04
                    && sib & 0xc0 == 0
                    && sib & 7 != 5
                    && (sib >> 3) & 7 | (sx & 2) << 2 != 4
                    && ((m >> 3) & 7 | (sx & 4) << 1) == jr =>
            {
                (sib & 7 | (sx & 1) << 3, (sib >> 3) & 7 | (sx & 2) << 2)
            }
            _ => return None,
        };
        // `MOVSXD r,dword ptr [base + index*4]`; a base of RBP or R13 takes a zero 8-bit
        // displacement (`[r13 + rax*4 + 0]`, cpp3-clang 0x11a7e2)
        let (mx, m) = rex(bytes(*movsxd)?);
        let (dst, base, mut index) = match m {
            [0x63, m, sib, disp, ..]
                if mx & 8 != 0
                    && ((m & 0xc7 == 0x04 && sib & 7 != 5) || (m & 0xc7 == 0x44 && sib & 7 == 5 && *disp == 0))
                    && sib & 0xc0 == 0x80
                    && (sib >> 3) & 7 | (mx & 2) << 2 != 4 =>
            {
                ((m >> 3) & 7 | (mx & 4) << 1, sib & 7 | (mx & 1) << 3, (sib >> 3) & 7 | (mx & 2) << 2)
            }
            _ => return None,
        };
        if pair != (dst, base) && pair != (base, dst) {
            return None;
        }
        let (mut table, mut count) = (None, None);
        // the index came through `MOVZX r32,r8`: a byte compare bounds it
        let mut byte = false;
        // an instruction with a p-code branch inside lies between: the switch block has two
        // in-edges, where the decompiler's guard search stops (JumpBasic::analyzeGuards,
        // jumptable.cc; Hatred 0x3835ec1, a MINSS, which Java does not recover)
        let mut split = false;
        for &r in hist[..hist.len() - 2].iter().rev().take(12) {
            let Some(c) = bytes(r) else { continue };
            let (cx, c) = rex(c);
            let m1 = c.get(1).copied().unwrap_or(0);
            split |= count.is_none() && self.insns.get(&r).is_some_and(|i| i.inner);
            let (reg, rm) = ((m1 >> 3) & 7 | (cx & 4) << 1, m1 & 7 | (cx & 1) << 3);
            match c {
                [0x8d, m, d0, d1, d2, d3, ..] if table.is_none() && cx & 8 != 0 && m & 0xc7 == 0x05 && reg == base => {
                    let next = r + 6 + (cx != 0) as u32;
                    table = Some(next.wrapping_add(u32::from_le_bytes([*d0, *d1, *d2, *d3])));
                }
                _ if count.is_some() => {}
                // a register move renames the index
                [0x89, m, ..] if m & 0xc0 == 0xc0 && rm == index => index = reg,
                [0x8b, m, ..] if m & 0xc0 == 0xc0 && reg == index => index = rm,
                [0x0f, 0xb6, m, ..] if m & 0xc0 == 0xc0 && (m >> 3) & 7 | (cx & 4) << 1 == index => {
                    index = m & 7 | (cx & 1) << 3;
                    // without a REX prefix 4-7 are AH-BH
                    if index >= 4 && cx == 0 {
                        return Some(Err(()));
                    }
                    byte = true;
                }
                [0x3c, i, ..] if byte && index == 0 => count = Some(*i as usize + 1),
                [0x80, m, i, ..] if byte && m & 0xf8 == 0xf8 && rm == index => count = Some(*i as usize + 1),
                _ if byte => {}
                [0x83, m, i, ..] if m & 0xf8 == 0xf8 && rm == index => count = Some(*i as usize + 1),
                [0x81, m, i0, i1, i2, i3, ..] if m & 0xf8 == 0xf8 && rm == index => {
                    count = Some(u32::from_le_bytes([*i0, *i1, *i2, *i3]) as usize + 1)
                }
                [0x3d, i0, i1, i2, i3, ..] if index == 0 => {
                    count = Some(u32::from_le_bytes([*i0, *i1, *i2, *i3]) as usize + 1)
                }
                _ => {}
            }
            if table.is_some() && count.is_some() {
                break;
            }
        }
        let (Some(table), Some(count), false) = (table, count, split) else { return Some(Err(())) };
        let own = img.block_of(at)?.addr;
        let case = |i: usize| {
            let t = table.wrapping_add(img.read_u32(table.checked_add(4 * i as u32)?)?);
            (self.is_code(img, t) && img.block_of(t).is_some_and(|s| s.addr == own)).then_some(t)
        };
        // 1024: `switch_table`'s cap
        Some(if count > 1024 {
            Err(())
        } else {
            (0..count).map(case).collect::<Option<Vec<u32>>>().map(|c| (table, c)).ok_or(())
        })
    }

    // `JMP dword ptr [reg*4 + table]`, bounded by a preceding `CMP reg,imm` when there is one,
    // possibly through a byte index table (`MOVZX reg,byte ptr [idx + bytetable]`). Cases must
    // lie in the jump's own section.
    fn switch_table(&self, img: &Image, at: u32, recent: &[u32]) -> Option<(u32, Vec<u32>)> {
        let bytes = |a: u32| img.block_of(a).map(|s| &s.data[(a - s.addr) as usize..]);
        // x86-64: `JMP qword ptr [reg*8 + table]`; a REX prefix may come before it and before
        // the CMP or MOVZX (REX.X, REX.R and REX.B extend their registers)
        let w = img.ptr_size();
        fn split_rex(elf64: bool, c: &[u8]) -> (u8, &[u8]) {
            match c.first() {
                Some(&x) if elf64 && (0x40..0x50).contains(&x) => (x, &c[1..]),
                _ => (0, c),
            }
        }
        let rex = |c| split_rex(img.elf64, c);
        let (px, b) = rex(bytes(at)?);
        let b = b.get(..7)?;
        if b[0] != 0xff || b[1] != 0x24 || b[2] & 0xc7 != if img.elf64 { 0xc5 } else { 0x85 } {
            return None;
        }
        let mut reg = (b[2] >> 3) & 7 | (px & 2) << 2; // the register the CMP bounds
        let table = u32::from_le_bytes(b[3..7].try_into().unwrap());
        // x86-64 sign-extends the disp32: a negative one is past 32 bits, out of the image
        if img.elf64 && (table as i32) < 0 {
            return None;
        }
        let mut count = None;
        let mut index_table = None; // two-level switch: `MOVZX reg,byte ptr [r + bytetable]`
        for &r in recent.iter().rev().take(8) {
            let Some(c) = bytes(r) else { continue };
            let (cx, c) = rex(c);
            if let [0x0f, 0xb6, m, d0, d1, d2, d3, ..] = c {
                if index_table.is_none()
                    && m & 0xc0 == 0x80
                    && m & 7 != 4
                    && ((m >> 3) & 7 | (cx & 4) << 1) == reg
                    && !(img.elf64 && *d3 >= 0x80)
                {
                    index_table = Some(u32::from_le_bytes([*d0, *d1, *d2, *d3]));
                    reg = m & 7 | (cx & 1) << 3;
                    continue;
                }
            }
            // the CMP's ModRM names the low three bits, REX.B the fourth
            let (low, high) = (reg & 7, reg >> 3 == cx & 1);
            let imm = match c {
                [0x83, m, i, ..] if *m == 0xf8 | low && high => Some(*i as u32),
                [0x81, m, i0, i1, i2, i3, ..] if *m == 0xf8 | low && high => {
                    Some(u32::from_le_bytes([*i0, *i1, *i2, *i3]))
                }
                [0x3d, i0, i1, i2, i3, ..] if reg == 0 => Some(u32::from_le_bytes([*i0, *i1, *i2, *i3])),
                _ => None,
            };
            if let Some(n) = imm {
                count = Some(n as usize + 1);
                break;
            }
        }
        // The CMP bounds the byte table; the jump table has max(byte table) + 1 entries.
        if let (Some(bt), Some(n)) = (index_table, count) {
            let b = img.block_of(bt).map(|s| &s.data[(bt - s.addr) as usize..])?;
            count = Some(*b.get(..n.min(b.len()))?.iter().max()? as usize + 1);
        }
        let own = img.block_of(at)?.addr;
        let mut cases = Vec::new();
        for i in 0..count.unwrap_or(1024).min(1024) {
            match img.read_ptr(table + w * i as u32) {
                Some(t) if self.is_code(img, t) && img.block_of(t).is_some_and(|s| s.addr == own) => cases.push(t),
                _ => break,
            }
        }
        (!cases.is_empty()).then_some((table, cases))
    }

    /// SharedReturnAnalysisCmd with "assume contiguous functions" (x86's default) and without
    /// conditional branches, on `set`: the entries of the functions added or with a body set
    /// since its last turn (a FUNCTION_ANALYZER at 398). The jump
    /// scan set is built per function of `set` as `checkAboveFunction` /
    /// `checkBelowFunction` build it (from the previous function's entry to the next one's,
    /// a single-range body taken out again), and the jump sources in it are walked in address
    /// order with Java's cached "function after / before the source", whose staleness decides
    /// some targets. A target becomes a function when an unconditional jump (a jump's first
    /// flow reference) passes the next function entry or goes before the previous one, no
    /// conditional flow reaches it, no instruction falls into it and it is not a lone return
    /// (`checkIfCouldHaveFallThruTo`). The functions are the ones with a body (the function
    /// manager's); the targets go to `funcs` and are made by CreateFunctionCmd after the task
    /// (Java queues them with `AutoAnalysisManager.createFunction` at 397, before the next
    /// task). The jumps to a function in `set` are not given CALL_RETURN here
    /// (`processFunctionJumpReferences`): ghidra-rs derives that override (`call_return`).
    fn shared_returns(&mut self, set: &BTreeSet<u32>) {
        let mut cond = HashSet::new();
        for i in self.insns.values() {
            if i.flow == Flow::CondJump {
                cond.extend(i.target);
            }
        }
        let funcs = &self.bodies;
        let mut scan = RangeSet::default();
        for &f in set.iter().filter(|f| funcs.contains_key(f)) {
            // checkAboveFunction
            let prev = funcs.range(..f).next_back().map_or(0, |(&p, _)| p);
            scan.add(prev, f);
            // checkBelowFunction
            let body = self.body_ranges(f);
            if body.len() > 1 {
                body.iter().for_each(|&(lo, hi)| scan.add(lo, hi));
            }
            let next = funcs.range(f + 1..).next().map_or(u32::MAX, |(&n, _)| n - 1);
            scan.add(f, next);
            if body.len() <= 1 {
                body.iter().for_each(|&(lo, hi)| scan.remove(lo, hi));
            }
        }
        let mut created = BTreeSet::new();
        // Java's cache: None is null, Some(None) is Address.NO_ADDRESS
        let (mut after, mut before): (Option<Option<u32>>, Option<Option<u32>>) = (None, None);
        let after_of = |a: u32| funcs.range(a + 1..).next().map(|(&n, _)| n);
        let before_of = |a: u32| funcs.range(..a).next_back().map(|(&p, _)| p);
        for (&src, i) in scan.ranges().flat_map(|(lo, hi)| self.insns.range(lo..=hi)) {
            // the first flow reference: the jump's target, or a computed jump's lowest case
            let dest = match i.flow {
                Flow::Jump => i.target,
                Flow::JumpInd => self.tables.get(&src).and_then(|c| c.iter().min().copied()),
                _ => None,
            };
            let Some(dest) = dest else { continue };
            if cond.contains(&dest) {
                continue;
            }
            if src < dest {
                if after == Some(None) {
                    continue;
                }
                if after.is_none_or(|a| a.is_some_and(|a| a <= src)) {
                    after = Some(after_of(src));
                    if after == Some(None) {
                        continue;
                    }
                }
                if after.flatten().is_some_and(|a| dest >= a) {
                    self.shared_target(dest, &mut created);
                }
            } else {
                if after.is_none() {
                    after = Some(after_of(src));
                }
                if before == Some(None) {
                    let Some(a) = after.flatten() else { continue };
                    if src < a {
                        continue;
                    }
                    before = None;
                    after = Some(after_of(src));
                }
                let keep = before.is_some() && after.is_some_and(|a| a.is_none_or(|a| src < a));
                if !keep {
                    before = Some(before_of(src));
                    if before == Some(None) {
                        continue;
                    }
                }
                if before.flatten().is_some_and(|b| dest < b) {
                    self.shared_target(dest, &mut created);
                }
            }
        }
        self.funcs.extend(created);
    }

    /// SharedReturnAnalysisCmd.createFunction: nothing for an existing function (its jump
    /// overrides are derived, see `call_return`), else a function unless something could fall
    /// into the target (`checkIfCouldHaveFallThruTo`): no instruction there, an instruction
    /// whose fallthrough is the target, or a lone terminator (a return).
    fn shared_target(&self, dest: u32, created: &mut BTreeSet<u32>) {
        if self.bodies.contains_key(&dest) {
            return;
        }
        let Some(i) = self.insns.get(&dest) else { return };
        if i.flow == Flow::Return {
            return;
        }
        let falls_in = self.insns.range(..dest).next_back().is_some_and(|(&a, p)| {
            a + p.len as u32 == dest
                && p.falls_through()
                && !(matches!(p.flow, Flow::Call | Flow::CallInd) && self.call_return(a, p))
        });
        if !falls_in {
            created.insert(dest);
        }
    }

    /// The address ranges of a function's body (Ghidra's body AddressSet): its instructions'
    /// bytes, adjacent ones merged.
    fn body_ranges(&self, f: u32) -> Vec<(u32, u32)> {
        let mut out: Vec<(u32, u32)> = Vec::new();
        // the body set (func.getBody)
        for &a in self.bodies.get(&f).into_iter().flatten() {
            let hi = a + self.insns[&a].len as u32 - 1;
            match out.last_mut() {
                Some(last) if last.1.checked_add(1) == Some(a) => last.1 = hi,
                _ => out.push((a, hi)),
            }
        }
        out
    }

    /// Ghidra's CALL_RETURN flow override at an instruction, which ghidra-rs derives: a call of
    /// a non-returning function (the no-return analyzer) and a jump to a function (Shared
    /// Return Calls). An override of the project store wins.
    pub fn call_return(&self, a: u32, i: &Ins) -> bool {
        if let Some(&o) = self.overrides.get(&a) {
            return o;
        }
        match i.flow {
            Flow::Call => i.target.is_some_and(|t| self.noreturn.contains(&t)) && !self.fallthru.contains(&a),
            // not on ELF (x86-64): see `descend`
            Flow::CallInd => self.width != 8 && i.slot.is_some_and(|s| self.noreturn.contains(&s)),
            Flow::Jump => i.target.is_some_and(|t| self.funcs.contains(&t) && self.insns.contains_key(&t)),
            _ => false,
        }
    }

    /// The body of function `f`: the instructions of the ranges the store set for it, else the
    /// flow from its entry up to other function entries.
    pub fn body_of(&self, f: u32) -> Vec<u32> {
        if let Some(ranges) = self.fixed_bodies.get(&f) {
            return ranges.iter().flat_map(|&(lo, hi)| self.insns.range(lo..=hi).map(|(&a, _)| a)).collect();
        }
        self.walk(f, |a| self.funcs.contains(&a))
    }

    /// The flow from `f` (getFunctionBody without other functions): fallthroughs (not past a
    /// CALL_RETURN call), jumps and switch cases, up to the entries `is_entry` names.
    fn walk(&self, f: u32, is_entry: impl Fn(u32) -> bool) -> Vec<u32> {
        let mut seen = BTreeSet::new();
        let mut work = vec![f];
        while let Some(a) = work.pop() {
            if (a != f && is_entry(a)) || !seen.insert(a) {
                continue;
            }
            let Some(i) = self.insns.get(&a) else {
                seen.remove(&a);
                continue;
            };
            let calls = matches!(i.flow, Flow::Call | Flow::CallInd);
            // the override of a jump matters only where the store set one: a derived one
            // targets a function entry, where the walk stops anyway
            let tail = self.overrides.get(&a) == Some(&true);
            if i.falls_through() && !(calls && self.call_return(a, i)) {
                work.push(a + i.len as u32);
            }
            if matches!(i.flow, Flow::Jump | Flow::CondJump) && !tail {
                work.extend(i.target);
            }
            if let Some(cases) = self.tables.get(&a) {
                work.extend(cases);
            }
        }
        seen.into_iter().collect()
    }

    /// Each function's stack purge, as Ghidra sets it from the function's returns: the `n` of
    /// `RET n` (0 for `RET`), where every return of the body agrees.
    pub fn stack_purges(&mut self, img: &Image) {
        self.purge.clear();
        if img.mips {
            return; // no callee purge: the stack shift of a call is the prototype's (0)
        }
        for (&f, body) in &self.bodies {
            let mut pops = body.iter().filter(|a| self.insns[a].flow == Flow::Return).map(|&a| {
                let s = img.block_of(a).unwrap();
                match s.data[(a - s.addr) as usize..].strip_prefix(&[0xf3]).unwrap_or(&s.data[(a - s.addr) as usize..])
                {
                    [0xc3, ..] => Some(0),
                    [0xc2, lo, hi, ..] => Some(u16::from_le_bytes([*lo, *hi]) as u32),
                    _ => None,
                }
            });
            if let Some(Some(n)) = pops.next() {
                if pops.all(|p| p == Some(n)) {
                    self.purge.insert(f, n);
                }
            }
        }
    }

    /// Ghidra's ConstantPropagationAnalyzer: `SymbolicPropogator.flowConstants` from every
    /// function entry over its body, with the registers of the entry as symbols. Each path
    /// keeps its own state: a conditional branch goes on with the fallthrough and saves a
    /// copy for its target (taken later, last saved first), and a flow into code already
    /// visited runs on for at most 16 instructions or up to a call, as Ghidra's
    /// MAX_EXTRA_INSTRUCTION_FLOW (Ghidra does not merge the states where flows join; the
    /// first flow to reach code decides its values). A jump to another function is a tail
    /// call and ends the path. The references, code constants and computed targets of the
    /// instructions of a body are then the ones these walks find (all of them, where several
    /// walks or functions visit an instruction), in place of the local fold's.
    pub fn propagate(&mut self, img: &Image, sl: &Sleigh) {
        let funcs: Vec<u32> = self.funcs.iter().copied().filter(|f| self.bodies.contains_key(f)).collect();
        let n = std::env::var("GHIDRA_RS_THREADS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or_else(|| std::thread::available_parallelism().map_or(1, |n| n.get()))
            .max(1);
        // merged in function order, so the result does not depend on the thread count. The
        // walks run a chunk of functions at a time and each chunk is merged before the next, so
        // the decodes of all functions are never held at once (on Hatred they were about 6 GB).
        // They are merged into the instructions in place: a walk reads only their length and
        // flow, which the merge leaves (on Hatred a separate map of merged copies was most of
        // the peak). An instruction a walk reaches gets the walks' references in place of its
        // own; one no walk reaches keeps its own.
        let mut reached = vec![false; (self.code_hi - self.code_lo) as usize];
        for funcs in funcs.chunks(1 << 14) {
            let this = &*self;
            let found: Vec<Vec<Vec<(u32, Ins)>>> = std::thread::scope(|s| {
                let hs: Vec<_> = (0..n)
                    .map(|t| {
                        s.spawn(move || {
                            let mut p = sl.new_parse();
                            funcs
                                .iter()
                                .skip(t)
                                .step_by(n)
                                .map(|&f| this.flow_constants(img, sl, &mut p, f))
                                .collect::<Vec<_>>()
                        })
                    })
                    .collect();
                hs.into_iter().map(|h| h.join().unwrap()).collect()
            });
            for i in 0..funcs.len() {
                for (a, d) in &found[i % n][i / n] {
                    let m = self.insns.get_mut(a).unwrap();
                    if !std::mem::replace(&mut reached[(a - self.code_lo) as usize], true) {
                        (m.refs, m.rw, m.code_imms, m.computed) = (Vec::new(), Vec::new(), Vec::new(), None);
                        m.load = 0;
                    }
                    for &r in &d.refs {
                        if !m.refs.contains(&r) {
                            m.refs.push(r);
                        }
                    }
                    for &r in &d.rw {
                        if !m.rw.contains(&r) {
                            m.rw.push(r);
                        }
                    }
                    for &c in &d.code_imms {
                        if !m.code_imms.contains(&c) {
                            m.code_imms.push(c);
                        }
                    }
                    m.computed = m.computed.or(d.computed);
                    m.load = m.load.max(d.load);
                    if img.mips && d.flow == Flow::CallInd {
                        self.computed_calls.extend(d.computed.filter(|t| t % 4 == 0));
                    }
                }
            }
        }
    }

    /// One function's walk for `propagate`: every decode of an instruction of the body, with
    /// the state the walk brought there.
    fn flow_constants(&self, img: &Image, sl: &Sleigh, p: &mut crate::sleigh::Parse, f: u32) -> Vec<(u32, Ins)> {
        self.flow_walk(img, sl, p, f, false, &mut |_, _| {})
    }

    /// The walk of `flow_constants`; `visit` sees each instruction's address and the state
    /// after it. With `stack_and` (the Stack analyzer's walk), `AND ESP,mask` keeps ESP a stack
    /// address and every call fixup runs.
    pub fn flow_walk(
        &self,
        img: &Image,
        sl: &Sleigh,
        p: &mut crate::sleigh::Parse,
        f: u32,
        stack_and: bool,
        visit: &mut dyn FnMut(u32, &Fold),
    ) -> Vec<(u32, Ins)> {
        const MAX_EXTRA_INSTRUCTION_FLOW: u32 = 16;
        let body = &self.bodies[&f];
        let (mut out, mut visited, mut edges) = (Vec::new(), HashSet::new(), HashSet::new());
        // (destination, source, state, instructions run since hitting visited code)
        let mut stack = vec![(f, f, Fold { whole: true, stack_and, ..Fold::default() }, None::<u32>)];
        while let Some((mut a, src, mut fold, mut extra)) = stack.pop() {
            if !edges.insert((a, src)) {
                continue; // already flowed here from there
            }
            if visited.contains(&a) {
                extra = extra.or(Some(0));
            }
            let mut popped = true;
            while body.binary_search(&a).is_ok() {
                let Some(ins) = self.insns.get(&a) else { break };
                if !visited.contains(&a) {
                    extra = None;
                }
                let pre = ins.inner.then(|| fold.clone());
                let Some(d) = self.decode(img, sl, p, a, &mut fold) else { break };
                visit(a, &fold);
                let computed = d.computed;
                out.push((a, d));
                // a CBRANCH to the next instruction (CMOVcc) whose condition is not known true:
                // applyPcode saves the state at the CBRANCH as a flow to the next instruction
                // (SymbolicPropogator.java:1239-1247) and goes on; that flow, taken later, runs
                // through code already visited, so up to MAX_EXTRA_INSTRUCTION_FLOW again
                // ponytail: a condition the fold knows true (Java takes the branch first, the
                // rest of the instruction later) is not modelled; nor REP's branch to its start
                if let (Some(mut at), Some(k)) = (pre, fold.to_next) {
                    if self.decode_ops(img, sl, p, a, &mut at, k).is_some() {
                        stack.push((a + ins.len as u32, a, at, extra));
                    }
                }
                let call = matches!(ins.flow, Flow::Call | Flow::CallInd);
                if !popped && !visited.insert(a) {
                    let e = extra.map_or(0, |e| e + 1);
                    extra = Some(e);
                    if e >= MAX_EXTRA_INSTRUCTION_FLOW || call {
                        break;
                    }
                }
                visited.insert(a);
                popped = false;
                match ins.flow {
                    Flow::CondJump => stack.extend(ins.target.map(|t| (t, a, fold.clone(), extra))),
                    Flow::Jump => {
                        stack.extend(
                            ins.target.filter(|t| !self.funcs.contains(t)).map(|t| (t, a, fold.clone(), extra)),
                        );
                        break;
                    }
                    Flow::JumpInd => {
                        let cases = self.tables.get(&a).cloned().unwrap_or_default();
                        let fold = Fold { via_table: true, ..fold.clone() };
                        stack.extend(cases.into_iter().chain(computed).map(|t| (t, a, fold.clone(), extra)));
                        break;
                    }
                    Flow::Return => break,
                    Flow::Call if ins.target.is_some_and(|t| self.noreturn.contains(&t)) => break,
                    Flow::CallInd if ins.slot.is_some_and(|s| self.noreturn.contains(&s)) => break,
                    _ => {}
                }
                a += ins.len as u32;
            }
        }
        out
    }

    /// The function a call references, as Ghidra's `getCalledFunctions` counts it: a direct
    /// CALL; a JMP to a function entry (Shared Return Calls makes it a call; counting these
    /// matches Ghidra better than not, though Ghidra leaves some as jumps, e.g. 0x72cc00);
    /// `CALL [slot]` through an import slot (the slot stands for the external function);
    /// `CALL [global]` whose initial value is a function entry.
    pub fn call_target(&self, img: &Image, i: &Ins) -> Option<u32> {
        match (i.flow, i.slot) {
            (Flow::Call | Flow::Jump, _) => i.target.filter(|t| self.funcs.contains(t)),
            (Flow::CallInd, Some(s)) if img.imports.contains_key(&s) => Some(s),
            (Flow::CallInd, Some(s)) => img.read_ptr(s).filter(|t| self.funcs.contains(t)),
            _ => None,
        }
    }

    /// The bytes the RETs of `f` pop (`RET n`), where they agree.
    /// Replace the purges a call's stack effect goes by (function entry or import slot ->
    /// bytes popped besides the return address); returns the ones replaced.
    pub fn swap_call_purges(&mut self, purges: HashMap<u32, u32>) -> HashMap<u32, u32> {
        std::mem::replace(&mut self.purge, purges)
    }

    /// Replace the call fixups a direct call runs; returns the ones replaced.
    pub fn swap_call_fixups(&mut self, fixups: Fixups) -> Fixups {
        std::mem::replace(&mut self.fixups, fixups)
    }

    pub fn purge(&self, f: u32) -> Option<u32> {
        self.purge.get(&f).copied()
    }

    pub fn body_size(&self, f: u32) -> u64 {
        self.bodies[&f].iter().map(|a| self.insns[a].len as u64).sum()
    }
}

/// A little-endian pointer of 4 or 8 bytes; None past 32 bits.
/// ElfSymbol.isColdSymbol's pattern `.+\.cold((\.[0-9]+)?)` (ElfSymbol.java:96-98), a whole match.
fn is_cold(name: &str) -> bool {
    let tail = |t: &str| {
        t.is_empty() || t.strip_prefix('.').is_some_and(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()))
    };
    name.match_indices(".cold").any(|(i, _)| i > 0 && tail(&name[i + 5..]))
}

fn ptr_value(b: &[u8]) -> Option<u32> {
    match b.len() {
        4 => Some(u32::from_le_bytes(b.try_into().ok()?)),
        _ => u32::try_from(u64::from_le_bytes(b.try_into().ok()?)).ok(),
    }
}

/// AddressTableAnalyzer.findPossibleStrings over `[from, to)`: the ranges of UTF-16 strings
/// longer than 4 characters (tab, CR, LF and 0x20..0x7e, up to a 0 or half the range).
fn mask(x: u64, size: u32) -> u64 {
    if size >= 8 {
        x
    } else {
        x & ((1 << (8 * size)) - 1)
    }
}

fn utf16_strings(s: &Section, from: u32, to: u32) -> Vec<std::ops::RangeInclusive<u32>> {
    let max = (to - from) / 2;
    let short =
        |a: u32| s.data.get((a - s.addr) as usize..(a - s.addr) as usize + 2).map(|b| u16::from_le_bytes([b[0], b[1]]));
    let mut out = Vec::new();
    let mut a = from;
    while a < to {
        let mut n = 0;
        while n < max {
            match short(a + 2 * n) {
                Some(0) => {
                    n += 1;
                    break;
                }
                Some(9 | 10 | 13 | 0x20..=0x7e) => n += 1,
                _ => break,
            }
        }
        if n > 4 {
            out.push(a..=a + 2 * n);
            a += 2 * n;
        } else {
            a += 1;
        }
    }
    out
}

/// Disjoint inclusive address ranges (Ghidra's AddressSet, for one space), first -> last.
#[derive(Default)]
struct RangeSet(BTreeMap<u32, u32>);

impl RangeSet {
    fn add(&mut self, mut lo: u32, mut hi: u32) {
        // merge every range that overlaps or touches [lo, hi]
        let touching: Vec<(u32, u32)> = self
            .0
            .range(..=hi.saturating_add(1))
            .rev()
            .take_while(|&(_, &h)| h.saturating_add(1) >= lo)
            .map(|(&l, &h)| (l, h))
            .collect();
        for (l, h) in touching {
            self.0.remove(&l);
            lo = lo.min(l);
            hi = hi.max(h);
        }
        self.0.insert(lo, hi);
    }

    fn remove(&mut self, lo: u32, hi: u32) {
        let hit: Vec<(u32, u32)> =
            self.0.range(..=hi).rev().take_while(|&(_, &h)| h >= lo).map(|(&l, &h)| (l, h)).collect();
        for (l, h) in hit {
            self.0.remove(&l);
            if l < lo {
                self.0.insert(l, lo - 1);
            }
            if h > hi {
                self.0.insert(hi + 1, h);
            }
        }
    }

    fn ranges(&self) -> impl Iterator<Item = (u32, u32)> + '_ {
        self.0.iter().map(|(&l, &h)| (l, h))
    }

    fn contains(&self, a: u32) -> bool {
        self.0.range(..=a).next_back().is_some_and(|(_, &h)| h >= a)
    }
}

#[cfg(test)]
mod tests {
    /// VarnodeContext's suspect constant: a 0 or -1 that a register holds reads as suspect,
    /// a temporary's does not; INT_ADD and INT_SUB carry the mark unless their values are
    /// equal, INT_AND has no value for a suspect second operand, and INT_MULT makes a plain
    /// constant, so `XOR EAX,EAX; MOV ECX,[EAX*4 + 4]` reads the known address 4 and
    /// `MOV ECX,[EAX + 4]` a suspect one.
    #[test]
    fn suspect_constants_as_varnode_context() {
        use super::{Mark, Val};
        let plain = Mark::default();
        let zero = plain.read(true, Val::C(0));
        assert!(zero.suspect && plain.read(true, Val::C(u64::MAX)).suspect);
        assert!(!plain.read(false, Val::C(0)).suspect && !plain.read(true, Val::C(4)).suspect);
        assert!(!plain.read(true, Val::S(0, 0)).suspect);
        assert!(zero.read(false, Val::C(8)).suspect); // a mark that was written stays
        for (opc, x, y, want) in [
            (19, (0, zero), (4, plain), Some(true)), // INT_ADD
            (19, (4, plain), (0, zero), Some(true)),
            (19, (0, zero), (0, zero), Some(false)),
            (20, (8, plain), (0, zero), Some(true)), // INT_SUB
            (20, (0, zero), (0, zero), Some(false)),
            (26, (0, zero), (4, plain), Some(false)), // INT_XOR
            (27, (0, zero), (7, plain), Some(true)),  // INT_AND
            (27, (7, plain), (0, zero), None),
            (27, (0, zero), (0, zero), Some(true)),
            (28, (7, plain), (0, zero), Some(true)), // INT_OR
            (28, (0, zero), (7, plain), Some(true)),
            (28, (4, zero), (7, plain), Some(false)),
            (29, (0, zero), (2, plain), Some(true)), // INT_LEFT
            (29, (1, plain), (0, zero), Some(false)),
            (32, (0, zero), (4, plain), Some(false)), // INT_MULT
        ] {
            assert_eq!(Mark::of(opc, x, y), want, "{opc} {x:?} {y:?}");
        }
    }

    /// VarnodeContext.getValue's zero rule: a zero loaded from the image is no value, a
    /// non-zero one is, and an address past 32 bits or outside every block is no value.
    #[test]
    fn zero_loaded_from_memory_is_no_value() {
        use super::{Image, Section};
        let data = vec![0, 0, 0, 0, 0x10, 0x20, 0, 0];
        let text = Section { name: ".data".into(), exec: false, readonly: true, zero_tail: 0, addr: 0x100, data };
        let img = Image { sections: vec![text], ..Image::default() };
        assert_eq!(img.loaded_value(0x100), None);
        assert_eq!(img.loaded_value(0x104), Some(0x2010));
        assert_eq!(img.loaded_value(0x200), None);
        assert_eq!(img.loaded_value(0x1_0000_0104), None);
    }

    /// The labelled start patterns of x86win_patterns.xml: every one parses, a `.` nibble is
    /// not tested, and other bytes have no label.
    #[test]
    fn labelled_start_patterns() {
        use super::{start_label_at, START_LABELS};
        assert_eq!(START_LABELS.iter().filter(|p| ditted(p.0).is_ok()).count(), 7);
        let probe16 = [0x51, 0x8d, 0x4c, 0x24, 0x08, 0x2b, 0xc8, 0x83, 0xe1, 0x0f, 0x03, 0xc1, 0x1b, 0xc9, 0x0b, 0xc1];
        let whole = [&probe16[..], &[0x59, 0xe9, 0x12, 0x34, 0x56, 0x78]].concat();
        assert_eq!(start_label_at(&whole), Some(("__alloca_probe_16", false)));
        assert_eq!(start_label_at(&probe16), None); // cut short
        assert_eq!(start_label_at(&[0xcc, 0x90]), None); // `__break` is not applied
        let cookie = [0x3b, 0x0d, 0xaa, 0xbb, 0xcc, 0xdd, 0x75, 0x01, 0xc3, 0xe9, 0, 0, 0, 0];
        assert_eq!(start_label_at(&cookie), Some(("__security_check_cookie", false)));
        assert_eq!(start_label_at(&[0x55, 0x8b, 0xec]), None);
    }

    use super::{
        ditted, pair_hit, repair, start_patterns, Analysis, Flow, Image, Ins, RangeSet, Section, StartAct,
        GCC64_PATTERNS, POST_FILL, PRE_FILL,
    };
    use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

    #[test]
    fn pattern_pairs_need_their_bits() {
        // `CC` + `SUB ESP,8`: 8 + 19 fixed bits, below totalbits 32; `CC CC` + it: 35
        let d = [0x90, 0xcc, 0x83, 0xec, 0x08, 0xcc, 0xcc, 0x83, 0xec, 0x08];
        assert!(!pair_hit(&d, 2, &PRE_FILL, &POST_FILL));
        assert!(pair_hit(&d, 7, &PRE_FILL, &POST_FILL));
    }

    #[test]
    fn range_set_add_remove() {
        let mut s = RangeSet::default();
        s.add(10, 20);
        s.add(30, 40);
        s.add(21, 29); // touches both
        assert_eq!(s.ranges().collect::<Vec<_>>(), [(10, 40)]);
        s.remove(15, 35);
        assert_eq!(s.ranges().collect::<Vec<_>>(), [(10, 14), (36, 40)]);
        s.add(0, u32::MAX);
        s.remove(0, 5);
        assert_eq!(s.ranges().collect::<Vec<_>>(), [(6, u32::MAX)]);
    }

    #[test]
    fn start_match_at_an_instruction_outside_every_function() {
        // 0x10 `RET` ends function 0x10; 0x11 is code in no function after it; 0x20 `NOP`
        // (in no function) falls into 0x21; 0x31 follows undefined bytes
        let insns = [
            (0x10, Flow::Return, None),
            (0x11, Flow::Return, None),
            (0x20, Flow::Fall, None),
            (0x21, Flow::Return, None),
        ];
        let (mut an, _) = bare(&insns, &[0x10]);
        an.code_hi = 0x40;
        let mut owner = [0u8; 0x40];
        for a in [0x10, 0x11, 0x20, 0x21] {
            owner[a] = 1;
        }
        let none = HashSet::new();
        assert!(!an.in_function_above(&owner, 0x11, &none));
        assert!(an.in_function_above(&owner, 0x21, &none));
        // a flow (or READ, WRITE) reference makes it part of other code
        assert!(an.in_function_above(&owner, 0x31, &HashSet::from([0x31])));
        assert!(!an.in_function_above(&owner, 0x31, &none));
        // `C3` then `PUSH ESI : MOV ESI,[ESP + 8]` (`possiblefuncstart after="defined"`) at an
        // instruction, at undefined bytes after an instruction, and after undefined bytes
        let mut data = vec![0u8; 0x40];
        data[0x10] = 0xc3;
        data[0x11..0x16].copy_from_slice(&[0x56, 0x8b, 0x74, 0x24, 0x08]);
        data[0x2f] = 0xc3;
        data[0x30..0x35].copy_from_slice(&[0x56, 0x8b, 0x74, 0x24, 0x08]);
        let text = Section { name: ".text".into(), exec: true, readonly: true, zero_tail: 0, addr: 0, data };
        let img = Image { sections: vec![text], ..Image::default() };
        let hits = an.start_hits_x86(&img, &owner, 0..0x40, &none);
        assert_eq!((hits.funcs.len(), hits.possible), (0, BTreeSet::from([0x11])));
        owner[0x2f] = 1;
        let hits = an.start_hits_x86(&img, &owner, 0..0x40, &none);
        assert_eq!(hits.possible, BTreeSet::from([0x11, 0x30]));
        assert_eq!(hits.disassemble, BTreeSet::from([0x30]));
    }

    /// An analysis of `insns` alone (no image), with a function at each of `funcs` made in
    /// order as CreateFunctionCmd makes it.
    pub(super) fn bare(insns: &[(u32, Flow, Option<u32>)], funcs: &[u32]) -> (Analysis, BTreeSet<u32>) {
        let ins = |&(a, flow, target): &(u32, Flow, Option<u32>)| {
            let i = Ins {
                len: 1,
                flow,
                target,
                slot: None,
                computed: None,
                refs: vec![],
                rw: vec![],
                code_imms: vec![],
                nop: false,
                inner: false,
                load: 0,
            };
            (a, i)
        };
        let mut an = Analysis {
            text_start: 0,
            text_end: 0,
            code_lo: 0,
            code_hi: 0,
            insns: insns.iter().map(ins).collect(),
            tables: HashMap::new(),
            funcs: BTreeSet::new(),
            noreturn: HashSet::new(),
            fallthru: HashSet::new(),
            slot_jumps_inside: HashSet::new(),
            pic_switch_misses: BTreeSet::new(),
            mips_switch_misses: BTreeSet::new(),
            aarch64_switch_misses: BTreeSet::new(),
            computed_calls: BTreeSet::new(),
            possible_starts: BTreeSet::new(),
            start_after_defined: BTreeSet::new(),
            bodies: BTreeMap::new(),
            table_slots: BTreeMap::new(),
            frame_refs: Vec::new(),
            vf_slots: BTreeMap::new(),
            fpu_ip: None,
            purge: HashMap::new(),
            callee_purges: HashMap::new(),
            fixups: HashMap::new(),
            reg_space: 0,
            width: 4,
            sp: 0x10,
            killed: vec![0, 4, 8],
            stackshift: None,
            overrides: HashMap::new(),
            fixed_bodies: BTreeMap::new(),
            thunks: HashMap::new(),
            thunk_of: BTreeMap::new(),
            ext_thunks: HashMap::new(),
            body_owner: HashMap::new(),
            warnings: Vec::new(),
            wide_flows: Default::default(),
        };
        let mut changed = BTreeSet::new();
        for &f in funcs {
            an.create_function(f, None, &mut Vec::new(), &mut changed);
        }
        (an, changed)
    }

    #[test]
    fn noreturn_takes_three_call_sites_of_evidence() {
        // calls of 0x40 followed by a function (0x11, 0x21) and by no instruction (0x31);
        // 0x50 is a thunk of 0x40
        let calls = |n: u32| {
            // 0x60 calls the thunk 0x50 before the mark: it keeps its fallthrough (setNoFallThru
            // overrides only the calls of 0x40)
            let mut v = vec![
                (0x40, Flow::Return, None),
                (0x50, Flow::Jump, Some(0x40)),
                (0x60, Flow::Call, Some(0x50)),
                (0x61, Flow::Return, None),
            ];
            for k in 1..=n {
                v.push((0x10 * k, Flow::Call, Some(0x40)));
                if k < 3 {
                    v.push((0x10 * k + 1, Flow::Return, None));
                }
            }
            v
        };
        for (n, nr) in [(2, false), (3, true)] {
            let (mut an, mut changed) = bare(&calls(n), &[0x40, 0x50, 0x10, 0x11, 0x20, 0x21, 0x30]);
            an.find_noreturn(&mut changed, &mut HashSet::new(), &|_| false);
            assert_eq!(an.noreturn.contains(&0x40), nr);
            assert_eq!(an.noreturn.contains(&0x50), nr);
            assert!(!an.call_return(0x60, &an.insns[&0x60]));
            assert_eq!(an.call_return(0x10, &an.insns[&0x10]), nr);
        }
    }

    #[test]
    fn own_tables_are_taken_where_nothing_stands() {
        let (mut an, _) = bare(&[(0x10, Flow::Return, None)], &[]);
        an.table_slots.insert(0x20, 1);
        let own = BTreeMap::from([(0x10, 7), (0x0d, 7), (0x20, 7), (0x30, 7)]);
        // 0x10: an instruction covers it; 0x0d: its last byte runs into the instruction;
        // 0x20: a table of this analysis has the slot; 0x30: free
        assert_eq!(an.take_tables(&own, 4), 1);
        assert_eq!(an.table_slots, BTreeMap::from([(0x20, 1), (0x30, 7)]));
    }

    #[test]
    fn gcc64_start_patterns_read_as_java_reads_them() {
        assert_eq!(
            ditted("0x4883c4 ....1000 0xc3").unwrap(),
            [(0x48, 0xff), (0x83, 0xff), (0xc4, 0xff), (8, 0xf), (0xc3, 0xff)]
        );
        assert_eq!(ditted("0xe9..").unwrap(), [(0xe9, 0xff), (0, 0)]);
        assert!(ditted("0x4").is_err() && ditted("0101").is_err() && ditted("0xzz").is_err());
        let sets = start_patterns(GCC64_PATTERNS).unwrap();
        let acts: Vec<StartAct> = sets.iter().map(|s| s.act.kind).collect();
        assert_eq!(acts[..2], [StartAct::Func, StartAct::Boundary]);
        assert!(acts.len() > 2 && acts[2..].iter().all(|&a| a == StartAct::FuncAfterDefined));
        assert_eq!((sets[0].total, sets[0].post, sets[0].pres.len()), (40, 24, 21));
        // RET NOP, then PUSH RBP; MOV RBP,RSP: 16 + 32 fixed bits
        let d = [0xc3, 0x90, 0x55, 0x48, 0x89, 0xe5, 0x90];
        assert!(sets[0].hit(&d, 2) && !sets[0].hit(&d, 1) && !sets[1].hit(&d, 2));
        // ENDBR64 after the same bytes is a code boundary
        assert!(sets[1].hit(&[0xc3, 0x90, 0xf3, 0x0f, 0x1e, 0xfa], 2));
        // a pattern without prepatterns matches anywhere
        assert!(!sets[2].hit(&d, 2) && sets[2..].iter().any(|s| s.hit(&d, 2)));
    }

    #[test]
    fn pic_switch_needs_its_bound_and_one_in_edge() {
        // CMP EAX,2; JA; LEA RDX,[RIP + table]; MOVSXD RAX,[RDX + RAX*4]; ADD RAX,RDX; JMP RAX;
        // three cases; the table of offsets from itself
        let mut data = vec![0x83, 0xf8, 0x02, 0x77, 0x00, 0x48, 0x8d, 0x15, 0x0c, 0, 0, 0];
        data.extend([0x48, 0x63, 0x04, 0x82, 0x48, 0x01, 0xd0, 0xff, 0xe0, 0xc3, 0xc3, 0xc3]);
        data.extend([-3i32, -2, -1].iter().flat_map(|o| o.to_le_bytes()));
        let text = Section { name: ".text".into(), exec: true, readonly: true, zero_tail: 0, addr: 0x1000, data };
        let img = Image { sections: vec![text], elf64: true, ..Image::default() };
        let hist = [0x1000, 0x1003, 0x1005, 0x100c, 0x1010];
        let (mut an, _) = bare(&hist.map(|a| (a, Flow::Fall, None)), &[]);
        (an.code_lo, an.code_hi) = (0x1000, 0x1024);
        let cases = Some(Ok((0x1018, vec![0x1015, 0x1016, 0x1017])));
        assert_eq!(an.pic_switch_table(&img, 0x1013, &hist), cases);
        // without the compare the form is there, the bound is not
        assert_eq!(an.pic_switch_table(&img, 0x1013, &hist[2..]), Some(Err(())));
        assert_eq!(an.pic_switch_table(&img, 0x1013, &hist[4..]), None);
        // a p-code branch inside an instruction after the compare splits the block
        an.insns.get_mut(&0x1005).unwrap().inner = true;
        assert_eq!(an.pic_switch_table(&img, 0x1013, &hist), Some(Err(())));
    }

    #[test]
    fn only_calls_noreturn_follows_switch_cases() {
        // 0x60: a switch whose case 0x62 returns and case 0x63 calls 0x40, which does not return
        let (mut an, _) = bare(
            &[
                (0x40, Flow::Return, None),
                (0x60, Flow::JumpInd, None),
                (0x62, Flow::Return, None),
                (0x63, Flow::Call, Some(0x40)),
            ],
            &[0x40, 0x60],
        );
        an.noreturn.insert(0x40);
        an.tables.insert(0x60, vec![0x63]);
        assert!(an.only_calls_noreturn(0x60, &BTreeSet::new()));
        an.tables.insert(0x60, vec![0x62, 0x63]);
        assert!(!an.only_calls_noreturn(0x60, &BTreeSet::new()));
    }
    #[test]
    fn thunk_body_never_takes_a_third_functions_code() {
        // 0x10 JMP 0x12; 0x12 JMP 0x11 makes 0x11 first: 0x10's first body less 0x12's would
        // hold 0x11, so the thunk is tried again on the flow up to the entries made
        let (an, _) = bare(
            &[(0x10, Flow::Jump, Some(0x12)), (0x11, Flow::Return, None), (0x12, Flow::Jump, Some(0x11))],
            &[0x10],
        );
        assert_eq!(an.bodies[&0x10], [0x10]);
        assert_eq!(an.bodies[&0x11], [0x11]);
        assert_eq!(an.thunk_of.get(&0x10), Some(&0x12));
        assert_eq!(an.thunk_of.get(&0x12), Some(&0x11));
    }

    #[test]
    fn repair_flow_damage_clears_only_unreferenced_fallthroughs() {
        // 0x10 and 0x20 call the non-returning 0x40; 0x30 jumps to 0x21, so only 0x11..0x12
        // (and the call 0x60 makes from there) is damage
        let (mut an, mut changed) = bare(
            &[
                (0x10, Flow::Call, Some(0x40)),
                (0x11, Flow::Call, Some(0x60)),
                (0x12, Flow::Return, None),
                (0x20, Flow::Call, Some(0x40)),
                (0x21, Flow::Fall, None),
                (0x22, Flow::Return, None),
                (0x30, Flow::Jump, Some(0x21)),
                (0x40, Flow::Jump, Some(0x40)),
                (0x60, Flow::Return, None),
            ],
            &[0x10, 0x20, 0x30, 0x40, 0x60],
        );
        an.noreturn.insert(0x40);
        for f in [0x10, 0x20] {
            an.fixup_body(f, &mut changed);
        }
        an.code_hi = 0x80;
        let mut owner = vec![0u8; 0x80];
        for &a in an.insns.keys() {
            owner[a as usize] = 1;
        }
        let text =
            Section { name: ".text".into(), exec: true, readonly: true, zero_tail: 0, addr: 0, data: vec![0x90; 0x80] };
        let img = Image { sections: vec![text], ..Image::default() };
        let sl = crate::sleigh::Sleigh::load(&crate::sleigh::Sleigh::sla_path("x86")).unwrap();
        let mut counts = repair::RepairCounts::default();
        let found = BTreeSet::from([0x40]);
        let mut p = sl.new_parse();
        let mut cx = repair::Repair::new(&img, &sl, &mut p, &mut owner, None, &mut changed, &mut counts);
        let again = an.repair_flow_damage(&mut cx, &found).unwrap();
        assert_eq!(again, BTreeSet::from([0x11, 0x12, 0x60]));
        assert!(an.insns.contains_key(&0x21) && !an.insns.contains_key(&0x11));
        // 0x60 was called from the cleared code only: its function goes (ClearCmd)
        assert!(!an.bodies.contains_key(&0x60) && an.bodies.contains_key(&0x40));
        assert_eq!(owner[0x11..0x13], [0, 0]);
    }

    /// AARCH64_LE_patterns.xml and aarch64-pltThunks.xml read as Java reads them, a pair's
    /// match, and the slot of a PLT entry.
    #[test]
    fn aarch64_patterns_and_plt_slot() {
        use StartAct::{Func, PossibleFunc, PossibleFuncAfterDefined as AfterDefined};
        let sets = start_patterns(crate::analysis::AARCH64_PATTERNS).unwrap();
        let kinds: Vec<StartAct> = sets.iter().map(|s| s.act.kind).collect();
        let want = [
            PossibleFunc,
            AfterDefined,
            AfterDefined,
            AfterDefined,
            AfterDefined,
            PossibleFunc,
            PossibleFunc,
            Func,
            Func,
            Func,
        ];
        assert_eq!(kinds, want);
        assert_eq!((sets[0].pres.len(), sets[0].posts.len(), sets[0].act.boundary), (6, 7, true));
        assert!(sets[1..5].iter().all(|s| s.act.validcode == 3 && !s.act.boundary));
        assert!(sets[7..].iter().all(|s| s.act.thunk && s.act.valid_function && s.act.boundary));
        // ret, then bti c: a pair; nothing stands before the ret
        let code: Vec<u8> = [0xd65f_03c0u32, 0xd503_245f].iter().flat_map(|w| w.to_le_bytes()).collect();
        assert!(sets[0].hit(&code, 4) && !sets[0].hit(&code, 0));
        let plt = start_patterns(crate::analysis::AARCH64_PLT_PATTERNS).unwrap();
        assert_eq!(plt.iter().map(|s| s.act.kind).collect::<Vec<_>>(), [StartAct::Nothing, StartAct::Nothing]);
        // bti c; adrp x16, 0x13f000; ldr x17, [x16, #0xb50]; add x16, x16, #0xb50; br x17
        let words = [0xd503_245fu32, 0x9000_01f0, 0xf945_aa11, 0x912d_4210, 0xd61f_0220];
        let data: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        assert!(plt[0].hit(&data, 4) && !plt[0].hit(&data, 0) && sets[8].hit(&data, 0));
        let text = Section { name: ".plt".into(), exec: true, readonly: true, zero_tail: 0, addr: 0x10_39b0, data };
        let img = Image { sections: vec![text], elf64: true, aarch64: true, ..Image::default() };
        assert_eq!(Analysis::plt_slot(&img, 0x10_39b0), Some(0x13_fb50));
    }
}
