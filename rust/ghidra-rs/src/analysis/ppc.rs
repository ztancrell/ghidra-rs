//! The loader of a big-endian 32-bit PowerPC ELF (the language PowerPC:BE:32:default, which
//! PowerPC.opinion gives an ELF of machine 20), as ElfProgramBuilder lays it out with
//! PowerPC_ElfRelocationHandler's relocations. See rust/README.md, "PowerPC, step 1" and "PowerPC, step 2".
// lean: this follows `Image::elf` (the ELF64 loader) step by step with 4-byte words, big
// endian; the two do not share code. Upgrade: one loader generic over object's `FileHeader`.

use super::{is_cold, External, Image, Section};
use std::collections::{HashMap, HashSet};

/// DT_PPC_GOT (PowerPC_ElfExtension.java:44): its presence is the handler's sign of the old ABI
const DT_PPC_GOT: u32 = 0x7000_0000;

impl Image {
    pub fn from_elf_ppc32(bytes: &[u8]) -> Result<Image, String> {
        use object::elf;
        use object::read::elf::{Dyn, ElfFile32, FileHeader, ProgramHeader, Rela, SectionHeader, Sym};
        use object::BigEndian as BE;
        if bytes.get(4..6) != Some(&[elf::ELFCLASS32, elf::ELFDATA2MSB]) {
            return Err("not a big-endian ELF32 file".into());
        }
        let file = ElfFile32::<BE>::parse(bytes).map_err(|e| e.to_string())?;
        let (hdr, e) = (file.elf_header(), BE);
        if hdr.e_machine(e) != elf::EM_PPC {
            return Err(format!("ELF machine {} is not PowerPC", hdr.e_machine(e)));
        }
        let kind = hdr.e_type(e);
        if kind == elf::ET_REL {
            // ElfProgramBuilder.java:3490-3500 packs an object's sections (all at 0) one after another
            return Err("ELF relocatable object (ET_REL) is not ported: Java packs its sections".into());
        }
        let segs = hdr.program_headers(e, bytes).map_err(|e| e.to_string())?;
        // ElfHeader.findImageBase (ElfHeader.java:1515-1539): the lowest PT_LOAD of the first 20;
        // a PIE linked at 0 goes to ElfLoadAdapter.getDefaultImageBase, 0x10000 for a 32-bit file
        let min_load =
            segs.iter().take(20).filter(|p| p.p_type(e) == elf::PT_LOAD).map(|p| p.p_vaddr(e)).min().unwrap_or(0);
        let adj: u32 = if min_load == 0 && kind == elf::ET_DYN { 0x1_0000 } else { 0 };
        let moved = |a: u32| a.checked_add(adj).ok_or(format!("address {a:#x} + {adj:#x} is past 32 bits"));
        let mut img = Image { ppc: true, elf_adjust: adj, ..Image::default() };
        let sections = hdr.sections(e, bytes).map_err(|e| e.to_string())?;
        for s in sections.iter() {
            let flags = s.sh_flags(e);
            let name = String::from_utf8_lossy(sections.section_name(e, s).unwrap_or_default()).into_owned();
            // a section without SHF_ALLOC is no part of the image (ElfProgramBuilder.java:2948-2957)
            if flags & elf::SHF_ALLOC == 0 || s.sh_size(e) == 0 || name == ".tbss" {
                continue;
            }
            let nobits = s.sh_type(e) == elf::SHT_NOBITS;
            let addr = moved(s.sh_addr(e))?;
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
        let mut defined = HashMap::new(); // (table, index) -> address
        let mut made = HashSet::new(); // the entries of `elf_funcs`

        // Java's EXTERNAL block (ElfProgramBuilder.java:1401-1540): past the highest block, at
        // the next multiple of 0x1000 (ElfLoadAdapter.getLinkageBlockAlignment)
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
                    // ElfProgramBuilder.processSymbols (1685-1713), calculateSymbolAddress (1731-1900)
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
                            // allocateExternalSymbol (1945-1960): a sized object its size aligned
                            // to 4 (getDefaultAlignment of a 32-bit file), anything else 4 bytes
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
                if s.st_shndx(e) < elf::SHN_LORESERVE {
                    defined.insert((ti, i), s.st_value(e).wrapping_add(adj));
                    if !name.is_empty() && !matches!(s.st_type(), elf::STT_SECTION | elf::STT_FILE) {
                        if let Ok(a) = moved(s.st_value(e)) {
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
                let a = moved(s.st_value(e))?;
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
        let dyns: &[elf::Dyn32<BE>] = match sections.iter().find(|s| s.sh_type(e) == elf::SHT_DYNAMIC) {
            Some(d) => d.data_as_array(e, bytes).map_err(|e| e.to_string())?,
            None => &[],
        };
        let dyn_val = |tag: u32| dyns.iter().find(|x| x.d_tag(e) == tag).map(|x| x.d_val(e));
        // the dynamic relocations (PowerPC_ElfRelocationHandler.java:83-86, 118-128, 198-207):
        // RELATIVE writes the image base adjustment plus the addend; ADDR32, UADDR32 and GLOB_DAT
        // the symbol's address plus the addend; JMP_SLOT the same in a file of the old ABI
        // (one with DT_PPC_GOT). An undefined symbol's address is its EXTERNAL entry.
        // lean: JMP_SLOT without DT_PPC_GOT (Java writes a branch instruction into the slot) and
        // every other type are counted, not applied. Upgrade: the handler's other cases
        let old_abi = dyn_val(DT_PPC_GOT).is_some();
        let mut other = 0;
        let put = |img: &mut Image, at: u32, v: u32| {
            let sec = img.sections.iter_mut().find(|s| at >= s.addr && (at - s.addr) as usize + 4 <= s.data.len());
            sec.map(|sec| {
                let o = (at - sec.addr) as usize;
                sec.data[o..o + 4].copy_from_slice(&v.to_be_bytes());
            })
            .is_some()
        };
        for s in sections.iter().filter(|s| s.sh_flags(e) & elf::SHF_ALLOC != 0 && s.sh_type(e) == elf::SHT_RELA) {
            let link = s.sh_link(e) as usize;
            let relas: &[elf::Rela32<BE>] = s.data_as_array(e, bytes).map_err(|e| e.to_string())?;
            for r in relas {
                let (at, sym) = (moved(r.r_offset(e))?, r.r_sym(e) as usize);
                let addend = r.r_addend(e) as u32;
                let kind = r.r_type(e);
                let applied = match kind {
                    elf::R_PPC_RELATIVE => put(&mut img, at, adj.wrapping_add(addend)),
                    elf::R_PPC_JMP_SLOT if !old_abi => false,
                    elf::R_PPC_ADDR32 | elf::R_PPC_UADDR32 | elf::R_PPC_GLOB_DAT | elf::R_PPC_JMP_SLOT => {
                        if let Some(&v) = defined.get(&(link, sym)) {
                            put(&mut img, at, v.wrapping_add(addend))
                        } else if let Some(name) = undefined.get(&(link, sym)).filter(|n| !n.is_empty()) {
                            // no entry: Java leaves the word and marks the relocation unhandled
                            // (handleUnresolvedSymbol)
                            let v = ext_of.get(&(link, sym)).map(|x| img.externals[*x].addr.wrapping_add(addend));
                            if matches!(kind, elf::R_PPC_GLOB_DAT | elf::R_PPC_JMP_SLOT) {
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
        // PowerPC_ElfExtension.processGotPlt (89-99). processDynamicPpcGotEntry (101-131): the
        // first entry of the GOT that DT_PPC_GOT names, which the link editor points at the
        // dynamic table, moves with the image
        if let Some(got) = dyn_val(DT_PPC_GOT) {
            let at = moved(got)?;
            if let Some(v) = img.read_u32(at) {
                put(&mut img, at, v.wrapping_add(adj));
            }
        }
        // ElfDefaultGotPltMarkup.processGOTSections, processGOT and createPointer: every 4-byte
        // entry of an initialized block named `.got*` becomes a pointer, and keeps its reference
        // where the value is an address of the image (isValidPointer).
        // lean: Java keeps the reference to an address outside the image that has a non-default
        // symbol too; no such symbol is held here. Not ported: processGOT's `_DYNAMIC` fix of a
        // first entry without relocation, and markupGotBLRL (`get_pc_thunk_lr`). Upgrade: both,
        // with a sample that has them
        let in_image = |img: &Image, v: u32| {
            img.sections.iter().any(|s| v >= s.addr && ((v - s.addr) as usize) < s.data.len())
                || img.external_block.is_some_and(|(lo, hi)| (lo..=hi).contains(&v))
        };
        let mut pointers = Vec::new();
        for s in img.sections.iter().filter(|s| s.name.starts_with(".got") && s.zero_tail == 0) {
            for (i, w) in s.data.as_chunks::<4>().0.iter().enumerate() {
                let v = u32::from_be_bytes(*w);
                if in_image(&img, v) {
                    pointers.push((s.addr + 4 * i as u32, v));
                }
            }
        }
        img.elf_pointers = pointers;
        // the entry point, then the dynamic table's DT_INIT, DT_FINI and arrays
        // (ElfProgramBuilder.processEntryPoints, createDynamicEntryPoints)
        let mut entries = Vec::new();
        if hdr.e_entry(e) != 0 {
            img.entry = Some(moved(hdr.e_entry(e))?);
            if matches!(kind, elf::ET_EXEC | elf::ET_DYN) {
                entries.push((moved(hdr.e_entry(e))?, "entry".to_string()));
                if matches!(hdr.e_ident().os_abi, elf::ELFOSABI_NONE | elf::ELFOSABI_LINUX) {
                    img.elf_process_entry = img.entry;
                }
            }
        }
        for (tag, name) in [(elf::DT_INIT, "_DT_INIT"), (elf::DT_FINI, "_DT_FINI")] {
            if let Some(v) = dyn_val(tag) {
                entries.push((moved(v)?, name.to_string()));
            }
        }
        for (at, size, base) in [
            (elf::DT_INIT_ARRAY, elf::DT_INIT_ARRAYSZ, "_INIT_"),
            (elf::DT_PREINIT_ARRAY, elf::DT_PREINIT_ARRAYSZ, "_PREINIT_"),
            (elf::DT_FINI_ARRAY, elf::DT_FINI_ARRAYSZ, "_FINI_"),
        ] {
            let (Some(at), Some(size)) = (dyn_val(at), dyn_val(size)) else { continue };
            for i in 0..size / 4 {
                match img.read_u32(moved(at)?.wrapping_add(4 * i)) {
                    Some(0) => {}
                    // relocated above where the array has RELATIVE relocations
                    Some(f) => entries.push((f, format!("{base}{i}"))),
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
}
