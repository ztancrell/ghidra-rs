//! The dynamic relocations of an i386 ELF (lang/x86.rs, `X86Elf`; Java's
//! X86_32_ElfRelocationHandler) on a hand-made shared object, through `Image::from_elf`.

use ghidra_rs::analysis::Image;
use object::elf;

fn words(v: &[u32]) -> Vec<u8> {
    v.iter().flat_map(|x| x.to_le_bytes()).collect()
}

/// A shared object linked at `base`, one segment, its file offsets its addresses less `base`:
/// `.text` at 0x100 and `.data` at 0x120 (0x20 bytes each), `.dynsym` with the function `f` at
/// 0x110, `.rel.dyn` with one relocation of each type the handler applies, and `.dynamic` with
/// DT_PLTGOT at 0x120; `.relr.dyn` (in the file where `.dynstr` ends) with one entry, the word at
/// 0x134.
fn shared_object(base: u32) -> Vec<u8> {
    let f = 1 << 8; // the symbol `f` in `r_info`
    let rels = [
        (0x120, elf::R_386_RELATIVE),
        (0x124, elf::R_386_32 | f),
        (0x128, elf::R_386_GLOB_DAT | f),
        (0x101, elf::R_386_PC32 | f),
        (0x106, elf::R_386_PLT32 | f),
        (0x10c, elf::R_386_GOT32 | f),
        (0x12c, elf::R_386_GOTOFF | f),
        (0x130, elf::R_386_GOTPC),
    ];
    let (a, wa, ax) = (2, 3, 6); // SHF_ALLOC with SHF_WRITE or SHF_EXECINSTR
                                 // name, type, flags, address, size, link, info, entry size
    let sections = [
        (".text", elf::SHT_PROGBITS, ax, 0x100, 0x20, 0, 0, 0),
        (".data", elf::SHT_PROGBITS, wa, 0x120, 0x20, 0, 0, 0),
        (".dynsym", elf::SHT_DYNSYM, a, 0x140, 0x20, 4, 1, 16),
        (".dynstr", elf::SHT_STRTAB, a, 0x160, 4, 0, 0, 0),
        (".rel.dyn", elf::SHT_REL, a, 0x168, 0x40, 3, 0, 8),
        (".dynamic", elf::SHT_DYNAMIC, wa, 0x1a8, 0x10, 4, 0, 8),
        (".shstrtab", elf::SHT_STRTAB, 0, 0x1b8, 0x48, 0, 0, 0),
        (".relr.dyn", elf::SHT_RELR, a, 0x164, 4, 0, 0, 4),
    ];
    let (mut names, mut shdrs) = (vec![0u8], vec![0u8; 40]);
    for (name, kind, flags, at, size, link, info, entsize) in sections {
        let addr = if flags == 0 { 0 } else { base + at };
        shdrs.extend(words(&[names.len() as u32, kind, flags, addr, at, size, link, info, 1, entsize]));
        names.extend(name.bytes().chain([0]));
    }
    names.resize(0x48, 0);
    let mut file = vec![0x7f, b'E', b'L', b'F', 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    file.extend(words(&[u32::from(elf::EM_386) << 16 | u32::from(elf::ET_DYN), 1, base + 0x100, 52, 0x200, 0]));
    file.extend([52, 0, 32, 0, 1, 0, 40, 0, 9, 0, 7, 0]);
    file.extend(words(&[elf::PT_LOAD, 0, base, base, 0x340, 0x340, 7, 0x1000]));
    file.resize(0x100, 0);
    // `.text`: the words of the PC32 and the PLT32 are -4, as a call has them
    let mut text = vec![0u8; 0x20];
    text[1..5].copy_from_slice(&(-4i32).to_le_bytes());
    text[6..10].copy_from_slice(&(-4i32).to_le_bytes());
    file.extend(text);
    // `.data`: the address of `f` as the file has it, for the RELATIVE; 4, the addend of the R_386_32
    // and the address of `f` again at 0x134, for the RELR entry
    file.extend(words(&[base + 0x110, 4, 0, 0, 0, base + 0x110, 0, 0]));
    // `.dynsym`: the null symbol, then `f`, a global function of section 1 at 0x110
    file.extend(words(&[0, 0, 0, 0, 1, base + 0x110, 0, 1 << 16 | 0x12]));
    file.extend(b"\0f\0\0");
    file.extend(words(&[base + 0x134])); // `.relr.dyn`: one address
    file.extend(rels.iter().flat_map(|r| words(&[base + r.0, r.1])));
    file.extend(words(&[elf::DT_PLTGOT, base + 0x120, elf::DT_NULL, 0]));
    file.extend(names);
    file.extend(shdrs);
    file
}

/// X86_32_ElfRelocationHandler.relocate: each type writes what Java writes, for a file linked at
/// 0 (which Java loads at 0x10000) and for one linked at 0x400000. RELATIVE is the image base
/// plus the word in place: the address of `f` for the first, and for the second the link base
/// twice; a RELR entry is a RELATIVE (X86_32_ElfRelocationContext.getRelrRelocationType).
#[test]
fn i386_dynamic_relocations() {
    for (base, loaded, relative) in [(0u32, 0x1_0000u32, 0x1_0110u32), (0x40_0000, 0x40_0000, 0x80_0110)] {
        let img = Image::from_elf(&shared_object(base)).unwrap();
        assert_eq!((img.lang.id, img.lang.compiler), ("x86:LE:32:default", "gcc"));
        assert_eq!(img.unapplied_relocs, 0, "{:?}", img.elf_notes);
        let word = |at: u32| img.read_u32(u64::from(loaded + at)).unwrap();
        let f = loaded + 0x110;
        assert_eq!(word(0x120), relative, "RELATIVE");
        assert_eq!(word(0x134), relative, "a RELR entry, as RELATIVE");
        assert_eq!(word(0x124), f + 4, "R_386_32");
        assert_eq!(word(0x128), f, "GLOB_DAT");
        assert_eq!(word(0x101), 0x110 - 4 - 0x101, "PC32");
        assert_eq!(word(0x106), 0x110 - 4 - 0x106, "PLT32");
        assert_eq!(word(0x10c), f, "GOT32");
        assert_eq!(word(0x12c) as i32, 0x110 - 0x120, "GOTOFF");
        assert_eq!(word(0x130) as i32, 0x120 - 0x130, "GOTPC");
    }
}
