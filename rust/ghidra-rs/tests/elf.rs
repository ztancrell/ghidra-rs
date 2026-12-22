//! The ELF loader's blocks and labels (analysis/elf.rs, docs/ports/elf-loader.md) on a hand-made
//! x86-64 shared object.

use ghidra_rs::analysis::{Analysis, Image, Section};
use ghidra_rs::decomp::{jump_tables, Arch};
use object::elf;

fn words(v: &[u64]) -> Vec<u8> {
    v.iter().flat_map(|x| x.to_le_bytes()).collect()
}

/// A shared object linked at 0 (so loaded at 0x100000), its file offsets its addresses less
/// 0x1000 in the second segment:
/// - segment 0, r-x, 0 to 0x160: the headers, `.rodata` at 0x120, 0x10 zeros, `.text` at 0x140,
///   0x10 bytes of 0xcc;
/// - segment 1, rw-, 0x1160 to 0x11f0: `.dynamic`, `.data.rel.ro` at 0x11d0, `.data` at 0x11d8
///   and `.bss` at 0x11e0; PT_GNU_RELRO is its first two sections.
fn shared_object() -> Vec<u8> {
    let phdr = |kind: u32, flags: u32, off: u64, addr: u64, filesz: u64, memsz: u64| {
        words(&[u64::from(flags) << 32 | u64::from(kind), off, addr, addr, filesz, memsz, 8])
    };
    let phdrs = [
        phdr(elf::PT_LOAD, elf::PF_R | elf::PF_X, 0, 0, 0x160, 0x160),
        phdr(elf::PT_LOAD, elf::PF_R | elf::PF_W, 0x160, 0x1160, 0x80, 0x90),
        phdr(elf::PT_DYNAMIC, elf::PF_R | elf::PF_W, 0x160, 0x1160, 0x70, 0x70),
        phdr(elf::PT_GNU_RELRO, elf::PF_R, 0x160, 0x1160, 0x78, 0x78),
    ]
    .concat();
    let dynamic = words(&[
        elf::DT_STRTAB.into(),
        0x120,
        elf::DT_SYMTAB.into(), // the address has a label: none
        0x120,
        elf::DT_INIT.into(),
        0x140,
        elf::DT_FINI.into(), // no address: none
        0,
        elf::DT_STRSZ.into(), // not an address: none
        0x150,
        elf::DT_GNU_HASH.into(), // in no block: a label all the same
        0x9000,
        elf::DT_NULL.into(),
        0,
    ]);
    let (a, wa, ax) = (2, 3, 6); // SHF_ALLOC with SHF_WRITE or SHF_EXECINSTR
                                 // name, type, flags, address, file offset, size, link, entry size
    let sections = [
        (".rodata", elf::SHT_PROGBITS, a, 0x120, 0x120, 0x10, 0, 0),
        (".text", elf::SHT_PROGBITS, ax, 0x140, 0x140, 0x10, 0, 0),
        (".dynamic", elf::SHT_DYNAMIC, wa, 0x1160, 0x160, 0x70, 0, 0x10),
        (".data.rel.ro", elf::SHT_PROGBITS, wa, 0x11d0, 0x1d0, 8, 0, 0),
        (".data", elf::SHT_PROGBITS, wa, 0x11d8, 0x1d8, 8, 0, 0),
        (".bss", elf::SHT_NOBITS, wa, 0x11e0, 0x1e0, 0x10, 0, 0),
        (".symtab", elf::SHT_SYMTAB, 0, 0, 0x1e0, 0x30, 8, 0x18),
        (".strtab", elf::SHT_STRTAB, 0, 0, 0x210, 0x60, 0, 0),
    ];
    let (mut names, mut shdrs) = (b"\0_init\0".to_vec(), vec![0; 64]);
    for (name, kind, flags, addr, off, size, link, entsize) in sections {
        shdrs.extend(words(&[u64::from(kind) << 32 | names.len() as u64, flags, addr, off, size, link, 8, entsize]));
        names.extend(name.bytes().chain([0]));
    }
    names.resize(0x60, 0);
    // `_init`, a global function of section 2 at 0x140
    let symtab = [vec![0; 0x18], words(&[2 << 48 | 0x12 << 32 | 1, 0x140, 0])].concat();
    let mut f = vec![0x7f, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    f.extend(words(&[1 << 32 | u64::from(elf::EM_X86_64) << 16 | u64::from(elf::ET_DYN), 0x140, 64, 0x270]));
    f.extend([0, 0, 0, 0, 64, 0, 56, 0, 4, 0, 64, 0, 9, 0, 8, 0]);
    f.extend([phdrs, vec![0x11; 0x10], vec![0; 0x10], vec![0xc3; 0x10], vec![0xcc; 0x10], dynamic].concat());
    f.extend([vec![0x22; 0x10], symtab, names, shdrs].concat());
    f
}

/// The blocks have the permissions of their segments (PT_GNU_RELRO read-only) and the segments'
/// bytes in no section are blocks: `segment_0.1`, the headers, and `segment_0.5`; the zeros
/// between `.rodata` and `.text` are dropped, but they were the third range. The dynamic table's
/// labels stand beside the symbol tables'.
#[test]
fn load_elf_segments() {
    let file = shared_object();
    let img = Image::from_elf(&file).unwrap();
    let mut blocks: Vec<_> = img
        .sections
        .iter()
        .map(|s| {
            let flag = |on: bool, c: char| if on { c } else { '-' };
            let flags = format!("r{}{}", flag(!s.readonly, 'w'), flag(img.block_exec(s), 'x'));
            (s.addr, s.data.len(), s.name.as_str(), flags)
        })
        .collect();
    blocks.sort_unstable();
    let want = [
        (0x10_0000, 0x120, "segment_0.1", "r-x"),
        (0x10_0120, 0x10, ".rodata", "r-x"),
        (0x10_0140, 0x10, ".text", "r-x"),
        (0x10_0150, 0x10, "segment_0.5", "r-x"),
        (0x10_1160, 0x70, ".dynamic", "r--"),
        (0x10_11d0, 8, ".data.rel.ro", "r--"),
        (0x10_11d8, 8, ".data", "rw-"),
        (0x10_11e0, 0x10, ".bss", "rw-"),
    ];
    assert_eq!(blocks, want.map(|(a, n, name, flags)| (a, n, name, flags.to_string())));
    // what the analyzers take as code is still the section's own flag
    let code: Vec<_> = img.sections.iter().filter(|s| s.exec).map(|s| s.name.as_str()).collect();
    assert_eq!(code, [".text"]);
    let mut labels: Vec<_> = img.elf_symbols.iter().map(|s| (s.0, s.1.as_str())).collect();
    labels.sort_unstable();
    let want = [
        (0x10_0120, "__DT_STRTAB"),
        (0x10_0140, "__DT_INIT"),
        (0x10_0140, "_init"),
        (0x10_1160, "_DYNAMIC"),
        (0x10_9000, "__DT_GNU_HASH"),
    ];
    assert_eq!(labels, want);
    assert!(want.iter().all(|l| img.elf_named.contains(&l.0)));
}

/// `file` with the bytes at `at` replaced.
fn patched(mut file: Vec<u8>, at: usize, with: &[u8]) -> Vec<u8> {
    file[at..at + with.len()].copy_from_slice(with);
    file
}

/// A program header's `p_vaddr` next to its `p_paddr` is no table of code pointers: Java has
/// structures at the headers. The same bytes past the program headers are searched, as every
/// other byte of the block is.
#[test]
fn elf_headers_are_no_pointers() {
    // an ET_EXEC stays where it is linked, so the words are addresses in `.text`; the fourth
    // program header becomes a PT_NOTE at 0x148
    let file = patched(shared_object(), 16, &[elf::ET_EXEC as u8]);
    let fourth = 64 + 3 * 56;
    let file = patched(file, fourth, &words(&[elf::PT_NOTE.into(), 0x148, 0x148, 0x148]));
    let scan = |file: &[u8]| {
        let img = Image::from_elf(file).unwrap();
        let sl = img.lang.load_sleigh(&img.lang.sla_path()).unwrap();
        let an = Analysis::run(&img, &sl, &[], false).unwrap();
        let first = img.pointer_data().into_iter().map(|(a, d)| (a, d.len())).min();
        (first, an.insns.contains_key(&0x148))
    };
    assert_eq!(scan(&file), (Some((0x120, 0x10)), false));
    // e_phnum 3: the fourth is no header any more
    assert_eq!(scan(&patched(file, 56, &[3])), (Some((fourth as u64, 56)), true));
}

/// A PT_LOAD past 32 bits that no section lies in is left out with a note, a section there is an
/// error.
#[test]
fn elf_segment_past_32_bits() {
    let high = words(&[u64::from(elf::PF_R) << 32 | u64::from(elf::PT_LOAD), 0, 2 << 32, 2 << 32, 0x10, 0x10]);
    let img = Image::from_elf(&patched(shared_object(), 64 + 3 * 56, &high)).unwrap();
    assert_eq!(img.sections.len(), 8);
    assert_eq!(img.elf_notes.len(), 1);
    assert!(img.elf_notes[0].starts_with("segment 3 is not loaded: "), "{}", img.elf_notes[0]);
    assert!(Image::from_elf(&shared_object()).unwrap().elf_notes.is_empty());
    // the address of `.data`, the fifth section
    assert!(Image::from_elf(&patched(shared_object(), 0x270 + 5 * 64 + 16, &words(&[2 << 32]))).is_err());
}

/// A PLT stub whose pointer is read-only jumps to an entry of Java's EXTERNAL block, which has no
/// bytes: flow is truncated there and the function keeps its jump tables. An address in no block
/// at all still ends the decompile.
#[test]
fn stub_to_an_external_entry() {
    let lang = &ghidra_rs::lang::ppc::PPC32BE;
    let cspec = std::fs::read_to_string(lang.sla_path().with_file_name(lang.cspec)).unwrap();
    let block = |name: &str, exec: bool, addr: u64, code: &[u32]| Section {
        name: name.into(),
        exec,
        readonly: true,
        zero_tail: 0,
        addr,
        data: code.iter().flat_map(|w| w.to_be_bytes()).collect(),
    };
    // bl 0x1014; lis r11,4; lwz r11,0x100(r11); mtctr r11; bctr; blr
    let code = [0x4800_0015, 0x3d60_0004, 0x816b_0100, 0x7d69_03a6, 0x4e80_0420, 0x4e80_0020];
    let tables = |external_block| {
        let sections = vec![block(".text", true, 0x1000, &code), block(".plt", false, 0x4_0100, &[0x5_2028])];
        let image = Image { sections, lang, external_block, ..Image::default() };
        let sl = lang.load_sleigh(&lang.sla_path()).unwrap();
        jump_tables(&mut Arch::new(sl, image, &cspec).unwrap(), 0x1000).map_err(|e| e.0)
    };
    assert_eq!(tables(Some((0x5_2000, 0x5_2203))), Ok(vec![(0x1010, vec![0x5_2028])]));
    assert_eq!(tables(None), Err("Unable to load 512 bytes at r0x00052028".to_string()));
}

/// Pointers in data are looked for at multiples of 4 (Java's "Table Alignment", for 8-byte
/// pointers too), wherever their block starts: here at 0x125, behind a `.rodata` of 5 bytes.
#[test]
fn pointers_in_an_unaligned_block() {
    // an ET_EXEC stays where it is linked
    let file = patched(shared_object(), 16, &[elf::ET_EXEC as u8]);
    let file = patched(file, 0x270 + 64 + 32, &words(&[5]));
    for table in [0x128, 0x12c] {
        let img = Image::from_elf(&patched(file.clone(), table, &words(&[0x148, 0x148]))).unwrap();
        assert!(img.sections.iter().any(|s| (s.addr, s.data.len()) == (0x125, 0x1b)));
        assert!(img.pointer_data().iter().all(|p| p.0 % 4 == 0));
        let sl = img.lang.load_sleigh(&img.lang.sla_path()).unwrap();
        let an = Analysis::run(&img, &sl, &[], false).unwrap();
        assert!(an.insns.contains_key(&0x148), "the table at {table:#x}");
    }
}

/// The EXTERNAL block lies in the last free range with room for it, not always past the highest
/// block: here `.bss` ends 0xff0 bytes below 4 GiB.
#[test]
fn external_block_below_a_high_block() {
    let file = patched(shared_object(), 16, &[elf::ET_EXEC as u8]);
    let file = patched(file, 0x1f8 + 6, &[0, 0]); // `_init` is undefined
    let place = |file: &[u8]| Image::from_elf(file).unwrap().external_block;
    assert_eq!(place(&file), Some((0x2000, 0x2007)));
    // the address of `.bss`, the sixth section
    assert_eq!(place(&patched(file, 0x270 + 6 * 64 + 16, &words(&[0xffff_f000]))), Some((0x2000, 0x2007)));
}

/// The dynamic table lies in the PT_LOAD that holds the address of PT_DYNAMIC, whatever its own
/// p_offset says (ElfHeader.parseDynamicTable).
#[test]
fn dynamic_table_by_its_address() {
    let labels = |file: &[u8]| {
        let mut l = Image::from_elf(file).unwrap().elf_symbols;
        l.retain(|s| s.1.starts_with("__DT_") || s.1 == "_DYNAMIC");
        l
    };
    let (file, third) = (shared_object(), 64 + 2 * 56);
    let want = labels(&file);
    assert_eq!(want.len(), 4);
    assert_eq!(labels(&patched(file.clone(), third + 8, &words(&[0x10]))), want);
    // no address or no size: stripped, and the section does not stand in
    assert!(labels(&patched(file.clone(), third + 16, &words(&[0]))).is_empty());
    assert!(labels(&patched(file.clone(), third + 32, &words(&[0]))).is_empty());
    // no PT_DYNAMIC: the section, by its address too
    let file = patched(file, third, &[elf::PT_NOTE as u8]);
    assert_eq!(labels(&file), want);
    // a table the file ends in
    let section = 0x270 + 3 * 64 + 16;
    assert!(labels(&patched(file, section, &words(&[0x1160 + 0x7f]))).len() < 4);
}
