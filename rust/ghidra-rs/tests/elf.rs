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
    object_at(0)
}

/// The same file with `base` added to its addresses.
fn object_at(base: u64) -> Vec<u8> {
    let phdr = |kind: u32, flags: u32, off: u64, addr: u64, filesz: u64, memsz: u64| {
        words(&[u64::from(flags) << 32 | u64::from(kind), off, base + addr, base + addr, filesz, memsz, 8])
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
        base + 0x120,
        elf::DT_SYMTAB.into(), // the address has a label: none
        base + 0x120,
        elf::DT_INIT.into(),
        base + 0x140,
        elf::DT_FINI.into(), // no address: none
        0,
        elf::DT_STRSZ.into(), // not an address: none
        0x150,
        elf::DT_GNU_HASH.into(), // in no block: a label all the same
        base + 0x9000,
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
        let addr = if flags == 0 { 0 } else { base + addr };
        shdrs.extend(words(&[u64::from(kind) << 32 | names.len() as u64, flags, addr, off, size, link, 8, entsize]));
        names.extend(name.bytes().chain([0]));
    }
    names.resize(0x60, 0);
    // `_init`, a global function of section 2 at 0x140
    let symtab = [vec![0; 0x18], words(&[2 << 48 | 0x12 << 32 | 1, base + 0x140, 0])].concat();
    let mut f = vec![0x7f, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    f.extend(words(&[1 << 32 | u64::from(elf::EM_X86_64) << 16 | u64::from(elf::ET_DYN), base + 0x140, 64, 0x270]));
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

/// The file offsets of the section headers of `.data` and `.bss`, the fifth and the sixth.
const DATA: usize = 0x270 + 5 * 64;
const BSS: usize = 0x270 + 6 * 64;

/// `shared_object` at `base` as an ET_EXEC, which stays where it is linked, with `_init` undefined.
fn executable(base: u64) -> Vec<u8> {
    patched(patched(object_at(base), 16, &[elf::ET_EXEC as u8]), 0x1f8 + 6, &[0, 0])
}

/// `file` with an allocated SHT_RELA section at `at` of the relocations `relas` against `.symtab`:
/// (place, type, symbol, addend). The section headers move to the end.
fn with_rela(mut file: Vec<u8>, at: u64, relas: &[(u64, u32, u64, u64)]) -> Vec<u8> {
    let mut shdrs = file[0x270..].to_vec();
    let (off, size) = (file.len() as u64, 24 * relas.len() as u64);
    file.extend(relas.iter().flat_map(|r| words(&[r.0, r.2 << 32 | u64::from(r.1), r.3])));
    shdrs.extend(words(&[u64::from(elf::SHT_RELA) << 32, 2, at, off, size, 7, 8, 24]));
    let shoff = words(&[file.len() as u64]);
    file.extend(shdrs);
    patched(patched(file, 40, &shoff), 60, &[10])
}

/// The 8 bytes at `a`, as the image has them.
fn word_at(img: &Image, a: u64) -> u64 {
    let s = img.block_of(a).unwrap();
    let o = (a - s.addr) as usize;
    u64::from_le_bytes(s.data[o..o + 8].try_into().unwrap())
}

/// A file linked above 4 GiB: its blocks, labels, functions and relocations have their whole
/// addresses, the EXTERNAL block lies past its last block, and its code is analyzed.
#[test]
fn elf_above_4_gib() {
    let base = 0x2_0000_0000;
    let relas = [(base + 0x11d0, elf::R_X86_64_GLOB_DAT, 1, 0), (base + 0x11d8, elf::R_X86_64_64, 1, 4)];
    let img = Image::from_elf(&with_rela(executable(base), base + 0x3000, &relas)).unwrap();
    assert!(img.elf_notes.is_empty(), "{:?}", img.elf_notes);
    assert_eq!(img.unapplied_relocs, 0);
    let mut blocks: Vec<_> = img.sections.iter().map(|s| s.addr - base).collect();
    blocks.sort_unstable();
    assert_eq!(blocks, [0, 0x120, 0x140, 0x150, 0x1160, 0x11d0, 0x11d8, 0x11e0, 0x3000]);
    let external = base + 0x4000;
    assert_eq!(img.external_block, Some((external, external + 7)));
    assert_eq!((word_at(&img, base + 0x11d0), word_at(&img, base + 0x11d8)), (external, external + 4));
    assert_eq!(img.got_external.get(&(base + 0x11d0)), Some(&external));
    assert_eq!(img.entry, Some(base + 0x140));
    assert!(img.elf_symbols.contains(&(base + 0x140, "__DT_INIT".to_string())));
    let sl = img.lang.load_sleigh(&img.lang.sla_path()).unwrap();
    let an = Analysis::run(&img, &sl, &[], false).unwrap();
    assert!(an.insns.contains_key(&(base + 0x140)) && an.funcs.contains(&(base + 0x140)));
}

/// A PT_LOAD past 32 bits that no section lies in is a block, and so is a section there
/// (Superseded: the one was left out with a note, the other an error).
#[test]
fn elf_segment_past_32_bits() {
    let high = words(&[u64::from(elf::PF_R) << 32 | u64::from(elf::PT_LOAD), 0, 2 << 32, 2 << 32, 0x10, 0x10]);
    let img = Image::from_elf(&patched(shared_object(), 64 + 3 * 56, &high)).unwrap();
    assert!(img.elf_notes.is_empty());
    let block = img.block_of((2 << 32) + 0x10_0000).unwrap();
    assert_eq!((block.name.as_str(), block.data.len()), ("segment_3", 0x10));
    let img = Image::from_elf(&patched(shared_object(), DATA + 16, &words(&[2 << 32]))).unwrap();
    assert_eq!(img.section(".data").map(|s| s.addr), Some((2 << 32) + 0x10_0000));
}

/// The EXTERNAL block lies in the last free range with room for it. The space of a 64-bit file
/// goes on past 4 GiB, so it is past a `.bss` that ends 0xff0 bytes below (Superseded: below that
/// one); it is not past one that near the end of the space.
#[test]
fn external_block_and_a_high_block() {
    let place = |bss: u64| Image::from_elf(&patched(executable(0), BSS + 16, &words(&[bss]))).unwrap().external_block;
    assert_eq!(place(0x11e0), Some((0x2000, 0x2007)));
    assert_eq!(place(0xffff_f000), Some((1 << 32, (1 << 32) + 7)));
    assert_eq!(place(0xffff_ffff_ffff_e000), Some((0x2000, 0x2007)));
}

/// Sizes and addresses a crafted file may have: refused or left out, with no panic and no
/// allocation of their size.
#[test]
fn hostile_sizes_and_addresses() {
    // a `.bss` of 1 TiB, and two that have more than 4 GiB together
    let bss = |file: Vec<u8>, at: u64, size: u64| patched(file, BSS + 16, &words(&[at, 0x1e0, size]));
    assert!(Image::from_elf(&bss(executable(0), 0x11e0, 1 << 40)).is_err());
    let two = patched(executable(0), DATA + 4, &[elf::SHT_NOBITS as u8]);
    let two = patched(two, DATA + 16, &words(&[1 << 40, 0x1d8, 0xc000_0000]));
    assert!(Image::from_elf(&bss(two, 1 << 33, 0xc000_0000)).is_err());
    // blocks that leave the space, or reach its last page
    for (at, size) in [(u64::MAX - 3, 8), (0x1000, u64::MAX), (u64::MAX, 1), (u64::MAX - 0xfff, 0x10)] {
        let img = Image::from_elf(&bss(executable(0), at, size)).unwrap();
        assert!(img.section(".bss").is_none() && img.elf_notes.len() == 1, "{at:#x}: {:?}", img.elf_notes);
        assert!(img.elf_notes[0].starts_with("section .bss is not loaded: "));
    }
    // relocations, a symbol, the entry point and the arrays at the end of the space
    let relas = [u64::MAX, u64::MAX - 6, 0x11d8].map(|a| (a, elf::R_X86_64_64, 1, u64::MAX));
    let file = patched(with_rela(executable(0), 0x3000, &relas), 24, &words(&[u64::MAX]));
    let file = patched(file, 0x1f8 + 6, &[2, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]);
    let arrays = [elf::DT_INIT_ARRAY, elf::DT_INIT_ARRAYSZ].map(|tag| [u64::from(tag), u64::MAX]);
    let img = Image::from_elf(&patched(file, 0x160, &words(&arrays.concat()))).unwrap();
    assert_eq!(img.unapplied_relocs, 2);
    let sl = img.lang.load_sleigh(&img.lang.sla_path()).unwrap();
    assert!(Analysis::run(&img, &sl, &[], false).is_ok());
    // code in two places too far apart for the analysis, which keeps a byte per address between
    let far = patched(executable(0), DATA + 8, &words(&[6, 1 << 46]));
    let err = Analysis::run(&Image::from_elf(&far).unwrap(), &sl, &[], false).err().unwrap();
    assert!(err.starts_with("the executable sections span more than 4 GiB"), "{err}");
}

/// An init array above 4 GiB whose first pointer is an external function: the array goes on.
#[test]
fn init_array_with_an_external_function() {
    let base = 0x2_0000_0000;
    let relas = [(base + 0x11d0, elf::R_X86_64_64, 1, 0), (base + 0x11d8, elf::R_X86_64_RELATIVE, 0, base + 0x148)];
    let tags = words(&[elf::DT_INIT_ARRAY.into(), base + 0x11d0, elf::DT_INIT_ARRAYSZ.into(), 16]);
    let img = Image::from_elf(&patched(with_rela(executable(base), base + 0x3000, &relas), 0x160, &tags)).unwrap();
    assert_eq!(word_at(&img, base + 0x11d0), base + 0x4000);
    assert!(img.elf_funcs.contains(&(base + 0x148, "_INIT_1".to_string())), "{:x?}", img.elf_funcs);
    assert!(img.elf_funcs.iter().all(|f| f.1 != "_INIT_0"));
}

/// A block the loader leaves out is named by the console's `load file`, `elf-xml` and the MCP
/// server's `open`, as by `analyze`.
#[test]
fn a_block_left_out_is_named() {
    let tmp = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"));
    let (path, xml) = (tmp.join("left-out.elf"), tmp.join("left-out.xml"));
    std::fs::write(&path, patched(executable(0), BSS + 16, &words(&[u64::MAX]))).unwrap();
    let note = "ELF loader: section .bss is not loaded: ";
    let mut out = Vec::new();
    let mut console = ghidra_rs::console::Console::default();
    console.command(&format!("load file {}", path.display()), &mut out).unwrap();
    assert!(String::from_utf8(out).unwrap().contains(note));
    let run = std::process::Command::new(env!("CARGO_BIN_EXE_ghidra-rs")).arg("elf-xml").args([&path, &xml]).output();
    // it writes no x86-64 file, but names the block first
    assert!(String::from_utf8(run.unwrap().stderr).unwrap().contains(note));
    let call = format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{{\"name\":\"open\",\"arguments\":{{\"path\":\"{}\"}}}}}}\n",
        path.display()
    );
    let mut out = Vec::new();
    ghidra_rs::mcp::serve(call.as_bytes(), &mut out).unwrap();
    let reply = String::from_utf8(out).unwrap();
    assert!(reply.contains(note) && reply.contains("ELF64, Intel/AMD 64-bit x86, "), "{reply}");
}

/// `--facts`: a data word an instruction reads that holds an address above 4 GiB is a pointer of
/// 8 bytes, and none where a reference points into its upper half.
#[test]
fn facts_of_a_pointer_above_4_gib() {
    let base = 0x2_0000_0000;
    let tmp = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"));
    let data = |name: &str, code: &[u8]| {
        let file = patched(patched(executable(base), 0x1d8, &words(&[base + 0x120])), 0x140, code);
        let (path, facts) = (tmp.join(format!("{name}.elf")), tmp.join(format!("{name}.facts")));
        std::fs::write(&path, file).unwrap();
        let run = std::process::Command::new(env!("CARGO_BIN_EXE_ghidra-rs"))
            .arg("analyze")
            .arg(&path)
            .arg("--facts")
            .arg(&facts)
            .output()
            .unwrap();
        assert!(run.status.success(), "{}", String::from_utf8_lossy(&run.stderr));
        let facts = std::fs::read_to_string(&facts).unwrap();
        facts.lines().find(|l| l.starts_with(&format!("data\t{:x}\t", base + 0x11d8))).unwrap_or_default().to_string()
    };
    // MOV RAX,[RIP + .data]; RET
    let one = data("pointer", &[0x48, 0x8b, 0x05, 0x91, 0x10, 0, 0, 0xc3]);
    assert!(one.contains("PTR_"), "{one}");
    // and MOV EAX,[RIP + .data + 4] after it
    let two = data("half", &[0x48, 0x8b, 0x05, 0x91, 0x10, 0, 0, 0x8b, 0x05, 0x8f, 0x10, 0, 0, 0xc3]);
    assert!(!two.contains("PTR_"), "{two}");
}
