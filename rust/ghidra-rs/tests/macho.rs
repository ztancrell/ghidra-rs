//! The Mach-O loader (`analysis::macho`, docs/ports/macho.md) on hand-made files: the
//! load-command parser with a command cut short by the end of the file, and the memory blocks
//! Java cuts out of a segment for its sections.

use ghidra_rs::analysis::macho::{
    parse_commands, Command, Header, Macho, Status, CPU_TYPE_ARM64, CPU_TYPE_X86_64, LC_DYLD_CHAINED_FIXUPS,
    LC_SEGMENT_64, LC_SYMTAB, LC_UUID, S_ZEROFILL,
};
use ghidra_rs::analysis::{Analysis, Image};
use ghidra_rs::sleigh::Sleigh;

fn words(v: &[u32]) -> Vec<u8> {
    v.iter().flat_map(|w| w.to_le_bytes()).collect()
}

fn name16(s: &str) -> Vec<u8> {
    let mut b = s.as_bytes().to_vec();
    b.resize(16, 0);
    b
}

/// `mach_header_64` of an x86-64 object (`MH_OBJECT`).
fn header(ncmds: u32, sizeofcmds: u32) -> Vec<u8> {
    words(&[0xfeed_facf, CPU_TYPE_X86_64, 3, 1, ncmds, sizeofcmds, 0, 0])
}

/// `section_64`, without relocations.
fn section(name: &str, segment: &str, addr: u64, size: u64, offset: u32, flags: u32) -> Vec<u8> {
    let mut b = [name16(name), name16(segment), addr.to_le_bytes().to_vec(), size.to_le_bytes().to_vec()].concat();
    b.extend(words(&[offset, 0, 0, 0, flags, 0, 0, 0]));
    b
}

/// `segment_command_64` with its sections: (address, size) in memory and (offset, size) in the
/// file, readable and writable.
fn segment(name: &str, vm: (u64, u64), file: (u64, u64), sections: &[Vec<u8>]) -> Vec<u8> {
    let mut b = words(&[LC_SEGMENT_64, 72 + 80 * sections.len() as u32]);
    b.extend(name16(name));
    for v in [vm.0, vm.1, file.0, file.1] {
        b.extend(v.to_le_bytes());
    }
    b.extend(words(&[7, 3, sections.len() as u32, 0]));
    sections.iter().for_each(|s| b.extend(s));
    b
}

// The commands come out segments first, each with what the loader reads of it. A command the
// end of the file cuts short is corrupt, which Java skips with a line in its log
// (LoadCommandFactory.java:166-169); a command without its 8-byte head stops the load
// (MachHeader.java:175-186).
#[test]
fn load_commands_and_a_truncated_one() {
    let text = section("__text", "__TEXT", 0, 0x10, 0x200, 0x8000_0400);
    let seg = segment("__TEXT", (0, 0x10), (0x200, 0x10), &[text]);
    let uuid = [words(&[LC_UUID, 24]), vec![0xab; 16]].concat();
    let symtab = words(&[LC_SYMTAB, 24, 0, 0, 0, 0]);
    let mut file = header(3, (seg.len() + uuid.len() + symtab.len()) as u32);
    // the symbol table first in the file: the segment still comes out first
    file.extend([symtab, uuid, seg].concat());
    let hdr = Header::parse(&file).unwrap();
    assert!(!hdr.is32 && !hdr.big_endian);
    assert_eq!((hdr.cputype, hdr.filetype, hdr.ncmds, hdr.commands_at), (CPU_TYPE_X86_64, 1, 3, 32));
    let cmds = parse_commands(&file, &hdr).unwrap();
    assert_eq!(cmds.len(), 3);
    let Command::Segment(s) = &cmds[0] else { panic!("the first command is no segment") };
    assert_eq!((s.name.as_str(), s.vmaddr(), s.vmsize, s.fileoff, s.filesize), ("__TEXT", 0, 0x10, 0x200, 0x10));
    assert_eq!((s.initprot, s.sections.len()), (3, 1));
    let t = &s.sections[0];
    assert_eq!((t.name.as_str(), t.segname.as_str(), t.addr(), t.size, t.offset), ("__text", "__TEXT", 0, 0x10, 0x200));
    assert!(t.is_exec() && !t.is_write() && t.kind() != S_ZEROFILL && t.relocs.is_empty());
    assert!(matches!(&cmds[1], Command::Symtab(symbols) if symbols.is_empty()));
    assert!(matches!(cmds[2], Command::Other(LC_UUID)));

    // the segment says two sections and the file ends after the first: corrupt, the rest is read
    let mut cut = file.clone();
    let nsects = 32 + 24 + 24 + 64;
    cut[nsects..nsects + 4].copy_from_slice(&2u32.to_le_bytes());
    let cmds = parse_commands(&cut, &hdr).unwrap();
    let Command::Corrupt { cmd, why } = &cmds[0] else { panic!("the cut segment is not corrupt") };
    assert_eq!(*cmd, LC_SEGMENT_64);
    assert!(why.contains("past the end of the file"), "{why}");
    assert!(matches!(cmds[1], Command::Symtab(_)) && matches!(cmds[2], Command::Other(LC_UUID)));

    // the last command without the end of its body, then without its head
    let cmds = parse_commands(&file[..file.len() - 4], &hdr).unwrap();
    assert!(
        matches!(cmds[0], Command::Corrupt { cmd: LC_SEGMENT_64, .. }) && matches!(cmds[2], Command::Other(LC_UUID))
    );
    let err = parse_commands(&file[..32 + 24 + 24 + 4], &hdr).err().unwrap();
    assert!(err.starts_with("load command 2:"), "{err}");
    // more commands than Java takes
    let many = Header { ncmds: 40_000, ..hdr };
    assert_eq!(parse_commands(&file, &many).err().unwrap(), "Invalid number of load commands (40000)");
}

// A segment of 0x30 bytes, 0x20 of them in the file, and its sections, as MachoProgramBuilder's
// createMemoryBlock cuts them (MachoProgramBuilder.java:322-382): a section at the start of a
// block leaves the rest under the segment's name; a section further in takes all that follows,
// its padding too; the part past the file bytes is uninitialized. The header before the
// segment's bytes is the HEADER overlay block with `MACH_HEADER`.
#[test]
fn blocks_cut_out_of_a_segment() {
    const DATA: u32 = 32 + 72 + 3 * 80;
    let sections = [
        section("__a", "__DATA", 0x1000, 8, DATA, 0),
        section("__b", "__DATA", 0x1010, 8, DATA + 0x10, 0),
        section("__bss", "__DATA", 0x1020, 0x10, 0, S_ZEROFILL),
    ];
    let seg = segment("__DATA", (0x1000, 0x30), (DATA.into(), 0x20), &sections);
    let mut file = header(1, seg.len() as u32);
    file.extend(seg);
    assert_eq!(file.len(), DATA as usize);
    file.extend(0..0x20u8);
    let m = Macho::load(&file).unwrap();
    assert_eq!((m.lang.id, m.image_base, m.entry), ("x86:LE:64:default", 0x1000, None));
    let block = |b: &ghidra_rs::analysis::macho::Block| {
        (b.space.clone(), b.name.clone(), b.start, b.size, b.perm.to_string(), b.data.as_ref().map(|d| d[0]))
    };
    let expected = [
        (None, "__a", 0x1000, 8, "rw-", Some(0)),
        (None, "__DATA", 0x1008, 8, "rw-", Some(8)),
        (None, "__b", 0x1010, 0x10, "rw-", Some(0x10)),
        (None, "__bss", 0x1020, 0x10, "rw-", None),
        (Some("HEADER"), "HEADER", 0, u64::from(DATA), "---", Some(0xcf)),
    ]
    .map(|(space, name, start, size, perm, first)| {
        (space.map(String::from), name.to_string(), start, size, perm.to_string(), first)
    });
    assert_eq!(m.blocks.iter().map(block).collect::<Vec<_>>(), expected);
    let symbols: Vec<_> = m.symbols.iter().map(|s| (s.space.as_deref(), s.addr, s.name.as_str(), s.primary)).collect();
    assert_eq!(symbols, [(Some("HEADER"), 0, "MACH_HEADER", true)]);
    assert!(m.functions.is_empty() && m.fixups.is_empty() && m.entry_points.is_empty());

    // the same as an `Image`: the default space's blocks, the uninitialized one as zeros
    let img = Image::from_macho(&file).unwrap();
    let sections: Vec<_> =
        img.sections.iter().map(|s| (s.name.as_str(), s.addr, s.data.len(), s.zero_tail, s.readonly)).collect();
    assert_eq!(
        sections,
        [
            ("__a", 0x1000, 8, 0, false),
            ("__DATA", 0x1008, 8, 0, false),
            ("__b", 0x1010, 0x10, 0, false),
            ("__bss", 0x1020, 0x10, 0x10, false)
        ]
    );
    assert_eq!((img.entry, img.macho_rebase, img.lang.id), (None, 0, "x86:LE:64:default"));
}

/// Where the hand-made file with chains is linked, and its `__DATA`, 3 pages of 0x1000 bytes.
const BASE: u64 = 0x1_0000_0000;
const DATA: usize = 0x1000;

/// The bytes after `LC_DYLD_CHAINED_FIXUPS`'s: a header, the starts of `__DATA` and two imports
/// with an addend each, `_ext` (in the symbol table) and `_gone` (not in it).
fn fixups(format: u16, pages: &[u16]) -> Vec<u8> {
    let imports = (70 + 2 * pages.len() as u32).next_multiple_of(8).max(96);
    let mut b = words(&[0, 32, imports, imports + 16, 2, 2, 0, 0]);
    // dyld_chained_starts_in_image: 3 segments, the second has chains
    b.extend(words(&[3, 0, 16, 0]));
    b.extend(words(&[22 + 2 * pages.len() as u32, 0x1000 | u32::from(format) << 16, DATA as u32, 0, 0]));
    b.extend((pages.len() as u16).to_le_bytes());
    pages.iter().for_each(|p| b.extend(p.to_le_bytes()));
    b.resize(imports as usize, 0);
    // library 1; the name at 1, and at 6 with the weak flag; an addend Java does not use
    b.extend(words(&[1 | 1 << 9, 0x100, 1 | 1 << 8 | 6 << 9, 0x200]));
    b.extend(b"\0_ext\0_gone\0\0\0\0\0");
    b
}

/// A file linked at `base`: `__TEXT`, `__DATA` with 8-byte links at the offsets given, and
/// `__LINKEDIT` with the fixups, then the symbol table: a name and the offset of a symbol the
/// file defines, None for an undefined one. The sections given are those of `__TEXT` and `__DATA`.
fn linked(
    (base, cpu): (u64, u32),
    sections: [&[Vec<u8>]; 2],
    links: &[(usize, u64)],
    fixups: &[u8],
    symbols: &[(&str, Option<u64>)],
) -> Vec<u8> {
    let mut names = vec![0];
    let mut table = Vec::new();
    for (name, value) in symbols {
        // N_EXT, and N_SECT for a defined one
        let kind = if value.is_some() { 0x10f } else { 1 };
        table.extend(words(&[names.len() as u32, kind]));
        table.extend(value.map_or(0, |v| base + v).to_le_bytes());
        names.extend([name.as_bytes(), &[0]].concat());
    }
    names.resize(names.len().next_multiple_of(8), 0);
    let at = 0x4000 + fixups.len() as u32;
    let size = (fixups.len() + table.len() + names.len()) as u64;
    let commands = [
        segment("__TEXT", (base, 0x1000), (0, 0x1000), sections[0]),
        segment("__DATA", (base + DATA as u64, 0x3000), (DATA as u64, 0x3000), sections[1]),
        segment("__LINKEDIT", (base + 0x4000, 0x1000), (0x4000, size), &[]),
        words(&[LC_DYLD_CHAINED_FIXUPS, 16, 0x4000, fixups.len() as u32]),
        words(&[LC_SYMTAB, 24, at, symbols.len() as u32, at + table.len() as u32, names.len() as u32]),
    ];
    let mut b = words(&[0xfeed_facf, cpu, 0, 2, commands.len() as u32, commands.concat().len() as u32, 0, 0]);
    b.extend(commands.concat());
    b.resize(0x4000, 0);
    for &(at, v) in links {
        b[DATA + at..DATA + at + 8].copy_from_slice(&v.to_le_bytes());
    }
    b.extend([fixups, &table, &names].concat());
    b
}

/// The same without sections, linked at `BASE`, with the undefined symbol `_ext`.
fn chained(cpu: u32, links: &[(usize, u64)], fixups: &[u8]) -> Vec<u8> {
    linked((BASE, cpu), [&[], &[]], links, fixups, &[("_ext", None)])
}

fn pointer(m: &Macho, at: usize) -> u64 {
    let addr = BASE + (DATA + at) as u64;
    let b = m.block_at(addr).unwrap();
    u64::from_le_bytes(b.data.as_ref().unwrap()[(addr - b.start) as usize..][..8].try_into().unwrap())
}

const BIND: u64 = 1 << 63;

fn step(bytes: u64) -> u64 {
    (bytes / 4) << 51
}

/// Chains of `DYLD_CHAINED_PTR_64` in the first and the third page; the first one goes on into
/// the second page. A rebase, a bind of `_ext` with the addend 0x10, one of `_gone`, one of an
/// import the table does not have.
fn sample() -> Vec<u8> {
    let links = [
        (8, step(0x10) | (BASE + 0x1018)),
        (0x18, step(0xff0) | BIND | 0x10 << 24),
        (0x1008, BASE + 0x2000),
        (0x2000, step(8) | BIND | 1),
        (0x2008, BIND | 9),
    ];
    chained(CPU_TYPE_ARM64, &links, &fixups(2, &[8, 0xffff, 0]))
}

// Checked against Java 12.3 (docs/ports/macho.md): a bound slot holds the address of the first
// symbol of the name, for an undefined symbol the number of its external location, plus the
// addend of the link; the addend of the import table is not added. `_gone`, which the symbol
// table does not have, gets 8 bytes at the end of the EXTERNAL block. The image moved down has
// its rebases moved with it.
#[test]
fn chained_fixups_are_applied() {
    let file = sample();
    let m = Macho::load(&file).unwrap();
    let external = BASE + 0x5000;
    let values = [8, 0x18, 0x1008, 0x2000, 0x2008].map(|at| pointer(&m, at));
    assert_eq!(values, [BASE + 0x1018, 1 + 0x10, BASE + 0x2000, external + 0x100, BIND | 9]);
    let fixup = |at: u64| m.fixups.iter().find(|f| f.addr == BASE + DATA as u64 + at).unwrap();
    let row = |at| (fixup(at).status, fixup(at).kind, fixup(at).len, fixup(at).symbol.as_deref());
    assert_eq!(row(8), (Status::Applied, 0x8888, 8, None));
    assert_eq!(row(0x18), (Status::Applied, 0x8888, 8, Some("_ext")));
    assert_eq!(row(0x2000), (Status::Applied, 0x8888, 8, Some("_gone")));
    assert_eq!(row(0x2008), (Status::Unsupported, 0x8888, 0, None));
    assert_eq!(m.fixups.len(), 5);
    assert_eq!((m.block_at(external).unwrap().name.as_str(), m.block_at(external).unwrap().size), ("EXTERNAL", 0x108));
    let functions: Vec<_> = m.functions.iter().map(|f| (f.addr, f.name.as_str(), f.thunk.as_deref())).collect();
    assert_eq!(functions, [(external + 0x100, "_gone", Some("_gone"))]);

    let img = Image::from_macho(&file).unwrap();
    let data = &img.sections.iter().find(|s| s.name == "__DATA").unwrap().data;
    let at = |i: usize| u64::from_le_bytes(data[i..i + 8].try_into().unwrap());
    assert_eq!((img.macho_rebase, at(8), at(0x18), at(0x1008)), (0xf000_0000, 0x1000_1018, 0x11, 0x1000_2000));
    assert!(img.elf_funcs.is_empty());
}

// What the file says is not trusted: each of these loads without its chains, or is refused, as
// the message says, and none of them reads out of range or runs on.
#[test]
fn hostile_chains() {
    let load = |links: &[(usize, u64)], fixups: &[u8]| Macho::load(&chained(CPU_TYPE_ARM64, links, fixups));
    let note = |links: &[(usize, u64)], fixups: &[u8], what: &str| {
        let m = load(links, fixups).unwrap();
        assert!(m.notes.iter().any(|n| n.contains(what)), "{what}: {:?}", m.notes);
        m
    };
    let good = fixups(2, &[8]);
    let patched = |at: usize, v: u32| {
        let mut f = good.clone();
        f[at..at + 4].copy_from_slice(&v.to_le_bytes());
        f
    };
    let link = [(8, BASE)];
    assert_eq!(load(&link, &good).unwrap().fixups.len(), 1);
    // a chain that runs out of the memory is dropped, and with it the pages after it
    let m = note(&[(0, BASE), (0x2ff8, step(0x3ff8) | BASE)], &fixups(2, &[0, 0xffff, 0xff8]), "Failed to get segment");
    assert_eq!(m.fixups.len(), 1);
    // offsets, counts and formats of the header, then of a segment's starts
    for (at, v, why) in [
        (4, 0xffff_fff0, "past the end of the file"),
        (8, 0xffff_fff0, "past the end of the file"),
        (12, 0xffff_fff0, "past the end of the file"),
        (16, 0xffff_ffff, "past the end of the file"),
        (20, 9, "Bad Chained import format: 9"),
        (32, 0xffff_ffff, "seg_count is too large: -1"),
        (32, 0x7fff_ffff, "seg_count is too large"),
        (40, 0x8000_0000, "before the file"),
        (40, 0x7fff_ffff, "past the end of the file"),
        (68, 0x0008_7fff, "page starts"),
        (68, 0x0008_ffff, "-1 pages"),
    ] {
        let m = note(&link, &patched(at, v), why);
        assert!(m.fixups.is_empty() && pointer(&m, 8) == BASE, "{at}: {v:#x}");
    }
    // a segment past the last address, and a format Java does not know
    assert!(note(&link, &patched(60, 0xffff_ffff), "Failed to get segment").fixups.is_empty());
    assert!(note(&link, &fixups(99, &[8]), "format 99 is not known").fixups.is_empty());
    // a page size of 0: every page starts the same long chain, more links than there are bytes
    let links: Vec<(usize, u64)> = (0..0x5ff).map(|i| (8 * i, step(8))).collect();
    let mut f = fixups(2, &[0; 100]);
    f[52..54].copy_from_slice(&[0, 0]);
    let err = load(&links, &f).err().unwrap();
    assert!(err.contains("more links than there are bytes"), "{err}");
}

/// Writes the hand-made files Java was run on (docs/ports/macho.md) into `target/macho`:
/// `cargo test --release --test macho -- --ignored`.
#[test]
#[ignore = "writes files for tools/macho-ref.sh"]
fn write_hand_made_files() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../target/macho");
    let write = |name: &str, bytes: Vec<u8>| std::fs::write(dir.join(name), bytes).unwrap();
    write("hand-2", sample());
    // a page with DYLD_CHAINED_PTR_START_MULTI, and a chain that leaves the memory
    write("hand-multi", chained(CPU_TYPE_ARM64, &[(8, BASE), (0x1000, BASE)], &fixups(2, &[0x8001, 0, 8, 0x8008])));
    write("hand-leaves", chained(CPU_TYPE_ARM64, &[(8, BASE), (0x1000, step(0x3ff8))], &fixups(2, &[8, 0, 8])));
    // arm64e: a rebase with a top byte, a signed one, binds of the two imports with an addend
    // of -8, a signed bind, an ordinal past the table
    for (format, unit) in [(1, 8), (7, 4), (9, 8), (12, 8)] {
        let step = (16 / unit) << 51;
        let links = [
            (0, step | 0x12 << 43 | 0x1018),
            (0x10, 1 << 63 | step | 0xabcd << 32 | 0x1018),
            (0x20, 1 << 62 | step | 0x7_fff8 << 32),
            (0x30, 1 << 62 | step | 0x7_fff8 << 32 | 1),
            (0x40, 3 << 62 | step | 0xabcd << 32),
            (0x50, 1 << 62 | 9),
        ];
        write(&format!("hand-{format}"), chained(CPU_TYPE_ARM64, &links, &fixups(format, &[0])));
    }
    // the offsets from the image base, and the kernel cache of x86-64
    write("hand-6", chained(CPU_TYPE_ARM64, &[(0, step(8) | 0x1018), (8, BIND | 5 << 24)], &fixups(6, &[0])));
    write("hand-11", chained(CPU_TYPE_X86_64, &[(1, 9 << 51 | 0x1018), (10, 0x2000)], &fixups(11, &[1])));
}

// A bind to a symbol the file defines (lld writes one for a weak definition) is a pointer into
// the file: it moves with the image, its addend too, and its slot of the `__got` is no import. The
// number of an external location does not move, and its slot is one.
#[test]
fn binds_to_the_files_own_symbols() {
    let got = section("__got", "__DATA", BASE + DATA as u64, 0x20, DATA as u32, 0);
    let links = [(0, step(8) | BIND), (8, step(8) | BIND | 8 << 24), (0x10, BIND | 1)];
    let symbols = [("_ext", Some(0x1100)), ("_gone", None)];
    let file = linked((BASE, CPU_TYPE_ARM64), [&[], &[got]], &links, &fixups(2, &[0]), &symbols);
    let m = Macho::load(&file).unwrap();
    assert_eq!([0, 8, 0x10].map(|at| pointer(&m, at)), [BASE + 0x1100, BASE + 0x1108, 1]);
    let img = Image::from_macho(&file).unwrap();
    let data = &img.section("__got").unwrap().data;
    let at = |i: usize| u64::from_le_bytes(data[i..i + 8].try_into().unwrap());
    assert_eq!([at(0), at(8), at(0x10)], [0x1000_1100, 0x1000_1108, 1]);
    let imports: Vec<_> = img.imports.iter().map(|(&a, (_, n))| (a, n.as_str())).collect();
    assert_eq!(imports, [(0x1000_1010, "_gone")]);
}

// Only the bytes of the header and the load commands are no code: a function in the padding
// after them, before the first section, is found. Where they end is counted over the commands, not
// taken from `sizeofcmds`.
#[test]
fn code_right_after_the_load_commands() {
    let text = section("__text", "__TEXT", BASE + 0x900, 0x10, 0x900, 0x8000_0400);
    let symbols = [("_ext", None), ("__mh_execute_header", Some(0)), ("_early", Some(0x800)), ("_late", Some(0x900))];
    let mut file = linked((BASE, CPU_TYPE_X86_64), [&[text], &[]], &[(0, BASE)], &fixups(2, &[0]), &symbols);
    file[32 + 60] = 5; // initprot: read and execute
    file[0x800] = 0xc3;
    file[0x900] = 0xc3;
    let end = 32 + u64::from(u32::from_le_bytes(file[20..24].try_into().unwrap()));
    let load = |file: &[u8]| {
        let img = Image::from_macho(file).unwrap();
        assert_eq!(img.elf_headers, [(0x1000_0000, 0x1000_0000 + end)]);
        let exports: Vec<_> = img.exports.iter().map(|e| (e.0, e.1.as_str())).collect();
        assert_eq!(exports, [(0x1000_0800, "_early"), (0x1000_0900, "_late")]);
        img
    };
    let img = load(&file);
    let sl = Sleigh::load(&img.lang.sla_path()).unwrap();
    let an = Analysis::run(&img, &sl, &[], false).unwrap();
    assert_eq!(an.insns.keys().copied().collect::<Vec<_>>(), [0x1000_0800, 0x1000_0900]);
    file[20..24].copy_from_slice(&u32::MAX.to_le_bytes());
    load(&file);
}

// In a library linked at 0 the numbers of the external locations are addresses. Java looks for
// code there, and finds none where another pointer leads into the middle of the instruction
// (measured on imports-arm64.dylib, docs/ports/macho.md): the slot that holds 1 is out of the
// pointer search on arm64, where 2 lies in the same instruction. On x86-64 an instruction can
// have one byte, and both stay.
#[test]
fn numbers_of_external_locations_as_pointers() {
    let links = [(0, step(8) | BIND), (8, BIND | 1)];
    let symbols = [("_ext", None), ("_gone", None)];
    for (cpu, out) in [(CPU_TYPE_ARM64, true), (CPU_TYPE_X86_64, false)] {
        let img = Image::from_macho(&linked((0, cpu), [&[], &[]], &links, &fixups(2, &[0]), &symbols)).unwrap();
        let slot = |a: u64| img.pointer_data().iter().any(|(at, d)| *at <= a && a < at + d.len() as u64);
        assert_eq!((img.read_ptr(0x1000), img.read_ptr(0x1008)), (Some(1), Some(2)));
        assert_eq!((slot(0x1000), slot(0x1008)), (!out, true), "{cpu:#x}");
    }
}

// The header is where the segment that starts the file is, whatever symbol the file names
// `MACH_HEADER`.
#[test]
fn a_symbol_named_mach_header() {
    let symbols = [("MACH_HEADER", Some(0x800)), ("_early", Some(0x810))];
    let file = linked((BASE, CPU_TYPE_ARM64), [&[], &[]], &[(0, BASE)], &fixups(2, &[0]), &symbols);
    let img = Image::from_macho(&file).unwrap();
    assert_eq!(img.elf_headers.iter().map(|h| h.0).collect::<Vec<_>>(), [0x1000_0000]);
    assert_eq!(img.exports.iter().map(|e| e.0).collect::<Vec<_>>(), [0x1000_0800, 0x1000_0810]);
}

// A wrong size of the last load command does not make code a part of the header: a size past the
// end of the file is not counted, of one inside it and `sizeofcmds` the smaller range is taken, and
// neither goes past the first section.
#[test]
fn a_last_command_with_a_wrong_size() {
    let text = |at: u64| section("__text", "__TEXT", BASE + at, 0x200, 0x700, 0x8000_0400);
    let early = [("_early", Some(0x800))];
    let check = |sections: &[Vec<u8>], size: u32, total: Option<u32>, header: &dyn Fn(u64) -> u64| {
        let mut file = linked((BASE, CPU_TYPE_X86_64), [sections, &[]], &[(0, BASE)], &fixups(2, &[0]), &early);
        let end = 32 + u32::from_le_bytes(file[20..24].try_into().unwrap()) as usize;
        file[32 + 60] = 5; // initprot: read and execute
        file[0x800] = 0xc3;
        // the last command is LC_SYMTAB, of 24 bytes
        file[end - 20..end - 16].copy_from_slice(&size.to_le_bytes());
        if let Some(total) = total {
            file[20..24].copy_from_slice(&total.to_le_bytes());
        }
        let img = Image::from_macho(&file).unwrap();
        assert_eq!(img.elf_headers, [(0x1000_0000, 0x1000_0000 + header(end as u64))], "{size:#x} {total:x?}");
        assert_eq!(img.exports.iter().map(|e| e.0).collect::<Vec<_>>(), [0x1000_0800], "{size:#x} {total:x?}");
        // the analysis takes no file without a `__text`
        if !sections.is_empty() {
            let sl = Sleigh::load(&img.lang.sla_path()).unwrap();
            let an = Analysis::run(&img, &sl, &[], false).unwrap();
            assert!(an.insns.contains_key(&0x1000_0800), "{size:#x} {total:x?}");
        }
    };
    // past the end of the file, with the right sizeofcmds and with a wrong one
    check(&[], 0x7fff_fff0, None, &|end| end - 24);
    check(&[], 0x7fff_fff0, Some(u32::MAX), &|end| end - 24);
    // inside the file
    check(&[], 0xc00, None, &|end| end);
    // both wrong: the first section is the limit, by its offset in the file, also where its address
    // is further on and the block of the header does not end there
    check(&[text(0x700)], 0xc00, Some(0x1000), &|_| 0x700);
    check(&[text(0x900)], 0xc00, Some(0x1000), &|_| 0x700);
}

// The top byte a rebase carries (`high8`) is no part of its address: the pointer moves with the
// image and keeps the byte. Of an image whose addresses have those bits, as a kernel's, nothing is
// taken off. A pointer that leads out of the image is left, and the note says how many are.
#[test]
fn rebases_with_a_top_byte() {
    let top = 0x12u64 << 36;
    for (base, format, target) in [(BASE, 2, BASE), (0xffff_fe00_0000_0000, 6, 0)] {
        let mut links =
            vec![(0, step(8) | top | (target + 0x1018)), (8, step(8) | (target + 0x1020)), (0x10, target + 0x1028)];
        let load = |links: &[(usize, u64)]| {
            let file = linked((base, CPU_TYPE_ARM64), [&[], &[]], links, &fixups(format, &[0]), &[]);
            let img = Image::from_macho(&file).unwrap();
            let data = &img.section("__DATA").unwrap().data;
            let at = |i: usize| u64::from_le_bytes(data[i..i + 8].try_into().unwrap());
            ([at(0), at(8), at(0x10)], img.macho_notes.last().unwrap().clone())
        };
        let (values, note) = load(&links);
        assert_eq!(values, [0x1200_0000_1000_1018, 0x1000_1020, 0x1000_1028], "{base:#x}");
        assert!(note.contains("the pointers of its chained fixups are moved with it"), "{note}");
        links[2].1 = target + 0x9000;
        let (values, note) = load(&links);
        assert_eq!(values, [0x1200_0000_1000_1018, 0x1000_1020, base + 0x9000], "{base:#x}");
        assert!(note.contains("2 pointers of its chained fixups are moved with it, 1 still hold"), "{note}");
    }
}

// The same for the chains of `__TEXT,__thread_starts`, in an arm64e file without
// `LC_DYLD_CHAINED_FIXUPS`: a tag on a low address is kept, and the top byte of a kernel's address,
// which is negative, is a part of the address.
#[test]
fn thread_starts_with_a_top_byte() {
    for (base, tag, moved) in [(BASE, 0x12 << 56, 0x1200_0000_1000_1018), (0xffff_fff0_0700_4000, 0, 0x1000_1018)] {
        let pointer: u64 = tag | (base + 0x1018);
        // bits 0 to 42 of the pointer, then its top byte
        let link = pointer >> 56 << 43 | pointer & 0x7ff_ffff_ffff;
        let starts = section("__thread_starts", "__TEXT", base + 0x800, 12, 0x800, 0);
        let mut file = linked((base, CPU_TYPE_ARM64), [&[starts], &[]], &[(0, link)], &fixups(2, &[0]), &[]);
        file[8] = 2; // arm64e
        let end = 32 + u32::from_le_bytes(file[20..24].try_into().unwrap()) as usize;
        // LC_DYLD_CHAINED_FIXUPS, of 16 bytes, is before LC_SYMTAB, of 24
        assert_eq!(file[end - 40..end - 36], LC_DYLD_CHAINED_FIXUPS.to_le_bytes());
        file[end - 40..end - 36].copy_from_slice(&LC_UUID.to_le_bytes());
        file[0x800..0x80c].copy_from_slice(&words(&[0, DATA as u32, u32::MAX]));
        let img = Image::from_macho(&file).unwrap();
        let value = u64::from_le_bytes(img.section("__DATA").unwrap().data[..8].try_into().unwrap());
        assert_eq!(value, moved, "{base:#x}: {value:#x}, not {moved:#x}");
        let note = img.macho_notes.last().unwrap();
        assert!(note.contains("the pointers of its chained fixups are moved with it"), "{note}");
    }
}
