//! The Mach-O loader (`analysis::macho`, docs/ports/macho.md) on hand-made files: the
//! load-command parser with a command cut short by the end of the file, and the memory blocks
//! Java cuts out of a segment for its sections.

use ghidra_rs::analysis::macho::{
    parse_commands, Command, Header, Macho, CPU_TYPE_X86_64, LC_SEGMENT_64, LC_SYMTAB, LC_UUID, S_ZEROFILL,
};
use ghidra_rs::analysis::Image;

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
