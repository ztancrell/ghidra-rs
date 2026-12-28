// RISC-V (docs/ports/riscv.md): the decoder with both `.sla` files, the ELF relocation handler
// on a shared object made by hand, and function discovery on a few instructions.
use ghidra_rs::analysis::{Analysis, Format, Image, Section};
use ghidra_rs::lang::riscv::{RV32, RV64};
use ghidra_rs::lang::Language;
use ghidra_rs::sleigh::Sleigh;

fn sleigh(lang: &Language) -> Sleigh {
    let path = lang.sla_path();
    assert!(path.exists(), "{} is missing: run rust/build-sla.sh first", path.display());
    lang.load_sleigh(&path).unwrap()
}

/// The text and the p-code of the one instruction that `bytes` are at `at`.
fn decode(sl: &Sleigh, at: u64, bytes: &[u8]) -> (String, Vec<String>) {
    let mut p = sl.new_parse();
    let ins = sl.disasm(&mut p, at, bytes).unwrap();
    assert_eq!(ins.len, bytes.len());
    let ops = sl.pcode(&p).unwrap().iter().map(|o| sl.fmt_op(o)).collect();
    (format!("{} {}", ins.mnemonic, ins.body), ops)
}

// Instructions of Debian's riscv64 `ls` (coreutils 9.7-3) and of the clang sample of the port
// notes with riscv.lp64d.sla and the `MXL` of RV64.pspec, a compressed one among them; then two
// of the 32-bit sample with riscv.ilp32d.sla. Text and p-code are what sleigh_ref prints for
// the same bytes.
#[test]
fn decode_riscv() {
    let sl = sleigh(&RV64);
    let (text, ops) = decode(&sl, 0x42c0, &[0x13, 0x01, 0x01, 0xbe]);
    assert_eq!(text, "addi sp,sp,-0x420");
    assert_eq!(ops, ["unique[0xb00]:8 = COPY 0xfffffffffffffbe0:8", "sp = INT_ADD sp, unique[0xb00]:8"]);
    let (text, ops) = decode(&sl, 0x42c8, &[0x17, 0xe4, 0x01, 0x00]);
    assert_eq!(text, "auipc s0,0x1e");
    assert_eq!(ops, ["unique[0xf00]:8 = INT_LEFT 0x1e:8, 0xc:4", "s0 = INT_ADD unique[0xf00]:8, 0x42c8:8"]);
    let (text, ops) = decode(&sl, 0x16fc, &[0x2d, 0x9d]);
    assert_eq!(text, "c.addw a0,a1");
    assert_eq!(
        ops,
        ["unique[0x2d000]:4 = INT_ADD register[0x2050]:4, register[0x2058]:4", "a0 = INT_SEXT unique[0x2d000]:4"]
    );
    let (text, ops) = decode(&sl, 0x16fe, &[0x82, 0x80]);
    assert_eq!((text.as_str(), ops), ("ret ", vec!["RETURN ra".to_string()]));

    let sl = sleigh(&RV32);
    let (text, ops) = decode(&sl, 0x14f0, &[0x2e, 0x95]);
    assert_eq!((text.as_str(), ops), ("c.add a0,a1", vec!["a0 = INT_ADD a0, a1".to_string()]));
    let (text, ops) = decode(&sl, 0x14f4, &[0x33, 0x85, 0xa5, 0x02]);
    assert_eq!((text.as_str(), ops), ("mul a0,a1,a0", vec!["a0 = INT_MULT a1, a0".to_string()]));
}

/// The file of `load_elf_riscv64_relocations`: an ELF64 header, one PT_LOAD from the start of
/// the file to the end of the relocation table, `.text` at 0x80, `.data` at 0xc0, `.rela.dyn`
/// (SHF_ALLOC, on `.symtab`), then `.symtab` (`.Lhi0` and `.Lhi1` at the two HI20 instructions,
/// `func`, `data`, and `ext`, which is undefined), the string tables and the section headers.
fn reloc_elf() -> Vec<u8> {
    use object::elf::*;
    let text: [u32; 16] = [
        0x0000_0517, // 80 auipc a0,0
        0x0005_0513, // 84 addi a0,a0,0
        0x00b5_3023, // 88 sd a1,0(a0)
        0x0000_0097, // 8c auipc ra,0
        0x0000_80e7, // 90 jalr ra,0(ra)
        0x00b5_0063, // 94 beq a0,a1,.
        0x0000_00ef, // 98 jal ra,.
        0xa001_c101, // 9c c.beqz a0,.; 9e c.j .
        0x0000_0537, // a0 lui a0,0
        0x0005_0513, // a4 addi a0,a0,0
        0x00b5_3023, // a8 sd a1,0(a0)
        0x0005_8593, // ac addi a1,a1,0
        0x0000_0597, // b0 auipc a1,0
        0x0000_0097, // b4 auipc ra,0
        0x0000_80e7, // b8 jalr ra,0(ra)
        0x0000_8067, // bc func: ret
    ];
    let mut f = vec![0u8; 0x80];
    f.extend(text.iter().flat_map(|w| w.to_le_bytes()));
    // .data, at 0xc0
    f.extend([0; 16]);
    f.extend([0x44, 0x33, 0x22, 0x11, 0x88, 0x77, 0x66, 0x55, 0x34, 0x12, 0xff, 0xff, 0xef, 0xbe, 0xad, 0xde]);
    f.extend(5u64.to_le_bytes());
    f.extend([8, 7, 6, 5, 4, 3, 2, 1]);
    // .rela.dyn, at 0xf0, in the order of the offsets: offset, type, symbol, addend
    let (hi0, hi1, func, data, ext) = (1u64, 2, 3, 4, 5);
    let relas: [(u64, u32, u64, i64); 26] = [
        (0x80, R_RISCV_PCREL_HI20, data, 0x1234_5804),
        (0x84, R_RISCV_PCREL_LO12_I, hi0, 0),
        (0x88, R_RISCV_PCREL_LO12_S, hi0, 0),
        (0x8c, R_RISCV_CALL_PLT, func, 0),
        (0x8c, R_RISCV_RELAX, 0, 0),
        (0x94, R_RISCV_BRANCH, func, 0),
        (0x98, R_RISCV_JAL, func, 0),
        (0x9c, R_RISCV_RVC_BRANCH, func, 0),
        (0x9e, R_RISCV_RVC_JUMP, func, 0),
        (0xa0, R_RISCV_HI20, data, 0x804),
        (0xa4, R_RISCV_LO12_I, data, 0x804),
        (0xa8, R_RISCV_LO12_S, data, 0x804),
        (0xac, R_RISCV_PCREL_LO12_I, hi1, 0),
        (0xb0, R_RISCV_GOT_HI20, ext, 0),
        (0xb4, R_RISCV_CALL, ext, 0),
        (0xc0, R_RISCV_64, func, 2),
        (0xc8, R_RISCV_RELATIVE, 0, 0x80),
        (0xd0, R_RISCV_ADD32, func, 0),
        (0xd0, R_RISCV_SUB32, data, 0),
        (0xd4, R_RISCV_32_PCREL, func, 0),
        (0xd8, R_RISCV_SET16, func, 0),
        (0xda, R_RISCV_SET6, func, 1),
        (0xdb, R_RISCV_SUB6, data, 5),
        (0xdc, R_RISCV_SET32, func, 0),
        (0xe0, R_RISCV_JUMP_SLOT, ext, 7),
        (0xe8, R_RISCV_COPY, data, 0),
    ];
    let rela_at = f.len() as u64;
    for (at, kind, sym, addend) in relas {
        f.extend(at.to_le_bytes());
        f.extend((sym << 32 | u64::from(kind)).to_le_bytes());
        f.extend(addend.to_le_bytes());
    }
    let load_end = f.len() as u64;
    // .symtab: name, info, section, value, size
    let syms: [(u32, u8, u16, u64, u64); 6] = [
        (0, 0, 0, 0, 0),
        (1, 0, 1, 0x80, 0),        // .Lhi0: local
        (7, 0, 1, 0xb0, 0),        // .Lhi1: local
        (13, 0x12, 1, 0xbc, 4),    // func: global, a function
        (18, 0x11, 2, 0xc0, 0x30), // data: global, an object
        (23, 0x12, 0, 0, 0),       // ext: global, a function, undefined
    ];
    let symtab_at = f.len() as u64;
    for (name, info, section, value, size) in syms {
        f.extend(name.to_le_bytes());
        f.extend([info, 0]);
        f.extend(section.to_le_bytes());
        f.extend(value.to_le_bytes());
        f.extend(size.to_le_bytes());
    }
    let strtab = b"\0.Lhi0\0.Lhi1\0func\0data\0ext\0";
    let shstrtab = b"\0.text\0.data\0.rela.dyn\0.symtab\0.strtab\0.shstrtab\0";
    let (strtab_at, shstrtab_at) = (f.len() as u64, (f.len() + strtab.len()) as u64);
    f.extend(strtab);
    f.extend(shstrtab);
    f.resize(f.len().next_multiple_of(8), 0);
    // the section headers: name, type, flags, address, offset, size, link, info, alignment,
    // entry size
    let shoff = f.len() as u64;
    let heads: [[u64; 10]; 7] = [
        [0; 10],
        [1, SHT_PROGBITS.into(), (SHF_ALLOC | SHF_EXECINSTR).into(), 0x80, 0x80, 0x40, 0, 0, 4, 0],
        [7, SHT_PROGBITS.into(), (SHF_ALLOC | SHF_WRITE).into(), 0xc0, 0xc0, 0x30, 0, 0, 8, 0],
        [13, SHT_RELA.into(), SHF_ALLOC.into(), rela_at, rela_at, load_end - rela_at, 4, 0, 8, 24],
        [23, SHT_SYMTAB.into(), 0, 0, symtab_at, 24 * 6, 5, 3, 8, 24],
        [31, SHT_STRTAB.into(), 0, 0, strtab_at, strtab.len() as u64, 0, 0, 1, 0],
        [39, SHT_STRTAB.into(), 0, 0, shstrtab_at, shstrtab.len() as u64, 0, 0, 1, 0],
    ];
    for h in heads {
        f.extend((h[0] as u32).to_le_bytes());
        f.extend((h[1] as u32).to_le_bytes());
        f.extend(h[2..6].iter().flat_map(|v| v.to_le_bytes()));
        f.extend((h[6] as u32).to_le_bytes());
        f.extend((h[7] as u32).to_le_bytes());
        f.extend(h[8..].iter().flat_map(|v| v.to_le_bytes()));
    }
    // the header, and the program header at 0x40
    let mut h = vec![0x7f, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    h.extend([3, 0, 243, 0]); // ET_DYN, EM_RISCV
    h.extend(1u32.to_le_bytes()); // e_version
    h.extend([0, 0x40, shoff].iter().flat_map(|v| v.to_le_bytes())); // e_entry, e_phoff, e_shoff
    h.extend(5u32.to_le_bytes()); // e_flags: RVC, the double-float ABI
    h.extend([64u16, 56, 1, 64, 7, 6].iter().flat_map(|v| v.to_le_bytes())); // sizes, counts, e_shstrndx
    h.extend([1u32, 7].iter().flat_map(|v| v.to_le_bytes())); // PT_LOAD, rwx
    h.extend([0, 0, 0, load_end, load_end, 0x1000].iter().flat_map(|v| v.to_le_bytes())); // offset to alignment
    f[..h.len()].copy_from_slice(&h);
    f
}

// The relocation handler (`RiscvElf`, lang/riscv.rs) through the loader, on a shared object made
// by hand whose one relocation table is part of the image, as the loader wants it. The image
// base is Java's 0x100000, `func` is at 0x1000bc, `data` at 0x1000c0 and `ext` has the first
// entry of the EXTERNAL block, 0x101000. Every word is what Java 12.3's import of the same file
// has (docs/ports/riscv.md; `RISCV_RELOC_ELF=<path>` writes the file for it).
#[test]
fn load_elf_riscv64_relocations() {
    let elf = reloc_elf();
    if let Some(path) = std::env::var_os("RISCV_RELOC_ELF") {
        std::fs::write(path, &elf).unwrap();
    }
    let img = Image::from_elf(&elf).unwrap();
    assert_eq!((img.lang.id, img.elf_adjust), ("RISCV:LE:64:default", 0x10_0000));
    let text: Vec<u32> = (0..16).map(|i| img.read_u32(0x10_0080 + 4 * i).unwrap()).collect();
    assert_eq!(
        text,
        [
            0x1234_6517, // 100080 auipc a0,0x12346: PCREL_HI20 `data`+0x12345804, 0x12345844 from here
            0x8445_0513, // 100084 addi a0,a0,-0x7bc: PCREL_LO12_I, the low 12 bits of that offset
            0x88b5_3823, // 100088 PCREL_LO12_S: the fields as Java sets them, not the offset's
            0x0000_0097, // 10008c auipc ra,0x0: CALL_PLT `func` (and a RELAX, skipped)
            0x0300_80e7, // 100090 jalr ra,0x30(ra)
            0x02b5_0463, // 100094 beq a0,a1,0x1000bc: BRANCH
            0x0240_00ef, // 100098 jal ra,0x1000bc: JAL
            0xa839_c105, // 10009c c.beqz a0,0x1000bc; 10009e c.j 0x1000bc: RVC_BRANCH, RVC_JUMP
            0x0010_1537, // 1000a0 lui a0,0x101: HI20 `data`+0x804
            0x8c45_0513, // 1000a4 addi a0,a0,-0x73c: LO12_I
            0x8cb5_3223, // 1000a8 sd a1,-0x73c(a0): LO12_S
            0xf505_8593, // 1000ac addi a1,a1,-0xb0: PCREL_LO12_I of the GOT_HI20 after it
            0x0000_1597, // 1000b0 auipc a1,0x1: GOT_HI20 `ext`, 0xf50 from here
            0x0000_1097, // 1000b4 auipc ra,0x1: CALL `ext`
            0xf4c0_80e7, // 1000b8 jalr ra,-0xb4(ra)
            0x0000_8067, // 1000bc func: ret
        ]
    );
    let data = &img.sections.iter().find(|s| s.name == ".data").unwrap().data;
    #[rustfmt::skip]
    assert_eq!(
        data.as_slice(),
        [
            0xbe, 0x00, 0x10, 0, 0, 0, 0, 0, // 1000c0 R_RISCV_64 `func`+2
            0x80, 0x00, 0x10, 0, 0, 0, 0, 0, // 1000c8 RELATIVE 0x80
            0x40, 0x33, 0x22, 0x11,          // 1000d0 ADD32 `func`, SUB32 `data`: 4 less
            0, 0, 0, 0,                      // 1000d4 32_PCREL: Java's zero
            0, 0,                            // 1000d8 SET16: Java's zero
            0xfd,                            // 1000da SET6 `func`+1
            0xfa,                            // 1000db SUB6 `data`+5
            0, 0, 0, 0,                      // 1000dc SET32: Java's zero
            0x00, 0x10, 0x10, 0, 0, 0, 0, 0, // 1000e0 JUMP_SLOT `ext`, the addend dropped
            8, 7, 6, 5, 4, 3, 2, 1,          // 1000e8 COPY: not applied
        ]
    );
    assert_eq!(img.unapplied_relocs, 1);
    assert_eq!(img.imports.get(&0x10_00e0), Some(&("<EXTERNAL>".to_string(), "ext".to_string())));
}

// Function discovery by flow: the entry point and the target of a `jal ra` are functions, a
// `ret` ends one, and code nothing reaches stays out (no pattern search is ported).
#[test]
fn discover_functions_riscv64() {
    let sl = sleigh(&RV64);
    let words: [u32; 10] = [
        0xff01_0113, // 101000 addi sp,sp,-0x10
        0x0011_3423, // 101004 sd ra,0x8(sp)
        0x0100_00ef, // 101008 jal ra,0x101018
        0x0081_3083, // 10100c ld ra,0x8(sp)
        0x0101_0113, // 101010 addi sp,sp,0x10
        0x0000_8067, // 101014 ret
        0x0010_0513, // 101018 li a0,0x1
        0x0000_8067, // 10101c ret
        0x0020_0513, // 101020 li a0,0x2: reached by nothing
        0x0000_8067, // 101024 ret
    ];
    let text = Section {
        name: ".text".into(),
        exec: true,
        readonly: true,
        zero_tail: 0,
        addr: 0x10_1000,
        data: words.iter().flat_map(|w| w.to_le_bytes()).collect(),
    };
    let img =
        Image { sections: vec![text], entry: Some(0x10_1000), lang: &RV64, format: Format::Elf, ..Image::default() };
    let an = Analysis::run(&img, &sl, &[], false).unwrap();
    assert_eq!(an.funcs.iter().copied().collect::<Vec<_>>(), [0x10_1000, 0x10_1018]);
    assert_eq!([an.body_size(0x10_1000), an.body_size(0x10_1018)], [24, 8]);
    assert_eq!(an.insns.len(), 8);
    assert!(!an.insns.contains_key(&0x10_1020));
}

/// A static file, loaded where it was linked: an ELF64 header, one PT_LOAD of the file at 0x10000, `.text`
/// (one `ret`) at 0x10080 and `.got` at 0x10088, whose two entries are the address of `.text` and 0. It has
/// no `.dynamic`.
fn static_got_elf() -> Vec<u8> {
    use object::elf::*;
    let mut f = vec![0u8; 0x80];
    f.extend(0x0000_8067u32.to_le_bytes()); // 10080 ret
    f.extend([0; 4]);
    f.extend(0x10080u64.to_le_bytes()); // 10088 .got
    f.extend(0u64.to_le_bytes());
    let load_end = f.len() as u64;
    let shstrtab = b"\0.text\0.got\0.shstrtab\0";
    let shstrtab_at = f.len() as u64;
    f.extend(shstrtab);
    f.resize(f.len().next_multiple_of(8), 0);
    // the section headers, as in `reloc_elf`
    let shoff = f.len() as u64;
    let heads: [[u64; 10]; 4] = [
        [0; 10],
        [1, SHT_PROGBITS.into(), (SHF_ALLOC | SHF_EXECINSTR).into(), 0x10080, 0x80, 4, 0, 0, 4, 0],
        [7, SHT_PROGBITS.into(), (SHF_ALLOC | SHF_WRITE).into(), 0x10088, 0x88, 0x10, 0, 0, 8, 8],
        [12, SHT_STRTAB.into(), 0, 0, shstrtab_at, shstrtab.len() as u64, 0, 0, 1, 0],
    ];
    for h in heads {
        f.extend((h[0] as u32).to_le_bytes());
        f.extend((h[1] as u32).to_le_bytes());
        f.extend(h[2..6].iter().flat_map(|v| v.to_le_bytes()));
        f.extend((h[6] as u32).to_le_bytes());
        f.extend((h[7] as u32).to_le_bytes());
        f.extend(h[8..].iter().flat_map(|v| v.to_le_bytes()));
    }
    let mut h = vec![0x7f, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    h.extend([2, 0, 243, 0]); // ET_EXEC, EM_RISCV
    h.extend(1u32.to_le_bytes()); // e_version
    h.extend([0x10080, 0x40, shoff].iter().flat_map(|v| v.to_le_bytes())); // e_entry, e_phoff, e_shoff
    h.extend(5u32.to_le_bytes()); // e_flags: RVC, the double-float ABI
    h.extend([64u16, 56, 1, 64, 4, 3].iter().flat_map(|v| v.to_le_bytes())); // sizes, counts, e_shstrndx
    h.extend([1u32, 7].iter().flat_map(|v| v.to_le_bytes())); // PT_LOAD, rwx
    h.extend([0, 0x10000, 0x10000, load_end, load_end, 0x1000].iter().flat_map(|v| v.to_le_bytes()));
    f[..h.len()].copy_from_slice(&h);
    f
}

/// ElfDefaultGotPltMarkup.processGOT makes the pointers of `.got` whatever the load adjustment: only the
/// `_DYNAMIC` fix of the first entry wants one, and a `.dynamic`.
#[test]
fn got_entries_are_pointers_in_a_static_file_riscv64() {
    let img = Image::from_elf(&static_got_elf()).unwrap();
    assert_eq!((img.lang.id, img.elf_adjust), ("RISCV:LE:64:default", 0));
    assert_eq!(img.elf_pointers, [(0x10088, 0x10080)]);
}
