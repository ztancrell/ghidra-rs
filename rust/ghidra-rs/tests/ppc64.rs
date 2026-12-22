//! 64-bit PowerPC (docs/ports/ppc64.md): `Ppc64Elf`, the ELF machine of PowerPC:LE:64:A2ALT and
//! PowerPC:BE:64:A2ALT, on two hand-made files; and the first instruction of each sample.

use ghidra_rs::analysis::Image;
use object::elf;

/// The byte order of a hand-made file: big endian, or not.
#[derive(Clone, Copy)]
struct Order(bool);

impl Order {
    fn h(self, v: u16) -> Vec<u8> {
        if self.0 {
            v.to_be_bytes().to_vec()
        } else {
            v.to_le_bytes().to_vec()
        }
    }
    fn w(self, v: u32) -> Vec<u8> {
        if self.0 {
            v.to_be_bytes().to_vec()
        } else {
            v.to_le_bytes().to_vec()
        }
    }
    fn x(self, v: u64) -> Vec<u8> {
        if self.0 {
            v.to_be_bytes().to_vec()
        } else {
            v.to_le_bytes().to_vec()
        }
    }
}

/// A section of a hand-made file: name, type, flags, address, bytes (of a SHT_NOBITS section
/// only their count), sh_link.
struct Sec(&'static str, u32, u64, u64, Vec<u8>, u32);

const A: u64 = 2; // SHF_ALLOC
const WA: u64 = 3; // SHF_WRITE | SHF_ALLOC
const AX: u64 = 6; // SHF_ALLOC | SHF_EXECINSTR

/// A hand-made ELF64 shared object of machine EM_PPC64 with no program header (so linked at 0):
/// the header, the bytes of the sections, `.shstrtab`, the section headers.
fn elf64(o: Order, e_flags: u32, entry: u64, secs: &[Sec]) -> Vec<u8> {
    let head = |name: usize, kind: u32, flags: u64, addr: u64, off: usize, size: usize, link: u32| {
        let (name, off, size) = (o.w(name as u32), o.x(64 + off as u64), o.x(size as u64));
        [name, o.w(kind), o.x(flags), o.x(addr), off, size, o.w(link), o.w(0), o.x(8), o.x(0)].concat()
    };
    let (mut names, mut body, mut heads) = (vec![0u8], Vec::new(), vec![vec![0u8; 64]]);
    for Sec(name, kind, flags, addr, data, link) in secs {
        body.resize(body.len().next_multiple_of(8), 0);
        heads.push(head(names.len(), *kind, *flags, *addr, body.len(), data.len(), *link));
        names.extend(name.bytes().chain([0]));
        if *kind != elf::SHT_NOBITS {
            body.extend(data);
        }
    }
    heads.push(head(names.len(), elf::SHT_STRTAB, 0, 0, body.len(), names.len() + 10, 0));
    names.extend(b".shstrtab\0");
    body.extend(&names);
    body.resize(body.len().next_multiple_of(8), 0);
    let mut f = vec![0x7f, b'E', b'L', b'F', 2, if o.0 { 2 } else { 1 }, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    f.extend([o.h(elf::ET_DYN), o.h(elf::EM_PPC64), o.w(1), o.x(entry), o.x(0), o.x(64 + body.len() as u64)].concat());
    let count = heads.len() as u16;
    f.extend([o.w(e_flags), o.h(64), o.h(56), o.h(0), o.h(64), o.h(count), o.h(count - 1)].concat());
    f.extend(body);
    f.extend(heads.concat());
    f
}

/// A global function symbol (STB_GLOBAL, STT_FUNC).
fn sym(o: Order, name: u32, other: u8, shndx: u16, value: u64) -> Vec<u8> {
    [o.w(name), vec![0x12, other], o.h(shndx), o.x(value), o.x(0)].concat()
}

fn rela(o: Order, at: u64, sym: u64, kind: u32, addend: u64) -> Vec<u8> {
    [o.x(at), o.x(sym << 32 | u64::from(kind)), o.x(addend)].concat()
}

/// DT_PLTGOT 0x3000, DT_PLTRELSZ of two relocations, DT_PLTREL DT_RELA.
fn dynamic(o: Order) -> Vec<u8> {
    [3, 0x3000, 2, 48, 20, 7, 0, 0].iter().flat_map(|&v| o.x(v)).collect()
}

/// The 8-byte words of the image at these addresses.
fn words<const N: usize>(img: &Image, at: [u64; N]) -> [u64; N] {
    at.map(|a| {
        let s = img.block_of(a).unwrap();
        let b = s.data[(a - s.addr) as usize..][..8].try_into().unwrap();
        if img.lang.big_endian {
            u64::from_be_bytes(b)
        } else {
            u64::from_le_bytes(b)
        }
    })
}

// An ELFv2 file (little endian, e_flags 2), linked at 0 and so loaded at 0x100000. The
// relocations of PowerPC64_ElfRelocationHandler a linked file has, the local entry of a
// function symbol, TOC_BASE, and the pointers of `.got` and of the PLT's table.
#[test]
fn load_elf_ppc64le_elfv2() {
    let o = Order(false);
    let relocs = [
        rela(o, 0x2000, 0, elf::R_PPC64_RELATIVE, 0x1008),
        rela(o, 0x2008, 2, elf::R_PPC64_ADDR64, 4),
        rela(o, 0x2010, 1, elf::R_PPC64_GLOB_DAT, 0),
        rela(o, 0x2018, 0, elf::R_PPC64_TOC, 0),
        rela(o, 0x2020, 1, elf::R_PPC64_COPY, 0),
        rela(o, 0x3010, 1, elf::R_PPC64_JMP_SLOT, 0),
        rela(o, 0x3018, 2, elf::R_PPC64_JMP_SLOT, 0),
    ];
    let secs = [
        // `ext`, undefined; `f` in `.text`, st_other 0x60: the local entry 2 instructions on
        Sec(
            ".dynsym",
            elf::SHT_DYNSYM,
            A,
            0x200,
            [vec![0; 24], sym(o, 1, 0, 0, 0), sym(o, 5, 0x60, 4, 0x1000)].concat(),
            2,
        ),
        Sec(".dynstr", elf::SHT_STRTAB, A, 0x300, b"\0ext\0f\0".to_vec(), 0),
        Sec(".rela.dyn", elf::SHT_RELA, A, 0x400, relocs.concat(), 1),
        Sec(".text", elf::SHT_PROGBITS, AX, 0x1000, [0x20, 0x00, 0x80, 0x4e].repeat(4), 0),
        Sec(".got", elf::SHT_PROGBITS, WA, 0x2000, vec![0; 40], 0),
        Sec(".plt", elf::SHT_NOBITS, WA, 0x3000, vec![0; 32], 0),
        Sec(".dynamic", elf::SHT_DYNAMIC, WA, 0x500, dynamic(o), 2),
    ];
    let img = Image::from_elf(&elf64(o, 2, 0x1000, &secs)).unwrap();
    assert_eq!((img.lang.id, img.elf_adjust), ("PowerPC:LE:64:A2ALT", 0x10_0000));
    // the EXTERNAL block starts at the page past the last block
    let ext = 0x10_4000;
    assert_eq!((img.externals[0].addr, img.externals[0].name.as_str()), (ext, "ext"));
    // RELATIVE; ADDR64 of `f` plus 4; GLOB_DAT of `ext`; TOC, 0x8000 past `.got`. COPY is counted
    let got = words(&img, [0x10_2000, 0x10_2008, 0x10_2010, 0x10_2018]);
    assert_eq!(got, [0x10_1008, 0x10_1004, 0x10_4000, 0x10_a000]);
    assert_eq!(img.unapplied_relocs, 1);
    // JMP_SLOT: the address of the symbol. `.plt`, SHT_NOBITS, is an initialized block by then
    let plt = img.section(".plt").unwrap();
    assert_eq!((plt.zero_tail, plt.readonly), (0, false));
    assert_eq!(words(&img, [0x10_3010, 0x10_3018]), [0x10_4000, 0x10_1000]);
    assert_eq!(img.imports.get(&0x10_3010).map(|i| i.1.as_str()), Some("ext"));
    assert_eq!(img.elf_funcs, [(0x10_1008, ".f".to_string()), (0x10_1000, "f".to_string())]);
    assert!(img.elf_symbols.contains(&(0x10_a000, "TOC_BASE".to_string())));
    let pointers =
        [(0x10_2000, 0x10_1008), (0x10_2008, 0x10_1004), (0x10_2010, ext), (0x10_3010, ext), (0x10_3018, 0x10_1000)];
    assert_eq!(img.elf_pointers, pointers);
}

// An ELFv1 file (big endian, a `.opd` section). The code a function descriptor names is the
// function, the symbols of the descriptor name it, and a JMP_SLOT of a defined symbol copies
// its descriptor.
#[test]
fn load_elf_ppc64be_elfv1() {
    let o = Order(true);
    let relocs = [
        rela(o, 0x2000, 0, elf::R_PPC64_RELATIVE, 0x1000),
        rela(o, 0x2008, 0, elf::R_PPC64_RELATIVE, 0xc000),
        rela(o, 0x2018, 0, elf::R_PPC64_RELATIVE, 0x1004),
        rela(o, 0x2020, 0, elf::R_PPC64_RELATIVE, 0xc000),
        rela(o, 0x3018, 1, elf::R_PPC64_JMP_SLOT, 0),
        rela(o, 0x3030, 2, elf::R_PPC64_JMP_SLOT, 0),
    ];
    let secs = [
        // `ext`, undefined; `g`, the first descriptor of `.opd`
        Sec(
            ".dynsym",
            elf::SHT_DYNSYM,
            A,
            0x200,
            [vec![0; 24], sym(o, 1, 0, 0, 0), sym(o, 5, 0, 5, 0x2000)].concat(),
            2,
        ),
        Sec(".dynstr", elf::SHT_STRTAB, A, 0x300, b"\0ext\0g\0".to_vec(), 0),
        Sec(".rela.dyn", elf::SHT_RELA, A, 0x400, relocs.concat(), 1),
        Sec(".text", elf::SHT_PROGBITS, AX, 0x1000, [0x4e, 0x80, 0x00, 0x20].repeat(2), 0),
        Sec(".opd", elf::SHT_PROGBITS, WA, 0x2000, vec![0; 48], 0),
        Sec(".plt", elf::SHT_NOBITS, WA, 0x3000, vec![0; 72], 0),
        Sec(".got", elf::SHT_PROGBITS, WA, 0x4000, vec![0; 8], 0),
        Sec(".dynamic", elf::SHT_DYNAMIC, WA, 0x500, dynamic(o), 2),
    ];
    let img = Image::from_elf(&elf64(o, 1, 0x2000, &secs)).unwrap();
    assert_eq!((img.lang.id, img.elf_adjust), ("PowerPC:BE:64:A2ALT", 0x10_0000));
    let ext = 0x10_5000;
    assert_eq!(img.externals[0].addr, ext);
    // the entry point is a descriptor, and no function is made of it
    assert_eq!(img.entry, Some(0x10_2000));
    // `g` names the code of its descriptor; the code of the second descriptor has no symbol
    assert_eq!(img.elf_funcs, [(0x10_1000, "g".to_string()), (0x10_1004, ".opd.FUN_00101004".to_string())]);
    assert_eq!(img.exports, [(0x10_1000, "g".to_string())]);
    // the dynamic table's labels last: the symbols of `.opd` have moved by then, these do not
    let labels: Vec<_> = img.elf_symbols.iter().map(|s| (s.0, s.1.as_str())).collect();
    let want = [(0x10_1000, "g"), (0x10_c000, "TOC_BASE"), (0x10_0500, "_DYNAMIC"), (0x10_3000, "__DT_PLTGOT")];
    assert_eq!(labels, want);
    assert!(img.section(".opd").unwrap().readonly);
    // JMP_SLOT of `ext`: its EXTERNAL entry in the first word; of `g`: the words of its descriptor
    let plt = words(&img, [0x10_3018, 0x10_3020, 0x10_3030, 0x10_3038, 0x10_3040]);
    assert_eq!(plt, [0x10_5000, 0, 0x10_1000, 0x10_c000, 0]);
    assert_eq!((img.unapplied_relocs, img.section(".plt").unwrap().zero_tail), (0, 0));
    let pointers = [(0x10_2000, 0x10_1000), (0x10_2018, 0x10_1004), (0x10_3018, ext), (0x10_3030, 0x10_1000)];
    assert_eq!(img.elf_pointers, pointers);
}

// The first instruction of `.text` of each sample (docs/ports/ppc64.md), a little-endian and a
// big-endian word: the text and the p-code sleigh_ref prints for the same bytes.
#[test]
fn decode_ppc64() {
    use ghidra_rs::lang::ppc::{PPC64BE, PPC64LE};
    let le = ["unique[0x1ca00]:8 = INT_ADD 0x18:8, r1", "STORE ram, unique[0x1ca00]:8, r2"];
    let be = ["unique[0x1ca00]:8 = INT_ADD 0x28:8, r1", "r2Save = COPY r2", "STORE ram, unique[0x1ca00]:8, r2"];
    let cases = [
        (&PPC64LE, 0x4b60, [0x18, 0x00, 0x41, 0xf8], "std r2,0x18(r1)", &le[..]),
        (&PPC64BE, 0x7de0, [0xf8, 0x41, 0x00, 0x28], "std r2,0x28(r1)", &be[..]),
    ];
    for (lang, at, bytes, text, pcode) in cases {
        let path = lang.sla_path();
        assert!(path.exists(), "{} is missing: run rust/build-sla.sh first", path.display());
        let sl = lang.load_sleigh(&path).unwrap();
        let mut p = sl.new_parse();
        let ins = sl.disasm(&mut p, at, &bytes).unwrap();
        assert_eq!((ins.len, format!("{} {}", ins.mnemonic, ins.body)), (4, text.to_string()));
        let ops: Vec<String> = sl.pcode(&p).unwrap().iter().map(|o| sl.fmt_op(o)).collect();
        assert_eq!(ops, pcode);
    }
}
