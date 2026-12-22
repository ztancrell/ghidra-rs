//! MIPS ELF (docs/ports/mips-elf.md): the loader's MIPS machine (`lang::mips::MipsElf`) on two
//! small shared objects clang and lld made of `tests/data/mips-w1.c` (the commands are in that
//! file), and the first instruction of the big-endian and of the 64-bit spec.

use ghidra_rs::analysis::Image;
use ghidra_rs::lang::mips::{MIPS32BE, MIPS64LE};
use ghidra_rs::lang::Language;
use std::path::Path;

fn data(name: &str) -> Vec<u8> {
    std::fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data").join(name)).unwrap()
}

// The big-endian o32 object, linked at 0 and loaded at 0x10000. Its three relocations are
// R_MIPS_REL32 of a symbol: `ptr_global = &global_var` (defined), `fptr = puts` and
// `ext_ptr = &ext_var` (undefined: their entries in the EXTERNAL block, at 0x31000). The GOT has
// 6 local entries (DT_MIPS_LOCAL_GOTNO), which move with the image where they are not 0 (the
// second, 0x80000000, too: MIPS_ElfExtension.adjustTableEntryIfNonZero), and one per dynamic
// symbol from DT_MIPS_GOTSYM on, the undefined ones filled in with their EXTERNAL entries.
// Every value here is the one Java 12.3's import has (tools/mips-elf-ref.sh: 0 differing bytes).
#[test]
fn load_elf_mips32be() {
    let img = Image::from_elf(&data("mips32be-w1.elf")).unwrap();
    assert_eq!((img.lang.id, img.elf_adjust, img.unapplied_relocs), ("MIPS:BE:32:default", 0x1_0000, 0));
    let words = |at: u32, n: u32| (0..n).map(|i| img.read_u32((at + 4 * i).into()).unwrap()).collect::<Vec<_>>();
    assert_eq!(words(0x3_05b0, 4), [7, 0x3_05b0, 0x3_1000, 0x3_1004]);
    let got = [0, 0x8001_0000, 0x2_0000, 0x3_0000, 0, 0x2_0000, 0x3_05b0, 0x3_1000, 0x3_05b8, 0x3_05bc, 0x3_1004];
    assert_eq!(words(0x3_05c0, 11), got);
    // the GOT entries of the two undefined symbols are imports
    let import = |at: u64| img.imports.get(&at).map(|i| (i.0.as_str(), i.1.as_str()));
    assert_eq!((import(0x3_05dc), import(0x3_05e8)), (Some(("<EXTERNAL>", "puts")), Some(("<EXTERNAL>", "ext_var"))));
    assert_eq!(img.got_external.get(&0x3_05dc), Some(&0x3_1000));
    // processElf: the gp of `.reginfo`, as the file has it
    assert!(img.elf_symbols.contains(&(0x2_85b0, "_mips_gp0_value".to_string())));
}

// The relocation of `fptr` (at 0x205b8 in the file, the symbol `puts`) as each type the handler
// takes, by MIPS_ElfRelocationHandler.relocate: (symbol, type) -> the word, the relocations not
// applied, and whether the slot is an import.
#[test]
fn relocate_mips_types() {
    let file = data("mips32be-w1.elf");
    // `.rel.dyn` is at 0x374, 3 entries of r_offset and r_info (the symbol, then the type)
    let o = (0x374..0x38c).step_by(8).find(|&o| file[o..o + 4] == [0, 2, 5, 0xb8]).unwrap();
    let puts = file[o + 6];
    for (symbol, kind, word, unapplied, import) in [
        (0, 3, 0x1_0000, 0, false),     // R_MIPS_REL32 of no symbol: the image base adjustment
        (puts, 3, 0x3_1000, 0, false),  // R_MIPS_REL32: the EXTERNAL entry of `puts`
        (puts, 2, 0x3_1000, 0, false),  // R_MIPS_32: the same
        (puts, 127, 0x3_1000, 0, true), // R_MIPS_JUMP_SLOT: the same, and an import
        (puts, 126, 0, 1, false),       // R_MIPS_COPY: not applied (Java: unsupported)
        (puts, 0, 0, 0, false),         // R_MIPS_NONE: skipped
    ] {
        let mut file = file.clone();
        (file[o + 6], file[o + 7]) = (symbol, kind);
        let img = Image::from_elf(&file).unwrap();
        let got = (img.read_u32(0x3_05b8), img.unapplied_relocs, img.imports.contains_key(&0x3_05b8));
        assert_eq!(got, (Some(word), unapplied, import), "symbol {symbol}, type {kind}");
    }
}

// The n64 object, loaded at 0x100000: each entry of `.rel.dyn` packs R_MIPS_REL32, R_MIPS_64
// and R_MIPS_NONE with one symbol (MIPS_Elf64Relocation), and writes 8 bytes. The GOT entries
// are 8 bytes; the second, 0x8000000000000000, moves with the image. Java 12.3's values.
#[test]
fn load_elf_mips64le() {
    let img = Image::from_elf(&data("mips64le-w1.elf")).unwrap();
    assert_eq!((img.lang.id, img.elf_adjust, img.unapplied_relocs), ("MIPS:LE:64:default", 0x10_0000, 0));
    let words = |at: u32, n: u32| (0..n).map(|i| img.read_u32((at + 4 * i).into()).unwrap()).collect::<Vec<_>>();
    assert_eq!(words(0x12_07c8, 6), [0x12_07c0, 0, 0x12_1000, 0, 0x12_1008, 0]);
    assert_eq!(words(0x12_07e0, 6), [0, 0, 0x10_0000, 0x8000_0000, 0x11_0000, 0]);
    let globals = [0x12_07c0, 0x12_1000, 0x12_07d0, 0x12_07d8, 0x12_1008].map(Some);
    assert_eq!([0x12_0810, 0x12_0818, 0x12_0820, 0x12_0828, 0x12_0830].map(|a| img.read_ptr(a)), globals);
    assert_eq!(img.imports.get(&0x12_0818).map(|i| i.1.as_str()), Some("puts"));
    // processElf: the gp of the ODK_REGINFO option of `.MIPS.options`
    assert!(img.elf_symbols.contains(&(0x2_87d0, "_mips_gp0_value".to_string())));
}

// The first instruction of `.text` of Debian's mips `ls` (coreutils 8.30-3) with mips32be.sla,
// and of its mips64el `ls` (9.1-1) with mips64le.sla. Text and p-code are what sleigh_ref
// prints for the same bytes.
#[test]
fn decode_mips32be_and_mips64le() {
    let decode = |lang: &Language, at: u64, bytes: &[u8]| {
        let path = lang.sla_path();
        assert!(path.exists(), "{} is missing: run rust/build-sla.sh first", path.display());
        let sl = lang.load_sleigh(&path).unwrap();
        let mut p = sl.new_parse();
        let ins = sl.disasm(&mut p, at, bytes).unwrap();
        let ops: Vec<String> = sl.pcode(&p).unwrap().iter().map(|o| sl.fmt_op(o)).collect();
        (format!("{} {}", ins.mnemonic, ins.body), ops)
    };
    let (text, ops) = decode(&MIPS32BE, 0x2de0, &[0x3c, 0x1c, 0x00, 0x04]);
    assert_eq!((text.as_str(), ops), ("lui gp, 0x4", vec!["gp = INT_LEFT 0x4:4, 0x10:4".to_string()]));
    let (text, ops) = decode(&MIPS64LE, 0x79d0, &[0xf0, 0xfe, 0xbd, 0x67]);
    assert_eq!(
        (text.as_str(), ops),
        ("daddiu sp, sp, -0x110", vec!["sp = INT_ADD sp, 0xfffffffffffffef0:8".to_string()])
    );
}

// `lang::for_elf` picks a MIPS language as Java does, by the `e_flags` rows of MIPS.opinion: a
// file whose flags pick a language the registry has no row for is refused, where it would load
// as `default`. The big-endian object (mips32r2, o32) with the flags of an n32 file (mips64r2,
// EF_MIPS_ABI2: Java's `64-32addr`), with EF_MIPS_ARCH_ASE_MICROMIPS (`micro`) and as MIPS32 R6
// (`R6`). The mips16 flag picks no other language: no row reads it.
#[test]
fn refuse_elf_flags_of_another_language() {
    let file = data("mips32be-w1.elf");
    assert_eq!(file[36..40], [0x70, 0, 0x10, 7]);
    let with = |flags: u32| {
        let mut file = file.clone();
        file[36..40].copy_from_slice(&flags.to_be_bytes());
        Image::from_elf(&file).map(|img| img.lang.id)
    };
    assert_eq!(with(0x7000_1007), Ok("MIPS:BE:32:default"));
    assert_eq!(with(0x7400_1007), Ok("MIPS:BE:32:default")); // EF_MIPS_ARCH_ASE_M16
    assert_eq!(with(0x7000_0007), Ok("MIPS:BE:32:default")); // no ABI flag: no row, taken as before
    for (flags, variant) in [(0x8000_0027, "64-32addr"), (0x7200_1007, "micro"), (0x9000_1007, "R6")] {
        let e = with(flags).unwrap_err();
        assert!(
            e.contains(&format!("`{variant}` variant")) && e.contains("no language of the processor registry"),
            "{e}"
        );
    }
}

/// A DT_MIPS_LOCAL_GOTNO past the end of the GOT: the entries are read up to the first one that is
/// in no block, as Java's fixupGot stops there.
#[test]
fn mips_got_count_of_a_crafted_file() {
    let mut file = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/mips64le-w1.elf")).unwrap();
    let tag = u64::from(object::elf::DT_MIPS_LOCAL_GOTNO).to_le_bytes();
    let at = file.windows(8).position(|w| w == tag).unwrap() + 8;
    file[at..at + 8].fill(0xff);
    assert!(ghidra_rs::analysis::Image::from_elf(&file).is_ok());
}
