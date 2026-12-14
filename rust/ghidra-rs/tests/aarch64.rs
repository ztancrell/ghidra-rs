// AArch64, step 4 (docs/ports/aarch64.md): GCC Exception Handlers with the three schedules of
// Function Start Search, and the console on the AArch64 specs.
use ghidra_rs::analysis::{Analysis, Image, Section};
use ghidra_rs::console::Console;
use ghidra_rs::sleigh::Sleigh;
use std::path::Path;

// Five pieces of code in a row: P, the entry (`ret`), then Q, R, S and T, each `stp x29,x30,
// [sp,#-0x10]!; ldp x29,x30,[sp],#0x10; ret` with an FDE and an entry in `.eh_frame_hdr`'s table.
// GCC Exception Handlers disassembles at each FDE and makes no function; its INDIRECTION
// reference keeps a pattern match from being a start until a function lies right above
// (checkAlreadyInFunctionAbove). So each whole-program search makes one more function: Q at
// Function Start Search (after P), R at After Code's first call, S at After Data's. T follows S
// only after the last search, and stays code in no function, as in Java.
#[test]
fn fde_code_becomes_functions_one_search_at_a_time() {
    let path = Sleigh::aarch64_sla_path();
    assert!(path.exists(), "{} is missing: run rust/build-sla.sh first", path.display());
    let sl = Sleigh::load(&path).unwrap();
    let (text, hdr, eh) = (0x10_1000u32, 0x10_2000u32, 0x10_3000u32);
    let mut words = vec![0xd65f_03c0u32];
    for _ in 0..4 {
        words.extend([0xa9bf_7bfd, 0xa8c1_7bfd, 0xd65f_03c0]);
    }
    let starts: Vec<u32> = (0..4).map(|i| text + 4 + 12 * i).collect();
    // .eh_frame: a CIE (id 0, version 1, "zR", code 4, data -8, RA 30, R = pcrel sdata4, then
    // instructions) and an FDE for each start (CIE pointer, PcBegin, PcRange 12, no augmentation)
    let cie = [0, 0, 0, 0, 1, b'z', b'R', 0, 4, 0x78, 0x1e, 1, 0x1b, 0x0c, 0x1f, 0];
    let mut d = Vec::new();
    d.extend((cie.len() as u32).to_le_bytes());
    d.extend(cie);
    let mut table = Vec::new();
    for &s in &starts {
        let fde_at = eh + d.len() as u32;
        let pc_at = fde_at + 8;
        let mut fde = Vec::new();
        fde.extend((fde_at + 4 - eh).to_le_bytes());
        fde.extend((s as i32 - pc_at as i32).to_le_bytes());
        fde.extend(12u32.to_le_bytes());
        fde.extend([0, 0, 0, 0]);
        d.extend((fde.len() as u32).to_le_bytes());
        d.extend(&fde);
        table.push((s, fde_at));
    }
    d.extend([0, 0, 0, 0]);
    // .eh_frame_hdr: version 1, eh_frame_ptr pcrel sdata4, fde_count udata4, the table datarel
    // sdata4; then the two values and the table
    let mut h = vec![1, 0x1b, 0x03, 0x3b];
    h.extend((eh - (hdr + 4)).to_le_bytes());
    h.extend((table.len() as u32).to_le_bytes());
    for (loc, fde) in table {
        h.extend((loc as i32 - hdr as i32).to_le_bytes());
        h.extend((fde - hdr).to_le_bytes());
    }
    let section = |name: &str, exec: bool, addr: u32, data: Vec<u8>| Section {
        name: name.into(),
        exec,
        readonly: true,
        zero_tail: 0,
        addr: addr.into(),
        data,
    };
    let img = Image {
        sections: vec![
            section(".text", true, text, words.iter().flat_map(|w| w.to_le_bytes()).collect()),
            section(".eh_frame_hdr", false, hdr, h),
            section(".eh_frame", false, eh, d),
        ],
        entry: Some(text.into()),
        lang: &ghidra_rs::lang::aarch64::AARCH64,
        format: ghidra_rs::analysis::Format::Elf,
        ..Image::default()
    };
    let an = Analysis::run(&img, &sl, &[], false).unwrap();
    assert_eq!(an.insns.len(), 13, "the code at every FDE is disassembled");
    assert_eq!(an.funcs.iter().copied().collect::<Vec<_>>(), [text, starts[0], starts[1], starts[2]].map(u64::from));
}

/// A hand-made function, loaded from a `<binaryimage>` file of arch AARCH64:LE:64:v8A:default
/// as `ghidra-rs elf-xml` writes one, prints the C of decomp_dbg (tests/data/aarch64-add-c.txt:
/// the reference's output for the function, 2026-12-14). It covers what the console takes of
/// the AArch64 specs: the `<prefersplit>` records and the model rules of AARCH64.cspec (its
/// `<join/>` gives the return value in x0), and the `<volatile>` ranges of AARCH64.pspec.
///   0x101000: add x0,x0,x1; ret        0x101008: mrs x0,fpcr; ret
#[test]
fn aarch64_print_c() {
    let sla = Sleigh::aarch64_sla_path();
    assert!(sla.exists(), "{} is missing: run rust/build-sla.sh first", sla.display());
    let xml = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/aarch64-add.xml");
    let mut c = Console::default();
    let mut out = Vec::new();
    for line in [&format!("load file {}", xml.display()), "load addr 0x00101000", "decompile"] {
        assert!(c.command(line, &mut out).unwrap());
    }
    out.clear();
    assert!(c.command("print C", &mut out).unwrap());
    assert_eq!(String::from_utf8(out).unwrap(), include_str!("data/aarch64-add-c.txt"));
    // the read of a volatile register stops loudly: Funcdata::replaceVolatile is not ported
    let mut out = Vec::new();
    assert!(c.command("load addr 0x00101008", &mut out).unwrap());
    let stopped = match c.command("decompile", &mut out) {
        Ok(_) => String::from_utf8_lossy(&out).into_owned(),
        Err(e) => e,
    };
    assert!(stopped.contains("replaceVolatile is not ported"), "{stopped}");
}

// An image whose code sits above 4 GiB. No loader makes one yet (docs/plans/breadth.md, wave 1
// item 2), so the image is made by hand: the analysis keeps 64-bit addresses, and finds the
// entry, the function it calls and the jump inside it there as it does below 4 GiB.
#[test]
fn code_above_4_gib_is_analyzed() {
    let path = Sleigh::aarch64_sla_path();
    assert!(path.exists(), "{} is missing: run rust/build-sla.sh first", path.display());
    let sl = Sleigh::load(&path).unwrap();
    let text = 0x1_0000_0000u64;
    let words: [u32; 5] = [
        0x9400_0004, // bl text + 0x10
        0x1400_0002, // b text + 0xc
        0xd503_201f, // nop, which nothing reaches
        0xd65f_03c0, // ret
        0xd65f_03c0, // ret: the function the entry calls
    ];
    let img = Image {
        sections: vec![Section {
            name: ".text".into(),
            exec: true,
            readonly: true,
            zero_tail: 0,
            addr: text,
            data: words.iter().flat_map(|w| w.to_le_bytes()).collect(),
        }],
        entry: Some(text),
        lang: &ghidra_rs::lang::aarch64::AARCH64,
        format: ghidra_rs::analysis::Format::Elf,
        ..Image::default()
    };
    let an = Analysis::run(&img, &sl, &[], false).unwrap();
    assert_eq!(an.funcs.iter().copied().collect::<Vec<_>>(), [text, text + 0x10]);
    assert_eq!(an.insns[&text].target, Some(text + 0x10), "the call's target is past 32 bits");
    assert_eq!(an.insns[&(text + 4)].target, Some(text + 0xc), "and the jump's");
    assert_eq!(an.bodies[&text], [text, text + 4, text + 0xc], "the body follows the jump");
    assert!(an.warnings.iter().all(|w| !w.contains("32 bits")), "{:?}", an.warnings);
}
