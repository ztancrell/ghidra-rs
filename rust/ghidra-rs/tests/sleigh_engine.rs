// The SLEIGH engine features of the breadth work's wave 1 (docs/ports/sleigh-engine.md):
// `inst_next2`, `crossbuild`, word-addressed spaces, `<truncate_space>`, the spec's alignment and
// an instruction whose handles do not resolve. Each expected listing is what Ghidra's C++ engine
// prints for the same bytes (rust/tools/sleigh_ref.cc), bar the leading zeros of the address and
// the blank after a text without operands.
use ghidra_rs::sleigh::{PcodeError, Sleigh};
use std::path::{Path, PathBuf};

fn sla(rel: &str) -> PathBuf {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../Ghidra/Processors").join(rel);
    assert!(path.exists(), "{} is missing: run rust/build-sla.sh first", path.display());
    path
}

/// A sweep of `code` at `base`, as `sleigh_ref <.sla> <file> <base> pcode` prints it.
fn listing(sl: &Sleigh, code: &[u8], base: u64) -> Vec<String> {
    let mut p = sl.new_parse();
    let (mut out, mut off) = (Vec::new(), 0);
    while off < code.len() {
        let addr = base + off as u64;
        let ins = sl.disasm(&mut p, addr, &code[off..]).unwrap_or_else(|e| panic!("{addr:#x}: {e}"));
        out.push(format!("{addr:x}  {} {}", ins.mnemonic, ins.body).trim_end().to_string());
        match sl.pcode(&p) {
            Ok(ops) => out.extend(ops.iter().map(|op| format!("    {}", sl.fmt_op(op)))),
            Err(_) => out.push("    <no p-code>".to_string()),
        }
        off += ins.len;
    }
    out
}

// `sk` skips the instruction after it: `goto inst_next2`. At 0x100 that instruction is the
// 4-byte `nfctx`, so the skip lands at 0x106; at 0x108 it is past the end of the bytes, where
// both engines read zeros (`imm r0, #0x0`, 2 bytes).
#[test]
fn inst_next2_is_the_address_after_the_next_instruction() {
    let sl = Sleigh::load(&sla("Toy/data/languages/toy_builder_be.sla")).unwrap();
    let code = [0x80, 0x01, 0xd9, 0x25, 0x00, 0x10, 0xc0, 0x12, 0x80, 0x02];
    assert_eq!(
        listing(&sl, &code, 0x100),
        [
            "100  skne",
            "    unique[0xa00]:1 = BOOL_NEGATE Z",
            "    CBRANCH ram[0x106]:4, unique[0xa00]:1",
            "102  nfctx 0x112,#0x5",
            "106  add r1, r2",
            "    C = INT_CARRY r1, r2",
            "    V = INT_SCARRY r1, r2",
            "    r1 = INT_ADD r1, r2",
            "    N = INT_SLESS r1, 0x0:4",
            "    Z = INT_EQUAL r1, 0x0:4",
            "108  sklt",
            "    unique[0xc00]:1 = INT_NOTEQUAL N, V",
            "    CBRANCH ram[0x10c]:4, unique[0xc00]:1",
        ]
    );
}

// toy_builder's `nop` of 17 bytes prints, and has no p-code: its last byte is past the 16 an
// instruction may use, which the C++ engine finds when it resolves the handles for the p-code
// (`<no p-code>` in sleigh_ref), not when it prints.
#[test]
fn an_instruction_whose_handles_do_not_resolve_still_prints() {
    let sl = Sleigh::load(&sla("Toy/data/languages/toy_builder_be.sla")).unwrap();
    let mut code = vec![0xd9, 0x3f];
    code.resize(17, 0);
    let mut p = sl.new_parse();
    let ins = sl.disasm(&mut p, 0x100, &code).unwrap();
    assert_eq!((ins.mnemonic.as_str(), ins.body.as_str(), ins.len), ("nop", "#0x11", 17));
    assert!(matches!(sl.pcode(&p), Err(PcodeError::Invalid(_))));
}

// Toy's `wordSize2` languages address `ram` in 2-byte words: the operands in the text are word
// addresses (`callds 0x90` at byte 0x100, which is word 0x80), the varnodes of the p-code byte
// offsets (`ram[0x120]`). The lines kept are the texts and the p-code that names an address.
#[test]
fn word_addressed_space_of_toy() {
    let sl = Sleigh::load(&sla("Toy/data/languages/toy_wsz_be.sla")).unwrap();
    let code = [0xf5, 0x10, 0xc0, 0x12, 0xe0, 0x08, 0xc0, 0x34, 0x80, 0x01, 0xc0, 0x56, 0xe0, 0xf0];
    let lines = listing(&sl, &code, 0x100);
    let names_address = |l: &&str| !l.starts_with(' ') || l.contains("ram[") || l.contains("lr =");
    let named: Vec<&str> = lines.iter().map(String::as_str).filter(names_address).collect();
    assert_eq!(
        named,
        [
            "100  callds 0x90",
            "    lr = COPY 0x104:4",
            "    CALL ram[0x120]:4",
            "102  add r1, r2",
            "104  brdseq 0x82",
            "    CBRANCH ram[0x108]:4, unique[0x1000]:1",
            "    BRANCH ram[0x104]:4",
            "106  add r3, r4",
            "108  skne",
            "    CBRANCH ram[0x10c]:4, unique[0xa00]:1",
            "10a  add r5, r6",
            "10c  breq 0x95",
            "    CBRANCH ram[0x10e]:4, unique[0x1000]:1",
            "    BRANCH ram[0x12a]:4",
        ]
    );
    // the spec's alignment is 2: an instruction at an odd address prints, and has no p-code
    // (`Sleigh::oneInstruction`, "Instruction address not aligned")
    let mut p = sl.new_parse();
    let ins = sl.disasm(&mut p, 0x103, &code[2..]).unwrap();
    assert_eq!(format!("{} {}", ins.mnemonic, ins.body), "add r1, r2");
    assert_eq!(sl.pcode(&p).unwrap_err(), PcodeError::Unimplemented);
}

// avr8's `code` space counts 2-byte words too (`call` to word 0x1234 is byte 0x2468), next to
// the byte-addressed `mem`.
#[test]
fn word_addressed_space_of_avr8() {
    let sl = Sleigh::load(&sla("Atmel/data/languages/avr8.sla")).unwrap();
    let code = [0x0e, 0x94, 0x34, 0x12, 0x01, 0xc0, 0x0c, 0x94, 0x00, 0x01, 0x08, 0x95, 0xf1, 0xf7];
    assert_eq!(
        listing(&sl, &code, 0x200),
        [
            "200  call 0x2468",
            "    unique[0x8700]:2 = INT_RIGHT 0x204:2, 0x1:4",
            "    SP = INT_SUB SP, 0x1:2",
            "    STORE mem, SP, unique[0x8700]:2",
            "    SP = INT_SUB SP, 0x1:2",
            "    PC = COPY 0x2468:2",
            "    CALL code[0x2468]:2",
            "204  rjmp 0x208",
            "    BRANCH code[0x208]:2",
            "206  jmp 0x200",
            "    PC = COPY 0x200:2",
            "    BRANCH code[0x200]:2",
            "20a  ret",
            "    SP = INT_ADD SP, 0x1:2",
            "    PC = LOAD mem, SP",
            "    SP = INT_ADD SP, 0x1:2",
            "    RETURN PC",
            "20c  brbc 0x20a,Zflg",
            "    unique[0x8300]:1 = BOOL_NEGATE Zflg",
            "    CBRANCH code[0x20a]:2, unique[0x8300]:1",
        ]
    );
}

// MIPS:LE:64:64-32addr keeps 4 of the 8 address bytes of `ram` (the `<truncate_space>` of
// mips.ldefs): a branch target past the top of the 4 bytes wraps to the bottom.
#[test]
fn truncated_space_wraps_at_its_new_size() {
    let path = sla("MIPS/data/languages/mips64le.sla");
    assert_eq!(Sleigh::ldefs_truncations(&path, "MIPS:LE:64:64-32addr"), Ok(vec![("ram".to_string(), 4)]));
    assert_eq!(Sleigh::ldefs_truncations(&path, "MIPS:LE:64:default"), Ok(Vec::new()));
    let mut sl = Sleigh::load_with_pspec(&path, Some(&path.with_file_name("mips64.pspec"))).unwrap();
    // b; nop; jal; nop; bal; nop
    let code = [0x10, 0, 0, 0x10, 0, 0, 0, 0, 0, 1, 0, 0x0c, 0, 0, 0, 0, 4, 0, 0x11, 4, 0, 0, 0, 0];
    let whole = listing(&sl, &code, 0xffff_ffe0);
    assert_eq!(
        (whole[1].as_str(), whole[9].as_str()),
        ("    BRANCH ram[0x100000024]:8", "    CALL ram[0x100000004]:8")
    );
    assert!(sl.truncate_space("rom", 4).is_err());
    sl.truncate_space("ram", 4).unwrap();
    assert_eq!(
        listing(&sl, &code, 0xffff_ffe0),
        [
            "ffffffe0  b 0x100000024",
            "    BRANCH ram[0x24]:8",
            "ffffffe4  nop",
            "ffffffe8  jal 0xf0000400",
            "    ra = COPY 0xfffffff0:8",
            "    CALL ram[0xf0000400]:8",
            "ffffffec  nop",
            "fffffff0  bal 0x100000004",
            "    ra = COPY 0xfffffff8:8",
            "    CALL ram[0x4]:8",
            "fffffff4  nop",
        ]
    );
}

// A Hexagon packet of three instructions (the start of a clang object): the last one builds the
// packet's `COMMIT` sections by `crossbuild`, so `P0 = COPY P0.new` of the `cmp.eq` at 0x10000
// and `R5 = COPY R5.new` of its own are in its p-code.
#[test]
fn crossbuild_of_a_hexagon_packet() {
    let mut sl = Sleigh::load(&sla("Hexagon/data/languages/hexagon.sla")).unwrap();
    let code = [0x00, 0x40, 0x01, 0x75, 0x77, 0x74, 0x11, 0x08, 0x00, 0x3c, 0x45, 0x68];
    assert_eq!(
        listing(&sl, &code, 0x10000),
        [
            "10000  cmp.eq P0,R1,#0x0",
            "    P0.new = COPY 0xff:1",
            "    P1.new = COPY 0xff:1",
            "    P2.new = COPY 0xff:1",
            "    P3.new = COPY 0xff:1",
            "    unique[0x5ef0000]:1 = INT_EQUAL R1, 0x0:4",
            "    unique[0x5f00000]:1 = INT_MULT unique[0x5ef0000]:1, 0xff:1",
            "    P0.new = INT_AND P0.new, unique[0x5f00000]:1",
            "10004  immext #0x811d1dc0",
            "10008  assign R5,##0x811d1dc4 ; allocframe #0x0",
            "    R5.new = COPY 0x811d1dc4:4",
            "    unique[0x2d70800]:4 = INT_SUB SP, 0x4:4",
            "    unique[0x2d80800]:4 = COPY FP",
            "    unique[0x2da0800]:4 = INT_XOR LR, FRAMEKEY",
            "    P0 = COPY P0.new",
            "    R5 = COPY R5.new",
            "    STORE ram, unique[0x2d70800]:4, unique[0x2da0800]:4",
            "    unique[0x2d70800]:4 = INT_SUB unique[0x2d70800]:4, 0x4:4",
            "    STORE ram, unique[0x2d70800]:4, unique[0x2d80800]:4",
            "    FP = COPY unique[0x2d70800]:4",
            "    unique[0x2dc0800]:4 = INT_ZEXT 0x0:1",
            "    SP = INT_SUB unique[0x2d70800]:4, unique[0x2dc0800]:4",
            "    ReturnAddr = COPY 0x1000c:4",
        ]
    );
    // The same last instruction as the second of a packet whose first was not decoded: the C++
    // engine has no parse of it either, and gives no p-code.
    sl.set_context_default("packetOffset", 1).unwrap();
    let mut p = sl.new_parse();
    let ins = sl.disasm(&mut p, 0x10008, &code[8..]).unwrap();
    assert_eq!(format!("{} {}", ins.mnemonic, ins.body).trim_end(), "assign R5,#0x4 ; allocframe #0x0");
    assert_eq!(sl.pcode(&p).unwrap_err().to_string(), "Could not obtain cached crossbuild instruction");
}
