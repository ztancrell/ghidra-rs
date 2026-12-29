// Function discovery, bodies, call xrefs and the ExportFunctions/ExportGaps writers on a
// hand-made 32-bit .text: an exported function calling a second one, and a third that only
// the prologue pattern search finds.
use ghidra_rs::analysis::{Analysis, Image, Section};
use ghidra_rs::lang::x86::X86_64_CLANG;
use ghidra_rs::scripts::{dump_purges, export_functions, export_gaps};
use ghidra_rs::sleigh::Sleigh;

#[test]
fn discover_functions_x86_32() {
    let path = Sleigh::sla_path("x86");
    assert!(path.exists(), "{} is missing: run rust/build-sla.sh first", path.display());
    let sl = Sleigh::load(&path).unwrap();
    let mut text = vec![
        0x55, 0x8b, 0xec, // 401000 PUSH EBP; MOV EBP,ESP
        0xe8, 0x08, 0x00, 0x00, 0x00, // 401003 CALL 0x401010
        0x5d, 0xc3, // 401008 POP EBP; RET
        0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // padding
        0x31, 0xc0, // 401010 XOR EAX,EAX
        0x74, 0x01, // 401012 JZ 0x401015
        0x40, // 401014 INC EAX
        0xc3, // 401015 RET
    ];
    text.resize(0x20, 0xcc);
    text.extend([0x55, 0x8b, 0xec, 0x5d, 0xc3]); // 401020: reached by nothing
    text.resize(0x30, 0xcc);
    let img = Image {
        sections: vec![Section {
            name: ".text".into(),
            exec: true,
            readonly: true,
            zero_tail: 0,
            addr: 0x401000,
            data: text,
        }],
        exports: vec![(0x401000, "?Swap@GMatrix2D@@QAEXPAV1@@Z".into())],
        ..Image::default()
    };
    let an = Analysis::run(&img, &sl, &[], false).unwrap();
    assert_eq!(an.funcs.iter().copied().collect::<Vec<_>>(), [0x401000, 0x401010, 0x401020]);
    assert_eq!([an.body_size(0x401000), an.body_size(0x401010), an.body_size(0x401020)], [10, 6, 5]);

    let mut out = Vec::new();
    export_functions(&img, &an, &Default::default(), &mut out).unwrap();
    assert_eq!(
        String::from_utf8(out).unwrap(),
        "address,size,name,exported,fid,vtable_class,lua,callees,callers,data_refs\n\
         0x00401000,10,\"GMatrix2D::Swap\",1,0,\"\",0,1,0,0\n\
         0x00401010,6,\"\",0,0,\"\",0,0,1,0\n\
         0x00401020,5,\"\",0,0,\"\",0,0,0,0\n"
    );
    let mut out = Vec::new();
    assert_eq!(export_gaps(&img, &an, &mut out).unwrap(), (21, 0x30));
    assert_eq!(
        String::from_utf8(out).unwrap(),
        "address,size,class\n0x0040100a,6,padding\n0x00401016,10,padding\n0x00401025,11,padding\n"
    );
}

// An x87 instruction's p-code copies its own address into FPUInstructionPointer: that is no
// code constant. SecuROM's disguised call `PUSH next; PUSH callee; RET` is reached through its
// code constants, without changing the function bodies.
#[test]
fn code_constants_x86_32() {
    let sl = Sleigh::load(&Sleigh::sla_path("x86")).unwrap();
    let mut text = vec![
        0xd9, 0x01, // 401000 FLD float ptr [ECX]
        0x68, 0x10, 0x10, 0x40, 0x00, // 401002 PUSH 0x401010 (return address)
        0x68, 0x20, 0x10, 0x40, 0x00, // 401007 PUSH 0x401020 (callee)
        0xc3, // 40100c RET
    ];
    // (a lone RET would be no valid subroutine to Ghidra, so each target is two instructions)
    text.resize(0x10, 0xcc);
    text.extend([0x33, 0xc0, 0xc3]); // 401010 XOR EAX,EAX; RET
    text.resize(0x20, 0xcc);
    text.extend([0x33, 0xc0, 0xc3]); // 401020 XOR EAX,EAX; RET
    text.resize(0x30, 0xcc);
    let img = Image {
        sections: vec![Section {
            name: ".text".into(),
            exec: true,
            readonly: true,
            zero_tail: 0,
            addr: 0x401000,
            data: text,
        }],
        ..Image::default()
    };
    // the queue's Reference task disassembles both targets and makes no function there
    let an = Analysis::run(&img, &sl, &[0x401000], true).unwrap();
    assert!(an.insns[&0x401000].code_imms.is_empty());
    assert!(an.insns.contains_key(&0x401010) && an.insns.contains_key(&0x401020));
    assert!(!an.funcs.contains(&0x401010) && !an.funcs.contains(&0x401020));
    assert_eq!(an.bodies[&0x401000].len(), 4);
}

// PseudoDisassembler lets four instructions in a row be one repeated byte, not five: the data
// after a SecuROM stub (`PUSH data; ...; RET`, then zeros up to the next stub) is not
// disassembled from the stub's constant.
#[test]
fn repeated_byte_run_is_no_subroutine_x86_32() {
    let sl = Sleigh::load(&Sleigh::sla_path("x86")).unwrap();
    let mut text = vec![
        0x68, 0x10, 0x10, 0x40, 0x00, // 401000 PUSH 0x401010
        0x68, 0x30, 0x10, 0x40, 0x00, // 401005 PUSH 0x401030
        0xc3, // 40100a RET
    ];
    for (at, zeros) in [(0x10, 4), (0x30, 5)] {
        text.resize(at, 0xcc);
        text.extend([0x33, 0xc0]); // XOR EAX,EAX
        text.extend(vec![0; 2 * zeros]); // ADD byte ptr [EAX],AL, `zeros` times
        text.push(0xc3); // RET
    }
    text.resize(0x50, 0xcc);
    let img = Image {
        sections: vec![Section {
            name: ".text".into(),
            exec: true,
            readonly: true,
            zero_tail: 0,
            addr: 0x401000,
            data: text,
        }],
        ..Image::default()
    };
    let an = Analysis::run(&img, &sl, &[0x401000], true).unwrap();
    assert!(an.insns.contains_key(&0x401010));
    assert!(!an.insns.contains_key(&0x401030));
}

// Create Address Tables in the queue: a table of name and function pairs (a `luaL_Reg` array)
// no instruction refers to becomes pointers, the code one points to is disassembled without
// making a function there, and the call in that code makes its function (Subroutine
// References).
#[test]
fn address_table_of_pairs_reaches_its_code_x86_32() {
    let sl = Sleigh::load(&Sleigh::sla_path("x86")).unwrap();
    let mut text = vec![0xc3]; // 401000 RET
    text.resize(0x10, 0xcc);
    text.extend([0xe8, 0x1b, 0x00, 0x00, 0x00, 0xc3]); // 401010 CALL 0x401030; RET
    text.resize(0x30, 0xcc);
    text.extend([0x33, 0xc0, 0xc3]); // 401030 XOR EAX,EAX; RET
    text.resize(0x40, 0xcc);
    // 402000: { "ab", 0x401010 }, { "cd", 0x401010 }, then the names
    let mut data: Vec<u8> = [0x402040u32, 0x401010, 0x402044, 0x401010].iter().flat_map(|v| v.to_le_bytes()).collect();
    data.resize(0x40, 0);
    data.extend(b"ab\0\0cd\0\0");
    let img = Image {
        sections: vec![
            Section { name: ".text".into(), exec: true, readonly: true, zero_tail: 0, addr: 0x401000, data: text },
            Section { name: ".rdata".into(), exec: false, readonly: true, zero_tail: 0, addr: 0x402000, data },
        ],
        ..Image::default()
    };
    let an = Analysis::run(&img, &sl, &[0x401000], false).unwrap();
    assert_eq!(an.table_slots.get(&0x402004), Some(&0x401010));
    assert!(an.insns.contains_key(&0x401010));
    assert!(an.funcs.contains(&0x401030) && !an.funcs.contains(&0x401010));
}

// SecuROM hides a code address as two dwords XORed together (`MOV EDI,[a]; XOR EDI,[b];
// PUSH EDI`): the local constant fold makes the stored value a code constant at the PUSH,
// and the code there is disassembled (it decodes, returns, and is more than one instruction).
#[test]
fn xor_folded_code_pointer_x86_32() {
    let sl = Sleigh::load(&Sleigh::sla_path("x86")).unwrap();
    let mut text = vec![
        0x8b, 0x3d, 0x00, 0x20, 0x40, 0x00, // 401000 MOV EDI,[0x402000]
        0x33, 0x3d, 0x04, 0x20, 0x40, 0x00, // 401006 XOR EDI,[0x402004]
        0x57, // 40100c PUSH EDI
        0xc3, // 40100d RET
    ];
    text.resize(0x20, 0xcc);
    text.extend([0x33, 0xc0, 0xc3]); // 401020 XOR EAX,EAX; RET
    text.resize(0x30, 0xcc);
    let mut data = 0x1234_5678u32.to_le_bytes().to_vec();
    data.extend((0x1234_5678u32 ^ 0x401020).to_le_bytes());
    let img = Image {
        sections: vec![
            Section { name: ".text".into(), exec: true, readonly: true, zero_tail: 0, addr: 0x401000, data: text },
            Section { name: ".data".into(), exec: false, readonly: false, zero_tail: 0, addr: 0x402000, data },
        ],
        ..Image::default()
    };
    // (inside the queue: the Reference task)
    let an = Analysis::run(&img, &sl, &[0x401000], true).unwrap();
    assert_eq!(an.insns[&0x40100c].code_imms, [0x401020]);
    assert!(an.insns.contains_key(&0x401020) && an.insns.contains_key(&0x401022));
}

// A call through an object's vtable (`MOV [ESI],vtable; MOV ECX,ESI; JMP; MOV EAX,[ECX];
// MOV EDX,[EAX+4]; CALL EDX`): the fold keeps ESI as a symbol, remembers what was stored
// through it across the jump, and gives the slot a READ reference and the call its target
// (Ghidra's COMPUTED_CALL reference).
#[test]
fn vtable_call_through_symbolic_store_x86_32() {
    let sl = Sleigh::load(&Sleigh::sla_path("x86")).unwrap();
    let mut text = vec![
        0xc7, 0x06, 0x00, 0x20, 0x40, 0x00, // 401000 MOV dword ptr [ESI],0x402000
        0x8b, 0xce, // 401006 MOV ECX,ESI
        0xeb, 0x00, // 401008 JMP 0x40100a
        0x8b, 0x01, // 40100a MOV EAX,[ECX]
        0x8b, 0x50, 0x04, // 40100c MOV EDX,[EAX + 0x4]
        0xff, 0xd2, // 40100f CALL EDX
        0xc3, // 401011 RET
    ];
    text.resize(0x20, 0xcc);
    text.extend([0x33, 0xc0, 0xc3]); // 401020 XOR EAX,EAX; RET
    text.resize(0x30, 0xcc);
    let mut data = 0x401030u32.to_le_bytes().to_vec();
    data.extend(0x401020u32.to_le_bytes());
    let img = Image {
        sections: vec![
            Section { name: ".text".into(), exec: true, readonly: true, zero_tail: 0, addr: 0x401000, data: text },
            Section { name: ".rdata".into(), exec: false, readonly: true, zero_tail: 0, addr: 0x402000, data },
        ],
        ..Image::default()
    };
    let an = Analysis::run(&img, &sl, &[0x401000], true).unwrap();
    assert!(an.insns[&0x40100c].refs.contains(&0x402004));
    assert_eq!(an.insns[&0x40100f].computed, Some(0x401020));

    // With 0x401020 a function, ExportFunctions counts the computed call (callees, callers).
    let mut an = Analysis::run(&img, &sl, &[0x401000, 0x401020], true).unwrap();
    an.propagate(&img, &sl);
    let mut out = Vec::new();
    export_functions(&img, &an, &Default::default(), &mut out).unwrap();
    let rows = String::from_utf8(out).unwrap();
    assert!(rows.contains("0x00401000,18,\"\",0,0,\"\",0,1,0,"), "{rows}");
    assert!(rows.contains("0x00401020,3,\"\",0,0,\"\",0,0,1,0"), "{rows}");
}

// Whole-function constant propagation: a vtable stored to the stack must survive a call to a
// `RET 4` function (the callee's purge) and a join, so `CALL [EAX+4]` gets its target. The
// local fold of discovery loses ESP at the call; Constant Propagation runs in the queue (596), after
// the purges (500).
#[test]
fn propagation_survives_call_purge_and_join_x86_32() {
    let sl = Sleigh::load(&Sleigh::sla_path("x86")).unwrap();
    let mut text = vec![
        0x83, 0xec, 0x08, // 401000 SUB ESP,0x8
        0xc7, 0x04, 0x24, 0x00, 0x20, 0x40, 0x00, // 401003 MOV dword ptr [ESP],0x402000
        0x6a, 0x01, // 40100a PUSH 0x1
        0xe8, 0x1f, 0x00, 0x00, 0x00, // 40100c CALL 0x401030 (RET 0x4)
        0x85, 0xc0, // 401011 TEST EAX,EAX
        0x74, 0x01, // 401013 JZ 0x401016
        0x90, // 401015 NOP
        0x8b, 0x04, 0x24, // 401016 MOV EAX,dword ptr [ESP]
        0xff, 0x50, 0x04, // 401019 CALL dword ptr [EAX + 0x4]
        0x83, 0xc4, 0x08, // 40101c ADD ESP,0x8
        0xc3, // 40101f RET
    ];
    text.resize(0x30, 0xcc);
    text.extend([0xc2, 0x04, 0x00]); // 401030 RET 0x4
    text.resize(0x40, 0xcc);
    text.extend([0x33, 0xc0, 0xc3]); // 401040 XOR EAX,EAX; RET
    text.resize(0x50, 0xcc);
    let mut data = 0x401050u32.to_le_bytes().to_vec();
    data.extend(0x401040u32.to_le_bytes());
    let img = Image {
        sections: vec![
            Section { name: ".text".into(), exec: true, readonly: true, zero_tail: 0, addr: 0x401000, data: text },
            Section { name: ".rdata".into(), exec: false, readonly: true, zero_tail: 0, addr: 0x402000, data },
        ],
        ..Image::default()
    };
    let an = Analysis::run(&img, &sl, &[0x401000, 0x401030, 0x401040], true).unwrap();
    assert_eq!(an.insns[&0x401019].computed, Some(0x401040));
    assert!(an.insns[&0x401019].refs.contains(&0x402004));
}

// A constructor stores its vtable (`MOV [ECX],vtable`); the vtable's first word names a
// deleting destructor nothing calls. Ghidra's operand reference analyzer makes the referenced
// word a pointer (checkForPointer) and disassembles the code it points to.
#[test]
fn pointer_in_referenced_data_x86_32() {
    let sl = Sleigh::load(&Sleigh::sla_path("x86")).unwrap();
    let mut text = vec![
        0xc7, 0x01, 0x00, 0x20, 0x40, 0x00, // 401000 MOV dword ptr [ECX],0x402000
        0xc3, // 401006 RET
    ];
    text.resize(0x20, 0xcc);
    text.extend([0x8b, 0xc1, 0xc3]); // 401020 MOV EAX,ECX; RET
    text.resize(0x30, 0xcc);
    let mut data = 0x401020u32.to_le_bytes().to_vec();
    data.resize(0x10, 0);
    let img = Image {
        sections: vec![
            Section { name: ".text".into(), exec: true, readonly: true, zero_tail: 0, addr: 0x401000, data: text },
            Section { name: ".rdata".into(), exec: false, readonly: true, zero_tail: 0, addr: 0x402000, data },
        ],
        ..Image::default()
    };
    // (inside the queue: the Reference task)
    let an = Analysis::run(&img, &sl, &[0x401000], true).unwrap();
    assert!(an.insns.contains_key(&0x401020) && an.insns.contains_key(&0x401022));
}

// An address table that mixes data and code pointers (a binding table of name, function
// pairs) is made, but not disassembled as a table of code; the data reference analyzer still
// disassembles each pointer's code.
#[test]
fn code_pointers_of_mixed_address_table_x86_32() {
    let sl = Sleigh::load(&Sleigh::sla_path("x86")).unwrap();
    let mut text = vec![0xc3]; // 401000 RET
    text.resize(0x30, 0xcc);
    text.extend([0x33, 0xc0, 0xc3]); // 401030 XOR EAX,EAX; RET
    text.resize(0x40, 0xcc);
    text.extend([0x33, 0xc0, 0xc3]); // 401040 XOR EAX,EAX; RET
    text.resize(0x50, 0xcc);
    let mut data = Vec::new();
    for w in [0x402020u32, 0x401030, 0x402024, 0x401040] {
        data.extend(w.to_le_bytes());
    }
    data.resize(0x30, 0);
    let img = Image {
        sections: vec![
            Section { name: ".text".into(), exec: true, readonly: true, zero_tail: 0, addr: 0x401000, data: text },
            Section { name: ".rdata".into(), exec: false, readonly: true, zero_tail: 0, addr: 0x402000, data },
        ],
        ..Image::default()
    };
    let mut an = Analysis::run(&img, &sl, &[0x401000], true).unwrap();
    an.disassemble(&img, &sl, &[], true);
    assert_eq!(an.table_slots.get(&0x402004), Some(&0x401030));
    assert!(an.insns.contains_key(&0x401030) && an.insns.contains_key(&0x401040));
}

// A block of data that is flagged executable (SecuROM's `Sdata`): an address table an
// instruction refers to becomes pointers (OperandReferenceAnalyzer.createFlowTable) and
// nothing is disassembled there; a pointer to another pointer is no code either.
#[test]
fn address_table_in_executable_data_x86_32() {
    let sl = Sleigh::load(&Sleigh::sla_path("x86")).unwrap();
    let mut text = vec![0x68, 0x00, 0x20, 0x40, 0x00, 0xc3]; // 401000 PUSH 0x402000; RET
    text.resize(0x20, 0xcc);
    let mut data = Vec::new();
    // 402000: three pointers into the table itself, then a `RET`
    for w in [0x402004u32, 0x402008, 0x402000] {
        data.extend(w.to_le_bytes());
    }
    data.extend([0xc3, 0, 0, 0]);
    data.resize(0x30, 0);
    let img = Image {
        sections: vec![
            Section { name: ".text".into(), exec: true, readonly: true, zero_tail: 0, addr: 0x401000, data: text },
            Section { name: "Sdata".into(), exec: true, readonly: false, zero_tail: 0, addr: 0x402000, data },
        ],
        ..Image::default()
    };
    let mut an = Analysis::run(&img, &sl, &[0x401000], true).unwrap();
    an.disassemble(&img, &sl, &[], true);
    assert_eq!(an.table_slots.get(&0x402000), Some(&0x402004));
    assert_eq!(an.table_slots.get(&0x402008), Some(&0x402000));
    assert!(an.insns.range(0x402000..0x402030).next().is_none());
}

// A pointer of an address table whose own bytes decode as code (`58 c3`: POP EAX; RET), and
// pointers to it: the slot is defined data, so the second pass (`disassemble` after `run`)
// leaves it data (OperandReferenceAnalyzer: only undefined data is disassembled).
#[test]
fn table_slot_that_decodes_as_code_stays_data_x86_32() {
    let sl = Sleigh::load(&Sleigh::sla_path("x86")).unwrap();
    let mut text = vec![0x68, 0x50, 0xc3, 0x40, 0x00, 0xc3]; // 401000 PUSH 0x40c350; RET
    text.resize(0x20, 0xcc);
    let mut data = vec![0; 0x350];
    // 40c350: a table; its pointer at 40c358 holds 0x41c358, bytes 58 c3 41 00, and the others
    // point at that pointer
    for w in [0x40c358u32, 0x40c358, 0x41c358, 0x40c358] {
        data.extend(w.to_le_bytes());
    }
    data.resize(0x10400, 0);
    let img = Image {
        sections: vec![
            Section { name: ".text".into(), exec: true, readonly: true, zero_tail: 0, addr: 0x401000, data: text },
            Section { name: "Sdata".into(), exec: true, readonly: false, zero_tail: 0, addr: 0x40c000, data },
        ],
        ..Image::default()
    };
    let mut an = Analysis::run(&img, &sl, &[0x401000], true).unwrap();
    assert_eq!(an.table_slots.get(&0x40c35c), Some(&0x40c358));
    an.disassemble(&img, &sl, &[], true);
    assert_eq!(an.table_slots.get(&0x40c358), Some(&0x41c358));
    assert!(an.insns.range(0x40c000..0x40c380).next().is_none());
}

// MIPS (Allegrex) discovery on a hand-made image: a `jal` with its delay slot makes its target
// a function, a branch and its slot are one unit of a body, a `jr` through a table bounded by
// `sltiu` is a switch, and a prologue after a return's filler is found by the pattern search.
#[test]
fn discover_functions_mips() {
    let path = Sleigh::allegrex_sla_path();
    assert!(path.exists(), "{} is missing: run rust/build-sla.sh first", path.display());
    let sl = Sleigh::load(&path).unwrap();
    let words: [u32; 23] = [
        0x27bd_fff0, // 8804000 addiu sp,sp,-0x10
        0xafbf_0000, // 8804004 sw ra,0(sp)
        0x0e20_1008, // 8804008 jal 0x8804020
        0x2404_0001, // 880400c   li a0,1
        0x8fbf_0000, // 8804010 lw ra,0(sp)
        0x03e0_0008, // 8804014 jr ra
        0x27bd_0010, // 8804018   addiu sp,sp,0x10
        0x0000_0000, // 880401c nop
        0x2c82_0002, // 8804020 sltiu v0,a0,2
        0x1040_0007, // 8804024 beq v0,zero,0x8804044
        0x0004_2080, // 8804028   sll a0,a0,2
        0x3c01_08b5, // 880402c lui at,0x8b5
        0x0024_0821, // 8804030 addu at,at,a0
        0x8c21_0000, // 8804034 lw at,0(at)
        0x0020_0008, // 8804038 jr at
        0x0000_0000, // 880403c   nop
        0x2402_0001, // 8804040 li v0,1
        0x03e0_0008, // 8804044 jr ra
        0x0000_0000, // 8804048   nop
        0x0000_0000, // 880404c nop
        0x27bd_fff0, // 8804050 addiu sp,sp,-0x10: reached by nothing
        0x03e0_0008, // 8804054 jr ra
        0x27bd_0010, // 8804058   addiu sp,sp,0x10
    ];
    let section = |name: &str, exec, addr, words: &[u32]| Section {
        name: name.into(),
        exec,
        readonly: true,
        zero_tail: 0,
        addr,
        data: words.iter().flat_map(|w| w.to_le_bytes()).collect(),
    };
    let img = Image {
        sections: vec![
            section(".text", true, 0x0880_4000, &words),
            section(".rodata", false, 0x08b5_0000, &[0x0880_4040, 0x0880_4044]),
        ],
        entry: Some(0x0880_4000),
        lang: &ghidra_rs::lang::mips::ALLEGREX,
        format: ghidra_rs::analysis::Format::Prx,
        ..Image::default()
    };
    let an = Analysis::run(&img, &sl, &[], false).unwrap();
    assert_eq!(an.funcs.iter().copied().collect::<Vec<_>>(), [0x0880_4000, 0x0880_4020, 0x0880_4050]);
    assert_eq!([an.body_size(0x0880_4000), an.body_size(0x0880_4020), an.body_size(0x0880_4050)], [28, 44, 12]);
    assert_eq!(an.insns[&0x0880_4008].len, 8); // the jal with its delay slot
    assert_eq!(an.tables[&0x0880_4038], [0x0880_4040, 0x0880_4044]);
    assert!(an.mips_switch_misses.is_empty());
}

// A PRX's module tables in the analysis, on a hand-made image: an exported function nothing
// reaches is an entry point with its name; a function at an import stub is a thunk to
// `EXTERNAL` and has a `--functions` row under the import's name; a stub nothing calls is no
// function (as an x86 import with no thunk).
#[test]
fn psp_exports_and_import_stubs() {
    let path = Sleigh::allegrex_sla_path();
    assert!(path.exists(), "{} is missing: run rust/build-sla.sh first", path.display());
    let sl = Sleigh::load(&path).unwrap();
    let text: [u32; 11] = [
        0x27bd_fff0, // 8804000 addiu sp,sp,-0x10
        0xafbf_0000, // 8804004 sw ra,0(sp)
        0x0e20_1400, // 8804008 jal 0x8805000
        0x0000_0000, // 880400c   nop
        0x8fbf_0000, // 8804010 lw ra,0(sp)
        0x03e0_0008, // 8804014 jr ra
        0x27bd_0010, // 8804018   addiu sp,sp,0x10
        0x0000_0000, // 880401c nop
        0x2402_0001, // 8804020 li v0,1: the export; no call and no pattern finds it
        0x03e0_0008, // 8804024 jr ra
        0x0000_0000, // 8804028   nop
    ];
    let stubs: [u32; 4] = [0x03e0_0008, 0, 0x03e0_0008, 0]; // two stubs: jr ra, nop
    let section = |name: &str, addr, words: &[u32]| Section {
        name: name.into(),
        exec: true,
        readonly: true,
        zero_tail: 0,
        addr,
        data: words.iter().flat_map(|w| w.to_le_bytes()).collect(),
    };
    let image = |tables: bool| {
        let mut img = Image {
            sections: vec![
                section(".text", 0x0880_4000, &text),
                section(".sceStub.text.sceDisplay", 0x0880_5000, &stubs),
            ],
            entry: Some(0x0880_4000),
            lang: &ghidra_rs::lang::mips::ALLEGREX,
            format: ghidra_rs::analysis::Format::Prx,
            ..Image::default()
        };
        if tables {
            img.exports.push((0x0880_4020, "module_start".into()));
            img.imports.insert(0x0880_5000, ("sceDisplay".into(), "sceDisplaySetMode".into()));
            img.imports.insert(0x0880_5008, ("sceDisplay".into(), "sceDisplay_0x12345678".into()));
        }
        img
    };
    let funcs = |img: &Image| Analysis::run(img, &sl, &[], false).unwrap().funcs.into_iter().collect::<Vec<_>>();
    assert_eq!(funcs(&image(false)), [0x0880_4000, 0x0880_5000]);
    let img = image(true);
    let an = Analysis::run(&img, &sl, &[], false).unwrap();
    assert_eq!(an.funcs.iter().copied().collect::<Vec<_>>(), [0x0880_4000, 0x0880_4020, 0x0880_5000]);
    let mut csv = Vec::new();
    assert_eq!(export_functions(&img, &an, &Default::default(), &mut csv).unwrap(), 3);
    let rows: Vec<&str> = std::str::from_utf8(&csv).unwrap().lines().skip(1).collect();
    assert_eq!(
        rows,
        [
            "0x08804000,28,\"\",0,0,\"\",0,1,0,0",
            "0x08804020,12,\"module_start\",1,0,\"\",0,0,0,0",
            "0x08805000,8,\"sceDisplaySetMode\",0,0,\"\",0,0,1,0",
        ]
    );
    let mut purges = Vec::new();
    dump_purges(&img, &an, &mut purges).unwrap();
    let thunks: Vec<&str> =
        std::str::from_utf8(&purges).unwrap().lines().map(|l| l.split(' ').nth(2).unwrap()).collect();
    assert_eq!(thunks, ["-", "-", "EXTERNAL"]);
}

// AArch64 (step 2): the entry point and a `bl` target are functions, `cbz` and `ret` end and
// split the flow as their p-code says, and no pattern search makes a function of unreached code.
#[test]
fn discover_functions_aarch64() {
    let path = Sleigh::aarch64_sla_path();
    assert!(path.exists(), "{} is missing: run rust/build-sla.sh first", path.display());
    let sl = Sleigh::load(&path).unwrap();
    let words: [u32; 10] = [
        0xa9bf_7bfd, // 101000 stp x29,x30,[sp,#-0x10]!
        0x9400_0005, // 101004 bl 0x101018
        0xb400_0040, // 101008 cbz x0,0x101010
        0xd503_201f, // 10100c nop
        0xa8c1_7bfd, // 101010 ldp x29,x30,[sp],#0x10
        0xd65f_03c0, // 101014 ret
        0x5280_0020, // 101018 mov w0,#1
        0xd65f_03c0, // 10101c ret
        0x5280_0040, // 101020 mov w0,#2: reached by nothing
        0xd65f_03c0, // 101024 ret
    ];
    let text = Section {
        name: ".text".into(),
        exec: true,
        readonly: true,
        zero_tail: 0,
        addr: 0x10_1000,
        data: words.iter().flat_map(|w| w.to_le_bytes()).collect(),
    };
    let img = Image {
        sections: vec![text],
        entry: Some(0x10_1000),
        lang: &ghidra_rs::lang::aarch64::AARCH64,
        format: ghidra_rs::analysis::Format::Elf,
        ..Image::default()
    };
    let an = Analysis::run(&img, &sl, &[], false).unwrap();
    assert_eq!(an.funcs.iter().copied().collect::<Vec<_>>(), [0x10_1000, 0x10_1018]);
    assert_eq!([an.body_size(0x10_1000), an.body_size(0x10_1018)], [24, 8]);
    assert_eq!(an.insns.len(), 8);
    assert!(!an.insns.contains_key(&0x10_1020));
}

// PowerPC (step 1): the words of the image are big endian; the entry point and a `bl` target
// are functions, `beq` and `blr` end and split the flow as their p-code says; a `stwu r1` right
// after a `blr` is a `<possiblefuncstart/>` of PPC_BE_patterns.xml, code nothing reaches and no
// pattern matches stays out.
#[test]
fn discover_functions_ppc32be() {
    let path = Sleigh::ppc32be_sla_path();
    assert!(path.exists(), "{} is missing: run rust/build-sla.sh first", path.display());
    let sl = Sleigh::load_with_pspec(&path, Some(&path.with_file_name("ppc_32.pspec"))).unwrap();
    let words: [u32; 14] = [
        0x9421_fff0, // 101000 stwu r1,-0x10(r1)
        0x7c08_02a6, // 101004 mfspr r0,LR
        0x4800_0019, // 101008 bl 0x101020
        0x2c03_0000, // 10100c cmpwi r3,0x0
        0x4182_0008, // 101010 beq 0x101018
        0x6000_0000, // 101014 ori r0,r0,0x0
        0x7c08_03a6, // 101018 mtspr LR,r0
        0x4e80_0020, // 10101c blr
        0x3860_0001, // 101020 li r3,0x1
        0x4e80_0020, // 101024 blr
        0x3860_0002, // 101028 li r3,0x2: reached by nothing, no pattern
        0x4e80_0020, // 10102c blr
        0x9421_fff0, // 101030 stwu r1,-0x10(r1): after a blr
        0x4e80_0020, // 101034 blr
    ];
    let text = Section {
        name: ".text".into(),
        exec: true,
        readonly: true,
        zero_tail: 0,
        addr: 0x10_1000,
        data: words.iter().flat_map(|w| w.to_be_bytes()).collect(),
    };
    let img = Image {
        sections: vec![text],
        entry: Some(0x10_1000),
        lang: &ghidra_rs::lang::ppc::PPC32BE,
        format: ghidra_rs::analysis::Format::Elf,
        ..Image::default()
    };
    assert_eq!(img.read_u32(0x10_1000), Some(0x9421_fff0));
    let an = Analysis::run(&img, &sl, &[], false).unwrap();
    assert_eq!(an.funcs.iter().copied().collect::<Vec<_>>(), [0x10_1000, 0x10_1020, 0x10_1030]);
    assert_eq!([an.body_size(0x10_1000), an.body_size(0x10_1020), an.body_size(0x10_1030)], [32, 8, 8]);
    assert_eq!(an.insns.len(), 12);
    assert!(!an.insns.contains_key(&0x10_1028));
}

// The PowerPC loader on the smallest file it takes: a big-endian ELF32 header of a PIE with no
// program header and no section. The entry point moves by 0x10000, the image base Java gives a
// 32-bit PIE linked at 0; a little-endian header is refused.
#[test]
fn load_elf_ppc32be_header() {
    let mut h = vec![0x7f, b'E', b'L', b'F', 1, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    h.extend([0, 3, 0, 20]); // ET_DYN, EM_PPC
    h.extend(1u32.to_be_bytes()); // e_version
    h.extend(0x5c00u32.to_be_bytes()); // e_entry
    h.extend([0; 12]); // e_phoff, e_shoff, e_flags
    h.extend([0, 52, 0, 32, 0, 0, 0, 40, 0, 0, 0, 0]); // sizes and counts
    let img = Image::from_elf(&h).unwrap();
    assert_eq!(img.lang.id, "PowerPC:BE:32:default");
    assert_eq!((img.entry, img.elf_adjust), (Some(0x1_5c00), 0x1_0000));
    h[5] = 1;
    assert!(Image::from_elf(&h).is_err());
}

// ARM (step 1): a Thumb entry (the loader's TMode mark), a `bl` to Thumb code and a `blx` to ARM
// code: three functions, each decoded in its mode (TMode goes with the flow, and the `blx`
// commits 0 at its target); no pattern search makes a function of unreached code.
#[test]
fn discover_functions_arm() {
    let path = Sleigh::arm_sla_path();
    assert!(path.exists(), "{} is missing: run rust/build-sla.sh first", path.display());
    let mut sl = Sleigh::arm_load(&path).unwrap();
    let data: Vec<u8> = [
        &[0x10, 0xb5][..],         // 10000 push {r4,lr}
        &[0x00, 0xf0, 0x05, 0xf8], // 10002 bl 0x10010
        &[0x00, 0xf0, 0x0c, 0xe8], // 10006 blx 0x10020
        &[0x10, 0xbd],             // 1000a pop {r4,pc}
        &[0, 0, 0, 0],
        &[0x01, 0x20, 0x70, 0x47], // 10010 movs r0,#1; bx lr
        &[0; 12],
        &[0x02, 0x00, 0xa0, 0xe3], // 10020 mov r0,#2 (ARM)
        &[0x1e, 0xff, 0x2f, 0xe1], // 10024 bx lr (ARM)
        &[0x03, 0x20, 0x70, 0x47], // 10028 movs r0,#3; bx lr: reached by nothing
    ]
    .concat();
    let text = Section { name: ".text".into(), exec: true, readonly: true, zero_tail: 0, addr: 0x1_0000, data };
    let img = Image {
        sections: vec![text],
        entry: Some(0x1_0000),
        lang: &ghidra_rs::lang::arm::ARM,
        format: ghidra_rs::analysis::Format::Elf,
        context_marks: vec![(0x1_0000, "TMode", 1)],
        ..Image::default()
    };
    img.program_context(&mut sl).unwrap();
    let an = Analysis::run(&img, &sl, &[], false).unwrap();
    assert_eq!(an.funcs.iter().copied().collect::<Vec<_>>(), [0x1_0000, 0x1_0010, 0x1_0020]);
    assert_eq!([an.body_size(0x1_0000), an.body_size(0x1_0010), an.body_size(0x1_0020)], [12, 4, 8]);
    assert_eq!(an.insns.len(), 8);
    assert!(!an.insns.contains_key(&0x1_0028));
}

// The code behind a pointer of a mixed table calls a function the analysis found not to return, and
// what follows the call is no code: valid all the same, as isValidSubroutine stops at every function
// marked so far (PseudoDisassembler.checkNonReturning), not only at the imports.
#[test]
fn code_behind_a_pointer_may_end_in_a_call_that_does_not_return() {
    let sl = Sleigh::load(&Sleigh::sla_path("x86")).unwrap();
    let mut text = vec![0xe8, 0x3b, 0x00, 0x00, 0x00, 0xc3]; // 401000 CALL 0x401040; 401005 RET, a function
    text.resize(0x40, 0xcc);
    text.extend([0xff, 0x15, 0x00, 0x21, 0x40, 0x00]); // 401040 CALL [ExitProcess]
    text.resize(0x60, 0xcc);
    text.extend([
        0x74, 0x07, // 401060 JZ 0x401069
        0xe8, 0xd9, 0xff, 0xff, 0xff, // 401062 CALL 0x401040
        0x0f, 0x04, 0xc3, // 401067 no code; 401069 RET
    ]);
    text.resize(0x80, 0xcc);
    let mut data = Vec::new();
    for w in [0x402020u32, 0x401060, 0x402024, 0x401000] {
        data.extend(w.to_le_bytes());
    }
    data.resize(0x110, 0);
    let img = Image {
        sections: vec![
            Section { name: ".text".into(), exec: true, readonly: true, zero_tail: 0, addr: 0x401000, data: text },
            Section { name: ".rdata".into(), exec: false, readonly: true, zero_tail: 0, addr: 0x402000, data },
        ],
        imports: [(0x402100, ("KERNEL32.DLL".into(), "ExitProcess".into()))].into(),
        ..Image::default()
    };
    let an = Analysis::run(&img, &sl, &[0x401000, 0x401005], false).unwrap();
    assert!(an.is_noreturn(0x401040));
    assert_eq!(an.table_slots.get(&0x402004), Some(&0x401060));
    assert!(an.insns.contains_key(&0x401062) && an.insns.contains_key(&0x401069));
}

// The same on ARM, for a pointer of the loader (`Image::elf_pointers`).
#[test]
fn code_behind_a_pointer_may_end_in_a_call_that_does_not_return_arm() {
    let mut sl = Sleigh::arm_load(&Sleigh::arm_sla_path()).unwrap();
    let mut words = [0u32; 16];
    words[0] = 0xeb00_0002; // 10000 bl 0x10010
    words[1] = 0xe12f_ff1e; // 10004 bx lr, a function
    words[4] = 0xeb00_0002; // 10010 bl 0x10020
    words[8] = 0xeaff_fffe; // 10020 b 0x10020: `abort`
    words[12] = 0x0a00_0001; // 10030 beq 0x1003c
    words[13] = 0xebff_fff5; // 10034 bl 0x10010
    words[14] = 0xffff_ffff; // 10038 no code
    words[15] = 0xe12f_ff1e; // 1003c bx lr
    let section = |name: &str, exec, addr, words: &[u32]| {
        let data = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        Section { name: name.into(), exec, readonly: true, zero_tail: 0, addr, data }
    };
    let img = Image {
        sections: vec![section(".text", true, 0x1_0000, &words), section(".got", false, 0x2_0000, &[0x1_0030])],
        lang: &ghidra_rs::lang::arm::ARM,
        format: ghidra_rs::analysis::Format::Elf,
        elf_funcs: vec![(0x1_0020, "abort".into())],
        elf_pointers: vec![(0x2_0000, 0x1_0030)],
        ..Image::default()
    };
    img.program_context(&mut sl).unwrap();
    let an = Analysis::run(&img, &sl, &[0x1_0000, 0x1_0004, 0x1_0020], false).unwrap();
    assert!(an.is_noreturn(0x1_0010));
    assert!(an.insns.contains_key(&0x1_0034) && an.insns.contains_key(&0x1_003c));
}

fn words(data: &mut Vec<u8>, at: usize, words: &[u32]) {
    data.resize(at, 0);
    data.extend(words.iter().flat_map(|w| w.to_le_bytes()));
}

// clang's DOS header and stub: the RTTI analyzer runs on its programs and Visual Studio's only
fn clang_headers() -> Section {
    let mut data = Vec::new();
    words(&mut data, 0x3c, &[0x78]);
    data.extend([0x0e, 0x1f, 0xba, 0x0e, 0x00, 0xb4, 0x09, 0xcd, 0x21, 0xb8, 0x01, 0x4c, 0xcd, 0x21]);
    data.extend(b"This program cannot be run in DOS mode.$");
    data.resize(0x200, 0);
    Section { name: "Headers".into(), exec: false, readonly: true, zero_tail: 0, addr: 0x400000, data }
}

// `/MERGE:.rdata=.text`: the structures of the RTTI analyzer stand in the executable block. They are defined
// data, and Java takes no function there (PseudoDisassembler.java:964): the second locator's bytes would be
// code up to a `ret`, so that its pointer ended up as a function of the vftable before it.
#[test]
fn rtti_data_in_the_code_block_is_no_code() {
    let sl = Sleigh::load(&Sleigh::sla_path("x86")).unwrap();
    let mut text = vec![0xc3];
    // two functions, the class hierarchy, its array and the class itself
    words(&mut text, 0x10, &[0xc3]);
    words(&mut text, 0x20, &[0xc3]);
    words(&mut text, 0x40, &[0, 0, 1, 0x401050]);
    words(&mut text, 0x50, &[0x401060]);
    words(&mut text, 0x60, &[0x402000, 0, 0, u32::MAX, 0, 0x40, 0x401040]);
    // two locators, the second of the part at offset 8 (two zero words in front are never code); the tables
    // behind the pointers to them
    words(&mut text, 0x80, &[0, 0, 0, 0x402000, 0x401040, 0xc3c3c3c3]);
    words(&mut text, 0xa0, &[0, 8, 0, 0x402000, 0x401040, 0xc3c3c3c3]);
    words(&mut text, 0xc0, &[0x401080, 0x401010, 0x4010a0, 0x401020, 0]);
    text.resize(0x200, 0);
    let mut data = Vec::new();
    words(&mut data, 0, &[0x401100, 0]);
    data.extend(b".?AVfoo@@\0");
    data.resize(0x20, 0);
    let img = Image {
        sections: vec![
            clang_headers(),
            Section { name: ".text".into(), exec: true, readonly: true, zero_tail: 0, addr: 0x401000, data: text },
            Section { name: ".data".into(), exec: false, readonly: false, zero_tail: 0, addr: 0x402000, data },
        ],
        ..Image::default()
    };
    let an = Analysis::run(&img, &sl, &[0x401000], false).unwrap();
    let tables: Vec<_> = an.rtti.tables.iter().map(|t| (t.at, t.count)).collect();
    assert_eq!(tables, [(0x4010c4, 1), (0x4010cc, 1)]);
    assert_eq!(an.funcs.iter().copied().collect::<Vec<_>>(), [0x401000, 0x401010, 0x401020]);
}

// A slot behind a vftable that code reads ends the table (RttiUtil.referenceIndicatesEndOfTable), also where a
// 64-bit instruction names it RIP-relative; one read through a register, which only analysis finds, does not.
#[test]
fn a_slot_named_by_code_ends_a_vftable_x86_64() {
    let sl = Sleigh::load(&Sleigh::sla_path("x86-64")).unwrap();
    let mut text = vec![
        0x48, 0x8b, 0x05, 0x89, 0x10, 0x00, 0x00, // 140001000 MOV RAX,[0x140002090]
        0x48, 0x8d, 0x0d, 0x92, 0x10, 0x00, 0x00, // 140001007 LEA RCX,[0x1400020a0]
        0x48, 0x8b, 0x41, 0x08, // 14000100e MOV RAX,[RCX + 0x8]
        0xc3, // 140001012 RET
    ];
    (2..6).for_each(|k| words(&mut text, 16 * k, &[0xc3]));
    text.resize(0x100, 0);
    let mut rdata = Vec::new();
    // the class hierarchy, its array and the class itself, two locators, the tables behind the pointers to them
    words(&mut rdata, 0, &[0, 0, 1, 0x2010, 0x2020]);
    words(&mut rdata, 0x20, &[0x3000, 0, 0, u32::MAX, 0, 0x40, 0x2000]);
    words(&mut rdata, 0x40, &[1, 0, 0, 0x3000, 0x2000, 0x2040]);
    words(&mut rdata, 0x60, &[1, 8, 0, 0x3000, 0x2000, 0x2060]);
    words(&mut rdata, 0x80, &[0x40002040, 1, 0x40001020, 1, 0x40001030, 1]);
    words(&mut rdata, 0x98, &[0x40002060, 1, 0x40001040, 1, 0x40001050, 1]);
    rdata.resize(0x200, 0);
    let mut data = Vec::new();
    words(&mut data, 0, &[0x40002100, 1, 0, 0]);
    data.extend(b".?AVfoo@@\0");
    data.resize(0x20, 0);
    let section = |name: &str, addr, data| Section {
        name: name.into(),
        exec: name == ".text",
        readonly: name != ".data",
        zero_tail: 0,
        addr,
        data,
    };
    let img = Image {
        sections: vec![
            Section { addr: 0x140000000, ..clang_headers() },
            section(".text", 0x140001000, text),
            section(".rdata", 0x140002000, rdata),
            section(".data", 0x140003000, data),
        ],
        lang: &X86_64_CLANG,
        ..Image::default()
    };
    let an = Analysis::run(&img, &sl, &[0x140001000], false).unwrap();
    let tables: Vec<_> = an.rtti.tables.iter().map(|t| (t.at, t.count)).collect();
    assert_eq!(tables, [(0x140002088, 1), (0x1400020a0, 2)]);
}

// RTTI Analyzer makes the functions of the vftables itself (EHDataTypeUtilities.createFunctionIfNeeded),
// so the no-return analyzer sees them, and Repair Flow Damage does not clear one behind a call that
// does not return.
#[test]
fn a_function_of_a_vftable_behind_a_no_return_call_stays() {
    let sl = Sleigh::load(&Sleigh::sla_path("x86")).unwrap();
    let mut text = vec![0xc3]; // 401000 RET
    text.resize(0x40, 0);
    text.extend([0xff, 0x15, 0x00, 0x21, 0x40, 0x00]); // 401040 CALL [ExitProcess]
    text.resize(0x60, 0);
    text.extend([0xe8, 0xdb, 0xff, 0xff, 0xff, 0x33, 0xc0, 0xc3]); // 401060 CALL 0x401040; 401065 XOR EAX,EAX; RET
    for to in [0xcbu8, 0xbb, 0xab] {
        text.resize((0x40 - 5 - to as i8 as i32) as usize, 0);
        text.extend([0xe8, to, 0xff, 0xff, 0xff, 0xcc]); // 401070, 401080, 401090 CALL 0x401040; INT3
    }
    text.resize(0xa0, 0);
    let mut data = Vec::new();
    // the address of the complete object locator, the vftable
    words(&mut data, 0, &[0x402040, 0x401060, 0x401065, 0x401070, 0x401080, 0x401090, 0]);
    // the locator, the class hierarchy, its array and the class itself, of the type descriptor at
    // 403000; the vftable of `type_info` would be at 4020a0
    words(&mut data, 0x40, &[0, 0, 0, 0x403000, 0x402060]);
    words(&mut data, 0x60, &[0, 0, 1, 0x402070]);
    words(&mut data, 0x70, &[0x402080]);
    words(&mut data, 0x80, &[0x403000, 0, 0, u32::MAX, 0, 0x40, 0x402060]);
    data.resize(0x110, 0);
    let mut descriptor = Vec::new();
    words(&mut descriptor, 0, &[0x4020a0, 0]);
    descriptor.extend(b".?AVfoo@@\0");
    descriptor.resize(0x20, 0);
    let img = Image {
        sections: vec![
            clang_headers(),
            Section { name: ".text".into(), exec: true, readonly: true, zero_tail: 0, addr: 0x401000, data: text },
            Section { name: ".rdata".into(), exec: false, readonly: true, zero_tail: 0, addr: 0x402000, data },
            Section {
                name: ".data".into(),
                exec: false,
                readonly: false,
                zero_tail: 0,
                addr: 0x403000,
                data: descriptor,
            },
        ],
        imports: [(0x402100, ("KERNEL32.DLL".into(), "ExitProcess".into()))].into(),
        ..Image::default()
    };
    let an = Analysis::run(&img, &sl, &[0x401000], false).unwrap();
    assert_eq!(an.rtti.tables.iter().map(|t| (t.at, t.count)).collect::<Vec<_>>(), [(0x402004, 5)]);
    assert!(an.is_noreturn(0x401040));
    assert_eq!(an.bodies.get(&0x401065), Some(&vec![0x401065, 0x401067]));
}

// Create Thunks takes the stub of `.plt.sec` for a thunk, stepping over the ENDBR64 (getThunkedAddr),
// before the no-return analyzer looks at a function that calls it in a loop and nothing else.
#[test]
fn a_loop_around_abort_does_not_return() {
    let sl = Sleigh::load(&Sleigh::sla_path("x86-64")).unwrap();
    let mut text = vec![0xe8, 0x1b, 0x00, 0x00, 0x00, 0xc3]; // 401000 CALL 0x401020; 401005 RET, a function
    text.resize(0x20, 0xcc);
    text.extend([0x90, 0xe8, 0x1a, 0x00, 0x00, 0x00, 0xeb, 0xf9]); // 401020 NOP; 401021 CALL 0x401040; JMP 0x401021
    text.resize(0x40, 0xcc);
    text.extend([0xf3, 0x0f, 0x1e, 0xfa, 0xf2, 0xff, 0x25, 0xb5, 0x2f, 0x00, 0x00]); // ENDBR64; BND JMP [0x404000]
    text.resize(0x50, 0xcc);
    let img = Image {
        sections: vec![
            Section { name: ".text".into(), exec: true, readonly: true, zero_tail: 0, addr: 0x401000, data: text },
            Section {
                name: ".got".into(),
                exec: false,
                readonly: false,
                zero_tail: 0,
                addr: 0x404000,
                data: vec![0; 8],
            },
        ],
        lang: &ghidra_rs::lang::x86::X86_64,
        format: ghidra_rs::analysis::Format::Elf,
        imports: [(0x404000, ("".into(), "abort".into()))].into(),
        ..Image::default()
    };
    let an = Analysis::run(&img, &sl, &[0x401000, 0x401005], false).unwrap();
    assert_eq!(an.slot_thunk(0x401040), Some(0x404000));
    assert!(an.is_noreturn(0x401020));
}

// EntryPointAnalyzer makes the functions at the entries in address order (an AddressSet): the code
// two of them jump back to is the lower one's, whatever the order they are given in.
#[test]
fn functions_at_the_entries_are_made_in_address_order() {
    let mut sl = Sleigh::arm_load(&Sleigh::arm_sla_path()).unwrap();
    let mut words = [0u32; 10];
    words[0] = 0xe12f_ff1e; // 10000 bx lr
    (words[4], words[5]) = (0xe3a0_0001, 0xeaff_fff9); // 10010 mov r0,#1; b 0x10000
    (words[8], words[9]) = (0xe3a0_0002, 0xeaff_fff5); // 10020 mov r0,#2; b 0x10000
    let data = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    let img = Image {
        sections: vec![Section {
            name: ".text".into(),
            exec: true,
            readonly: true,
            zero_tail: 0,
            addr: 0x1_0000,
            data,
        }],
        lang: &ghidra_rs::lang::arm::ARM,
        format: ghidra_rs::analysis::Format::Elf,
        ..Image::default()
    };
    img.program_context(&mut sl).unwrap();
    for seeds in [[0x1_0010, 0x1_0020], [0x1_0020, 0x1_0010]] {
        let an = Analysis::run(&img, &sl, &seeds, false).unwrap();
        assert_eq!(an.bodies[&0x1_0010], [0x1_0000, 0x1_0010, 0x1_0014], "{seeds:x?}");
        assert_eq!(an.bodies[&0x1_0020], [0x1_0020, 0x1_0024], "{seeds:x?}");
    }
}

// The word an operand refers to may lie in an executable block: OperandReferenceAnalyzer asks
// only that no instruction holds it (OperandReferenceAnalyzer.java:345-377) and that the pointer
// fits in undefined bytes (clearAllUndefined, java:1024). A stub of a packer keeps its
// addresses next to its code, so the code they name is reached through such a word alone.
#[test]
fn pointer_in_undefined_bytes_of_an_executable_block_x86_32() {
    let sl = Sleigh::load(&Sleigh::sla_path("x86")).unwrap();
    let mut text = vec![
        0x35, 0x10, 0x10, 0x40, 0x00, // 401000 XOR EAX,0x401010
        0xc3, // 401005 RET
    ];
    text.resize(0x10, 0);
    text.extend(0x401020u32.to_le_bytes()); // 401010: the address of the code below
    text.resize(0x20, 0);
    text.extend([0x8b, 0xc1, 0xc3]); // 401020 MOV EAX,ECX; RET
    text.resize(0x30, 0xcc);
    let img = Image {
        sections: vec![Section {
            name: ".text".into(),
            exec: true,
            readonly: true,
            zero_tail: 0,
            addr: 0x401000,
            data: text,
        }],
        ..Image::default()
    };
    let an = Analysis::run(&img, &sl, &[0x401000], true).unwrap();
    assert!(an.insns.contains_key(&0x401020) && an.insns.contains_key(&0x401022));
    // the word itself stays undefined bytes: no instruction is made of it
    assert!(!an.insns.contains_key(&0x401010));
}

/// A `.text` at `base` and a writable `.data` at 0x402000.
fn text_and_data(base: u64, text: Vec<u8>, data: Vec<u8>) -> Image {
    let section = |name: &str, exec, addr, data| {
        let name = name.into();
        Section { name, exec, readonly: exec, zero_tail: 0, addr, data }
    };
    let sections = vec![section(".text", true, base, text), section(".data", false, 0x402000, data)];
    Image { sections, ..Image::default() }
}

/// `len` zero bytes with each of `parts` at its offset.
fn bytes_at(len: usize, parts: &[(usize, &[u8])]) -> Vec<u8> {
    let mut out = vec![0; len];
    for (at, b) in parts {
        out[*at..at + b.len()].copy_from_slice(b);
    }
    out
}

// The word at 0x401010 names the code at 0x401020, as in the test above, and is no pointer: an
// instruction holds its last byte (clearAllUndefined, OperandReferenceAnalyzer.java:1024), or a
// reference goes into it (desiredDataMemoryContainsReference, java:989), or an instruction reads its
// target (hasDataAccessReferences, java:416).
#[test]
fn words_of_an_executable_block_that_are_no_pointers_x86_32() {
    let sl = Sleigh::load(&Sleigh::sla_path("x86")).unwrap();
    let cases: [(&str, &[u8], bool); 4] = [
        ("a pointer", &[0xc3], true),
        ("JMP 0x401013", &[0xeb, 0x0c], false), // ADD AL,AL; RET there
        ("XOR EAX,0x401012; RET", &[0x35, 0x12, 0x10, 0x40, 0x00, 0xc3], false),
        ("MOV EAX,[0x401020]; RET", &[0xa1, 0x20, 0x10, 0x40, 0x00, 0xc3], false),
    ];
    for (what, then, pointer) in cases {
        let text = bytes_at(
            0x30,
            &[
                (0x00, &[0x35, 0x10, 0x10, 0x40, 0x00]), // XOR EAX,0x401010
                (0x05, then),
                (0x10, &0x401020u32.to_le_bytes()),
                (0x14, &[0xc0, 0xc3]),
                (0x20, &[0x8b, 0xc1, 0xc3]), // MOV EAX,ECX; RET
            ],
        );
        let an = Analysis::run(&text_and_data(0x401000, text, vec![0; 0x10]), &sl, &[0x401000], true).unwrap();
        assert_eq!(an.insns.contains_key(&0x401020), pointer, "{what}");
    }
}

// OperandReferenceAnalyzer.added (OperandReferenceAnalyzer.java:416-422): a jump or call through a
// slot makes no pointer of it ("assume someone else will handle this correctly"), unless something
// reads or writes the slot. The first reference to a slot decides (checkedTargets, java:326-329).
#[test]
fn slot_of_a_call_is_no_pointer_x86_32() {
    let sl = Sleigh::load(&Sleigh::sla_path("x86")).unwrap();
    // (Constant Propagation follows `CALL [0x402000]` itself)
    const CALL: [u8; 6] = [0xff, 0x90, 0x00, 0x20, 0x40, 0x00]; // CALL dword ptr [EAX + 0x402000]
    const PUSH: [u8; 5] = [0x68, 0x00, 0x20, 0x40, 0x00]; // PUSH 0x402000
    const WRITE: [u8; 5] = [0xa3, 0x00, 0x20, 0x40, 0x00]; // MOV [0x402000],EAX
    let cases: [(&str, &[&[u8]], bool); 4] = [
        ("call", &[&CALL], false),
        ("call, write", &[&CALL, &WRITE], true),
        ("call, push", &[&CALL, &PUSH], false),
        ("push, call", &[&PUSH, &CALL], true),
    ];
    for (what, code, pointer) in cases {
        let code = [&code.concat()[..], &[0xc3]].concat();
        let text = bytes_at(0x30, &[(0, &code), (0x20, &[0x8b, 0xc1, 0xc3])]);
        let data = bytes_at(0x10, &[(0, &0x401020u32.to_le_bytes())]);
        let an = Analysis::run(&text_and_data(0x401000, text, data), &sl, &[0x401000], true).unwrap();
        assert_eq!(an.insns.contains_key(&0x401020), pointer, "{what}");
    }
}

// A load through a register makes a READ of any size (SymbolicPropogator.java:927-947), before the Reference
// analyzer looks: the code a byte is loaded from is not disassembled (hasDataAccessReferences,
// OperandReferenceAnalyzer.java:414).
#[test]
fn a_byte_loaded_through_a_register_is_a_read_x86_32() {
    let sl = Sleigh::load(&Sleigh::sla_path("x86")).unwrap();
    let text = bytes_at(
        0x30,
        &[
            (0x00, &[0xb9, 0x20, 0x10, 0x40, 0x00]), // 401000 MOV ECX,0x401020
            (0x05, &[0x8a, 0x01, 0xc3]),             // 401005 MOV AL,byte ptr [ECX]; RET
            (0x20, &[0x8b, 0xc1, 0xc3]),             // 401020 MOV EAX,ECX; RET
        ],
    );
    let an = Analysis::run(&text_and_data(0x401000, text, vec![0; 0x10]), &sl, &[0x401000], true).unwrap();
    assert_eq!(an.insns[&0x401005].rw, [0x401020]);
    assert!(!an.insns.contains_key(&0x401020));
}

// checkForAscii and checkForUnicode come before checkForPointer (OperandReferenceAnalyzer.java:
// 458-468): the word `A\0A\0` or `AAAA` is an address of the block, but where it starts a string
// it is no pointer.
#[test]
fn a_string_is_no_pointer_x86_32() {
    let sl = Sleigh::load(&Sleigh::sla_path("x86")).unwrap();
    let wide = |s: &str| s.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect::<Vec<u8>>();
    // the block's address; the bytes; where in them the referenced word is; a second reference, from
    // the word on
    let cases: [(u32, Vec<u8>, u32, u32, bool); 6] = [
        (0x410000, wide("AABC"), 0, 0, false),
        (0x410000, wide("AAB"), 0, 0, true), // 3 characters are none (checkUnicodeString)
        // in the middle of a longer string (getWStrLen 8 bytes before), and none is made there
        (0x410000, wide("DEFGAABC"), 8, 0, true),
        // a reference into its first 6 bytes (desiredDataMemoryContainsReference by characters)
        (0x410000, wide("AABCDE"), 0, 4, true),
        (0x41414100, b"AAAAA\0".to_vec(), 0, 0, false),
        (0x41414100, b"AAAA\0".to_vec(), 0, 0, true), // fewer than 5 characters
    ];
    for (base, bytes, at, inner, pointer) in cases {
        let slot = base + 0x18 + at;
        let xor = |a: u32| [&[0x35][..], &a.to_le_bytes()].concat(); // XOR EAX,a
        let code = [xor(slot), xor(slot + inner), vec![0xc3]].concat();
        let text = bytes_at(0x50, &[(0, &code), (0x18, &bytes), (0x41, &[0x8b, 0xc1, 0xc3])]);
        let base = u64::from(base);
        let an = Analysis::run(&text_and_data(base, text, vec![0; 0x10]), &sl, &[base], true).unwrap();
        assert_eq!(an.insns.contains_key(&(base + 0x41)), pointer, "{bytes:x?} {at} {inner}");
    }
}

// A pointer's target is refused once and taken for another pointer to it, when the code in between
// changed the answer: Java remembers the pointers it made (their data, java:343-354 and 454), not the targets.
#[test]
fn a_refused_target_is_asked_again_for_another_pointer_x86_32() {
    let sl = Sleigh::load(&Sleigh::sla_path("x86")).unwrap();
    let text = bytes_at(
        0x50,
        &[
            (0x00, &[0xb8, 0x00, 0x20, 0x40, 0x00]),       // 401000 MOV EAX,0x402000
            (0x05, &[0xb9, 0x40, 0x10, 0x40, 0x00, 0xc3]), // 401005 MOV ECX,0x401040; RET
            // the target: it never returns, and calls no function until 0x401030 is one
            (0x20, &[0xe8, 0x0b, 0x00, 0x00, 0x00, 0xeb, 0xf9]), // 401020 CALL 0x401030; JMP 0x401020
            (0x30, &[0x8b, 0xc1, 0xc3]),                         // 401030 MOV EAX,ECX; RET
            (0x40, &[0xe8, 0xeb, 0xff, 0xff, 0xff]),             // 401040 CALL 0x401030
            (0x45, &[0xba, 0x10, 0x20, 0x40, 0x00, 0xc3]),       // 401045 MOV EDX,0x402010; RET
        ],
    );
    for (second, taken) in [(0x401020u32, true), (0, false)] {
        let data = bytes_at(0x20, &[(0x00, &0x401020u32.to_le_bytes()), (0x10, &second.to_le_bytes())]);
        let an = Analysis::run(&text_and_data(0x401000, text.clone(), data), &sl, &[0x401000], true).unwrap();
        assert!(an.insns.contains_key(&0x401040), "the code of the second pointer's reference");
        assert_eq!(an.insns.contains_key(&0x401020), taken, "{second:#x}");
    }
}

// getWStrLen (OperandReferenceAnalyzer.java:1224-1245) reads the characters in the program's byte
// order: the word 0x00410044 is an address of the block, and a pointer where no string starts.
#[test]
fn a_big_endian_string_is_no_pointer_mips() {
    let lang = ghidra_rs::lang::by_id("MIPS:BE:32:default").unwrap();
    let sl = lang.load_sleigh(&lang.sla_path()).unwrap();
    let words = |w: &[u32]| w.iter().flat_map(|w| w.to_be_bytes()).collect::<Vec<u8>>();
    // lui a0,0x42; lw a0,0x10(a0); jr ra; nop
    let code = words(&[0x3c04_0042, 0x8c84_0010, 0x03e0_0008, 0]);
    let text = bytes_at(0x100, &[(0, &code), (0x44, &words(&[0x2402_0001, 0x03e0_0008, 0]))]);
    for (word, pointer) in [([0x0041_0044, 0], true), ([0x0041_0044, 0x0043_0042], false)] {
        let mut img = text_and_data(0x410000, text.clone(), bytes_at(0x40, &[(0x10, &words(&word))]));
        img.sections[1].addr = 0x420000;
        img.lang = lang;
        let an = Analysis::run(&img, &sl, &[0x410000], true).unwrap();
        assert_eq!(an.insns.contains_key(&0x410044), pointer, "{word:x?}");
    }
}

// createDisassemblyCommandsForAddress (OperandReferenceAnalyzer.java:528-557): the targets are
// disassembled by ascending address, wherever their pointers are. The two here overlap, and the first
// to be disassembled keeps its instructions.
#[test]
fn pointer_targets_are_disassembled_in_address_order_x86_32() {
    let sl = Sleigh::load(&Sleigh::sla_path("x86")).unwrap();
    let text = bytes_at(
        0x40,
        &[
            (0x00, &[0xb8, 0x00, 0x20, 0x40, 0x00]),             // 401000 MOV EAX,0x402000
            (0x05, &[0xba, 0x10, 0x20, 0x40, 0x00, 0xc3]),       // 401005 MOV EDX,0x402010; RET
            (0x20, &[0x90, 0xb8, 0x8b, 0xc1, 0xc3, 0x90, 0xc3]), // 401020 NOP; MOV EAX,0x90c3c18b; RET
            (0x30, &[0xeb, 0xf0]),                               // 401030 JMP 0x401022 (MOV EAX,ECX; RET)
        ],
    );
    for (first, second) in [(0x401020u32, 0x401030u32), (0x401030, 0x401020)] {
        let data = bytes_at(0x20, &[(0x00, &first.to_le_bytes()), (0x10, &second.to_le_bytes())]);
        let an = Analysis::run(&text_and_data(0x401000, text.clone(), data), &sl, &[0x401000], true).unwrap();
        assert!(an.insns.contains_key(&0x401030));
        assert!(an.insns.contains_key(&0x401021) && !an.insns.contains_key(&0x401022), "{first:#x}");
    }
}

// EntryPointAnalyzer's do-later set: of several external entry points, one that is no valid subroutine
// waits, and goes ahead only where the looser test takes it: the lone RET at 0x401010 does, the bytes at
// 0x401020, which run into no instruction, do not.
#[test]
fn suspect_entry_points_wait_x86_32() {
    let mut text = vec![0x55, 0x8b, 0xec, 0x5d, 0xc3]; // 401000 PUSH EBP; MOV EBP,ESP; POP EBP; RET
    text.resize(0x10, 0xcc);
    text.push(0xc3); // 401010 RET
    text.resize(0x20, 0xcc);
    text.extend([0x90, 0xff, 0xff, 0xff, 0xff]); // 401020 NOP; no instruction
    text.resize(0x30, 0xcc);
    let text = Section { name: ".text".into(), exec: true, readonly: true, zero_tail: 0, addr: 0x401000, data: text };
    let exports = [0x401000, 0x401010, 0x401020].map(|a| (a, format!("f{a:x}"))).to_vec();
    let img = Image { sections: vec![text], exports, ..Image::default() };
    let sl = Sleigh::load(&Sleigh::sla_path("x86")).unwrap();
    let an = Analysis::run(&img, &sl, &[], false).unwrap();
    assert_eq!(an.funcs.iter().copied().collect::<Vec<_>>(), [0x401000, 0x401010]);
    assert!(!an.insns.contains_key(&0x401020));
    // a list of functions is taken as it is
    let an = Analysis::run(&img, &sl, &[0x401020], true).unwrap();
    assert!(an.funcs.contains(&0x401020));
}
