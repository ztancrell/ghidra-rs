// The MCP server's edit tools in short JSON-RPC sessions on a hand-made PE32 of four functions:
// an edit comes back in the function's new C, a store file carries it to the next session, and
// without one it ends with the session.
use std::path::Path;

/// A PE32 with one section, `.text` at 0x401000, and the entry point there:
///   401000 PUSH 5; CALL 0x401010; ADD ESP,4; JMP 0x401026
///   401010 MOV EAX,[ESP+4]; INC EAX; RET
///   401018 LEA EAX,[ESP+4]; RET (a reference into its stack parameters)
///   401026 CALL 0x401018; CALL 0x401032; RET
///   401032 MOV EAX,[ESP+4]; MOVZX ECX,byte [ESP+5]; ADD EAX,ECX; RET (a piece of its parameter)
fn pe() -> Vec<u8> {
    const CODE: [u8; 62] = [
        0x6a, 0x05, 0xe8, 0x09, 0x00, 0x00, 0x00, 0x83, 0xc4, 0x04, 0xeb, 0x1a, 0xcc, 0xcc, 0xcc, 0xcc, // 401000
        0x8b, 0x44, 0x24, 0x04, 0x40, 0xc3, 0xcc, 0xcc, // 401010
        0x8d, 0x44, 0x24, 0x04, 0xc3, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // 401018
        0xe8, 0xed, 0xff, 0xff, 0xff, 0xe8, 0x02, 0x00, 0x00, 0x00, 0xc3, 0xcc, // 401026
        0x8b, 0x44, 0x24, 0x04, 0x0f, 0xb6, 0x4c, 0x24, 0x05, 0x01, 0xc8, 0xc3, // 401032
    ];
    let mut b = vec![0u8; 0x400];
    let mut put = |at: usize, bytes: &[u8]| b[at..at + bytes.len()].copy_from_slice(bytes);
    let mut u32_at = |at: usize, v: u32| put(at, &v.to_le_bytes());
    u32_at(0, 0x5a4d); // MZ
    u32_at(0x3c, 0x40); // e_lfanew
    u32_at(0x40, 0x4550); // PE\0\0
    u32_at(0x44, 0x0001_014c); // i386, one section
    u32_at(0x54, 0x0102_00e0); // size of the optional header, characteristics
    let opt = 0x58;
    u32_at(opt, 0x10b); // PE32
    u32_at(opt + 16, 0x1000); // entry point
    u32_at(opt + 28, 0x40_0000); // image base
    u32_at(opt + 32, 0x1000); // section alignment
    u32_at(opt + 36, 0x200); // file alignment
    u32_at(opt + 56, 0x2000); // size of image
    u32_at(opt + 60, 0x200); // size of headers
    u32_at(opt + 68, 3); // console subsystem
    u32_at(opt + 92, 16); // data directories, all empty
    let sec = opt + 0xe0;
    u32_at(sec, u32::from_le_bytes(*b".tex"));
    u32_at(sec + 4, u32::from(b't'));
    u32_at(sec + 8, 0x40); // virtual size
    u32_at(sec + 12, 0x1000); // virtual address
    u32_at(sec + 16, 0x200); // raw size
    u32_at(sec + 20, 0x200); // raw pointer
    u32_at(sec + 36, 0x6000_0020); // code, execute, read
    put(0x200, &CODE);
    b
}

/// One reply line per call of `tool` with the JSON `arguments`.
fn session(calls: &[(&str, String)]) -> Vec<String> {
    let mut input = String::new();
    for (id, (tool, args)) in calls.iter().enumerate() {
        input += &format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"method\":\"tools/call\",\"params\":{{\"name\":\"{tool}\",\"arguments\":{args}}}}}\n"
        );
    }
    let mut out = Vec::new();
    ghidra_rs::mcp::serve(input.as_bytes(), &mut out).unwrap();
    let replies: Vec<String> = String::from_utf8(out).unwrap().lines().map(String::from).collect();
    assert_eq!(replies.len(), calls.len());
    replies
}

fn failed(reply: &str) -> bool {
    reply.contains("\"isError\":true")
}

#[test]
fn edit_tools_reach_the_c_and_the_store() {
    let sla = ghidra_rs::sleigh::Sleigh::default_sla_path();
    assert!(sla.exists(), "{} is missing: run rust/build-sla.sh first", sla.display());
    let tmp = Path::new(env!("CARGO_TARGET_TMPDIR"));
    let (exe, store) = (tmp.join("mcp-edits.exe"), tmp.join("mcp-edits.store"));
    std::fs::write(&exe, pe()).unwrap();
    let _ = std::fs::remove_file(&store);
    let at = |rest: &str| format!("{{\"addr\":\"0x401010\"{rest}}}");
    let open = |store: Option<&Path>| {
        let store = store.map(|s| format!(",\"store\":\"{}\"", s.display())).unwrap_or_default();
        ("open", format!("{{\"path\":\"{}\"{store}}}", exe.display()))
    };

    // with a store file: made by `open`, written by each edit
    let r = session(&[
        ("rename", at(",\"name\":\"early\"")),
        open(Some(&store)),
        ("rename", at(",\"name\":\"add_one\"")),
        ("rename", at(",\"var\":\"param_1\",\"name\":\"count\"")),
        ("retype", at(",\"var\":\"count\",\"type\":\"uint4\"")),
        ("comment", at(",\"text\":\"entry  note\"")),
        ("rename", at(",\"var\":\"nosuch\",\"name\":\"x\"")),
        ("retype", at(",\"var\":\"nosuch\",\"type\":\"int4\"")),
        ("retype", at(",\"var\":\"count\",\"type\":\"no such type\"")),
        ("rename", at(",\"name\":\"two words\"")),
        ("comment", "{\"addr\":\"0x1\",\"text\":\"x\"}".to_string()),
    ]);
    assert!(failed(&r[0]) && r[0].contains("no binary open"), "{}", r[0]);
    assert!(!failed(&r[1]) && r[1].contains("(new)"), "{}", r[1]);
    assert!(!failed(&r[2]) && r[2].contains("add_one("), "{}", r[2]);
    assert!(!failed(&r[3]) && r[3].contains("count"), "{}", r[3]);
    assert!(!failed(&r[4]) && r[4].contains("uint4 count"), "{}", r[4]);
    assert!(!failed(&r[5]) && r[5].contains("entry note"), "{}", r[5]);
    for bad in &r[6..] {
        assert!(failed(bad), "{bad}");
    }
    let kept = std::fs::read_to_string(&store).unwrap();
    assert!(kept.contains("name 0x00401010 add_one\n") && kept.contains("comment 0x00401010 entry note\n"), "{kept}");

    // the next session reads the store
    let r = session(&[open(Some(&store)), ("decompile", at(""))]);
    assert!(!failed(&r[0]) && !r[0].contains("(new)"), "{}", r[0]);
    assert!(r[1].contains("add_one(uint4 count)") && r[1].contains("entry note"), "{}", r[1]);
    std::fs::remove_file(&store).unwrap();

    // without a store the edit shows in its session only
    let r = session(&[open(None), ("rename", at(",\"name\":\"add_one\""))]);
    assert!(r[0].contains("this session only") && r[1].contains("add_one("), "{r:?}");
    let r = session(&[open(None), ("decompile", at(""))]);
    assert!(!failed(&r[1]) && !r[1].contains("add_one("), "{}", r[1]);
}

#[test]
fn an_edit_whose_decompile_fails_is_undone() {
    let tmp = Path::new(env!("CARGO_TARGET_TMPDIR"));
    let (exe, store) = (tmp.join("mcp-undo.exe"), tmp.join("mcp-undo.store"));
    std::fs::write(&exe, pe()).unwrap();
    let _ = std::fs::remove_file(&store);
    let open = ("open", format!("{{\"path\":\"{}\",\"store\":\"{}\"}}", exe.display(), store.display()));
    let decompile = ("decompile", "{\"addr\":\"0x401032\"}".to_string());

    let r = session(&[open.clone(), decompile.clone()]);
    assert!(!failed(&r[1]) && r[1].contains("param_1"), "{}", r[1]);
    let before = std::fs::read_to_string(&store).unwrap();

    // retype locks the prototype, and one whose parameter on the stack is read in pieces
    // does not decompile (not ported): the edit is undone
    let retype = ("retype", "{\"addr\":\"0x401032\",\"var\":\"param_1\",\"type\":\"uint4\"}".to_string());
    let after = session(&[open, retype, decompile]);
    assert!(failed(&after[1]) && after[1].contains("0x00401032: "), "{}", after[1]);
    assert_eq!(std::fs::read_to_string(&store).unwrap(), before);
    // the same C as before, but for the reply's id
    assert_eq!(after[2].replacen("\"id\":2", "", 1), r[1].replacen("\"id\":1", "", 1));
    std::fs::remove_file(&store).unwrap();

    // a reference into the parameters of a locked prototype does decompile
    let retype = ("retype", "{\"addr\":\"0x401018\",\"var\":\"param_1\",\"type\":\"uint4\"}".to_string());
    let r = session(&[("open", format!("{{\"path\":\"{}\"}}", exe.display())), retype]);
    assert!(!failed(&r[1]) && r[1].contains("uint4 param_1"), "{}", r[1]);
}

/// An ELF64 of one function above 4 GB, `CALL $+5; RET` at its entry 0x140001280: the list prints
/// the address in 9 digits, the name `func_0x000140001280` has 12, and the printed one finds it.
#[test]
fn functions_filter_takes_the_printed_address() {
    let mut b = vec![0u8; 0x1000];
    let mut put = |at: usize, bytes: &[u8]| b[at..at + bytes.len()].copy_from_slice(bytes);
    put(0, b"\x7fELF\x02\x01\x01"); // 64-bit, little endian
    put(0x10, &[2, 0, 0x3e, 0, 1]); // ET_EXEC, x86-64
    put(0x18, &0x1_4000_1280u64.to_le_bytes()); // entry point
    put(0x20, &[0x40]); // program headers
    put(0x34, &[0x40, 0, 0x38, 0, 1, 0, 0x40]); // header sizes, one program header
    put(0x40, &[1, 0, 0, 0, 5]); // PT_LOAD, read and execute, from file offset 0
    put(0x50, &0x1_4000_1000u64.to_le_bytes());
    put(0x58, &0x1_4000_1000u64.to_le_bytes());
    put(0x60, &0x1000u64.to_le_bytes());
    put(0x68, &0x1000u64.to_le_bytes());
    put(0x70, &0x1000u64.to_le_bytes());
    put(0x280, &[0xe8, 0, 0, 0, 0, 0xc3]);
    // the section headers: none, .text, .shstrtab
    put(0x28, &0x300u64.to_le_bytes());
    put(0x3c, &[3, 0, 2]);
    put(0x2c0, b"\0.text\0.shstrtab\0");
    put(0x340, &[1, 0, 0, 0, 1, 0, 0, 0, 6]); // PROGBITS, allocated and executable
    put(0x350, &0x1_4000_1280u64.to_le_bytes());
    put(0x358, &0x280u64.to_le_bytes());
    put(0x360, &6u64.to_le_bytes());
    put(0x380, &[7, 0, 0, 0, 3]); // STRTAB
    put(0x398, &0x2c0u64.to_le_bytes());
    put(0x3a0, &17u64.to_le_bytes());
    let exe = Path::new(env!("CARGO_TARGET_TMPDIR")).join("mcp-high.elf");
    std::fs::write(&exe, b).unwrap();
    let list = |filter: &str| ("functions", format!("{{\"filter\":\"{filter}\"}}"));
    let r = session(&[
        ("open", format!("{{\"path\":\"{}\"}}", exe.display())),
        list("0x140001280"),
        list("0X140001280"),
        list("0x140001281"),
        list("140001281"),
    ]);
    assert!(!failed(&r[0]), "{}", r[0]);
    assert!(r[1].contains("0x140001280 ") && r[2].contains("0x140001280 "), "{r:?}");
    assert!(r[3].contains("no functions match") && r[4].contains("no functions match"), "{r:?}");
}
