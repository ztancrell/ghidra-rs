// Function ID: the hash of a known MSVC CRT function, and its record in Ghidra's databases.
use ghidra_rs::fid::{can_process, default_files, hash, open_all, FidDb, HashInsn, Quad};
use ghidra_rs::sleigh::Sleigh;
use std::collections::HashSet;

// @__security_check_cookie@4 as linked into mercs2 at 0x9eec5e:
// CMP ECX,[0xcde2b0]; JNZ +2; REP RET; JMP ___report_gsfailure (a call: Shared Return Calls)
const COOKIE: [(u32, &[u8], bool); 4] = [
    (0x9eec5e, &[0x3b, 0x0d, 0xb0, 0xe2, 0xcd, 0x00], false),
    (0x9eec64, &[0x75, 0x02], false),
    (0x9eec66, &[0xf3, 0xc3], false),
    (0x9eec68, &[0xe9, 0x6f, 0x05, 0x00, 0x00], true),
];
const QUAD: Quad = Quad {
    code_units: 3,
    full: 0x8e1abbebf48dd414_u64 as i64,
    specific_count: 0,
    specific: 0xe1fd1886d3360c04_u64 as i64,
};

#[test]
fn fid_hash() {
    let sl = Sleigh::load(&Sleigh::sla_path("x86")).unwrap();
    let insns: Vec<HashInsn> = COOKIE
        .iter()
        .map(|&(addr, bytes, call)| HashInsn { addr: addr.into(), bytes, call, addresses: [&[], &[]] })
        .collect();
    assert_eq!(hash(&sl, &insns, &HashSet::new()), Some(QUAD));
    assert_eq!(hash(&sl, &insns[..3], &HashSet::new()), None, "under 4 code units");
}

#[test]
fn fid_db_record() {
    let files = default_files();
    if files.is_empty() {
        eprintln!("no Ghidra Function ID databases (set GHIDRA_RS_FID): skipped");
        return;
    }
    let found = files.iter().any(|f| {
        let Some(db) = FidDb::open_for(f, "x86:LE:32:default", "windows").unwrap() else { return false };
        let hit = db.by_full_hash(QUAD.full).any(|r| {
            db.strings[&r.name] == "@__security_check_cookie@4" && r.specific == QUAD.specific && r.code_units == 3
        });
        hit
    });
    assert!(found, "@__security_check_cookie@4 not found by its full hash");
}

// __vcrt_initialize_locks as linked into MxGame2021.exe (a 64-bit PE of Visual Studio 2019,
// SHA-1 5f2764eef6a63a24ea29c998e61f18fc455c785b) at 0x140002e64, with the calls as Java 12.3
// has them. It has REX prefixes, operands relative to RIP, a SIB byte and
// `INC dword ptr [RIP+x]`, whose /0 the decision tree tests and Java's mask leaves out.
const LOCKS: [(u64, &[u8], bool); 22] = [
    (0x140002e64, &[0x40, 0x53], false),
    (0x140002e66, &[0x48, 0x83, 0xec, 0x20], false),
    (0x140002e6a, &[0x33, 0xdb], false),
    (0x140002e6c, &[0x48, 0x8d, 0x15, 0xdd, 0xb2, 0x01, 0x00], false),
    (0x140002e73, &[0x45, 0x33, 0xc0], false),
    (0x140002e76, &[0x48, 0x8d, 0x0c, 0x9b], false),
    (0x140002e7a, &[0x48, 0x8d, 0x0c, 0xca], false),
    (0x140002e7e, &[0xba, 0xa0, 0x0f, 0x00, 0x00], false),
    (0x140002e83, &[0xe8, 0x9c, 0x10, 0x00, 0x00], true),
    (0x140002e88, &[0x85, 0xc0], false),
    (0x140002e8a, &[0x74, 0x11], false),
    (0x140002e8c, &[0xff, 0x05, 0xe6, 0xb2, 0x01, 0x00], false),
    (0x140002e92, &[0xff, 0xc3], false),
    (0x140002e94, &[0x83, 0xfb, 0x01], false),
    (0x140002e97, &[0x72, 0xd3], false),
    (0x140002e99, &[0xb0, 0x01], false),
    (0x140002e9b, &[0xeb, 0x07], false),
    (0x140002e9d, &[0xe8, 0x0a, 0x00, 0x00, 0x00], true),
    (0x140002ea2, &[0x32, 0xc0], false),
    (0x140002ea4, &[0x48, 0x83, 0xc4, 0x20], false),
    (0x140002ea8, &[0x5b], false),
    (0x140002ea9, &[0xc3], false),
];
// FidService.hashFunction of Java 12.3 on it (tools/ghidra/DumpFid.java)
const LOCKS_QUAD: Quad = Quad {
    code_units: 20,
    full: 0x2b34cc27caea9349_u64 as i64,
    specific_count: 7,
    specific: 0xde6bdeeff9e4cfb1_u64 as i64,
};

#[test]
fn fid_hash_x64() {
    let sl = Sleigh::load(&Sleigh::sla_path("x86-64")).unwrap();
    let mut insns: Vec<HashInsn> =
        LOCKS.iter().map(|&(addr, bytes, call)| HashInsn { addr, bytes, call, addresses: [&[], &[]] }).collect();
    // `LEA RDX,[RIP+0x1b2dd]`: its operand is the constant 0x14001e150, an address above 4 GB
    // that the instruction refers to, so it is not counted. Cut to 32 bits it is no reference
    insns[3].addresses = [&[0x4001e150], &[]];
    assert_eq!(hash(&sl, &insns, &HashSet::new()).map(|q| q.specific_count), Some(8));
    insns[3].addresses = [&[0x14001e150], &[]];
    assert_eq!(hash(&sl, &insns, &HashSet::new()), Some(LOCKS_QUAD));
    // hasRelocation: `MOV EDX,0xfa0` at 0x140002e7e has its constant in its bytes 1 to 4. A
    // relocation at one of them takes the constant out of the specific hash and its count; one
    // at the opcode does not
    let relocated = |at: u64| hash(&sl, &insns, &HashSet::from([at])).unwrap();
    assert_eq!(relocated(0x140002e7e), LOCKS_QUAD, "a relocation at the opcode");
    let first = relocated(0x140002e7f);
    assert_eq!((first.code_units, first.full, first.specific_count), (20, LOCKS_QUAD.full, 6));
    assert_ne!(first.specific, LOCKS_QUAD.specific);
    assert_eq!(relocated(0x140002e82), first, "a relocation at the last byte of the constant");
}

// FidFilter: the databases Function ID opens for a program
#[test]
fn fid_database_filter() {
    let libraries = |l: &[(&str, &str)]| -> Vec<(String, String)> {
        l.iter().map(|(id, metadata)| (id.to_string(), metadata.to_string())).collect()
    };
    let win64 = libraries(&[("x86:LE:64:default", "windows")]);
    assert_eq!(can_process(&win64, "x86:LE:64:default", "windows"), Ok(true));
    assert_eq!(can_process(&win64, "x86:LE:64:default", "clangwindows"), Ok(false));
    assert_eq!(can_process(&win64, "x86:LE:64:default", "gcc"), Ok(false));
    assert_eq!(can_process(&win64, "x86:LE:32:default", "windows"), Ok(false));
    // ProcessorSizeComparator: the variant of the language does not count
    assert_eq!(can_process(&win64, "x86:LE:64:compat32", "windows"), Ok(true));
    // no compiler spec at the first library of the language: every one, whatever follows
    let any = libraries(&[("x86:LE:64:default", ""), ("x86:LE:64:default", "windows")]);
    assert_eq!(can_process(&any, "x86:LE:64:default", "gcc"), Ok(true));
    // one at the first: a later library without one adds none
    let first = libraries(&[("x86:LE:64:default", "windows"), ("x86:LE:64:default", ""), ("x86:LE:64:default", "gcc")]);
    assert_eq!(can_process(&first, "x86:LE:64:default", "gcc"), Ok(true));
    assert_eq!(can_process(&first, "x86:LE:64:default", "clangwindows"), Ok(false));
    // source languages at every library: the program's are not ported; at one only, they do not count
    let sources = libraries(&[("x86:LE:64:default", "windows:c++")]);
    assert!(can_process(&sources, "x86:LE:64:default", "windows").is_err());
    assert_eq!(can_process(&sources, "x86:LE:64:default", "gcc"), Ok(false));
    let some = libraries(&[("x86:LE:64:default", "windows:c++"), ("x86:LE:64:default", "windows")]);
    assert_eq!(can_process(&some, "x86:LE:64:default", "windows"), Ok(true));
}

#[test]
fn fid_db_record_x64() {
    let files = default_files();
    if files.is_empty() {
        eprintln!("no Ghidra Function ID databases (set GHIDRA_RS_FID): skipped");
        return;
    }
    let mut found = false;
    for f in &files {
        // no database is for a 64-bit PE of clang, and none for both sizes
        assert!(FidDb::open_for(f, "x86:LE:64:default", "clangwindows").unwrap().is_none());
        let Some(db) = FidDb::open_for(f, "x86:LE:64:default", "windows").unwrap() else { continue };
        assert_eq!(db.can_process("x86:LE:32:default", "windows"), Ok(false), "{}", f.display());
        found |= db.by_full_hash(LOCKS_QUAD.full).any(|r| {
            db.strings[&r.name] == "__vcrt_initialize_locks" && r.specific == LOCKS_QUAD.specific && r.code_units == 20
        });
    }
    assert!(found, "__vcrt_initialize_locks not found by its full hash");
}

// A file that is no database, or a damaged one, is skipped with a warning that names it, and
// the databases of the program are read all the same.
#[test]
fn fid_damaged_database() {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("fid-damaged");
    std::fs::create_dir_all(&dir).unwrap();
    let mut files = vec![dir.join("garbage.fidbf")];
    std::fs::write(&files[0], b"not a database").unwrap();
    // the header of a buffer file (16 KB blocks) and one block behind it: of zeros (no table),
    // of 0x5a (a root outside the file), of 0xff (an empty buffer), and one whose master table
    // is a node with itself as its child
    for (name, fill, keys) in [("zeros", 0x00, 0), ("5a", 0x5a, 0x5a), ("ff", 0xff, 0xff), ("loop", 0x00, 1)] {
        let mut data = vec![fill; 2 * 16384];
        data[..8].copy_from_slice(&0x2f30312c34292c2a_i64.to_be_bytes());
        data[16..20].copy_from_slice(&1_i32.to_be_bytes());
        data[20..24].copy_from_slice(&16384_i32.to_be_bytes());
        data[16384 + 5 + 4] = keys; // the low byte of the key count of buffer 0
        files.push(dir.join(format!("damaged-{name}.fidbf")));
        std::fs::write(files.last().unwrap(), data).unwrap();
    }
    let damaged = files.len();
    files.extend(default_files());
    let (dbs, skipped) = open_all(&files, "x86:LE:32:default", "windows").unwrap();
    assert_eq!(skipped.len(), damaged, "{skipped:?}");
    for (f, warning) in files.iter().zip(&skipped) {
        assert!(warning.starts_with(&f.display().to_string()), "{warning}");
    }
    let own = |f: &&std::path::PathBuf| FidDb::open_for(f, "x86:LE:32:default", "windows").unwrap().is_some();
    assert_eq!(dbs.len(), files[damaged..].iter().filter(own).count());
}
