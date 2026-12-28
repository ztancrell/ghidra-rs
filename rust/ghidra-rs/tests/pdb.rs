//! The PDB reader (`ghidra_rs::pdb`, docs/ports/pdb.md) on samples of `tools/pdb-samples.sh`, built by clang
//! and lld-link: `tests/data/pdb`. The counts are those of `llvm-pdbutil dump` (`tools/pdb-check.sh`).

use ghidra_rs::pdb::symbols::{self, Place, Symbol};
use ghidra_rs::pdb::types::{Field, Type, UdtKind};
use ghidra_rs::pdb::{applied::find, applied::Applied, dump::dump, msf::Msf, program, Pdb};
use std::io::Read;
use std::path::{Path, PathBuf};

fn data(name: &str) -> Vec<u8> {
    let path = format!("{}/tests/data/pdb/{name}", env!("CARGO_MANIFEST_DIR"));
    let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    if !name.ends_with(".gz") {
        return bytes;
    }
    let mut out = Vec::new();
    flate2::read::GzDecoder::new(&bytes[..]).read_to_end(&mut out).expect("a gzip file");
    out
}

#[test]
fn reads_every_record() {
    for (name, machine, types, symbols) in
        [("c1", 0x14c, 78, 173), ("cc1", 0x14c, 172, 306), ("cc1-64", 0x8664, 172, 306)]
    {
        let pdb = Pdb::read(&data(&format!("{name}.pdb.gz"))).unwrap();
        assert_eq!((pdb.machine, pdb.notes.len(), pdb.sections.len()), (machine, 0, 4), "{name}");
        let text = dump(&pdb);
        assert!(text.contains(&format!("# types: {types}, not known: 0, damaged: 0")), "{name}");
        assert!(text.contains(&format!("# symbols: {symbols}, not known: 0, damaged: 0")), "{name}");
    }
}

#[test]
fn reads_the_contents_of_records() {
    let pdb = Pdb::read(&data("c1.pdb.gz")).unwrap();
    let node = pdb.types.indices().find_map(|i| match pdb.types.get(i).unwrap() {
        Some(Type::Udt(u)) if u.name == "node" && !u.is_forward() => Some(u),
        _ => None,
    });
    let node = node.expect("the structure `node`");
    assert_eq!((node.kind, node.size, node.unique), (UdtKind::Struct, 64, None));
    let members: Vec<(u64, String)> = pdb
        .types
        .fields(node.fields)
        .unwrap()
        .into_iter()
        .filter_map(|f| match f {
            Field::Member { offset, name, .. } => Some((offset, name)),
            _ => None,
        })
        .collect();
    assert_eq!(members[..3], [(0, "next".into()), (4, "pos".into()), (12, "v".into())]);

    let functions: Vec<(String, u32)> = pdb
        .modules
        .iter()
        .flat_map(|m| m.records())
        .filter_map(|(_, kind, b)| match symbols::parse(kind, b).unwrap() {
            Some(Symbol::Function { name, at, .. }) => Some((name, pdb.address(at)?)),
            _ => None,
        })
        .collect();
    assert!(functions.contains(&("add".into(), 0x1190)), "{functions:x?}");
    assert_eq!(pdb.address(Place { section: 9, offset: 0 }), None);
    let lines = pdb.lines(&pdb.modules[0]).unwrap();
    assert!(lines.iter().any(|l| l.line == 14 && l.file.ends_with("c1a.c") && l.len == 9), "{lines:?}");
}

/// The container of Visual C++ 6 (`Msf200`): 16-bit page numbers, a directory listed in the header.
#[test]
fn reads_the_small_container() {
    let page = 0x400;
    let mut file = b"Microsoft C/C++ program database 2.00\r\n\x1aJG\0\0".to_vec();
    let mut put = |v: &[u8]| file.extend_from_slice(v);
    put(&(page as u32).to_le_bytes());
    put(&[1, 0, 5, 0]); // the free page map, the pages
                        // the directory: 2 streams of 5 and 0x401 bytes, on pages 3, 4 and 2
    put(&26u32.to_le_bytes());
    put(&[0; 4]);
    put(&1u16.to_le_bytes());
    let directory: Vec<u8> =
        [2u32, 5, 0, 0x401, 0].iter().flat_map(|w| w.to_le_bytes()).chain([3, 0, 4, 0, 2, 0]).collect();
    file.resize(page, 0);
    file.extend(&directory);
    file.resize(2 * page, 0);
    file.resize(3 * page, b'z');
    file.extend(b"hello");
    file.resize(4 * page, 0);
    file.resize(5 * page, b'y');
    let msf = Msf::open(&file).unwrap();
    assert_eq!(msf.len(), 2);
    assert_eq!(msf.stream(0).unwrap(), b"hello");
    let long = msf.stream(1).unwrap();
    assert_eq!((long.len(), long[0x3ff], long[0x400]), (0x401, b'y', b'z'));
    assert!(msf.stream(2).is_err());
}

/// The variants of a file with damage: cut at `cuts` places, and with one byte changed at `flips` places,
/// the first ones in the headers.
fn damaged(file: &[u8], cuts: usize, flips: usize) -> impl Iterator<Item = Vec<u8>> + '_ {
    let cut = (0..cuts).map(move |i| file[..file.len() * i / cuts].to_vec());
    let mut seed = 0x2545_f491u32;
    let flip = (0..flips).map(move |i| {
        // xorshift
        seed ^= seed << 13;
        seed ^= seed >> 17;
        seed ^= seed << 5;
        let at = if i < 64 { i } else { seed as usize % file.len() };
        let mut v = file.to_vec();
        v[at] ^= if seed & 0x100 == 0 { 0xff } else { 1 << (seed >> 9 & 7) };
        v
    });
    cut.chain(flip)
}

/// A damaged file is an error or a note. `PDB_DAMAGE=<n>`: n variants of each kind instead of 100.
#[test]
fn a_damaged_file_never_panics() {
    let n = std::env::var("PDB_DAMAGE").ok().and_then(|v| v.parse().ok()).unwrap_or(100);
    for name in ["c1.pdb.gz", "cc1.pdb.gz"] {
        let (mut read, mut longest) = (0, std::time::Duration::ZERO);
        for file in damaged(&data(name), n, 4 * n) {
            let t = std::time::Instant::now();
            if let Ok(pdb) = Pdb::read(&file) {
                read += 1;
                dump(&pdb);
                let applied = program::apply(&pdb, "sample.exe", 0x40_0000, &|a| a < 0x40_2000);
                applied.dump();
                let _ = Applied::new(&applied);
            }
            longest = longest.max(t.elapsed());
        }
        println!("{name}: {read} of {} read, the longest in {longest:?}", 5 * n);
        assert!(read > n && longest.as_secs() < 20);
    }
}

/// A sample with its PDB beside it, in a directory of its own.
fn sample(test: &str, name: &str) -> (PathBuf, PathBuf) {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("pdb-{test}"));
    std::fs::create_dir_all(&dir).unwrap();
    let (exe, pdb) = (dir.join(format!("{name}.exe")), dir.join(format!("{name}.pdb")));
    std::fs::write(&exe, data(&format!("{name}.exe"))).unwrap();
    std::fs::write(&pdb, data(&format!("{name}.pdb.gz"))).unwrap();
    (exe, pdb)
}

/// The PDB beside the program is taken where the GUID and the age are the program's, a named one always.
#[test]
fn finds_the_pdb_of_a_program() {
    let (exe, pdb) = sample("find", "c1");
    let program = data("c1.exe");
    let found = find(&exe, &program, None).unwrap().expect("the PDB beside the program");
    assert_eq!((&found.path, &found.warning), (&pdb, &None));

    std::fs::write(&pdb, data("cc1.pdb.gz")).unwrap();
    assert!(find(&exe, &program, None).unwrap().is_none(), "the PDB of another program");
    let named = find(&exe, &program, Some(&pdb)).unwrap().expect("the file the user names");
    assert!(named.warning.is_some_and(|w| w.starts_with("the program names the PDB ")));

    std::fs::write(&pdb, b"no PDB").unwrap();
    assert!(find(&exe, &program, None).unwrap().is_none());
    assert!(find(&exe, &program, Some(&pdb)).is_err());
}

/// The facts `analyze` writes for a sample, and the C the console prints with them.
fn analyzed(test: &str, name: &str, with_pdb: bool, functions: &[&str]) -> (String, String) {
    let (exe, pdb) = sample(test, name);
    if !with_pdb {
        std::fs::remove_file(pdb).unwrap();
    }
    let facts = exe.with_extension("facts");
    let mut run = std::process::Command::new(env!("CARGO_BIN_EXE_ghidra-rs"));
    let run = run.arg("analyze").arg(&exe).arg("--facts").arg(&facts).output().unwrap();
    assert!(run.status.success(), "{}", String::from_utf8_lossy(&run.stderr));
    let (mut console, mut c) = (ghidra_rs::console::Console::default(), Vec::new());
    console.command(&format!("load file {}", exe.display()), &mut c).unwrap();
    console.command(&format!("load facts {}", facts.display()), &mut c).unwrap();
    for f in functions {
        for command in [&format!("load addr {f}"), "decompile", "print C"] {
            console.command(command, &mut c).unwrap_or_else(|e| panic!("{f}: {command}: {e:?}"));
        }
    }
    (std::fs::read_to_string(facts).unwrap(), String::from_utf8(c).unwrap())
}

/// Names, namespaces, signatures, types and data of the PDB are in the facts, and in the C (Java 12.3's,
/// but for the numbers of the variables of `start`).
#[test]
fn the_facts_and_the_c_have_the_pdbs_symbols() {
    let (facts, c) = analyzed("c", "c1", true, &["0x4011d0", "0x401280"]);
    let record = |kind: &str| facts.lines().find(|l| l.starts_with(kind)).unwrap_or_default().to_string();
    assert!(record("func\t401050\t").contains(r#"name="make_point" size="8""#), "{}", record("func\t401050\t"));
    assert!(record("func\t4014e0\t").contains("noreturn=\"true\""), "{}", record("func\t4014e0\t"));
    assert!(facts.contains(r#"<type name="node" "#) && facts.contains(r#"<field name="weight" "#));
    assert!(facts.lines().any(|l| l.starts_with("data\t") && l.contains(r#"name="g_nodes""#)));
    assert!(c.contains("float scale(float param_1,uchar param_2)\n"), "{c}");
    for line in ["cVar1 = GREEN;", "g_nodes[local_8 + -1].next = g_nodes + local_8;", " = wide((longlong)("] {
        assert!(c.contains(line), "{line}: {c}");
    }

    let (facts, c) = analyzed("cpp", "cc1", true, &["0x401460", "0x4014a0"]);
    assert!(facts.contains("label\t4014a0\tgeo_circle_set") || facts.contains("label\t401460\tgeo_circle_set"));
    let set = "void __thiscall geo::circle::set(circle *this,int param_1)\n\n{\n  this->r_ = param_1;\n  return;\n}";
    let add = "vec * __thiscall geo::vec::operator+=(vec *this,vec *param_1)\n\n{\n  this->x = param_1->x + this->x;\n";
    assert!(c.contains(set) && c.contains(add), "{c}");

    let (facts, _) = analyzed("none", "c1", false, &[]);
    assert!(!facts.contains("make_point") && !facts.contains(r#"<type name="node" "#));
}
