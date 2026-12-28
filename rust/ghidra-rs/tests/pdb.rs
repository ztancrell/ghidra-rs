//! The PDB reader (`ghidra_rs::pdb`, docs/ports/pdb.md) on samples of `tools/pdb-samples.sh`, built by clang
//! and lld-link: `tests/data/pdb`. The counts are those of `llvm-pdbutil dump` (`tools/pdb-check.sh`).

use ghidra_rs::pdb::symbols::{self, Place, Symbol};
use ghidra_rs::pdb::types::{Field, Type, UdtKind};
use ghidra_rs::pdb::{dump::dump, msf::Msf, Pdb};
use std::io::Read;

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
            }
            longest = longest.max(t.elapsed());
        }
        println!("{name}: {read} of {} read, the longest in {longest:?}", 5 * n);
        assert!(read > n && longest.as_secs() < 20);
    }
}
