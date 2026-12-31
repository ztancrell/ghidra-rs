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
                let _ = Applied::new(&applied, 4);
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
    assert!(named.warning.is_some_and(|w| w.contains("another program's PDB")));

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
    let c = printed(&exe, &facts, functions);
    (std::fs::read_to_string(facts).unwrap(), c)
}

/// The C of functions with the facts of a program.
fn printed(exe: &Path, facts: &Path, functions: &[&str]) -> String {
    let (mut console, mut c) = (ghidra_rs::console::Console::default(), Vec::new());
    console.command(&format!("load file {}", exe.display()), &mut c).unwrap();
    console.command(&format!("load facts {}", facts.display()), &mut c).unwrap();
    for f in functions {
        for command in [&format!("load addr {f}"), "decompile", "print C"] {
            console.command(command, &mut c).unwrap_or_else(|e| panic!("{f}: {command}: {e:?}"));
        }
    }
    String::from_utf8(c).unwrap()
}

/// A 64-bit program has the functions and names of its PDB (Java 12.3's).
#[test]
fn a_64_bit_program_has_the_names() {
    let (exe, _) = sample("wide", "cc1-64");
    let csv = exe.with_extension("csv");
    let mut run = std::process::Command::new(env!("CARGO_BIN_EXE_ghidra-rs"));
    let run = run.arg("analyze").arg(&exe).arg("--functions").arg(&csv).output().unwrap();
    let said = String::from_utf8_lossy(&run.stderr);
    assert!(run.status.success() && !said.contains("PDB"), "{said}");
    let functions = std::fs::read_to_string(csv).unwrap();
    assert_eq!(functions.lines().count(), 1 + 28);
    for (at, name) in [
        ("1000", "use"),
        ("1310", "_anon_84B8AF99::hidden::twice"),
        ("1330", "geo::circle::`vcall'{0,{flat}}'_}'"),
        ("1590", "array_of<geo::vec,2>::at"),
    ] {
        let line = functions.lines().find(|l| l.starts_with(&format!("0x14000{at},"))).unwrap_or_default();
        assert!(line.contains(&format!("\"{name}\"")), "{at}: {line}");
    }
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

/// A PDB made record by record, for `c1.exe`: a module with functions, global symbols.
#[derive(Default)]
struct Maker {
    types: Vec<Vec<u8>>,
    symbols: Vec<u8>,
    /// how many modules have those symbols
    modules: usize,
    globals: Vec<u8>,
    offsets: Vec<u32>,
    /// for a 64-bit program
    wide: bool,
}

/// A record: its length, its kind and its parts, padded to a multiple of 4 as `LF_PAD` does it.
fn record(kind: u16, parts: &[&[u8]]) -> Vec<u8> {
    let mut body = [&kind.to_le_bytes()[..], &parts.concat()].concat();
    while !(body.len() + 2).is_multiple_of(4) {
        body.push(0xf0 + (4 - (body.len() + 2) % 4) as u8);
    }
    [&(body.len() as u16).to_le_bytes()[..], &body].concat()
}

fn text(name: &str) -> Vec<u8> {
    [name.as_bytes(), &[0]].concat()
}

impl Maker {
    fn add(&mut self, kind: u16, parts: &[&[u8]]) -> u32 {
        self.types.push(record(kind, parts));
        0xfff + self.types.len() as u32
    }

    /// The members of a structure: type, offset, name.
    fn members(&mut self, members: &[(u32, u16, &str)]) -> u32 {
        let one = |m: &(u32, u16, &str)| {
            let mut m = [&[0x0d, 0x15, 3, 0][..], &m.0.to_le_bytes(), &m.1.to_le_bytes(), &text(m.2)].concat();
            while m.len() % 4 != 0 {
                m.push(0xf0 + (4 - m.len() % 4) as u8);
            }
            m
        };
        let members: Vec<u8> = members.iter().flat_map(one).collect();
        self.add(0x1203, &[&members])
    }

    /// A structure of `size` bytes; without members a forward reference.
    fn structure(&mut self, name: &str, size: u16, members: u32) -> u32 {
        let forward = if members == 0 { 0x80u16 } else { 0 };
        let parts = [&[0; 2][..], &forward.to_le_bytes(), &members.to_le_bytes(), &[0; 8], &size.to_le_bytes()];
        self.add(0x1505, &[&parts.concat(), &text(name)])
    }

    fn pointer(&mut self, to: u32) -> u32 {
        self.add(0x1002, &[&to.to_le_bytes(), &(if self.wide { 0x1_000cu32 } else { 0x800a }).to_le_bytes()])
    }

    fn function(&mut self, convention: u8, params: &[u32]) -> u32 {
        let list: Vec<u8> = params.iter().flat_map(|p| p.to_le_bytes()).collect();
        let list = self.add(0x1201, &[&(params.len() as u32).to_le_bytes(), &list]);
        self.add(0x1008, &[&0x74u32.to_le_bytes(), &[convention, 0, 0, 0], &list.to_le_bytes()])
    }

    /// `S_GPROC32` at an offset of `.text`.
    fn code(&mut self, name: &str, offset: u32, ty: u32) {
        let place = [&ty.to_le_bytes()[..], &offset.to_le_bytes(), &[1, 0, 0]].concat();
        self.symbols.extend(record(0x1110, &[&[0; 12], &4u32.to_le_bytes(), &[0; 8], &place, &text(name)]));
        self.modules = 1;
    }

    fn file(&self) -> Vec<u8> {
        const PAGE: usize = 0x1000;
        let words = |w: &[u32]| w.iter().flat_map(|x| x.to_le_bytes()).collect::<Vec<u8>>();
        let info = [words(&[20000404, 1, 1]), vec![7; 16]].concat();
        let mut types = words(&[20040203, 56, 0x1000, 0x1000 + self.types.len() as u32]);
        types.resize(56, 0);
        types.extend(self.types.concat());
        let symbols = [vec![4, 0, 0, 0], self.symbols.clone()].concat();
        let module =
            [&[0; 34][..], &[5, 0], &(symbols.len() as u32).to_le_bytes(), &[0; 24], &text("a"), &text("b")].concat();
        let modules = module.repeat(self.modules);
        let hash: Vec<u32> = self.offsets.iter().flat_map(|o| [o + 1, 1]).collect();
        let hash = words(&[&[u32::MAX, 0, 4 * hash.len() as u32, 0], &hash[..]].concat());
        // the header of `.text`, at stream 8
        let mut section = b".text\0\0\0".to_vec();
        section.extend(words(&[0x2000, 0x1000]));
        section.resize(40, 0);
        let mut debug = words(&[u32::MAX, 19990903, 1]);
        debug.extend([7u16, 0, 0xffff, 0, 6, 0].iter().flat_map(|x| x.to_le_bytes()));
        debug.extend(words(&[modules.len() as u32, 0, 0, 0, 0, 0, 22, 0]));
        let machine = if self.wide { [0x64, 0x86] } else { [0x4c, 1] };
        debug.extend([0, 0, machine[0], machine[1], 0, 0, 0, 0]);
        debug.extend(modules);
        debug.extend([0xffffu16, 0xffff, 0xffff, 0xffff, 0xffff, 8].iter().flat_map(|x| x.to_le_bytes()));
        debug.extend([0xff; 10]);
        let streams = [vec![], info, types, debug, vec![], symbols, self.globals.clone(), hash, section];

        let mut file = vec![0; 3 * PAGE];
        let mut put = |s: &[u8]| -> Vec<u32> {
            let first = file.len() / PAGE;
            file.extend(s);
            file.resize(file.len().next_multiple_of(PAGE), 0);
            (first..file.len() / PAGE).map(|p| p as u32).collect()
        };
        let mut directory = vec![streams.len() as u32];
        directory.extend(streams.iter().map(|s| s.len() as u32));
        streams.iter().for_each(|s| directory.extend(put(s)));
        let directory = words(&directory);
        let list = put(&directory);
        let list = put(&words(&list));
        let pages = (file.len() / PAGE) as u32;
        let header = words(&[&[PAGE as u32, 1, pages, directory.len() as u32, 0], &list[..]].concat());
        let header = [&b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0"[..], &header].concat();
        file[..header.len()].copy_from_slice(&header);
        file
    }

    fn applied(&self) -> program::Program {
        let pdb = Pdb::read(&self.file()).unwrap();
        program::apply(&pdb, "t.pdb", 0x40_0000, &|a| (0x40_1000..0x40_3000).contains(&a))
    }

    /// The lines of the types of a name, without the name.
    fn dumped(&self, name: &str) -> Vec<String> {
        let start = format!("T /t.pdb/{name}\t");
        self.applied().dump().lines().filter_map(|l| Some(l.strip_prefix(&start)?.to_string())).collect()
    }
}

const INT: u32 = 0x74;

/// Every structure has its id before any has its members (`MultiphaseDataTypeResolver`).
#[test]
fn types_that_lead_to_one_another_are_whole() {
    let mut m = Maker::default();
    // struct List { Node *head; int n; }; struct Node { Node *next; int v; };
    let node = m.structure("Node", 0, 0);
    let to_node = m.pointer(node);
    let list = m.members(&[(to_node, 0, "head"), (INT, 4, "n")]);
    m.structure("List", 8, list);
    let fields = m.members(&[(to_node, 0, "next"), (INT, 4, "v")]);
    m.structure("Node", 8, fields);
    // struct A { B *b; int x; }; struct B { char c; A a; };
    let b = m.structure("B", 0, 0);
    let to_b = m.pointer(b);
    let fields = m.members(&[(to_b, 0, "b"), (INT, 4, "x")]);
    let a = m.structure("A", 8, fields);
    let fields = m.members(&[(0x70, 0, "c"), (a, 4, "a")]);
    m.structure("B", 12, fields);
    assert_eq!(m.dumped("Node"), ["struct len=8 align=4 | 0:4:next:/t.pdb/Node * | 4:4:v:/int"]);
    assert_eq!(m.dumped("List"), ["struct len=8 align=4 | 0:4:head:/t.pdb/Node * | 4:4:n:/int"]);
    assert_eq!(m.dumped("B"), ["struct len=12 align=4 | 0:1:c:/char | 4:8:a:/t.pdb/A"]);

    // a chain of classes longer than any depth that was allowed, the last record the first of the chain
    let mut m = Maker::default();
    for i in 0..400 {
        let next = m.structure(&format!("C{}", i + 1), 0, 0);
        let next = m.pointer(next);
        let fields = m.members(&[(next, 0, "next")]);
        m.structure(&format!("C{i}"), 4, fields);
    }
    let dump = m.applied().dump();
    for i in 0..400 {
        assert!(dump.contains(&format!("T /t.pdb/C{i}\tstruct len=4 align=4 | 0:4:next:/t.pdb/C{} *\n", i + 1)), "{i}");
    }
}

/// Two types of one name, and two functions whose types have the same short names (`.conflict`).
#[test]
fn types_of_one_name_are_apart() {
    let mut m = Maker::default();
    let first = m.members(&[(INT, 0, "a")]);
    let forward = m.structure("State", 0, 0);
    let one = m.structure("State", 4, first);
    let second = m.members(&[(INT, 0, "a"), (INT, 4, "b")]);
    m.structure("State", 8, second);
    // the same again: no third
    let again = m.members(&[(INT, 0, "a")]);
    let same = m.structure("State", 4, again);
    let holder = m.members(&[(one, 0, "s"), (same, 4, "t")]);
    m.structure("Holder", 8, holder);
    assert_eq!(m.dumped("State"), ["struct len=4 align=4 | 0:4:a:/int"]);
    assert_eq!(m.dumped("State.conflict"), ["struct len=8 align=4 | 0:4:a:/int | 4:4:b:/int"]);
    assert_eq!(m.dumped("State.conflict1"), [""; 0]);
    assert_eq!(m.dumped("Holder"), ["struct len=8 align=4 | 0:4:s:/t.pdb/State | 4:4:t:/t.pdb/State"]);

    let to_state = m.pointer(forward);
    let item = m.structure("b::State", 4, first);
    let to_item = m.pointer(item);
    let (fa, fb) = (m.function(0, &[to_state]), m.function(0, &[to_item]));
    m.code("fa", 0x190, fa);
    m.code("fb", 0x1d0, fb);
    let of = |name: &str| m.dumped(&format!("!_anon_funcs_/_func___cdecl_int_State_ptr{name}"));
    assert_eq!(of(""), ["funcdef cc=__cdecl ret=/int | :/t.pdb/State *"]);
    assert_eq!(of(".conflict"), ["funcdef cc=__cdecl ret=/int | :/t.pdb/b/State *"]);
    let applied = Applied::new(&m.applied(), 4).unwrap();
    let signature = |a: u64| applied.functions[&a].signature.clone().unwrap().unwrap();
    assert_ne!(signature(0x40_1190), signature(0x40_11d0));
}

#[test]
fn small_forms_are_as_java_has_them() {
    let mut m = Maker::default();
    // enum Small : short { NONE = -1 }, in the record of Visual Studio 2019 as well
    let values = m.add(0x1203, &[&[2, 0x15, 3, 0, 1, 0x80, 0xff, 0xff], &text("NONE")]);
    m.add(0x1507, &[&[1, 0, 0, 0], &0x72u32.to_le_bytes(), &values.to_le_bytes(), &text("Small")]);
    m.add(0x160b, &[&[0, 0, 0, 0], &0x68u32.to_le_bytes(), &values.to_le_bytes(), &text("Newer")]);
    assert_eq!(
        (m.dumped("Small"), m.dumped("Newer")),
        (vec!["enum len=2 vals=NONE=-1".into()], vec!["enum len=1 vals=NONE=-1".into()])
    );
    let members = m.members(&[(INT, 0, "a")]);
    m.add(0x160c, &[&[0; 4], &members.to_le_bytes(), &[0; 8], &[0, 0, 4, 0], &text("Face")]);
    assert_eq!(m.dumped("Face"), ["struct len=4 align=4 | 0:4:a:/int"]);

    // a lone argument without a type: `()` of C is a variable argument list, not in a near stdcall (7)
    let (c, std) = (m.function(0, &[0]), m.function(7, &[0]));
    m.code("c", 0x190, c);
    m.code("std", 0x1d0, std);
    let p = m.applied();
    let varargs = |a: u64| match &p.archive.types[&p.functions[&a].signature.unwrap()].kind {
        ghidra_rs::gdt::Kind::FunctionDef { params, varargs, .. } => (params.len(), *varargs),
        k => panic!("{k:?}"),
    };
    assert_eq!((varargs(0x40_1190), varargs(0x40_11d0)), ((0, true), (0, false)));
}

/// A program with a PDB and RTTI: the sizes and names of the data as Java 12.3 has them, where the symbols and
/// types of both meet (`tools/corpus/pdb/rtti.cpp`; docs/ports/pdb.md, "With RTTI").
#[test]
fn rtti_data_has_the_names_java_ends_with() {
    let (facts, _) = analyzed("rtti", "rtti", true, &[]);
    let between = |s: &str, a: &str, b: &str| Some(s.split_once(a)?.1.split_once(b)?.0.replace("&apos;", "'"));
    let namespace = |id: &str| {
        let line = facts.lines().find_map(|l| l.strip_prefix(&format!("ns\t{}\t", id.trim_start_matches("0x"))));
        let vals = line.unwrap_or_default().split("</val>").filter_map(|v| Some(v.split_once("\">")?.1));
        vals.map(|v| format!("{v}::")).collect::<String>()
    };
    for (at, size, name) in [
        // a C symbol there: alone, and beside the mangled one
        ("402000", 4, "Last::RTTI_Base_Class_Array"),
        ("402020", 20, "shape::Box::`RTTI_Complete_Object_Locator'{for_`shape::Root'}"),
        ("402018", 4, "PTR_00402018"),
        // the PDB has `shape::Side::`vftable'` too
        ("402158", 4, "shape::Side::`vftable'"),
        // read as 4 bytes, and typed `int[2]` over the meta pointer behind it
        ("4021d0", 1, "before"),
        ("4021d4", 4, "shape::Root::vftable_meta_ptr"),
        // pointers have the names of what they point to
        ("4021e0", 4, "PTR_struct_Last_`RTTI_Type_Descriptor'_004021e0"),
        ("4021e4", 4, "PTR_RTTI_Type_Descriptor_004021e4"),
        ("4021e8", 4, "PTR_`RTTI_Complete_Object_Locator'{for_`shape::Root'}_004021e8"),
        ("4021ec", 4, "PTR_RTTI_Base_Class_Array_004021ec"),
        ("4021f0", 4, "PTR_behind_004021f0"),
        ("4021f4", 4, "PTR_`vftable'_004021f4"),
        // the zero word behind a vftable
        ("402204", 4, "behind"),
        ("402208", 4, "after"),
        // type descriptors: the PDB's name in the class, and out of it; `typed` beside the mangled one
        ("403020", 8, "shape::Root::`RTTI_Type_Descriptor'"),
        ("403040", 8, "shape::Side::RTTI_Type_Descriptor"),
        ("403080", 8, "struct_Last_`RTTI_Type_Descriptor'"),
    ] {
        let line = facts.lines().find(|l| l.starts_with(&format!("data\t{at}\t"))).unwrap_or_default();
        let ns = between(line, "<doc id=\"", "\"").map(|id| namespace(&id)).unwrap_or_default();
        let found = ns + &between(line, " name=\"", "\"").unwrap_or_default();
        assert_eq!((line.split('\t').nth(2), found.as_str()), (Some(size.to_string().as_str()), name), "{line}");
    }
}

/// A line end or a tab in a name would make records of its own in the facts.
#[test]
fn a_name_has_no_control_characters() {
    let mut m = Maker::default();
    let f = m.function(0, &[]);
    m.code("f\nfunc\t401000", 0x190, f);
    let field = m.members(&[(INT, 0, "a\nlabel\t1")]);
    m.structure("S\r\n", 4, field);
    let dump = m.applied().dump();
    assert!(dump.contains("f_func_401000") && dump.contains("T /t.pdb/S__\tstruct len=4 align=4 | 0:4:a_label_1:/int"));
}

/// Small files that stand for much: none makes a big program, and none recurses.
#[test]
fn a_small_file_makes_no_big_program() {
    let chain = |m: &mut Maker, n: u32, by_value: bool| {
        let mut last = INT;
        for i in 0..n {
            let fields = m.members(&[(last, 0, "m")]);
            last = m.structure(&format!("S{i}"), 4, fields);
            if !by_value {
                last = m.pointer(last);
            }
        }
        let f = m.function(0, &[last]);
        m.code("f", 0x190, f);
    };
    type Make<'a> = &'a dyn Fn(&mut Maker);
    let cases: [(&str, Make); 9] = [
        ("pointers in one another", &|m| {
            let last = (0..100_000).fold(INT, |to, _| m.pointer(to));
            let f = m.function(0, &[last]);
            m.code("f", 0x190, f);
        }),
        ("arrays in one another", &|m| {
            (0..100_000).fold(INT, |of, _| m.add(0x1503, &[&of.to_le_bytes(), &INT.to_le_bytes(), &[4, 0, 0]]));
        }),
        ("names that double", &|m| {
            let last = (0..40).fold(INT, |f, _| m.function(0, &[f, f]));
            m.code("f", 0x190, last);
        }),
        ("a list of members in many structures", &|m| {
            let names: Vec<String> = (0..4000).map(|i| format!("m{i}")).collect();
            let list: Vec<_> = names.iter().enumerate().map(|(i, n)| (0x70, i as u16, n.as_str())).collect();
            let list = m.members(&list);
            (0..2000).for_each(|i| {
                m.structure(&format!("s{i}"), 4000, list);
            });
        }),
        ("modules of one stream", &|m| {
            m.symbols = vec![0; 400_000];
            m.modules = 12_000;
        }),
        ("a symbol many times", &|m| {
            m.globals = record(0x1108, &[&INT.to_le_bytes(), &text(&"x".repeat(60_000))]);
            m.offsets = vec![0; 100_000];
        }),
        ("parameters of many functions", &|m| {
            let list: Vec<u8> = (0..15_000).flat_map(|_| INT.to_le_bytes()).collect();
            let list = m.add(0x1201, &[&15_000u32.to_le_bytes(), &list]).to_le_bytes();
            for i in 0..5000u32 {
                let f = m.add(0x1008, &[&INT.to_le_bytes(), &[0; 4], &list]);
                m.code("f", i, f);
            }
        }),
        ("structures in one another", &|m| chain(m, 50_000, true)),
        ("classes that lead to one another", &|m| chain(m, 50_000, false)),
    ];
    for (what, make) in cases {
        let mut m = Maker::default();
        make(&mut m);
        let (t, file) = (std::time::Instant::now(), m.file());
        let pdb = Pdb::read(&file).unwrap();
        let p = program::apply(&pdb, "t.pdb", 0x40_0000, &|a| (0x40_1000..0x40_3000).contains(&a));
        let applied = Applied::new(&p, 4).unwrap();
        let texts = applied.functions.values().filter_map(|f| f.signature.as_ref()?.as_ref().ok());
        let size: usize = texts.chain(applied.types.values().flatten()).map(String::len).sum();
        println!("{what}: {} bytes, {size} of text in {:?}, {:?}", file.len(), t.elapsed(), p.skipped);
        assert!(size < 200_000_000 && t.elapsed().as_secs() < 20, "{what}: {size} of text in {:?}", t.elapsed());
    }

    // the facts of a chain are read without a recursion for each class
    for by_value in [false, true] {
        let mut m = Maker::default();
        chain(&mut m, 20_000, by_value);
        let (exe, facts) = with_named(if by_value { "nest" } else { "chain" }, &m.file());
        if by_value {
            // the decompiler refuses the parameter by name, once the types are read
            let (mut console, mut c) = (ghidra_rs::console::Console::default(), Vec::new());
            for line in [&format!("load file {}", exe.display()), &format!("load facts {}", facts.display())] {
                console.command(line, &mut c).unwrap();
            }
            console.command("load addr 0x401190", &mut c).unwrap();
            let _ = console.command("decompile", &mut c);
            let c = String::from_utf8(c).unwrap();
            assert!(c.contains("Decompiling f"), "{c}");
        } else {
            let c = printed(&exe, &facts, &["0x401190"]);
            assert!(c.contains("int __cdecl f(S19999 "), "{c}");
        }
    }
}

/// The program and the facts of `c1.exe` with a PDB the user names.
fn with_named(test: &str, pdb: &[u8]) -> (PathBuf, PathBuf) {
    sample_with_named(test, "c1", pdb)
}

fn sample_with_named(test: &str, name: &str, pdb: &[u8]) -> (PathBuf, PathBuf) {
    let (exe, _) = sample(test, name);
    let (named, facts) = (exe.with_file_name("t.pdb"), exe.with_extension("facts"));
    std::fs::write(&named, pdb).unwrap();
    let mut run = std::process::Command::new(env!("CARGO_BIN_EXE_ghidra-rs"));
    let run = run.arg("analyze").arg(&exe).arg("--pdb").arg(&named).arg("--facts").arg(&facts).output().unwrap();
    let said = String::from_utf8_lossy(&run.stderr);
    assert!(run.status.success() && said.contains("applied because --pdb names it"), "{said}");
    (exe, facts)
}

/// The data of a 64-bit program's PDB is in the facts with its whole length: a pointer has 8 bytes.
#[test]
fn the_data_of_a_64_bit_program_has_its_length() {
    let mut m = Maker { wide: true, modules: 1, ..Maker::default() };
    let pointer = m.pointer(INT);
    let table = m.add(0x1503, &[&pointer.to_le_bytes(), &INT.to_le_bytes(), &80u16.to_le_bytes(), &[0]]);
    let fields = m.members(&[(pointer, 0, "p"), (INT, 8, "n")]);
    let structure = m.structure("Pair", 24, fields);
    for (ty, offset, name) in [(table, 0x1000u32, "g_table"), (pointer, 0x1050, "g_one"), (structure, 0x1060, "g_pair")]
    {
        let place = [&ty.to_le_bytes()[..], &offset.to_le_bytes(), &[1, 0]].concat();
        m.symbols.extend(record(0x110d, &[&place, &text(name)]));
    }
    let (_, facts) = sample_with_named("wide-data", "cc1-64", &m.file());
    let facts = std::fs::read_to_string(facts).unwrap();
    for (at, size, name) in [("140002000", 80, "g_table"), ("140002050", 8, "g_one"), ("140002060", 24, "g_pair")] {
        let line = facts.lines().find(|l| l.starts_with(&format!("data\t{at}\t"))).unwrap_or_default();
        assert!(
            line.starts_with(&format!("data\t{at}\t{size}\t")) && line.contains(&format!("name=\"{name}\"")),
            "{line}"
        );
    }
    assert!(!facts.lines().any(|l| l.starts_with("underived\t") && l.contains("\tdata\t")), "{facts}");
}

/// The options that go with a PDB: names in `--functions`, none with `--store`, and a call fixup.
#[test]
fn every_output_has_the_pdb() {
    let (facts, c) = analyzed("cc2", "cc2", true, &["0x401000", "0x401070", "0x4010a0"]);
    assert!(facts.contains("<inject>security_check_cookie</inject></prototype></function>"));
    // Java 12.3's
    assert!(c.contains("for (pNVar1 = param_1->head; pNVar1 != (Node *)0x0; pNVar1 = pNVar1->next) {"), "{c}");
    assert!(c.contains("  return cookie + param_1;\n") && c.contains("  param_1->w = 2;\n"), "{c}");

    let (exe, pdb) = sample("functions", "cc2");
    let csv = exe.with_extension("csv");
    let run = |more: &[&std::ffi::OsStr]| {
        let mut run = std::process::Command::new(env!("CARGO_BIN_EXE_ghidra-rs"));
        run.arg("analyze").arg(&exe).args(more).output().unwrap()
    };
    assert!(run(&["--functions".as_ref(), csv.as_ref()]).status.success());
    let csv = std::fs::read_to_string(csv).unwrap();
    assert!(csv.contains("\"walk\",0,0") && csv.contains("\"__security_check_cookie\",0,0"), "{csv}");
    let store = exe.with_extension("store");
    let both = run(&["--store".as_ref(), store.as_ref(), "--pdb".as_ref(), pdb.as_ref()]);
    let said = String::from_utf8_lossy(&both.stderr).into_owned();
    assert!(!both.status.success() && said.contains("--pdb and --store: give one"), "{said}");
    let beside = run(&["--store".as_ref(), store.as_ref()]);
    assert!(String::from_utf8_lossy(&beside.stderr).contains("not loaded: with --store"));
}

/// `analyze` with a damaged PDB, and `load facts` of what it writes: an error at worst. `PDB_DAMAGE=<n>`: n
/// variants of each kind instead of 2.
#[test]
fn facts_with_a_damaged_file_load() {
    let n = std::env::var("PDB_DAMAGE").ok().and_then(|v| v.parse().ok()).unwrap_or(2);
    let (exe, _) = sample("damaged", "cc2");
    let (named, facts) = (exe.with_file_name("t.pdb"), exe.with_extension("facts"));
    let (mut wrote, mut loaded) = (0, 0);
    for file in damaged(&data("cc2.pdb.gz"), n, 65 + 4 * n).skip(n + 60) {
        std::fs::write(&named, file).unwrap();
        let mut run = std::process::Command::new(env!("CARGO_BIN_EXE_ghidra-rs"));
        let run = run.arg("analyze").arg(&exe).arg("--pdb").arg(&named).arg("--facts").arg(&facts).output().unwrap();
        let said = String::from_utf8_lossy(&run.stderr);
        assert!(matches!(run.status.code(), Some(0 | 1)) && !said.contains("panicked"), "{said}");
        if run.status.success() {
            wrote += 1;
            let (mut console, mut c) = (ghidra_rs::console::Console::default(), Vec::new());
            let commands = [format!("load file {}", exe.display()), format!("load facts {}", facts.display())];
            let mut ok = commands.iter().all(|line| console.command(line, &mut c).is_ok());
            for a in ["0x401000", "0x4010a0"] {
                ok &= [&format!("load addr {a}"), "decompile", "print C"]
                    .iter()
                    .all(|line| console.command(line, &mut c).is_ok());
            }
            loaded += usize::from(ok);
        }
    }
    println!("{wrote} written, {loaded} loaded and printed");
    assert!(loaded > 0);
}

/// Two structures that are the same but for the form of a pointer to `void`: a record, or the number the
/// primitive types have for it (0x0403).
#[test]
fn a_pointer_to_a_primitive_has_two_forms() {
    let mut m = Maker::default();
    let to_void = m.pointer(3);
    for form in [0x0403, to_void] {
        let table = m.pointer(form);
        let members = m.members(&[(table, 0, "vtable"), (form, 4, "data")]);
        m.structure("Stream", 8, members);
    }
    assert_eq!(m.dumped("Stream"), ["struct len=8 align=4 | 0:4:vtable:/void * * | 4:4:data:/void *"]);
    assert_eq!(m.dumped("Stream.conflict"), [""; 0]);
}

/// A list of members that goes on in itself takes no more than its place.
#[test]
fn a_list_in_itself_leaves_the_rest() {
    let mut m = Maker::default();
    let own = 0x1000u32.to_le_bytes();
    assert_eq!(m.add(0x1203, &[&[0x04, 0x14, 0, 0], &own]), 0x1000);
    m.structure("Bad", 4, 0x1000);
    let members = m.members(&[(INT, 0, "a"), (INT, 4, "b")]);
    m.structure("Good", 8, members);
    assert_eq!(m.dumped("Good"), ["struct len=8 align=4 | 0:4:a:/int | 4:4:b:/int"]);
    assert_eq!(m.applied().skipped, [("damaged field list".to_string(), 1)].into());
}

/// A `__thiscall` function type without a class: `this` is a `void *`.
#[test]
fn this_without_a_class_is_a_void_pointer() {
    let mut m = Maker::default();
    let f = m.function(0x0b, &[INT]);
    m.code("f", 0x190, f);
    let applied = Applied::new(&m.applied(), 4).unwrap();
    let text = applied.functions[&0x40_1190].signature.clone().unwrap().unwrap();
    let this = text.split("name=\"this\"").nth(1).and_then(|t| t.split("</symbol>").next()).unwrap();
    assert!(this.contains("metatype=\"ptr\"") && this.contains("void"), "{this}");
}

/// The C of a function in a console, or why there is none.
fn c_of(console: &mut ghidra_rs::console::Console, addr: &str) -> Result<String, String> {
    let mut out = Vec::new();
    for line in [&*format!("load addr {addr}"), "decompile"] {
        console.command(line, &mut out).map_err(|e| format!("{e:?}"))?;
    }
    let before = String::from_utf8(std::mem::take(&mut out)).unwrap();
    if before.contains("ERROR") {
        return Err(before);
    }
    console.command("print C", &mut out).map_err(|e| format!("{e:?}"))?;
    Ok(String::from_utf8(out).unwrap())
}

/// The sample `cc2` with other fields in the record of `Opaque` (4 bytes), and other types for `cookie` and
/// for what `nop` returns, which is `cookie`. `guarded` is `int guarded(int x) { cookie = x; return x; }` here.
fn with_opaque(test: &str, fields: &str, cookie: &str, nop: &str) -> (PathBuf, PathBuf) {
    let (facts, _) = analyzed(test, "cc2", true, &[]);
    let (exe, _) = sample(test, "cc2");
    let mut code = data("cc2.exe");
    let at = 0x400 + 0x70; // 0x401070
    assert_eq!(code[at..at + 3], [0x56, 0x8b, 0x35]);
    code[at..at + 10].copy_from_slice(&[0x8b, 0x44, 0x24, 4, 0xa3, 0, 0x30, 0x40, 0, 0xc3]);
    std::fs::write(&exe, code).unwrap();
    let change = |facts: &str, record: &str, from: &str, to: &str, new: &str| {
        let line = facts.lines().find(|l| l.contains(record)).unwrap_or_else(|| panic!("{record}"));
        let start = line.find(from).unwrap();
        let end = start + line[start..].find(to).unwrap() + to.len();
        facts.replacen(line, &format!("{}{new}{}", &line[..start], &line[end..]), 1)
    };
    let facts = change(&facts, "<type name=\"Opaque\" ", "<field ", "</field>", fields);
    let facts = change(&facts, " name=\"cookie\" ", "<type ", "/>", cookie);
    let facts = change(&facts, " name=\"nop\" ", "<type ", "/>", nop);
    let path = exe.with_extension("other");
    std::fs::write(&path, facts).unwrap();
    (exe, path)
}

/// Data that `analyze --facts` names as not derived (`underived <first> data <last>`, of a 64-bit program): a
/// function that reads any address of it, or has its address, fails; one that does not is as before.
#[test]
fn data_that_is_not_derived_fails() {
    let (facts, _) = analyzed("underived", "cc2", true, &[]);
    let (exe, _) = sample("underived", "cc2");
    // `g2`, 64 bytes at 0x403040
    let line = facts.lines().find(|l| l.starts_with("data\t403040\t64\t")).unwrap();
    let path = exe.with_extension("other");
    std::fs::write(&path, facts.replacen(line, "underived\t403040\tdata\t40307f", 1)).unwrap();
    // MOV EAX,[address]; MOV [0x403000],EAX; RET, and MOV dword ptr [0x403000],address; RET
    let read = |a: u8| [0xa1, a, 0x30, 0x40, 0, 0xa3, 0, 0x30, 0x40, 0, 0xc3];
    let point = |a: u8| [0xc7, 5, 0, 0x30, 0x40, 0, a, 0x30, 0x40, 0, 0xc3];
    // the last one goes on past the data
    for (code, fails) in
        [(read(0x10), false), (read(0x40), true), (read(0x48), true), (point(0x48), true), (read(0x7e), true)]
    {
        let mut program = data("cc2.exe");
        program[0x470..0x470 + code.len()].copy_from_slice(&code); // 0x401070
        std::fs::write(&exe, program).unwrap();
        let mut console = ghidra_rs::console::Console::default();
        for line in [format!("load file {}", exe.display()), format!("load facts {}", path.display())] {
            console.command(&line, &mut Vec::new()).unwrap();
        }
        let c = c_of(&mut console, "0x401070");
        let named = c.as_ref().is_err_and(|e| e.contains("the data at 0x403040 are not derived"));
        assert_eq!((c.is_err(), named), (fails, fails), "{code:x?}: {c:?}");
    }
}

const INT_XML: &str = "<type name=\"int\" id=\"0xc000000000000099\" metatype=\"int\" size=\"4\"/>";
const OPAQUE_XML: &str = "<typeref name=\"Opaque\" id=\"0x10001000000000a\"/>";

/// A structure that can't be read makes a function fail only where its C is not the same with one field in
/// the structure and with two. `same` passes a pointer to it, `nop` casts one to a number, `guarded` a number
/// to one. As an `int *` it can be a pointer to the one field.
#[test]
fn only_what_depends_on_an_unread_structure_fails() {
    let [pointer, int_pointer] =
        [OPAQUE_XML, INT_XML].map(|to| format!("<type name=\"\" metatype=\"ptr\" size=\"4\">{to}</type>"));
    let short = "<type name=\"int2\" metatype=\"int\" size=\"2\"/>";
    let field = |name: &str, at: u32, ty: &str| format!("<field name=\"{name}\" offset=\"{at}\">{ty}</field>");
    let forms = [field("q", 0, INT_XML), field("a", 0, short) + &field("b", 2, short), "<bogus/>".to_string()];
    let functions = ["1000", "1020", "1030", "1040", "1050", "1070", "1090", "10a0", "10b0", "10c0", "10d0", "1170"];
    let mut failing = Vec::new();
    for (place, cookie, nop) in
        [("pointer", &*pointer, INT_XML), ("int *", &pointer, &int_pointer), ("value", OPAQUE_XML, INT_XML)]
    {
        let [one, two, unread] = forms.clone().map(|fields| {
            let (exe, facts) = with_opaque("depends", &fields, cookie, nop);
            let mut console = ghidra_rs::console::Console::default();
            for line in [format!("load file {}", exe.display()), format!("load facts {}", facts.display())] {
                console.command(&line, &mut Vec::new()).unwrap();
            }
            functions.map(|f| c_of(&mut console, &format!("0x40{f}")))
        });
        for (i, f) in functions.iter().enumerate() {
            eprintln!("== {place} {f}\n1 {:?}\n2 {:?}\n? {:?}", one[i], two[i], unread[i]);
            if one[i] == two[i] {
                assert_eq!(unread[i], one[i], "{place} {f}");
            } else {
                let why = unread[i].as_ref().expect_err(f);
                assert!(why.contains("struct Opaque: a <bogus> of this form is not ported"), "{place} {f}: {why}");
                failing.push((place, *f));
            }
        }
    }
    // `nop` as an `int *`: `return &cookie->q;` with the one field, `return (int *)cookie;` with two
    assert_eq!(failing, [("int *", "1040"), ("value", "1040"), ("value", "1050"), ("value", "1070")]);
}

/// `return cookie == x;` of a pointer to a structure that can't be read and one to another type: the side that
/// has the cast is the one that ranks last (`TypePointer::calcSubmeta`), which can depend on whether one field
/// fills the structure. It fails where the C with one field and with two differs, and only there.
#[test]
fn a_comparison_with_a_pointer_to_an_unread_structure() {
    let pointer = |to: &str| format!("<type name=\"\" metatype=\"ptr\" size=\"4\">{to}</type>");
    let short = "<type name=\"int2\" metatype=\"int\" size=\"2\"/>";
    let field = |name: &str, at: u32, ty: &str| format!("<field name=\"{name}\" offset=\"{at}\">{ty}</field>");
    let halves = field("a", 0, short) + &field("b", 2, short);
    let small = "<type name=\"int1\" metatype=\"int\" size=\"1\"/>";
    let pair = |name: &str, id: u32, size: u32, fields: &str| {
        format!("<type name=\"{name}\" id=\"{id}\" metatype=\"struct\" size=\"{size}\">{fields}</type>")
    };
    let smaller = pair("Smaller", 0x7770001, 2, &(field("a", 0, small) + &field("b", 1, small)));
    let equal = pair("Equal", 0x7770002, 4, &halves);
    // of `Equal` the C++ compares the fields (`TypeStruct::compare`), which is not ported: the C of two structures
    // that can be read does not show that it depends on them
    let others =
        [("Smaller", &*smaller), ("Equal", &*equal), ("void", "<void/>"), ("int", INT_XML), ("Opaque", OPAQUE_XML)];
    let compare: [&[u8]; 2] = [
        &[0xa1, 0, 0x30, 0x40, 0, 0x3b, 0x44, 0x24, 4, 0x0f, 0x94, 0xc0, 0x0f, 0xb6, 0xc0, 0xc3],
        &[0x8b, 0x44, 0x24, 4, 0x3b, 5, 0, 0x30, 0x40, 0, 0x0f, 0x94, 0xc0, 0x0f, 0xb6, 0xc0, 0xc3],
    ];
    let mut failing = Vec::new();
    for (name, other) in others {
        for (order, code) in compare.iter().enumerate() {
            let [one, two, unread] = [&field("q", 0, INT_XML), &halves, "<bogus/>"].map(|fields| {
                let (exe, facts) = with_opaque("compares", fields, &pointer(OPAQUE_XML), INT_XML);
                let mut program = std::fs::read(&exe).unwrap();
                program[0x470..0x470 + code.len()].copy_from_slice(code);
                std::fs::write(&exe, program).unwrap();
                let text = std::fs::read_to_string(&facts).unwrap();
                let line = text.lines().find(|l| l.contains(" name=\"guarded\" size=")).unwrap();
                let (_, param) = line.split_once(" name=\"param_1\" ").unwrap();
                let param = &param[..param.find("</symbol>").unwrap()];
                let typed = param.replace(INT_XML, &pointer(other));
                assert_ne!(param, typed);
                std::fs::write(&facts, text.replacen(line, &line.replacen(param, &typed, 1), 1)).unwrap();
                let mut console = ghidra_rs::console::Console::default();
                for line in [format!("load file {}", exe.display()), format!("load facts {}", facts.display())] {
                    console.command(&line, &mut Vec::new()).unwrap();
                }
                c_of(&mut console, "0x401070")
            });
            eprintln!("== {name} {order}\n1 {one:?}\n2 {two:?}\n? {unread:?}");
            assert!(one.as_ref().is_ok_and(|c| c.contains("==")) && two.is_ok(), "{name}: {one:?} {two:?}");
            if one == two && name != "Equal" {
                assert_eq!(unread, one, "{name} {order}");
            } else {
                let why = unread.expect_err(name);
                assert!(why.contains("struct Opaque: a <bogus> of this form is not ported"), "{name} {order}: {why}");
                failing.push((name, order));
            }
        }
    }
    assert_eq!(failing, [("Smaller", 0), ("Smaller", 1), ("Equal", 0), ("Equal", 1)]);
}

/// A variable that is a pointer to a structure that can't be read prints: the question is not of the pointer.
#[test]
fn a_pointer_to_an_unread_structure_prints() {
    let (exe, facts) = with_opaque("passes", "<bogus/>", INT_XML, INT_XML);
    assert!(printed(&exe, &facts, &["0x4010c0"]).contains("return param_1;"));
}

/// A prototype of a store that takes a structure that can't be read: where the parameters are is not known, so
/// the function and its caller fail, and no other.
#[test]
fn a_stored_prototype_with_an_unread_structure() {
    use ghidra_rs::console::Console;
    let (exe, facts) = with_opaque("stored", "<bogus/>", INT_XML, INT_XML);
    let store = exe.with_extension("store");
    let _ = std::fs::remove_file(&store);
    let load = [format!("load file {}", exe.display()), format!("load facts {}", facts.display())];
    let mut console = Console::with_store(store.display().to_string(), true);
    for line in load.iter().map(String::as_str).chain(["load addr 0x401000", "comment 0x401000 text"]) {
        console.command(line, &mut Vec::new()).unwrap_or_else(|e| panic!("{line}: {e:?}"));
    }
    let text = std::fs::read_to_string(&store).unwrap();
    let proto = "proto 0x00401040 __cdecl int nop(Opaque x)\ncomment ";
    std::fs::write(&store, text.replacen("comment ", proto, 1)).unwrap();
    let mut console = Console::with_store(store.display().to_string(), false);
    for line in &load {
        console.command(line, &mut Vec::new()).unwrap_or_else(|e| panic!("{line}: {e:?}"));
    }
    // `walk` and `same`; then `nop`, and `start`, which calls it
    for f in ["0x401000", "0x4010c0"] {
        assert!(c_of(&mut console, f).is_ok_and(|c| c.contains("return")), "{f}: {:?}", c_of(&mut console, f));
    }
    for f in ["0x401040", "0x4010d0"] {
        let why = c_of(&mut console, f).expect_err(f);
        assert!(why.contains("the prototype of nop: facts: struct Opaque: a <bogus>"), "{f}: {why}");
    }
    // a script goes on after the function that fails
    let script = exe.with_extension("script");
    std::fs::write(&script, "load addr 0x401040\ndecompile\nload addr 0x4010c0\ndecompile\nprint C\n").unwrap();
    let mut out = Vec::new();
    let ended = console.run_file(script.to_str().unwrap(), &mut out);
    let out = String::from_utf8(out).unwrap();
    assert_eq!(ended, Ok(true), "{out}");
    let (bad, good) = out.split_once("init> load addr 0x4010c0").unwrap();
    assert!(bad.contains("Low-level ERROR: ") && bad.contains("Unable to proceed with function: nop"), "{bad}");
    assert!(good.contains("return param_1;"), "{good}");
}

/// `return g;` of a structure whose record can't be read: whether it has one field is not known.
#[test]
fn the_one_field_of_a_structure_that_cannot_be_read() {
    let (facts, _) = analyzed("wrap", "cc2", true, &[]);
    let (exe, _) = sample("wrap", "cc2");
    // `return cookie;`, with `cookie` a structure
    let at = facts.lines().find(|l| l.starts_with("data\t") && l.contains(" name=\"cookie\"")).expect("cookie");
    let of = facts.lines().find(|l| l.starts_with("func\t") && l.contains(" name=\"nop\"")).expect("nop");
    let addr = format!("0x{}", of.split('\t').nth(1).unwrap());
    let said = |field: &str| {
        let start = at.find("<type").unwrap();
        let end = start + at[start..].find("/>").unwrap();
        let wrap = format!("<type name=\"Wrap\" metatype=\"struct\" size=\"4\" alignment=\"4\">{field}</type>");
        let other = exe.with_extension("other");
        std::fs::write(&other, facts.replace(at, &format!("{}{wrap}{}", &at[..start], &at[end + 2..]))).unwrap();
        let (mut console, mut c) = (ghidra_rs::console::Console::default(), Vec::new());
        let load = [format!("load file {}", exe.display()), format!("load facts {}", other.display())];
        for line in load.iter().map(String::as_str).chain([&*format!("load addr {addr}"), "decompile"]) {
            console.command(line, &mut c).unwrap_or_else(|e| panic!("{line}: {e:?}"));
        }
        format!("{:?} {}", console.command("print C", &mut c), String::from_utf8_lossy(&c))
    };
    let int = "<type name=\"int4\" metatype=\"int\" size=\"4\"/>";
    let read = said(&format!("<field name=\"v\" offset=\"0\">{int}</field>"));
    assert!(read.contains("needs resolution"), "{read}");
    let unread = said("<bogus/>");
    assert!(unread.contains("struct Wrap: a <bogus> of this form is not ported"), "{unread}");
}

/// A structure whose record can't be read: the function that takes a member of it fails and says why, the
/// others print.
#[test]
fn a_type_that_cannot_be_read_is_loud() {
    let (facts, _) = analyzed("unread", "cc2", true, &[]);
    let (exe, _) = sample("unread", "cc2");
    let at = facts.find("<field name=\"next\" ").expect("the record of Node");
    let named = facts[..at].rfind("<type name=\"").unwrap();
    assert!(facts[named..].starts_with("<type name=\"Node\""));
    let broken = exe.with_extension("broken");
    std::fs::write(&broken, format!("{}<bogus/>{}", &facts[..at], &facts[at..])).unwrap();
    assert!(printed(&exe, &broken, &["0x401070"]).contains("return cookie + param_1;"));
    let (mut console, mut c) = (ghidra_rs::console::Console::default(), Vec::new());
    let load = [format!("load file {}", exe.display()), format!("load facts {}", broken.display())];
    for line in load.iter().map(String::as_str).chain(["load addr 0x401000", "decompile"]) {
        console.command(line, &mut c).unwrap();
    }
    let said = format!("{:?}", console.command("print C", &mut c));
    assert!(said.contains("struct Node: a <bogus> of this form is not ported"), "{said}");
}

/// A script on a console with a program and its facts: how it ended and what it printed.
fn script(
    console: &mut ghidra_rs::console::Console,
    exe: &Path,
    facts: &Path,
    lines: &str,
) -> (Result<bool, String>, String) {
    let path = exe.with_extension("script");
    let load = format!("load file {}\nload facts {}\n", exe.display(), facts.display());
    std::fs::write(&path, load + lines).unwrap();
    let mut out = Vec::new();
    let ended = console.run_file(path.to_str().unwrap(), &mut out);
    (ended, String::from_utf8(out).unwrap())
}

/// The sample `cc2` with a member of `Node` that can't be read: `print C` of `walk` fails.
fn with_a_broken_node(test: &str) -> (PathBuf, PathBuf) {
    let (facts, _) = analyzed(test, "cc2", true, &[]);
    let exe = sample(test, "cc2").0;
    let broken = exe.with_extension("broken");
    std::fs::write(&broken, facts.replacen("<field name=\"next\" ", "<bogus/><field name=\"next\" ", 1)).unwrap();
    (exe, broken)
}

const GOOD: &str = "load addr 0x401070\ndecompile\nprint C\n";

/// The part of the output of a script before the function of `GOOD`, whose C must be there.
fn before_good(ended: Result<bool, String>, out: &str) -> &str {
    assert_eq!(ended, Ok(true), "{out}");
    let (bad, good) = out.split_once("init> load addr 0x401070\n").unwrap();
    assert!(good.contains("return cookie + param_1;"), "{good}");
    assert!(!bad.contains("return"), "{bad}");
    bad
}

/// A script goes on after `print C` fails.
#[test]
fn a_script_goes_on_after_a_print_that_fails() {
    let (exe, facts) = with_a_broken_node("script-print");
    let walk = "load addr 0x401000\ndecompile\nprint C\n";
    let (ended, out) = script(&mut Default::default(), &exe, &facts, &format!("{walk}{GOOD}"));
    let bad = before_good(ended, &out);
    let said = "init> print C\nLow-level ERROR: facts: struct Node: a <bogus> of this form is not ported\n\
                Unable to proceed with function: walk\n";
    assert!(bad.ends_with(said), "{bad}");
}

/// A script goes on after `decompile` fails and the commands on its result with it. None of them has what is
/// left of the function before.
#[test]
fn a_script_goes_on_after_a_decompile_that_fails() {
    let (facts, _) = analyzed("script-decompile", "cc2", true, &[]);
    let exe = sample("script-decompile", "cc2").0;
    let path = exe.with_extension("facts");
    assert!(facts.contains("name=\"guarded\""));
    // no code there
    let bad = "load addr 0x409000\ndecompile\nprint C\nprint raw\nprint map\nprint tree block\ncontinue\n";
    let (ended, out) = script(&mut Default::default(), &exe, &path, &format!("{GOOD}{bad}load addr 0x401040\n{GOOD}"));
    assert_eq!(ended, Ok(true), "{out}");
    let (_, rest) = out.split_once("init> load addr 0x409000\n").unwrap();
    let (bad, _) = rest.split_once("init> load addr 0x401040\n").unwrap();
    assert!(bad.contains("Low-level ERROR: ") && bad.contains("Unable to proceed with function: "), "{bad}");
    assert!(bad.contains("init> print C\nExecution error: No function selected\ninit> print raw\n"), "{bad}");
    assert_eq!((bad.matches("Execution error: ").count(), bad.contains("cookie")), (5, false), "{bad}");
    assert!(rest.contains("return cookie + param_1;"), "{rest}");
}

/// With a record in the store that can't be read, these functions fail, each in a script that goes on.
fn with_a_bad_record(test: &str, record: &str, failing: &[&str]) {
    use ghidra_rs::console::Console;
    analyzed(test, "cc2", true, &[]);
    let exe = sample(test, "cc2").0;
    let (facts, store) = (exe.with_extension("facts"), exe.with_extension("store"));
    let _ = std::fs::remove_file(&store);
    let name = store.display().to_string();
    let (ended, out) = script(&mut Console::with_store(name.clone(), true), &exe, &facts, "comment 0x401000 text\n");
    assert_eq!(ended, Ok(true), "{out}");
    let text = std::fs::read_to_string(&store).unwrap();
    std::fs::write(&store, text.replacen("comment ", &format!("{record}\ncomment "), 1)).unwrap();
    for f in failing {
        let lines = format!("load addr {f}\ndecompile\nprint C\n{GOOD}");
        let (ended, out) = script(&mut Console::with_store(name.clone(), false), &exe, &facts, &lines);
        let bad = before_good(ended, &out);
        assert!(bad.contains("Low-level ERROR: ") && bad.contains("NoSuch"), "{f}: {bad}");
    }
}

/// A bad prototype fails its function, `nop`, and `start`, which calls it.
#[test]
fn a_script_goes_on_after_a_bad_prototype_of_a_store() {
    with_a_bad_record("script-proto", "proto 0x00401040 __cdecl int nop(NoSuch x)", &["0x401040", "0x4010d0"]);
}

/// A bad local fails its function.
#[test]
fn a_script_goes_on_after_a_bad_local_of_a_store() {
    with_a_bad_record("script-local", "local 0x00401000 0xfffffff8 NoSuch x", &["0x401000"]);
}

/// An error of the script itself ends it: a command that is not known, and a print with no function loaded.
#[test]
fn an_error_of_the_script_ends_it() {
    let (exe, facts) = with_a_broken_node("script-error");
    for (line, why) in [
        ("bogus\n", "not implemented in ghidra-rs: bogus"),
        ("print C\n", "No function selected"),
        ("map function 0x401000 walk\nprint C\n", "No function selected"),
        ("load addr nowhere\n", "load addr nowhere: "),
        ("source /nowhere/at/all\n", "/nowhere/at/all: "),
    ] {
        let (ended, out) = script(&mut Default::default(), &exe, &facts, &format!("{line}{GOOD}"));
        assert!(ended.as_ref().is_err_and(|e| e.contains(why)), "{line}: {ended:?}");
        assert!(!out.contains("init> load addr 0x401070"), "{out}");
    }
}

/// `decompile -i` exits 1 when a function failed, however it did, and says how many, those of a script
/// another one reads too.
#[test]
fn the_exit_code_tells_of_a_function_that_failed() {
    let (exe, facts) = with_a_broken_node("script-exit");
    let (path, inner) = (exe.with_extension("outer"), exe.with_extension("inner"));
    std::fs::write(&inner, "load addr 0x401000\ndecompile\nprint C\nprint C\n").unwrap();
    let source = format!("source {}\n", inner.display());
    let missing = "load addr 0x409000\ndecompile\n";
    for (lines, said) in [
        (String::new(), ""),
        (missing.to_string(), "error: 1 function failed\n"),
        (format!("{missing}print C\n"), "error: 1 function failed\n"),
        (source.clone(), "error: 1 function failed\n"),
        (format!("{source}{missing}"), "error: 2 functions failed\n"),
    ] {
        let load = format!("load file {}\nload facts {}\n", exe.display(), facts.display());
        std::fs::write(&path, format!("{load}{lines}{GOOD}quit\n")).unwrap();
        let mut run = std::process::Command::new(env!("CARGO_BIN_EXE_ghidra-rs"));
        let run = run.args(["decompile", "-i"]).arg(&path).output().unwrap();
        let (out, err) = (String::from_utf8_lossy(&run.stdout), String::from_utf8_lossy(&run.stderr));
        assert!(out.contains("return cookie + param_1;"), "{lines}: {out}{err}");
        assert_eq!((run.status.code(), &*err), (Some(i32::from(!said.is_empty())), said), "{lines}: {out}");
    }
}

/// After a `decompile` that fails, a print goes on whichever command selected the function: `map function` too.
#[test]
fn a_script_goes_on_after_a_mapped_function_that_fails() {
    let (exe, facts) = with_a_broken_node("script-mapped");
    let mut console = ghidra_rs::console::Console::default();
    let bad = "map function 0x409000 bad\ndecompile\nprint C\n";
    let (ended, out) = script(&mut console, &exe, &facts, &format!("{bad}{GOOD}"));
    let bad = before_good(ended, &out);
    assert!(bad.contains("Unable to proceed with function: bad\n"), "{bad}");
    assert!(bad.ends_with("init> print C\nExecution error: No function selected\n"), "{bad}");
    assert_eq!(console.failed(), 1);
}

/// An import has no code to decompile and nothing to print, which is no failure.
#[test]
fn an_import_in_a_script_is_no_failure() {
    let (exe, facts) = with_a_broken_node("script-import");
    for load in ["load function import\n", ""] {
        let mut console = ghidra_rs::console::Console::default();
        let import = format!("map function 0x409000 import nocode\n{load}decompile\nprint C\n");
        let (ended, out) = script(&mut console, &exe, &facts, &format!("{import}{GOOD}"));
        let said = "No code for import\ninit> print C\nExecution error: No function selected\n";
        assert!(before_good(ended, &out).ends_with(said), "{out}");
        assert_eq!(console.failed(), 0, "{load}");
    }
}

/// A line of the script that `decompile` finds wrong ends the script, and no function failed.
fn with_a_wrong_line(test: &str, line: &str, why: &str) {
    let (exe, facts) = with_a_broken_node(test);
    let mut console = ghidra_rs::console::Console::default();
    let lines = format!("load addr 0x4010c0\n{line}\ndecompile\nprint C\n{GOOD}");
    let (ended, out) = script(&mut console, &exe, &facts, &lines);
    assert!(ended.as_ref().is_err_and(|e| e.contains(why)), "{ended:?}: {out}");
    assert!(out.ends_with("init> decompile\nDecompiling same\n"), "{out}");
    assert_eq!(console.failed(), 0);
}

#[test]
fn a_map_address_that_cannot_be_read_ends_a_script() {
    with_a_wrong_line("script-map", "map address s0xfffffff8 NoSuch x", "map address: ");
}

#[test]
fn a_break_start_of_no_action_ends_a_script() {
    with_a_wrong_line("script-break", "break start nosuch", "break start nosuch: no such action");
}

/// A function selected and not decompiled has nothing to print: not the C of the one before under its name. The
/// same function selected again keeps its result.
#[test]
fn a_result_does_not_print_as_another_functions() {
    let (exe, facts) = with_a_broken_node("script-select");
    for (select, name) in [
        ("load addr 0x4010c0\n", "same"),
        ("map function 0x4010c0 mapped\nload function mapped\n", "mapped"),
        ("map function 0x4010c0 mapped\n", "mapped"),
    ] {
        let mut console = ghidra_rs::console::Console::default();
        let lines = format!("{GOOD}load addr 0x401070\nprint C\n{select}print C\n");
        let (ended, out) = script(&mut console, &exe, &facts, &lines);
        assert_eq!(out.matches("return cookie + param_1;").count(), 2, "{name}: {out}");
        assert!(!out.contains(&format!("{name}(")), "{out}");
        // mapped alone, it is not loaded: an error of the script
        let loaded = select.contains("load");
        assert_eq!((ended.is_ok(), console.failed()), (loaded, usize::from(loaded)), "{ended:?}: {out}");
    }
}

/// Nor where the `decompile` of the second function ends before it starts, for a wrong line of the script.
#[test]
fn a_decompile_that_does_not_start_leaves_no_result() {
    let (exe, facts) = with_a_broken_node("command-select");
    for line in ["break start nosuch", "map address s0xfffffff8 NoSuch x"] {
        let mut console = ghidra_rs::console::Console::default();
        let (ended, out) = script(&mut console, &exe, &facts, GOOD);
        assert!(ended.is_ok() && out.contains("return cookie + param_1;"), "{out}");
        let mut out = Vec::new();
        // the same function: what it had is of the `decompile` before
        for select in ["load addr 0x4010c0", "load addr 0x401070"] {
            for ok in [select, line] {
                console.command(ok, &mut out).unwrap();
            }
            assert!(console.command("decompile", &mut out).is_err());
            assert_eq!(console.command("print C", &mut out), Err("No function selected".into()), "{select}: {line}");
        }
        assert!(!String::from_utf8(out).unwrap().contains("return"));
    }
}
