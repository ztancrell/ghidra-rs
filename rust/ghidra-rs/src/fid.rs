//! Function ID: port of Ghidra's FID hasher (`MessageDigestFidHasher`), reader for its
//! `.fidbf` databases (Ghidra's buffer file and B-tree tables, `Framework/DB`) and its matching
//! and naming (`FidProgramSeeker`, `ApplyFidEntriesCommand`, `MatchNameAnalysis`).
use crate::analysis::{Analysis, Flow, Format, Image, Ins};
use crate::sleigh::{FidObj, Sleigh};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

const FNV_OFFSET: u64 = 0xcbf29ce484222325;
const FNV_PRIME: u64 = 1099511628211;
const SHORT_HASH_CODE_UNITS: i32 = 4;
const MEDIUM_HASH_CODE_UNITS: i32 = 24;
const SCORE_THRESHOLD: f32 = 14.6;
const MULTINAME_SCORE_THRESHOLD: f32 = 30.0;
const MAX_NUM_PARENTS_FOR_SCORE: usize = 500;
const MAGIC_MULTIPLE_MATCH_LIMIT: usize = 10;
const FEEDDEAD: i32 = 0xfeeddead_u32 as i32;

/// Ghidra's Function ID databases: every `.fidbf` of `$GHIDRA_RS_FID` (a directory), else of
/// the data directory of the Ghidra install at /opt/ghidra, by name. The ones a program takes
/// are [`FidDb::open_for`]'s: Ghidra ships five for x86:LE:32 and five for x86:LE:64, all of
/// Visual Studio.
pub fn default_files() -> Vec<std::path::PathBuf> {
    let dir = std::env::var_os("GHIDRA_RS_FID")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| "/opt/ghidra/Ghidra/Features/FunctionID/data".into());
    let mut v: Vec<_> =
        std::fs::read_dir(dir).map(|d| d.filter_map(|e| Some(e.ok()?.path())).collect()).unwrap_or_default();
    v.retain(|p| p.extension().is_some_and(|e| e == "fidbf"));
    v.sort();
    v
}

// ---------------------------------------------------------------- FNV-1a 64

struct Fnv(u64);

impl Fnv {
    fn bytes(&mut self, b: &[u8]) {
        for &x in b {
            self.0 = (self.0 ^ x as u64).wrapping_mul(FNV_PRIME);
        }
    }
    fn int(&mut self, v: i32) {
        self.bytes(&v.to_be_bytes());
    }
}

/// FidHashQuad: code units (less calls), full hash, specific constant count, specific hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Quad {
    pub code_units: i16,
    pub full: i64,
    pub specific_count: i8,
    pub specific: i64,
}

/// X86InstructionSkipper: NOPs and `MOV r,r` fillers are not hashed.
fn skipped(b: &[u8]) -> bool {
    const PATTERNS: [&[u8]; 17] = [
        &[0x90],
        &[0x8b, 0xc0],
        &[0x8b, 0xc9],
        &[0x8b, 0xd2],
        &[0x8b, 0xdb],
        &[0x8b, 0xe4],
        &[0x8b, 0xed],
        &[0x8b, 0xf6],
        &[0x8b, 0xff],
        &[0x66, 0x90],
        &[0x0f, 0x1f, 0x00],
        &[0x0f, 0x1f, 0x40, 0x00],
        &[0x0f, 0x1f, 0x44, 0x00, 0x00],
        &[0x66, 0x0f, 0x1f, 0x44, 0x00, 0x00],
        &[0x0f, 0x1f, 0x80, 0x00, 0x00, 0x00, 0x00],
        &[0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00],
        &[0x66, 0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00],
    ];
    PATTERNS.contains(&b)
}

/// One instruction as the hasher sees it: its bytes, whether it is a call, and the
/// constants that are addresses (Ghidra adds OperandType.ADDRESS for an operand with a
/// memory reference).
// lean: an operand counts as one with a reference when its constant, cut to the size of an
// address, is an address the instruction refers to; a constant narrower than an address is
// compared sign-extended. Upgrade: the operand index of each reference in `Ins`.
pub struct HashInsn<'a> {
    pub addr: u64,
    pub bytes: &'a [u8],
    pub call: bool,
    pub addresses: [&'a [u64]; 2],
}

/// MessageDigestFidHasher.hasRelocation: a relocation at one of the bytes of the instruction
/// from the first to the last that the operand's value mask covers. The table has the address
/// of each relocation, as `RelocationTable.getRelocations(AddressSetView)` goes by it.
fn has_relocation(mask: &[u8], addr: u64, relocations: &HashSet<u64>) -> bool {
    if relocations.is_empty() {
        return false;
    }
    let (Some(first), Some(last)) = (mask.iter().position(|&b| b != 0), mask.iter().rposition(|&b| b != 0)) else {
        return false;
    };
    (first..=last).any(|k| relocations.contains(&addr.wrapping_add(k as u64)))
}

/// MessageDigestFidHasher.hash over a function's instructions in address order.
/// `relocations`: the program's relocation table (the addresses; [`Image::relocations`]).
pub fn hash(sl: &Sleigh, insns: &[HashInsn], relocations: &HashSet<u64>) -> Option<Quad> {
    // an address of the default space: 32 bits of a constant on x86:LE:32, all 64 on x86:LE:64
    let size = sl.spaces[sl.code_space() as usize].size;
    let address_mask = if size >= 8 { u64::MAX } else { (1u64 << (8 * size)) - 1 };
    if (insns.len() as i32) < SHORT_HASH_CODE_UNITS {
        return None;
    }
    let mut p = sl.new_parse();
    p.fid = true;
    let (mut full, mut spec) = (Fnv(FNV_OFFSET), Fnv(FNV_OFFSET));
    let (mut specific_count, mut calls, mut units) = (0i32, 0i32, 0i32);
    for i in insns {
        if units >= i16::MAX as i32 - 1 {
            break;
        }
        if skipped(i.bytes) {
            continue;
        }
        units += 1;
        if i.call {
            calls += 1;
        }
        let mut buf = i.bytes.to_vec();
        match sl.decode(&mut p, i.addr, i.bytes).map(|_| sl.fid_parts(&p)) {
            Ok(parts) => {
                for (k, op) in parts.ops.iter().enumerate() {
                    let mut su = (k as i32 + 1).wrapping_mul(7777);
                    let mut fu = su;
                    for o in &op.objs {
                        match *o {
                            FidObj::Scalar(v) => {
                                let address = i.addresses.iter().any(|s| s.contains(&(v as u64 & address_mask)));
                                let val = if has_relocation(&op.mask, i.addr, relocations) {
                                    FEEDDEAD as i64
                                } else if op.scalar {
                                    if address {
                                        FEEDDEAD as i64
                                    } else {
                                        specific_count += 1;
                                        v
                                    }
                                } else if !(-256 < v && v < 256) {
                                    FEEDDEAD as i64
                                } else {
                                    specific_count += 1;
                                    v
                                };
                                su = su.wrapping_add((val as i32).wrapping_add(1234567).wrapping_mul(67999));
                                fu = fu.wrapping_add(FEEDDEAD);
                            }
                            FidObj::Reg(off) => {
                                let v = (off as i32).wrapping_add(7654321).wrapping_mul(98777);
                                fu = fu.wrapping_add(v);
                                su = su.wrapping_add(v);
                            }
                            FidObj::Addr => {
                                su = su.wrapping_add(FEEDDEAD.wrapping_add(1234567).wrapping_mul(67999));
                                fu = fu.wrapping_add(FEEDDEAD);
                            }
                        }
                    }
                    full.int(fu);
                    spec.int(su);
                }
                for (b, m) in buf.iter_mut().zip(&parts.mask) {
                    *b &= m;
                }
            }
            Err(_) => buf.iter_mut().for_each(|b| *b = 0xa5),
        }
        full.bytes(&buf);
        spec.bytes(&buf);
    }
    if units < SHORT_HASH_CODE_UNITS {
        return None;
    }
    Some(Quad {
        code_units: (units - calls) as i16,
        full: full.0 as i64,
        specific_count: specific_count.min(127) as i8,
        specific: spec.0 as i64,
    })
}

// ---------------------------------------------------------------- .fidbf (Ghidra DB)

const BLOCK_PREFIX: usize = 5; // LocalBufferFile: flags byte and buffer id
const LONGKEY_INTERIOR_NODE: u8 = 0;
const LONGKEY_VAR_REC_NODE: u8 = 1;
const LONGKEY_FIXED_REC_NODE: u8 = 2;
const LEAF_HEADER: usize = 13; // node type, key count, previous and next leaf

// A value past the end of its buffer reads as 0: a damaged database gives an error or no
// record, not a panic.
fn be_i32(b: &[u8], o: usize) -> i32 {
    b.get(o..o + 4).and_then(|s| s.try_into().ok()).map_or(0, i32::from_be_bytes)
}
fn be_i64(b: &[u8], o: usize) -> i64 {
    b.get(o..o + 8).and_then(|s| s.try_into().ok()).map_or(0, i64::from_be_bytes)
}

struct BufferFile {
    data: Vec<u8>,
    block: usize,
}

impl BufferFile {
    /// The errors of a buffer file do not name it: `FidDb`'s functions add the path.
    fn open(path: &std::path::Path) -> Result<BufferFile, String> {
        let data = std::fs::read(path).map_err(|e| e.to_string())?;
        if data.len() < 24 || be_i64(&data, 0) != 0x2f30312c34292c2a || be_i32(&data, 16) != 1 {
            return Err("not a Ghidra buffer file".into());
        }
        let block = be_i32(&data, 20) as usize;
        if block < 512 || data.len() % block != 0 {
            return Err(format!("bad block size {block}"));
        }
        Ok(BufferFile { data, block })
    }

    /// Buffer `id` (block id + 1; block 0 is the file header).
    fn buffer(&self, id: i32) -> Result<&[u8], String> {
        let start = (id as usize + 1) * self.block;
        let b = self.data.get(start..start + self.block).ok_or_else(|| format!("buffer {id} out of range"))?;
        if b[0] & 1 != 0 {
            return Err(format!("buffer {id} is empty"));
        }
        Ok(&b[BLOCK_PREFIX..])
    }

    /// Every (key, record bytes) of the long-key table rooted at `root`, in key order.
    /// `fixed` is the record length of a fixed-length table. Records kept in a chained
    /// buffer (larger than a quarter buffer) are skipped; FID records are small.
    fn records(&self, root: i32, fixed: Option<usize>, f: &mut dyn FnMut(i64, &[u8])) -> Result<(), String> {
        self.node(root, fixed, 0, f)
    }

    /// The records under one node. A node of a damaged file is an error: its keys must fit in
    /// its buffer, its records lie inside it, and no tree is deeper than `MAX_DEPTH`, so a
    /// buffer that names itself as its child ends.
    fn node(&self, root: i32, fixed: Option<usize>, depth: u32, f: &mut dyn FnMut(i64, &[u8])) -> Result<(), String> {
        const MAX_DEPTH: u32 = 16;
        if root < 0 {
            return Ok(());
        }
        let b = self.buffer(root)?;
        let damaged = || format!("buffer {root}: a damaged node");
        let n = usize::try_from(be_i32(b, 1)).map_err(|_| damaged())?;
        if depth > MAX_DEPTH {
            return Err(damaged());
        }
        match b[0] {
            LONGKEY_INTERIOR_NODE => {
                if 5 + 12 * n > b.len() {
                    return Err(damaged());
                }
                for i in 0..n {
                    self.node(be_i32(b, 5 + 12 * i + 8), fixed, depth + 1, f)?;
                }
            }
            LONGKEY_FIXED_REC_NODE => {
                let len = fixed.ok_or("fixed-length node in a variable-length table")?;
                for i in 0..n {
                    let o = LEAF_HEADER + i * (8 + len);
                    f(be_i64(b, o), b.get(o + 8..o + 8 + len).ok_or_else(damaged)?);
                }
            }
            LONGKEY_VAR_REC_NODE => {
                if LEAF_HEADER + 13 * n > b.len() {
                    return Err(damaged());
                }
                for i in 0..n {
                    let e = LEAF_HEADER + 13 * i;
                    let off = be_i32(b, e + 8) as usize;
                    let end = if i == 0 { b.len() } else { be_i32(b, e - 13 + 8) as usize };
                    if b[e + 12] == 0 {
                        f(be_i64(b, e), b.get(off..end).ok_or_else(damaged)?);
                    }
                }
            }
            t => return Err(format!("buffer {root}: unsupported node type {t}")),
        }
        Ok(())
    }
}

/// StringField.read: length (-1: null) and UTF-8 bytes; returns the rest.
fn string_field(b: &[u8]) -> (String, &[u8]) {
    let rest = b.get(4..).unwrap_or_default();
    // a length past the record (a damaged one) is the rest of it
    let n = usize::try_from(be_i32(b, 0)).unwrap_or(0).min(rest.len());
    (String::from_utf8_lossy(&rest[..n]).into_owned(), &rest[n..])
}

/// A FunctionsTable record (FunctionRecord).
#[derive(Debug, Clone)]
pub struct FidFunction {
    pub key: i64,
    pub code_units: i16,
    pub full: i64,
    pub specific_size: i8,
    pub specific: i64,
    pub library: i64,
    pub name: i64,
    pub flags: u8,
}

const AUTO_PASS: u8 = 2;
const AUTO_FAIL: u8 = 4;
const FORCE_SPECIFIC: u8 = 8;
const FORCE_RELATION: u8 = 16;

/// One `.fidbf` database: functions by full hash, names, and relations.
pub struct FidDb {
    pub functions: Vec<FidFunction>,
    by_full: HashMap<i64, Vec<usize>>,
    pub strings: HashMap<i64, String>,
    /// LibrariesTable: family name, version and variant by library id
    pub libraries: HashMap<i64, [String; 3]>,
    /// LibrariesTable, in the order of the table: each library's language id and its metadata
    /// (the compiler spec ids it was made with, then `:` and its source languages)
    pub made_for: Vec<(String, String)>,
    superior: HashSet<i64>,
    inferior: HashSet<i64>,
}

/// The language id as `FidFilter.ProcessorSizeComparator` compares it: without its variant, so
/// `x86:LE:64:default` is `x86:LE:64`; an id without a `:` is equal to itself only.
fn processor_size(language: &str) -> (bool, &str) {
    language.rsplit_once(':').map_or((false, language), |(front, _)| (true, front))
}

/// The table roots of a database by name, and the libraries of its Libraries Table.
type Opened = (BufferFile, HashMap<String, i32>, HashMap<i64, [String; 3]>, Vec<(String, String)>);

impl FidDb {
    /// The database with every table.
    pub fn open(path: &std::path::Path) -> Result<FidDb, String> {
        let named = |e: String| format!("{}: {e}", path.display());
        Self::tables(Self::libraries(path).map_err(named)?).map_err(named)
    }

    /// The database, if Function ID opens it for a program of this language id and compiler
    /// spec id (`FidQueryService`: `FidFile.canProcess`, which is [`FidDb::can_process`]). The
    /// Libraries Table is read first, the rest only of a database that is taken.
    pub fn open_for(path: &std::path::Path, language: &str, compiler: &str) -> Result<Option<FidDb>, String> {
        let named = |e: String| format!("{}: {e}", path.display());
        let opened = Self::libraries(path).map_err(named)?;
        match can_process(&opened.3, language, compiler).map_err(named)? {
            true => Self::tables(opened).map(Some).map_err(named),
            false => Ok(None),
        }
    }

    /// `FidFilter.test` on this database, with the analyzer's default options ("Ignore Database
    /// Filters" off).
    pub fn can_process(&self, language: &str, compiler: &str) -> Result<bool, String> {
        can_process(&self.made_for, language, compiler)
    }

    fn libraries(path: &std::path::Path) -> Result<Opened, String> {
        let bf = BufferFile::open(path)?;
        // DBParms (buffer 0): master table root at parameter 0
        let master = be_i32(bf.buffer(0)?, 6);
        let mut tables = HashMap::new();
        bf.records(master, None, &mut |_, r| {
            let (name, r) = string_field(r);
            let root = be_i32(r, 4);
            let r = r.get(9..).unwrap_or_default(); // version, root, key type
            let types = usize::try_from(be_i32(r, 0)).unwrap_or(0);
            let r = r.get(4 + types..).unwrap_or_default(); // field types
            let (_, r) = string_field(r); // field names
            if be_i32(r, 0) == -1 {
                tables.insert(name, root); // a table, not one of its indexes
            }
        })?;
        let root = tables.get("Libraries Table").copied();
        let root = root.ok_or("no table Libraries Table")?;
        let (mut libraries, mut made_for) = (HashMap::new(), Vec::new());
        // LibrariesTable.SCHEMA: family name, version, variant, Ghidra version, language id,
        // language version and minor version, metadata
        bf.records(root, None, &mut |key, r| {
            let (family, r) = string_field(r);
            let (version, r) = string_field(r);
            let (variant, r) = string_field(r);
            let (_, r) = string_field(r);
            let (language, r) = string_field(r);
            let metadata = r.get(8..).filter(|r| r.len() >= 4).map(|r| string_field(r).0);
            made_for.push((language, metadata.unwrap_or_default()));
            libraries.insert(key, [family, version, variant]);
        })?;
        Ok((bf, tables, libraries, made_for))
    }

    fn tables((bf, tables, libraries, made_for): Opened) -> Result<FidDb, String> {
        let root = |n: &str| tables.get(n).copied().ok_or_else(|| format!("no table {n}"));
        let mut db = FidDb {
            functions: Vec::new(),
            by_full: HashMap::new(),
            strings: HashMap::new(),
            libraries,
            made_for,
            superior: HashSet::new(),
            inferior: HashSet::new(),
        };
        bf.records(root("Functions Table")?, Some(52), &mut |key, r| {
            db.functions.push(FidFunction {
                key,
                code_units: i16::from_be_bytes([r[0], r[1]]),
                full: be_i64(r, 2),
                specific_size: r[10] as i8,
                specific: be_i64(r, 11),
                library: be_i64(r, 19),
                name: be_i64(r, 27),
                flags: r[51],
            })
        })?;
        for (i, f) in db.functions.iter().enumerate() {
            db.by_full.entry(f.full).or_default().push(i);
        }
        bf.records(root("Strings Table")?, None, &mut |key, r| {
            db.strings.insert(key, string_field(r).0);
        })?;
        bf.records(root("Superior Table")?, Some(0), &mut |key, _| {
            db.superior.insert(key);
        })?;
        bf.records(root("Inferior Table")?, Some(0), &mut |key, _| {
            db.inferior.insert(key);
        })?;
        Ok(db)
    }

    pub fn by_full_hash(&self, h: i64) -> impl Iterator<Item = &FidFunction> {
        self.by_full.get(&h).into_iter().flatten().map(|&i| &self.functions[i])
    }

    fn superior(&self, f: &FidFunction, child: &Quad) -> bool {
        self.superior.contains(&(f.key.wrapping_mul(FNV_PRIME as i64) ^ child.full))
    }

    fn inferior(&self, parent: &Quad, f: &FidFunction) -> bool {
        self.inferior.contains(&(f.key.wrapping_mul(FNV_PRIME as i64) ^ parent.full))
    }
}

/// `FidFilter(FidDB)` and `FidFilter.test(FidProgramID)`: a database is for a program when one
/// of its libraries has the program's language (the variant apart) and the compiler spec ids
/// of that language's libraries hold the program's. No id at the first library of a language
/// is every compiler spec. `libraries`: language id and metadata of each, in table order.
/// `Err` for a database that names source languages and passes the rest: a program's are not
/// ported (`Program.getSourceLanguageIDs`). The databases Ghidra ships name none.
pub fn can_process(libraries: &[(String, String)], language: &str, compiler: &str) -> Result<bool, String> {
    let ids = |raw: &str| -> BTreeSet<String> {
        raw.split([' ', ',']).filter(|s| !s.is_empty()).map(str::to_string).collect()
    };
    // FidFilter.addLibrary: the set of the first library of a language, and what later ones add
    // to it unless it is empty
    let mut specs: Option<BTreeSet<String>> = None;
    // `sources`: null (here false) once a library names no source language
    let mut sources = true;
    for (id, metadata) in libraries {
        // LibraryRecord.getGhidraCompilerSpecID, getGhidraSourceLanguageID
        let (compilers, languages) = metadata.split_once(':').unwrap_or((metadata, ""));
        sources &= !ids(languages).is_empty();
        if processor_size(id) != processor_size(language) {
            continue;
        }
        match &mut specs {
            Some(set) if !set.is_empty() => set.extend(ids(compilers)),
            Some(_) => {}
            None => specs = Some(ids(compilers)),
        }
    }
    match specs {
        Some(set) if set.is_empty() || set.contains(compiler) => match sources {
            true => Err("not ported: a Function ID database that names source languages".into()),
            false => Ok(true),
        },
        _ => Ok(false),
    }
}

// ---------------------------------------------------------------- matching

struct Match<'a> {
    db: &'a FidDb,
    f: &'a FidFunction,
    score: f32,
}

/// `HashFamily.addChild` and `addParent`: the hashes of a function's children, or of its
/// parents, are unique by their full hash, and the last one that has it is kept.
// lean: the parents come by their entry, Java's by the address of their first call. It shows
// only where two parents have one full hash and not the same count of calls. Upgrade: the
// parents in the order of `ReferenceManager.getReferencesTo`.
fn family(quads: impl Iterator<Item = Quad>) -> Vec<Quad> {
    let mut at: HashMap<i64, usize> = HashMap::new();
    let mut out = Vec::new();
    for q in quads {
        match at.get(&q.full) {
            Some(&i) => out[i] = q,
            None => {
                at.insert(q.full, out.len());
                out.push(q);
            }
        }
    }
    out
}

/// FidProgramSeeker.scoreMatch
fn score<'a>(db: &'a FidDb, f: &'a FidFunction, h: &Quad, kids: &[Quad], parents: &[Quad]) -> Option<Match<'a>> {
    if f.flags & AUTO_FAIL != 0 {
        return None;
    }
    let mut units = f.code_units as i32;
    let specific = f.specific == h.specific;
    if f.flags & FORCE_SPECIFIC != 0 && !specific {
        return None;
    }
    if f.flags & AUTO_PASS != 0 && units < MEDIUM_HASH_CODE_UNITS {
        units = MEDIUM_HASH_CODE_UNITS;
    }
    let child: i32 = kids.iter().filter(|k| db.superior(f, k)).map(|k| k.code_units as i32).sum();
    if f.flags & FORCE_RELATION != 0 && child == 0 {
        return None;
    }
    let parent: i32 = if parents.len() < MAX_NUM_PARENTS_FOR_SCORE {
        parents.iter().filter(|q| db.inferior(q, f)).map(|q| q.code_units as i32).sum()
    } else {
        0
    };
    let mut fs = units as f32;
    if specific {
        fs = (fs as f64 + 0.67 * f.specific_size as f64) as f32;
    }
    let total = fs + child as f32 + parent as f32;
    (total >= SCORE_THRESHOLD).then_some(Match { db, f, score: total })
}

/// Java's String.hashCode, for HashSet iteration order.
fn java_hash(s: &str) -> i32 {
    s.encode_utf16().fold(0i32, |h, c| h.wrapping_mul(31).wrapping_add(c as i32))
}

/// Iteration order of a small java.util.HashSet<String> built by inserting `names` in order
/// (16 buckets; up to 12 entries).
fn java_hashset_order(names: &[String]) -> Vec<String> {
    let mut v: Vec<(usize, usize, &String)> = names
        .iter()
        .enumerate()
        .map(|(i, n)| {
            let h = java_hash(n) as u32;
            (((h ^ (h >> 16)) & 15) as usize, i, n)
        })
        .collect();
    v.sort();
    v.into_iter().map(|x| x.2.clone()).collect()
}

/// What Function ID applies at one function.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Applied {
    pub name: String, // raw (mangled) name, or "FID_conflict:<demangled base name>"
    pub conflict: bool,
    /// the plate comment (`ApplyFidEntriesCommand.generateComment`); `None` where a name's
    /// demangled form is not ported (`mdmang::microsoft_demangle` refuses it)
    pub comment: Option<String>,
}

/// `NameVersions`: the demangled forms of a raw name (`None` each where Java's is `null`).
#[derive(Debug, Clone, Default)]
struct Versions {
    full: Option<String>,
    no_template: Option<String>,
    base: Option<String>,
}

/// `NameVersions.demangle(program, name)`: `DemanglerUtil.demangle` without a program or an
/// address (architecture 0, not a function); a failure is `null`. `Err` where the port does not
/// convert the name.
pub(crate) fn fid_demangle(name: &str) -> Result<Option<crate::mdmang::GhidraDemangled>, ()> {
    match crate::mdmang::microsoft_demangle(name, crate::mdmang::Context { arch: 0, is_function: false }) {
        Ok(d) => Ok(d),
        Err(e) if e.is_not_ported() => Err(()),
        Err(_) => Ok(None),
    }
}

/// `NameVersions.generate` (the demangled forms; the similar name is the caller's).
fn name_versions(raw: &str) -> Result<Versions, ()> {
    let Some(d) = fid_demangle(raw)? else { return Ok(Versions::default()) };
    // a DemangledUnknown without a name: Java's removeTemplateParams throws
    let (Some(demangled), Some(name)) = (&d.demangled_name, &d.name) else { return Err(()) };
    Ok(Versions {
        full: Some(d.original.clone()),
        no_template: remove_template_params(demangled),
        base: base_name(&d, name),
    })
}

/// `NameVersions.removeTemplateParams`.
fn remove_template_params(name: &str) -> Option<String> {
    let pos1 = name.find('<')?;
    let mut nesting = 1;
    for (i, c) in name[pos1 + 1..].char_indices() {
        match c {
            '<' => nesting += 1,
            '>' => {
                nesting -= 1;
                if nesting == 0 {
                    let pos2 = pos1 + 1 + i;
                    return Some(format!("{}{}", &name[..=pos1], &name[pos2..]));
                }
            }
            _ => {}
        }
    }
    None
}

/// `NameVersions.constructBaseName` (with `getBaseClass`).
fn base_name(d: &crate::mdmang::GhidraDemangled, orig: &str) -> Option<String> {
    let name = orig.trim_start_matches('_');
    let Some(first) = d.namespace.first() else { return Some(name.to_string()) };
    let full = d.namespace_string().unwrap_or_default();
    if name.ends_with("destructor'") || name.starts_with("operator") || name.starts_with("dtor$") {
        let mut cs = first.name.chars();
        let anonymous =
            first.name.chars().count() > 1 && cs.next() == Some('`') && cs.next().is_some_and(|c| c.is_ascii_digit());
        let base = if anonymous { full } else { first.name.clone() };
        return Some(format!("{base}::{orig}"));
    }
    let containers = ["std::vector", "std::list", "std::map", "std::set", "std::basic_string"];
    if containers.iter().any(|c| full.starts_with(c)) {
        return Some(format!("{full}::{orig}"));
    }
    Some(name.to_string())
}

/// `ApplyFidEntriesCommand.generateComment`: the kind of match, up to four of `names`
/// (`MatchNameAnalysis`'s final list, each shown as the demangler's full form where it has
/// one), and the libraries of the matches (`analyzeLibraries`: each as family, version and
/// variant; without the variant, then the family alone, once there are
/// `MAGIC_MULTIPLE_LIBRARY_LIMIT` of them).
fn plate_comment(kind: &str, names: &[String], versions: &HashMap<&str, Versions>, ms: &[Match]) -> String {
    const MAGIC_MULTIPLE_LIBRARY_LIMIT: usize = 5;
    let mut s = format!("Library Function - {kind}\n");
    for n in names.iter().take(4) {
        let display = versions.get(n.as_str()).and_then(|v| v.full.as_deref()).unwrap_or(n);
        s += &format!(" {display}\n");
    }
    if names.len() > 4 {
        s += &format!("  {} names - too many to list\n", names.len());
    }
    let libs = |parts: usize, stop: bool| {
        let mut set = BTreeSet::new();
        for m in ms {
            if let Some(l) = m.db.libraries.get(&m.f.library) {
                set.insert(l[..parts].join(" "));
            }
            if stop && set.len() >= MAGIC_MULTIPLE_LIBRARY_LIMIT {
                break;
            }
        }
        set
    };
    let mut set = libs(3, true);
    if set.len() >= MAGIC_MULTIPLE_LIBRARY_LIMIT {
        set = libs(2, true);
    }
    if set.len() >= MAGIC_MULTIPLE_LIBRARY_LIMIT {
        set = libs(1, false);
    }
    s += if set.len() == 1 { "\nLibrary: " } else { "\nLibraries: " };
    if set.len() < MAGIC_MULTIPLE_LIBRARY_LIMIT {
        s += &set.into_iter().collect::<Vec<_>>().join(", ");
    } else {
        s += &format!("{} - too many to list", set.len());
    }
    s
}

/// [`apply`] with the [`default_files`] databases that are for the program's language and
/// compiler spec ([`FidDb::open_for`]), and the number of databases read. None where the
/// language has Function ID off (`Language::fid`), and none for a program no database is for:
/// a 64-bit PE of gcc or clang, whose compiler spec is not `windows`.
pub fn apply_default(img: &Image, an: &Analysis, sl: &Sleigh) -> Result<(BTreeMap<u64, Applied>, usize), String> {
    if !img.lang.fid {
        return Ok((BTreeMap::new(), 0));
    }
    let (dbs, skipped) = open_all(&default_files(), img.lang.id, img.lang.compiler)?;
    skipped.iter().for_each(|w| eprintln!("warning: {w}"));
    Ok((apply(img, an, sl, &dbs)?, dbs.len()))
}

/// The databases among `files` that Function ID opens for a program of this language id and
/// compiler spec id, and a warning for each file that is skipped: one that is no database or
/// whose libraries cannot be read. Java logs such a file and goes on without it: its filter is
/// empty (`FidFile.isValidFile`, `FidFile.getSupportedLanguages`, FidFile.java:58-74, 202-211). A
/// database that is for the program and cannot be read is an error: Java's command gives up
/// there and names nothing (`ApplyFidEntriesCommand.applyTo`, :102-105), which here would be silent.
pub fn open_all(
    files: &[std::path::PathBuf],
    language: &str,
    compiler: &str,
) -> Result<(Vec<FidDb>, Vec<String>), String> {
    let (mut dbs, mut skipped) = (Vec::new(), Vec::new());
    for f in files {
        let named = |e: String| format!("{}: {e}", f.display());
        match FidDb::libraries(f) {
            Err(e) => skipped.push(format!("{}: not read as a Function ID database: {e}", f.display())),
            Ok(opened) => {
                if can_process(&opened.3, language, compiler).map_err(named)? {
                    dbs.push(FidDb::tables(opened).map_err(named)?);
                }
            }
        }
    }
    Ok((dbs, skipped))
}

/// `hasUserOrImportedSymbols`: the functions the loader of a PE names, which Function ID
/// leaves as they are: the exports, the TLS callbacks (`tls_callback_<i>`) and the entry
/// (`entry`).
fn loader_named(img: &Image) -> HashSet<u64> {
    let mut named: HashSet<u64> = img.exports.iter().map(|e| e.0).collect();
    named.extend(tls_callbacks(img));
    // lean: the entry of a 64-bit PE only. The facts of a 32-bit PE have no `entry` label, so
    // a 32-bit entry that Function ID names would go from its library name to `FUN_<address>`.
    // Upgrade: the loader's label in the 32-bit facts, then no test of the size here.
    if img.format == Format::Pe && img.ptr_size() == 8 {
        named.extend(img.entry);
    }
    named
}

/// The TLS callbacks of a PE, which Java's loader labels `tls_callback_<i>` as imported symbols
/// (`TLSDataDirectory.markup`, TLSDataDirectory.java:73-88): the pointers at the directory's
/// AddressOfCallBacks up to the first that is null or cannot be read, 20 at most. The
/// directory is taken where Java takes one: its index is under NumberOfRvaAndSizes, its
/// address is not 0 and inside the image, its size is not negative
/// (`DataDirectory.processDataDirectory`, `NTHeader.checkRVA`).
// lean: the directory is read through the loaded image, as the base relocations are; Java
// reads it in the file. Upgrade: the loader keeps the callbacks in `Image`.
fn tls_callbacks(img: &Image) -> Vec<u64> {
    const TLS: u64 = 9; // IMAGE_DIRECTORY_ENTRY_TLS
    const MAX: u64 = 20;
    if img.format != Format::Pe {
        return Vec::new();
    }
    let ptr = u64::from(img.ptr_size());
    let table = || {
        let base = img.sections.first()?.addr;
        // the optional header, behind the signature and the file header
        let opt = base + u64::from(img.read_u32(base + 0x3c)?) + 24;
        let dirs = opt + if ptr == 8 { 112 } else { 96 };
        let (count, image_size) = (img.read_u32(dirs - 4)?, img.read_u32(opt + 56)?);
        let (rva, size) = (img.read_u32(dirs + 8 * TLS)?, img.read_u32(dirs + 8 * TLS + 4)?);
        if u64::from(count) <= TLS || rva == 0 || rva >= image_size || (size as i32) < 0 {
            return None;
        }
        // TLSDirectory: StartAddressOfRawData, EndAddressOfRawData, AddressOfIndex, AddressOfCallBacks
        img.read_ptr(base + u64::from(rva) + 3 * ptr).filter(|&t| t != 0)
    };
    let Some(table) = table() else { return Vec::new() };
    (0..MAX).map_while(|i| img.read_ptr(table.wrapping_add(i * ptr)).filter(|&c| c != 0)).collect()
}

/// Run Function ID over every function of `an` (FidAnalyzer with default options) and
/// return the functions it marks, with the name it gives them. Exported functions and the
/// entry of the program keep their names (hasUserOrImportedSymbols) and are not marked, and no
/// thunk is.
/// `Err` where the demangled base of a `FID_conflict:` name is not ported.
pub fn apply(img: &Image, an: &Analysis, sl: &Sleigh, dbs: &[FidDb]) -> Result<BTreeMap<u64, Applied>, String> {
    let quads = hashes(img, an, sl);
    let (kids, parents) = relations(img, an);
    let exports = loader_named(img);
    let mut primary: HashSet<String> = img.exports.iter().map(|e| e.1.clone()).collect();
    // multiMatchNames: the functions a name was put at as one of the names of several matches
    let mut multi: HashMap<String, Vec<u64>> = HashMap::new();
    // the labels Function ID puts at each function it marks, the first the primary symbol,
    // and its plate comment
    let mut marked: BTreeMap<u64, (Vec<String>, Option<String>)> = BTreeMap::new();
    for &f in an.bodies.keys() {
        // ApplyFidEntriesCommand.applyTo: a thunk is searched and left as it is
        if an.thunk_of.contains_key(&f) {
            continue;
        }
        let Some(h) = quads.get(&f) else { continue };
        let k = family(kids.get(&f).into_iter().flatten().filter_map(|g| quads.get(g).copied()));
        let par = family(parents.get(&f).into_iter().flatten().filter_map(|g| quads.get(g).copied()));
        let mut ms: Vec<Match> =
            dbs.iter().flat_map(|db| db.by_full_hash(h.full).filter_map(|r| score(db, r, h, &k, &par))).collect();
        if ms.is_empty() {
            continue;
        }
        ms.sort_by(|a, b| b.score.partial_cmp(&a.score).unwrap()); // stable, like Collections.sort
        let best = ms[0].score;
        ms.retain(|m| m.score >= best);
        // MatchNameAnalysis.analyzeNames with NameVersions.generate
        let raw: BTreeSet<String> = ms.iter().filter_map(|m| m.db.strings.get(&m.f.name).cloned()).collect();
        let Some(first) = raw.first().cloned() else { continue };
        let similar: BTreeSet<String> = raw.iter().map(|n| n.trim_start_matches('_').to_string()).collect();
        let versions: Result<HashMap<&str, Versions>, ()> =
            raw.iter().map(|n| Ok((n.as_str(), name_versions(n)?))).collect();
        let ported = versions.is_ok();
        let versions = versions.unwrap_or_default();
        // a set is dropped as soon as one name has no such form
        let no_template: Option<BTreeSet<String>> = versions.values().map(|v| v.no_template.clone()).collect();
        let bases: Option<BTreeSet<String>> = versions.values().map(|v| v.base.clone()).collect();
        let sets = [Some(&raw), Some(&similar), no_template.as_ref(), bases.as_ref()];
        // getMostOptimisticCount, getMostOptimisticName
        let optimistic = sets.iter().flatten().map(|s| s.len()).min().unwrap_or(0);
        let optimistic_name = sets.iter().flatten().find(|s| s.len() == 1).and_then(|s| s.first().cloned());
        if optimistic > 1 && best < MULTINAME_SCORE_THRESHOLD {
            continue;
        }
        if exports.contains(&f) {
            continue;
        }
        let names: Vec<String> = if raw.len() == 1 || similar.len() == 1 {
            vec![first]
        } else if raw.len() > similar.len() {
            similar.into_iter().collect()
        } else {
            raw.iter().cloned().collect()
        };
        let (kind, single) = match (names.len(), optimistic) {
            (1, _) => ("Single Match", names.first().cloned()),
            (_, 1) => ("Multiple Matches With Same Base Name", optimistic_name),
            _ => ("Multiple Matches With Different Base Names", None),
        };
        let comment = ported.then(|| plate_comment(kind, &names, &versions, &ms));
        if let Some(name) = single {
            // removeConflictSymbols: a function that has this name as one of several labels
            // loses it (deleteSymbol leaves the last one); the label after a deleted primary
            // one is the primary then (SymbolManager.removeSymbolSpecial)
            for a in multi.get(&name).into_iter().flatten() {
                if let Some((labels, _)) = marked.get_mut(a).filter(|m| m.0.len() > 1) {
                    labels.retain(|n| *n != name);
                }
            }
            primary.insert(name.clone());
            marked.insert(f, (vec![name], comment));
            continue;
        }
        // addFunctionLabelMultipleMatches: names no other function holds, as labels
        let mut unused = Vec::new();
        for n in &names {
            let elsewhere = !multi.contains_key(n)
                && [n.clone(), format!("_{n}"), format!("__{n}")].iter().any(|x| primary.contains(x));
            if !elsewhere {
                unused.push(n.clone());
                if unused.len() > MAGIC_MULTIPLE_MATCH_LIMIT {
                    break;
                }
            }
        }
        let unused = java_hashset_order(&unused);
        for n in &unused {
            multi.entry(n.clone()).or_default().push(f);
        }
        marked.insert(f, (unused, comment));
    }
    let mut out = BTreeMap::new();
    for (f, (labels, comment)) in marked {
        let (name, conflict) = match labels.as_slice() {
            [] => (String::new(), false),
            [name] => (name.clone(), false),
            // applyConflictLabels, of a function that still has several labels: the first is
            // the primary symbol; NameVersions.demangle(...).getName(), else the label's own name
            [first, ..] => {
                let d = fid_demangle(first)
                    .map_err(|()| format!("not ported: the demangled FID_conflict base of {first}"))?
                    .and_then(|d| d.name);
                (format!("FID_conflict:{}", d.unwrap_or_else(|| first.clone())), true)
            }
        };
        out.insert(f, Applied { name, conflict, comment });
    }
    Ok(out)
}

/// Whether the instruction at `a` of the function `f` has a call reference: a call, and a JMP to
/// a function entry, which Shared Return Calls makes one. Not the jump that is the entry of a
/// function itself (a thunk), and not one to the entry of its own function
/// (`SharedReturnAnalysisCmd.processFunctionJumpReferences`).
fn calls(img: &Image, an: &Analysis, f: u64, a: u64, i: &Ins) -> bool {
    match i.flow {
        Flow::Call | Flow::CallInd => true,
        Flow::Jump => !an.funcs.contains(&a) && an.call_target(img, i).is_some_and(|t| t != f),
        _ => false,
    }
}

/// The children of each function (the functions its calls go to, one per call target) and the
/// parents of each (the functions that call it), as `FidProgramSeeker.getChildren` and
/// `getParents` give them, both following thunks: a child that is a thunk is the function its
/// thunks end at, and who calls a thunk of a function is a parent of that function too
/// (`getFunctionThunkAddresses(false)`: of its own thunks, not of a thunk's thunks).
pub fn relations(img: &Image, an: &Analysis) -> (HashMap<u64, Vec<u64>>, BTreeMap<u64, BTreeSet<u64>>) {
    let mut owner = HashMap::new();
    for (&f, body) in &an.bodies {
        for &a in body {
            owner.entry(a).or_insert(f);
        }
    }
    let mut kids: HashMap<u64, Vec<u64>> = HashMap::new();
    let mut parents: BTreeMap<u64, BTreeSet<u64>> = BTreeMap::new();
    for (&f, body) in &an.bodies {
        let mut seen = HashSet::new();
        for a in body {
            let i = &an.insns[a];
            if !calls(img, an, f, *a, i) {
                continue;
            }
            let Some(t) = an.call_target(img, i) else { continue };
            let Some(&g) = owner.get(&t) else { continue };
            if seen.insert(t) {
                kids.entry(f).or_default().push(an.thunked_end(g));
            }
            parents.entry(t).or_default().insert(f);
            if let Some(&thunked) = an.thunk_of.get(&t) {
                parents.entry(thunked).or_default().insert(f);
            }
        }
    }
    (kids, parents)
}

/// The FID hash of every function (None for those under 4 code units).
pub fn hashes(img: &Image, an: &Analysis, sl: &Sleigh) -> HashMap<u64, Quad> {
    let mut out = HashMap::new();
    for &f in an.bodies.keys() {
        if let Some(q) = hash(sl, &hash_insns(img, an, sl, f), &img.relocations) {
            out.insert(f, q);
        }
    }
    out
}

/// The instructions of a function's body as the hasher takes them, in address order
/// (`FunctionBodyFunctionExtentGenerator`).
pub fn hash_insns<'a>(img: &'a Image, an: &'a Analysis, sl: &Sleigh, f: u64) -> Vec<HashInsn<'a>> {
    let mut p = sl.new_parse();
    an.bodies
        .get(&f)
        .into_iter()
        .flatten()
        .filter_map(|&a| {
            let i = &an.insns[&a];
            let s = img.block_of(a)?;
            let o = (a - s.addr) as usize;
            let bytes = s.data.get(o..o + i.len as usize)?;
            // FlowType.isCall: also a call that ends in a return, which the analysis keeps as
            // the return: INT3 is `call [swi]; return` (a CALL_TERMINATOR)
            let call = calls(img, an, f, a, i)
                || i.flow == Flow::Return && {
                    let ops = sl.decode(&mut p, a, bytes).ok().and_then(|_| sl.pcode(&p).ok());
                    ops.is_some_and(|ops| ops.iter().any(|op| matches!(op.opc, 7 | 8)))
                };
            Some(HashInsn { addr: a, bytes, call, addresses: [&i.refs, &i.code_imms] })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::Section;
    use crate::lang::x86::{X86, X86_64_WIN};
    use crate::lang::Language;

    const BASE: u64 = 0x400000;

    /// A PE of 0x4000 bytes at `BASE` with its entry at 0x401000: the headers with `count` data
    /// directories and the TLS directory at `tls`, and at 0x402000 a TLS directory whose
    /// callbacks, at 0x402100, are `callbacks`.
    fn pe(lang: &'static Language, count: u32, tls: u32, callbacks: &[u64]) -> Image {
        let ptr = lang.ptr_size as usize;
        let mut headers = vec![0u8; 0x400];
        let mut put = |at: usize, v: u32| headers[at..at + 4].copy_from_slice(&v.to_le_bytes());
        let opt = 0x80 + 24;
        let dirs = opt + if ptr == 8 { 112 } else { 96 };
        put(0x3c, 0x80);
        put(opt + 56, 0x4000); // SizeOfImage
        put(dirs - 4, count); // NumberOfRvaAndSizes
        put(dirs + 8 * 9, tls);
        let mut data = vec![0u8; 0x400];
        let mut word = |at: usize, v: u64| data[at..at + ptr].copy_from_slice(&v.to_le_bytes()[..ptr]);
        word(3 * ptr, BASE + 0x2100); // AddressOfCallBacks
        callbacks.iter().enumerate().for_each(|(i, c)| word(0x100 + i * ptr, *c));
        let section = |name: &str, addr, data| Section {
            name: name.into(),
            exec: false,
            readonly: true,
            zero_tail: 0,
            addr,
            data,
        };
        let sections = vec![section("Headers", BASE, headers), section(".rdata", BASE + 0x2000, data)];
        Image { sections, lang, entry: Some(BASE + 0x1000), ..Image::default() }
    }

    /// What Function ID leaves alone because the loader names it: the entry of a 64-bit PE
    /// (`entry`) and the TLS callbacks up to the null. The entry of a 32-bit PE is not in it,
    /// so it keeps the library name Function ID gives it.
    #[test]
    fn a_32_bit_entry_keeps_its_library_name_and_a_64_bit_one_is_skipped() {
        let (entry, f, g) = (BASE + 0x1000, BASE + 0x1100, BASE + 0x1200);
        let img = pe(&X86_64_WIN, 16, 0x2000, &[f, g, 0, BASE + 0x1300]);
        assert_eq!(loader_named(&img), HashSet::from([entry, f, g]));
        let img = pe(&X86, 16, 0x2000, &[f, 0]);
        assert_eq!(loader_named(&img), HashSet::from([f]));
    }

    /// The TLS callbacks of a file that is not as it should be: a list without an end stops at
    /// 20, as Java's; fewer directories than the TLS one's index, a directory outside the image
    /// and no directory give none.
    #[test]
    fn the_tls_callbacks_of_a_damaged_pe() {
        let many: Vec<u64> = (0..30).map(|i| BASE + 0x1000 + 16 * i).collect();
        assert_eq!(tls_callbacks(&pe(&X86, 16, 0x2000, &many)), many[..20]);
        assert_eq!(tls_callbacks(&pe(&X86_64_WIN, 16, 0x2000, &many)), many[..20]);
        assert!(tls_callbacks(&pe(&X86, 9, 0x2000, &many)).is_empty());
        assert!(tls_callbacks(&pe(&X86, 16, 0x4000, &many)).is_empty());
        assert!(tls_callbacks(&pe(&X86, 16, 0, &many)).is_empty());
    }
}
