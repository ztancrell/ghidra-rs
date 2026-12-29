//! Microsoft's program database (`Features/PDB`, `pdb2/pdbreader`): the reader. The file is a
//! container of streams (`msf`); `Pdb` has the ones that describe a program: its identity, its types
//! (`types`), its symbols (`symbols`), its modules and its sections. Little-endian throughout.
//!
//! A PDB is not trusted: each read is checked against the bytes there are, nothing is allocated by a
//! size of the file alone, and a record that is damaged or not known is an error or a count.
pub mod applied;
pub mod dump;
mod layout;
pub mod msf;
pub mod program;
pub mod symbols;
pub mod types;

use msf::Msf;
use std::collections::HashSet;
use symbols::Place;
use types::Types;

pub type Result<T> = std::result::Result<T, String>;

/// A place in some bytes, read from front to back.
pub struct Cur<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cur<'a> {
    pub fn new(data: &'a [u8]) -> Cur<'a> {
        Cur { data, pos: 0 }
    }

    pub fn left(&self) -> usize {
        self.data.len() - self.pos
    }

    pub fn peek(&self) -> Option<u8> {
        self.data.get(self.pos).copied()
    }

    pub fn bytes(&mut self, n: usize) -> Result<&'a [u8]> {
        if n > self.left() {
            return Err(format!("{n} bytes at {:#x}, where {} are left", self.pos, self.left()));
        }
        self.pos += n;
        Ok(&self.data[self.pos - n..self.pos])
    }

    pub fn skip(&mut self, n: usize) -> Result<()> {
        self.bytes(n).map(|_| ())
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let mut a = [0; N];
        a.copy_from_slice(self.bytes(N)?);
        Ok(a)
    }

    pub fn u8(&mut self) -> Result<u8> {
        Ok(self.array::<1>()?[0])
    }

    pub fn u16(&mut self) -> Result<u16> {
        self.array().map(u16::from_le_bytes)
    }

    pub fn u32(&mut self) -> Result<u32> {
        self.array().map(u32::from_le_bytes)
    }

    pub fn u64(&mut self) -> Result<u64> {
        self.array().map(u64::from_le_bytes)
    }

    /// A string: with a zero after it, or (`st`) with its length before it.
    pub fn name(&mut self, st: bool) -> Result<String> {
        if st {
            let n = usize::from(self.u8()?);
            return self.bytes(n).map(text);
        }
        let n = self.data[self.pos..].iter().position(|b| *b == 0).ok_or("a name with no end")?;
        let s = self.bytes(n).map(text);
        self.pos += 1;
        s
    }
}

/// The characters of a name (`PdbReaderOptions`: UTF-8). A control character is `_`, as
/// `SymbolPath.replaceInvalidChars` has it: a line end in a name would end a record of the facts.
pub fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).replace(char::is_control, "_")
}

/// What tells a PDB from the others (`PdbIdentifiers`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    /// none in a PDB of Visual C++ 6 and before
    pub guid: Option<[u8; 16]>,
    pub signature: u32,
    pub age: u32,
}

impl Identity {
    /// The version of a PDB and its identity, from the start of its information stream.
    fn read(c: &mut Cur) -> Result<(u32, Identity)> {
        let (version, signature, age) = (c.u32()?, c.u32()?, c.u32()?);
        // Pdb700: the versions with a GUID
        let guid = if version > 19_990_604 { Some(c.array::<16>()?) } else { None };
        Ok((version, Identity { guid, signature, age }))
    }

    /// The age of the debug information is the one that counts, where there is one.
    fn debug_age(&mut self, age: u32) {
        if age > 0 {
            self.age = age;
        }
    }
}

impl std::fmt::Display for Identity {
    /// The GUID as Microsoft writes it, or the signature; then the age.
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self.guid {
            Some(g) => {
                let (a, b, c) = (
                    u32::from_le_bytes([g[0], g[1], g[2], g[3]]),
                    u16::from_le_bytes([g[4], g[5]]),
                    u16::from_le_bytes([g[6], g[7]]),
                );
                write!(f, "{a:08x}-{b:04x}-{c:04x}-{:02x}{:02x}-", g[8], g[9])?;
                g[10..].iter().try_for_each(|b| write!(f, "{b:02x}"))?;
            }
            None => write!(f, "{:08x}", self.signature)?,
        }
        write!(f, ", age {}", self.age)
    }
}

/// An object file or an import library the linker put into the program.
pub struct Module {
    pub name: String,
    pub object: String,
    /// the module's stream; its symbols are the first `symbols` bytes, from offset 4 on
    stream: Vec<u8>,
    symbols: usize,
    /// the bytes of the `C11` and of the `C13` line information, after the symbols
    c11: usize,
    c13: usize,
}

impl Module {
    /// The symbols of the module, by their offsets in its stream.
    pub fn records(&self) -> impl Iterator<Item = (u32, u16, &[u8])> {
        self.records_from(4)
    }

    /// The records from the one at `offset` on.
    pub fn records_from(&self, offset: u32) -> impl Iterator<Item = (u32, u16, &[u8])> {
        let at = (offset as usize).max(4);
        symbols::records(self.stream.get(at..self.symbols).unwrap_or_default(), at)
    }
}

/// A section of the program, by the PDB's copy of the section table.
#[derive(Debug, Clone)]
pub struct Section {
    pub name: String,
    pub size: u32,
    pub address: u32,
}

/// A range of addresses with its line of source text.
#[derive(Debug, Clone, PartialEq)]
pub struct Line {
    pub at: Place,
    pub len: u32,
    pub line: u32,
    pub file: String,
}

/// A program database.
pub struct Pdb {
    /// the version of the format, a date
    pub version: u32,
    pub identity: Identity,
    pub machine: u16,
    pub types: Types,
    pub ids: Types,
    pub modules: Vec<Module>,
    pub sections: Vec<Section>,
    /// the stream the global and the public symbols are in, and the offsets of both in it, in the
    /// order of their hash tables
    records: Vec<u8>,
    pub globals: Vec<u32>,
    pub publics: Vec<u32>,
    /// the text of `/names`
    names: Vec<u8>,
    /// where the addresses of `sections` are in the program (`OMAP_FROM_SRC`): (from, to) pairs
    moved: Vec<(u32, u32)>,
    /// what could not be read, and is left out
    pub notes: Vec<String>,
    pub file_size: usize,
}

/// The offsets of the symbols of a hash table (`SymbolInformation.deserializeHashTable`).
fn hash_records(data: &[u8]) -> Result<Vec<u32>> {
    let c = &mut Cur::new(data);
    if c.u32()? != u32::MAX {
        // lean: the table without a header, of Visual C++ 5 and before. Upgrade: its 4097 buckets
        return Err("a hash table of an old form".into());
    }
    c.skip(4)?;
    let len = c.u32()? as usize;
    c.skip(4)?;
    // an offset, one more than it is, and a count of references
    let records = c.bytes(len)?.as_chunks::<8>().0;
    Ok(records.iter().filter_map(|r| u32::from_le_bytes([r[0], r[1], r[2], r[3]]).checked_sub(1)).collect())
}

/// The stream of a name (`NameTable`), of the table after the GUID.
fn named_stream(c: &mut Cur, wanted: &str) -> Result<Option<usize>> {
    let len = c.u32()? as usize;
    let names = c.bytes(len)?;
    c.skip(8)?; // the number of entries, the capacity
    let present = c.u32()? as usize;
    let present = c.bytes(present.checked_mul(4).ok_or("a set too long")?)?;
    let deleted = c.u32()? as usize;
    c.skip(deleted.checked_mul(4).ok_or("a set too long")?)?;
    for _ in 0..present.iter().map(|b| b.count_ones()).sum() {
        let (name, stream) = (c.u32()? as usize, c.u32()? as usize);
        if names.get(name..).is_some_and(|n| Cur::new(n).name(false).is_ok_and(|n| n == wanted)) {
            return Ok(Some(stream));
        }
    }
    Ok(None)
}

/// The places of stream numbers in the debug header (`DebugData`); 0xffff there is no stream.
const OMAP_FROM_SRC: usize = 4;
const SECTION_HEADERS: usize = 5;
const ORIGINAL_SECTION_HEADERS: usize = 10;

impl Pdb {
    /// What tells a PDB from the others, without the rest of it (`AbstractPdb.getIdentifiers`).
    pub fn identity(file: &[u8]) -> Result<Identity> {
        let msf = Msf::open(file)?;
        let mut identity = Identity::read(&mut Cur::new(&msf.stream(1)?))?.1;
        let debug = msf.stream(3)?;
        let c = &mut Cur::new(&debug);
        if c.left() >= 12 && c.u32()? == u32::MAX {
            c.skip(4)?;
            identity.debug_age(c.u32()?);
        }
        Ok(identity)
    }

    /// Reads a PDB (`PdbParser.parse`). An error: the file is no PDB, or its frame is damaged. A
    /// stream that cannot be read is left out, with a note.
    pub fn read(file: &[u8]) -> Result<Pdb> {
        let msf = Msf::open(file)?;
        let info = msf.stream(1)?;
        let c = &mut Cur::new(&info);
        let (version, identity) = Identity::read(c)?;
        let mut notes = Vec::new();
        let mut left_out = |what: &str, e: String| notes.push(format!("{what}: {e}"));
        let mut names = Vec::new();
        match named_stream(c, "/names").and_then(|n| n.map(|n| msf.stream(n)).transpose()) {
            Ok(Some(s)) => {
                let c = &mut Cur::new(&s);
                match c.skip(8).and_then(|_| c.u32()).and_then(|len| c.bytes(len as usize)) {
                    Ok(b) => names = b.to_vec(),
                    Err(e) => left_out("the file names", e),
                }
            }
            Ok(None) => {}
            Err(e) => left_out("the named streams", e),
        }
        let mut pdb = Pdb {
            version,
            identity,
            machine: 0,
            types: Types::default(),
            ids: Types::default(),
            modules: Vec::new(),
            sections: Vec::new(),
            records: Vec::new(),
            globals: Vec::new(),
            publics: Vec::new(),
            names,
            moved: Vec::new(),
            notes: Vec::new(),
            file_size: file.len(),
        };
        match msf.stream(2).and_then(Types::read) {
            Ok(t) => pdb.types = t,
            Err(e) => left_out("the types", e),
        }
        // PdbParser: an IPI stream from version 20000404 on, and only when it is there
        if version >= 20_000_404 && msf.len() > 4 {
            match msf.stream(4).and_then(Types::read) {
                Ok(t) => pdb.ids = t,
                Err(e) => left_out("the items", e),
            }
        }
        let debug = msf.stream(3)?;
        if !debug.is_empty() {
            pdb.debug_info(&msf, &debug, &mut left_out)?;
        }
        pdb.notes = notes;
        Ok(pdb)
    }

    /// The DBI stream (`PdbNewDebugInfo`): the symbol streams, the modules, the sections.
    fn debug_info(&mut self, msf: &Msf, data: &[u8], left_out: &mut impl FnMut(&str, String)) -> Result<()> {
        let c = &mut Cur::new(data);
        if c.u32()? != u32::MAX {
            // lean: the header of Visual C++ 4 and 5 (PdbDebugInfo). Upgrade: its three stream
            // numbers and four lengths
            left_out("the debug information", "a header of an old form".into());
            return Ok(());
        }
        c.skip(4)?;
        // AbstractPdb.getIdentifiers: the age is the one here, where there is one
        self.identity.debug_age(c.u32()?);
        let (globals, _, publics, _, records, _) = (c.u16()?, c.u16()?, c.u16()?, c.u16()?, c.u16()?, c.u16()?);
        let mut len = || c.u32().map(|n| n as usize);
        let (modules, contributions, map, files, servers) = (len()?, len()?, len()?, len()?, len()?);
        len()?;
        let (debug, edits) = (len()?, len()?);
        c.skip(2)?;
        self.machine = c.u16()?;
        c.skip(4)?;
        let modules = c.bytes(modules)?;
        for n in [contributions, map, files, servers, edits] {
            c.skip(n)?;
        }
        let debug: Vec<u16> = c.bytes(debug)?.as_chunks().0.iter().map(|b| u16::from_le_bytes(*b)).collect();

        let stream = |n: u16| if n == u16::MAX { Ok(Vec::new()) } else { msf.stream(n.into()) };
        match stream(records) {
            Ok(s) => self.records = s,
            Err(e) => left_out("the symbol records", e),
        }
        match stream(globals).and_then(|s| if s.is_empty() { Ok(Vec::new()) } else { hash_records(&s) }) {
            Ok(v) => self.globals = self.apart(v),
            Err(e) => left_out("the global symbols", e),
        }
        // the public symbols' table is after a header of its own
        match stream(publics).and_then(|s| if s.len() < 28 { Ok(Vec::new()) } else { hash_records(&s[28..]) }) {
            Ok(v) => self.publics = self.apart(v),
            Err(e) => left_out("the public symbols", e),
        }
        if let Err(e) = self.read_modules(modules, &stream, left_out) {
            left_out("the list of modules", e);
        }
        let of = |i: usize| debug.get(i).copied().map_or(Ok(Vec::new()), stream);
        let moved = of(OMAP_FROM_SRC)?;
        self.moved = moved
            .as_chunks::<8>()
            .0
            .iter()
            .map(|b| (u32::from_le_bytes([b[0], b[1], b[2], b[3]]), u32::from_le_bytes([b[4], b[5], b[6], b[7]])))
            .collect();
        let headers = of(if moved.is_empty() { SECTION_HEADERS } else { ORIGINAL_SECTION_HEADERS })?;
        for h in headers.as_chunks::<40>().0 {
            let u32_at = |i: usize| u32::from_le_bytes([h[i], h[i + 1], h[i + 2], h[i + 3]]);
            let end = h[..8].iter().position(|b| *b == 0).unwrap_or(8);
            self.sections.push(Section { name: text(&h[..end]), size: u32_at(8), address: u32_at(12) });
        }
        Ok(())
    }

    /// The modules (`ModuleInformation`) and their streams.
    fn read_modules(
        &mut self,
        data: &[u8],
        stream: &impl Fn(u16) -> Result<Vec<u8>>,
        left_out: &mut impl FnMut(&str, String),
    ) -> Result<()> {
        let c = &mut Cur::new(data);
        let mut taken = HashSet::new();
        while c.left() >= 64 {
            c.skip(34)?; // where it was opened, its first section contribution, its flags
            let number = c.u16()?;
            let (symbols, c11, c13) = (c.u32()? as usize, c.u32()? as usize, c.u32()? as usize);
            c.skip(16)?;
            let (name, object) = (c.name(false)?, c.name(false)?);
            c.skip(((4 - c.pos % 4) % 4).min(c.left()))?;
            let own = if number == u16::MAX || taken.insert(number) {
                stream(number)
            } else {
                Err("its stream is another module's".into())
            };
            let stream = own.unwrap_or_else(|e| {
                left_out(&format!("the module {name}"), e);
                Vec::new()
            });
            let symbols = symbols.min(stream.len());
            self.modules.push(Module { name, object, stream, symbols, c11, c13 });
        }
        Ok(())
    }

    /// Each offset once, and no more than two times the bytes there are: the records of a valid table are
    /// apart from one another.
    fn apart(&self, mut offsets: Vec<u32>) -> Vec<u32> {
        let (mut seen, mut left) = (HashSet::new(), 2 * self.records.len());
        offsets.retain(|o| {
            let len = self.symbol(*o).map_or(0, |(_, bytes)| bytes.len() + 4);
            let more = left >= len && seen.insert(*o);
            left -= if more { len } else { 0 };
            more
        });
        offsets
    }

    /// The record of a global or a public symbol, by its offset.
    pub fn symbol(&self, offset: u32) -> Option<(u16, &[u8])> {
        let at = offset as usize;
        symbols::records(self.records.get(at..)?, at).next().map(|(_, kind, bytes)| (kind, bytes))
    }

    /// The address of a place, from the image base; none for a place in no section (an absolute
    /// symbol has the section after the last one).
    pub fn address(&self, at: Place) -> Option<u32> {
        let section = self.sections.get(usize::from(at.section).checked_sub(1)?)?;
        let from = section.address.checked_add(at.offset)?;
        if self.moved.is_empty() {
            return Some(from);
        }
        // the last pair at or before it; a target of 0 is code that was dropped
        let i = self.moved.partition_point(|m| m.0 <= from).checked_sub(1)?;
        let (start, to) = self.moved[i];
        (to != 0).then(|| to.wrapping_add(from - start))
    }

    /// The lines of a module's `C13` information (`C13Lines`).
    pub fn lines(&self, module: &Module) -> Result<Vec<Line>> {
        let start = module.symbols.saturating_add(module.c11);
        let data = module.stream.get(start..start.saturating_add(module.c13)).unwrap_or_default();
        let (mut c, mut blocks) = (Cur::new(data), Vec::new());
        while c.left() >= 8 {
            let (kind, len) = (c.u32()?, c.u32()? as usize);
            blocks.push((kind, c.bytes(len)?));
            c.skip(((4 - len % 4) % 4).min(c.left()))?;
        }
        let checksums = blocks.iter().find(|b| b.0 == 0xf4).map_or(&[][..], |b| b.1);
        let file = |at: usize| -> Result<String> {
            let name = Cur::new(checksums.get(at..).unwrap_or_default()).u32()? as usize;
            Cur::new(self.names.get(name..).unwrap_or_default()).name(false)
        };
        let mut out = Vec::new();
        for (_, b) in blocks.iter().filter(|b| b.0 == 0xf2) {
            let c = &mut Cur::new(b);
            let offset = c.u32()?;
            let (section, columns, len) = (c.u16()?, c.u16()? & 1 != 0, c.u32()?);
            while c.left() >= 12 {
                let (name, n) = (file(c.u32()? as usize)?, c.u32()? as usize);
                c.skip(4)?;
                let entries = c.bytes(n.checked_mul(8).ok_or("too many lines")?)?.as_chunks::<8>().0;
                if columns {
                    c.skip(n * 4)?;
                }
                let at = |i: usize| entries.get(i).map(|e| u32::from_le_bytes([e[0], e[1], e[2], e[3]]));
                for (i, e) in entries.iter().enumerate() {
                    let from = at(i).unwrap_or(len);
                    out.push(Line {
                        at: Place { section, offset: offset.wrapping_add(from) },
                        len: at(i + 1).unwrap_or(len).saturating_sub(from),
                        line: u32::from_le_bytes([e[4], e[5], e[6], 0]),
                        file: name.clone(),
                    });
                }
            }
        }
        Ok(out)
    }
}
