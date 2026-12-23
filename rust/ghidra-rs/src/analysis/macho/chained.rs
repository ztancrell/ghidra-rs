//! Chained fixups: the pointers of a file's data as links of chains, which dyld (and here the
//! loader) replaces with addresses. Java's `DyldChainedFixupsCommand`, the classes of
//! `macho/commands/chained`, `DyldChainedPtr` and `MachoProgramBuilder.processChainedFixups`.
//!
//! The file is not trusted: a table is read only as far as the file goes, and the chains of a
//! file may not have more links than there are bytes to hold them.

use super::{clean, segments, Builder, Command, Fixup, Rd, Sect, Status};
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

/// DyldChainedFixups.RELOCATION_TYPE: the type of a chained fixup in the relocation table
pub const RELOCATION_TYPE: u32 = 0x8888;
const DYLD_CHAINED_PTR_START_NONE: u16 = 0xffff;
/// SymbolUtilities.MAX_SYMBOL_NAME_LENGTH: Java makes no symbol of a longer name
const MAX_SYMBOL_NAME: usize = 2000;
/// The load commands that name a library: LC_LOAD_DYLIB, LC_PREBOUND_DYLIB, LC_SUB_LIBRARY,
/// LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB, LC_LAZY_LOAD_DYLIB, LC_LOAD_UPWARD_DYLIB
const LIBRARY_COMMANDS: [u32; 7] = [0xc, 0x10, 0x15, 0x8000_0018, 0x8000_001f, 0x20, 0x8000_0023];
/// The bytes of names given to symbols the symbol table lacks, a label per fixup: a limit of
/// this port, since a short file can ask for one long name very often
const MAX_MISSING_NAMES: usize = 1 << 28;

/// What `LC_DYLD_CHAINED_FIXUPS` points at (DyldChainedFixupHeader.java).
pub struct Chained {
    starts: Vec<Starts>,
    imports: Vec<Import>,
    /// the names of the imports, each offset of the string pool once
    names: Vec<Name>,
    compressed: bool,
}

/// The chains of a segment (DyldChainedStartsInSegment.java).
struct Starts {
    page_size: i16,
    format: i16,
    /// from the image base
    segment: u64,
    pages: Vec<u16>,
}

/// DyldChainedImport.java. The weak flag and the addend of the import table are read by Java
/// and used nowhere, so they are not kept.
struct Import {
    name: usize,
    ordinal: i32,
}

struct Name {
    text: Rc<str>,
    /// `String.hashCode`
    hash: i32,
}

impl Chained {
    /// The structures at `at`; an error makes the load command corrupt, as in Java.
    pub(super) fn parse(rd: Rd, at: u64) -> Result<Chained, String> {
        let mut head = [0u32; 7];
        for (i, v) in head.iter_mut().enumerate() {
            *v = rd.u32(at + 4 * i as u64)?;
        }
        let [_version, starts_off, imports_off, symbols_off, count, format, symbols_format] = head;
        let starts = Self::starts(rd, at + u64::from(starts_off))?;
        let (imports, names) =
            Self::imports(rd, at + u64::from(imports_off), at + u64::from(symbols_off), count, format)?;
        Ok(Chained { starts, imports, names, compressed: symbols_format != 0 })
    }

    /// DyldChainedStartsInImage.java:48-74, DyldChainedStartsInSegment.java:46-55
    fn starts(rd: Rd, at: u64) -> Result<Vec<Starts>, String> {
        let count = rd.u32(at)? as i32;
        if count < 0 || rd.bytes(at + 4, 4 * count as u64).is_err() {
            return Err(format!("dyld_chained_starts_in_image.seg_count is too large: {count}"));
        }
        let (mut out, mut total) = (Vec::new(), 0);
        for i in 0..count as u64 {
            let offset = rd.u32(at + 4 + 4 * i)? as i32;
            if offset == 0 {
                continue;
            }
            let s = at.checked_add_signed(offset.into()).ok_or("a dyld_chained_starts_in_segment before the file")?;
            let pages = rd.u16(s + 20)? as i16;
            let pages = u64::try_from(pages).map_err(|_| format!("dyld_chained_starts_in_segment: {pages} pages"))?;
            // not in Java: segments that share one table could ask for any amount of memory
            total += pages;
            if total > rd.b.len() as u64 / 2 {
                return Err("dyld_chained_starts_in_image: more page starts than the file can hold".into());
            }
            out.push(Starts {
                page_size: rd.u16(s + 4)? as i16,
                format: rd.u16(s + 6)? as i16,
                segment: rd.u64(s + 8)?,
                pages: (0..pages).map(|p| rd.u16(s + 22 + 2 * p)).collect::<Result<_, _>>()?,
            });
        }
        Ok(out)
    }

    /// DyldChainedImport.java:45-83 and DyldChainedImports.java. Java does not look at the
    /// format of the string pool: a compressed one gives names of its bytes, here too.
    fn imports(rd: Rd, at: u64, pool: u64, count: u32, format: u32) -> Result<(Vec<Import>, Vec<Name>), String> {
        let (mut raw, mut at) = (Vec::new(), at);
        for _ in 0..count {
            // an ordinal near the top of its field is one of dyld's negative special ones
            let (ordinal, name, size) = match format {
                1 | 2 => {
                    let v = rd.u32(at)?;
                    let ordinal = v & 0xff;
                    let ordinal = if ordinal > 0xf0 { i32::from(ordinal as u8 as i8) } else { ordinal as i32 };
                    if format == 2 {
                        rd.u32(at + 4)?;
                    }
                    (ordinal, u64::from(v >> 9), if format == 1 { 4 } else { 8 })
                }
                3 => {
                    let v = rd.u64(at)?;
                    rd.u64(at + 8)?;
                    let ordinal = v as u16;
                    let ordinal = if ordinal > 0xfff0 { i32::from(ordinal as i16) } else { i32::from(ordinal) };
                    (ordinal, v >> 32, 16)
                }
                _ => return Err(format!("Bad Chained import format: {}", format as i32)),
            };
            raw.push((ordinal, name));
            at += size;
        }
        let (mut names, mut seen, mut total) = (Vec::new(), HashMap::new(), 0);
        let mut imports = Vec::with_capacity(raw.len());
        for (ordinal, offset) in raw {
            let name = match seen.get(&offset) {
                Some(&i) => i,
                None => {
                    let text = clean(&rd.cstr(pool + offset)?.0);
                    // not in Java: names that overlap could ask for any amount of memory
                    total += text.len();
                    if total > 4 * rd.b.len() {
                        return Err(
                            "the names of the chained imports overlap: more bytes than the file can hold".into()
                        );
                    }
                    let hash = text.encode_utf16().fold(0i32, |h, c| h.wrapping_mul(31).wrapping_add(c.into()));
                    names.push(Name { text: text.into(), hash });
                    seen.insert(offset, names.len() - 1);
                    names.len() - 1
                }
            };
            imports.push(Import { name, ordinal });
        }
        Ok((imports, names))
    }
}

/// The layouts of a link (DyldChainedPtr.DyldChainType), those that differ in the stride, the
/// ordinal's width or what the target counts from together.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Layout {
    Arm64e,
    Arm64eKernel,
    Arm64eFirmware,
    Arm64eCache,
    Ptr64,
    KernelCache,
    Ptr32,
    Ptr32Cache,
    Ptr32Firmware,
}

struct Format {
    /// after `DYLD_CHAINED_PTR_`
    name: &'static str,
    layout: Layout,
    /// the unit of the distance to the next link
    stride: u64,
    /// the target counts from the image base (`DyldChainedPtr.isRelative`)
    relative: bool,
    ordinal: u64,
}

/// What a link says.
struct Link {
    /// of a bind: the index in the import table and the addend
    bind: Option<(u64, u64)>,
    /// a signed pointer of arm64e: its target counts from the image base
    auth: bool,
    target: u64,
    /// the top byte of the target, where the format has one (`high8`), in bits 56 to 63
    high8: u64,
    next: u64,
}

impl Format {
    /// DyldChainType.lookupChainPtr and getStride; None for a format Java does not know
    fn of(value: i32) -> Option<Format> {
        use Layout::*;
        let (name, layout, stride, relative, ordinal) = match value {
            1 => ("ARM64E", Arm64e, 8, false, 0xffff),
            2 => ("64", Ptr64, 4, false, 0xff_ffff),
            3 => ("32", Ptr32, 4, false, 0xf_ffff),
            4 => ("32_CACHE", Ptr32Cache, 4, false, 0),
            5 => ("32_FIRMWARE", Ptr32Firmware, 4, false, 0),
            6 => ("64_OFFSET", Ptr64, 4, true, 0xff_ffff),
            7 => ("ARM64E_KERNEL", Arm64eKernel, 4, true, 0xffff),
            8 => ("64_KERNEL_CACHE", KernelCache, 4, true, 0),
            9 => ("ARM64E_USERLAND", Arm64e, 8, true, 0xffff),
            10 => ("ARM64E_FIRMWARE", Arm64eFirmware, 4, false, 0),
            11 => ("X86_64_KERNEL_CACHE", KernelCache, 1, true, 0),
            12 => ("ARM64E_USERLAND24", Arm64e, 8, true, 0xff_ffff),
            13 => ("ARM64E_SHARED_CACHE", Arm64eCache, 8, true, 0),
            _ => return None,
        };
        Some(Format { name, layout, stride, relative, ordinal })
    }

    fn size(&self) -> u32 {
        match self.layout {
            Layout::Ptr32 | Layout::Ptr32Cache | Layout::Ptr32Firmware => 4,
            _ => 8,
        }
    }

    /// DyldChainedPtr's isBound, isAuthenticated, getTarget, getAddend, getOrdinal and getNext.
    /// The masks are Java's, the 22 bits of a 32-bit target (26 in dyld's header) with them.
    fn link(&self, v: u64) -> Link {
        use Layout::*;
        let bit = |n: u32| v >> n & 1 != 0;
        // the top byte of a target; 0x80 is a pointer tag to Java, and dropped
        let tagged = |at: u32| {
            let top = v >> at & 0xff;
            (v & ((1 << at) - 1), if top == 0x80 { 0 } else { top << 56 })
        };
        let auth = matches!(self.layout, Arm64e | Arm64eKernel | Arm64eFirmware | Arm64eCache | KernelCache) && bit(63);
        let bound = match self.layout {
            Arm64e | Arm64eKernel => bit(62),
            Ptr64 => bit(63),
            Ptr32 => bit(31),
            _ => false,
        };
        let addend = match self.layout {
            // 19 bits, signed; a signed pointer has none
            Arm64e if !auth => ((v >> 32 << 45) as i64 >> 45) as u64,
            Ptr64 => v >> 24 & 0xff,
            Ptr32 => v >> 20 & 0x3f,
            _ => 0,
        };
        let (low, high8) = match self.layout {
            Arm64e | Arm64eKernel if auth => (v & 0xffff_ffff, 0),
            Arm64e | Arm64eKernel => tagged(43),
            Arm64eFirmware => (0, 0),
            Arm64eCache => (v & 0x3_ffff_ffff, 0),
            Ptr64 => tagged(36),
            KernelCache | Ptr32Cache => (v & 0x3fff_ffff, 0),
            Ptr32 | Ptr32Firmware => (v & 0x3f_ffff, 0),
        };
        let next = match self.layout {
            Arm64e | Arm64eKernel => v >> 51 & 0x7ff,
            Arm64eFirmware => 0,
            Arm64eCache => v >> 52 & 0x7ff,
            Ptr64 | KernelCache => v >> 51 & 0xfff,
            Ptr32 => v >> 26 & 0x1f,
            Ptr32Cache => v >> 30 & 3,
            Ptr32Firmware => v >> 26 & 0x3f,
        };
        Link { bind: bound.then_some((v & self.ordinal, addend)), auth, target: low | high8, high8, next }
    }
}

/// A fixup to make (DyldFixup.java).
#[derive(Clone, Copy)]
struct Pending {
    /// from the image base
    offset: u64,
    /// None: a bind whose symbol the program does not have, or whose ordinal is out of range
    value: Option<u64>,
    size: u32,
    /// the value is the number of an external location
    external: bool,
    /// of a rebase: the `high8` in the value
    high8: u64,
    /// the import a bind names
    import: Option<usize>,
}

impl Pending {
    /// The hash of the record `DyldFixup`: 31 times that of the fields before, plus the next's.
    fn hash(&self, chained: Option<&Chained>) -> i32 {
        let long = |v: u64| (v ^ v >> 32) as i32;
        let import = chained.zip(self.import).map(|(c, i)| &c.imports[i]);
        let name = chained.zip(import).map_or(0, |(c, i)| c.names[i.name].hash);
        [long(self.offset), self.value.map_or(0, long), self.size as i32, name, import.map_or(0, |i| i.ordinal)]
            .into_iter()
            .fold(0i32, |h, f| h.wrapping_mul(31).wrapping_add(f))
    }
}

/// The fixups in the order a Java `HashSet` they were added to one by one gives them back.
/// Java makes the symbols the symbol table lacks in that order, so their addresses hang on it.
/// lean: a bucket that Java turned into a tree (8 entries or more) can start with another of
/// its entries. Upgrade: the tree's root, as `HashMap.treeifyBin` moves it to the front
fn hash_order(added: Vec<Pending>, chained: Option<&Chained>) -> Vec<Pending> {
    let mut seen = HashSet::new();
    let mut set: Vec<Pending> =
        added.into_iter().filter(|f| seen.insert((f.offset, f.value, f.size, f.import))).collect();
    let mut buckets = 16usize;
    while set.len() > buckets / 4 * 3 {
        buckets *= 2;
    }
    set.sort_by_cached_key(|f| {
        let h = f.hash(chained) as u32;
        (h ^ h >> 16) as usize & (buckets - 1)
    });
    set
}

/// Reads a link of 4 or 8 bytes at an offset, of the memory or of the file.
type Read<'a> = fn(&Builder<'a>, u64, u32) -> Result<u64, String>;

/// The walk over the chains: where the links are read, and what has come up.
struct Walk<'b, 'a, 'c> {
    builder: &'b Builder<'a>,
    read: Read<'a>,
    chained: Option<&'c Chained>,
    /// by `Chained::names`: the address of the first symbol of that name, and whether it is
    /// an external location, whose address is its number
    symbols: Vec<Option<(u64, bool)>>,
    base: u64,
    /// how many links may still be read
    left: u64,
    notes: Vec<String>,
    /// the first bind with an ordinal out of range, as Java logs it, and how many there are
    bad_ordinal: Option<(String, u64)>,
}

impl Walk<'_, '_, '_> {
    fn take(&mut self, offset: u64, size: u32) -> Result<u64, String> {
        self.left = self.left.checked_sub(1).ok_or("the chains have more links than there are bytes")?;
        (self.read)(self.builder, offset, size)
    }

    /// DyldChainedFixups.getChainedFixups (DyldChainedFixups.java:63-153): the links from
    /// `start` on. A step is never negative, so a chain cannot come back; it ends at a step of
    /// 0, or where there is nothing to read, which is an error.
    fn chain(&mut self, f: &Format, start: u64) -> Result<Vec<Pending>, String> {
        let (mut out, mut offset) = (Vec::new(), start);
        loop {
            let link = f.link(self.take(offset, f.size())?);
            let mut fixup = Pending { offset, value: None, size: f.size(), external: false, high8: 0, import: None };
            match (link.bind, self.chained) {
                (Some(_), None) => {
                    self.notes.push(format!(
                        "Error: dyld_chained_import array required to process bound chain fixup at {offset}"
                    ));
                    return Ok(Vec::new());
                }
                (Some((ordinal, addend)), Some(c)) => match c.imports.get(ordinal as usize) {
                    Some(import) => {
                        fixup.import = Some(ordinal as usize);
                        if let Some((address, external)) = self.symbols[import.name] {
                            fixup.value = Some(address.wrapping_add(addend));
                            fixup.external = external;
                        }
                    }
                    None => {
                        let why = || {
                            format!(
                                "Chain ordinal {ordinal:#x} at offset {offset:#x} is outside of expected range [0, {:#x}]",
                                c.imports.len() as i64 - 1
                            )
                        };
                        self.bad_ordinal.get_or_insert_with(|| (why(), 0)).1 += 1;
                    }
                },
                (None, _) => {
                    let base = if link.auth || f.relative { self.base } else { 0 };
                    fixup.value = Some(link.target.wrapping_add(base));
                    fixup.high8 = link.high8;
                }
            }
            out.push(fixup);
            if link.next == 0 {
                return Ok(out);
            }
            offset = offset.wrapping_add(link.next * f.stride);
        }
    }

    /// DyldChainedFixupsCommand.getChainedFixups (DyldChainedFixupsCommand.java:118-164): the
    /// chains of each page of each segment. A chain that cannot be read to its end is dropped,
    /// with the pages after it.
    ///
    /// Java takes the start of a page as an offset whatever it is: it does not know
    /// `DYLD_CHAINED_PTR_START_MULTI`, the pages of 32-bit files with more than one chain.
    fn command(&mut self, c: &Chained) -> Result<Vec<Pending>, String> {
        let mut result = Vec::new();
        for s in &c.starts {
            let Some(f) = Format::of(s.format.into()) else {
                self.unknown_format(s.format.into());
                continue;
            };
            let mut count = 0;
            for (i, &start) in s.pages.iter().enumerate().filter(|p| *p.1 != DYLD_CHAINED_PTR_START_NONE) {
                let page = s.segment.wrapping_add((i64::from(s.page_size) * i as i64) as u64);
                match self.chain(&f, page.wrapping_add(start.into())) {
                    Ok(fixups) => {
                        count += fixups.len();
                        result.extend(hash_order(fixups, Some(c)));
                    }
                    Err(why) if self.left == 0 => return Err(why),
                    Err(why) => {
                        self.notes.push(format!("Failed to get segment chain fixups at {:#x} ({why})", s.segment));
                        break;
                    }
                }
            }
            self.notes.push(format!("Discovered {count} DYLD_CHAINED_PTR_{} chained pointers.", f.name));
        }
        Ok(hash_order(result, Some(c)))
    }

    /// Java reads a link of an unknown format as 0 with the next one a byte on, and does not
    /// come to an end: here its chains are left out.
    fn unknown_format(&mut self, format: i32) {
        self.notes.push(format!("chained pointer format {format} is not known: its chains are left as they are"));
    }

    /// DyldChainedFixups.processPointerChain (DyldChainedFixups.java:259-311), of the chains of
    /// `__thread_starts`: rebases of arm64e.
    fn thread_chain(&mut self, start: u64, step: u64) -> Result<Vec<Pending>, String> {
        let (mut out, mut offset) = (Vec::new(), start);
        loop {
            let v = self.take(offset, 8)?;
            let (value, high8) = match v >> 63 {
                1 => (self.base.wrapping_add(v & 0xffff_ffff), 0),
                _ => {
                    let sign = if v & 0x400_0000_0000 != 0 { 0x00ff_fc00_0000_0000 } else { 0 };
                    let top = v << 13 & 0xff00_0000_0000_0000;
                    // the top byte of a negative address is part of it, not a tag
                    (top | v & 0x7ff_ffff_ffff | sign, if sign == 0 { top } else { 0 })
                }
            };
            out.push(Pending { offset, value: Some(value), size: 8, external: false, high8, import: None });
            match (v >> 51 & 0x7ff) * step {
                0 => return Ok(out),
                next => offset += next,
            }
        }
    }
}

impl<'a> Builder<'a> {
    /// processChainedFixups (MachoProgramBuilder.java:808-868): the chains of the load command,
    /// read in memory; without one, those of `__TEXT,__chain_starts` or `__TEXT,__thread_starts`,
    /// read in the file, where one that cannot be read fails the load.
    pub(super) fn chained_fixups(&mut self) -> Result<(), String> {
        let command = self.cmds.iter().find_map(|c| match c {
            Command::ChainedFixups(c) => Some(c),
            _ => None,
        });
        let text = segments(self.cmds).find(|s| s.name == "__TEXT");
        let section = |name: &str| {
            text.and_then(|t| t.sections.iter().find(|s| s.name == name)).filter(|s| s.addr() != 0 && s.size != 0)
        };
        let (fixups, notes, bad) = if let Some(c) = command {
            let bytes = self.m.blocks.iter().filter_map(|b| b.data.as_ref()).map(|d| d.len() as u64).sum();
            let mut w = self.walk(Builder::memory_word, Some(c), bytes);
            let fixups = w.command(c).map_err(|e| format!("LC_DYLD_CHAINED_FIXUPS: {e}"))?;
            (fixups, w.notes, w.bad_ordinal)
        } else if let Some(s) = section("__chain_starts") {
            let mut w = self.walk(Builder::file_word, None, self.rd.b.len() as u64);
            let fixups = self.chain_starts(s, &mut w).map_err(|e| format!("__TEXT,__chain_starts: {e}"))?;
            (fixups, w.notes, None)
        } else if let Some(s) = section("__thread_starts") {
            let mut w = self.walk(Builder::file_word, None, self.rd.b.len() as u64);
            let fixups = self.thread_starts(s, &mut w).map_err(|e| format!("__TEXT,__thread_starts: {e}"))?;
            (fixups, w.notes, None)
        } else {
            return Ok(());
        };
        self.m.notes.extend(notes);
        if let Some((why, n)) = bad {
            self.m.notes.push(if n > 1 { format!("{why}, and {} more", n - 1) } else { why });
        }
        if command.is_some_and(|c| c.compressed) {
            self.m.notes.push("the names of the chained imports are compressed: read as they are, as in Java".into());
        }
        self.apply(&fixups, command)
    }

    fn walk<'b, 'c>(&'b self, read: Read<'a>, chained: Option<&'c Chained>, left: u64) -> Walk<'b, 'a, 'c> {
        let mut by_name: HashMap<&str, Option<(u64, bool)>> = HashMap::new();
        let names = chained.map_or(&[][..], |c| &c.names);
        let find = |n: &str| self.first_named(n).map(|i| (self.m.symbols[i].addr, self.m.symbols[i].external));
        let symbols = names.iter().map(|n| *by_name.entry(&n.text).or_insert_with(|| find(&n.text))).collect();
        Walk {
            builder: self,
            read,
            chained,
            symbols,
            base: self.m.image_base,
            left,
            notes: Vec::new(),
            bad_ordinal: None,
        }
    }

    fn memory_word(&self, offset: u64, size: u32) -> Result<u64, String> {
        let bytes = self.m.image_base.checked_add(offset).and_then(|a| self.read(a, size as usize));
        let bytes = bytes.ok_or_else(|| format!("no initialized memory at offset {offset:#x}"))?;
        Ok(bytes.iter().rev().fold(0, |v, &b| v << 8 | u64::from(b)))
    }

    /// Of the file, in the byte order of the language: both languages are little endian.
    fn file_word(&self, offset: u64, size: u32) -> Result<u64, String> {
        let rd = Rd { be: false, ..self.rd };
        if size == 4 {
            rd.u32(offset).map(u64::from)
        } else {
            rd.u64(offset)
        }
    }

    /// DyldChainedStartsOffsets.java: a pointer format and the offsets of the chains.
    fn chain_starts(&self, s: &Sect, w: &mut Walk) -> Result<Vec<Pending>, String> {
        let word = |i: u64| self.file_word(u64::from(s.offset) + 4 * i, 4).map(|v| v as u32 as i32);
        let (format, count) = (word(0)?, word(1)?);
        let count = u64::try_from(count).map_err(|_| format!("{count} chains"))?;
        let starts = (0..count).map(|i| word(2 + i)).collect::<Result<Vec<_>, _>>()?;
        let Some(f) = Format::of(format) else {
            w.unknown_format(format);
            return Ok(Vec::new());
        };
        let mut result = Vec::new();
        for start in starts {
            result.extend(hash_order(w.chain(&f, i64::from(start) as u64)?, None));
        }
        Ok(hash_order(result, None))
    }

    /// The `__thread_starts` part of processChainedFixups (MachoProgramBuilder.java:846-863):
    /// a word whose lowest bit is the unit of a step, 4 or 8 bytes, then the offsets of the
    /// chains up to a 0 or 0xffffffff.
    fn thread_starts(&self, s: &Sect, w: &mut Walk) -> Result<Vec<Pending>, String> {
        let word = |i: u64| {
            let bytes = s.addr().checked_add(i).and_then(|a| self.read(a, 4)).ok_or("error accessing memory.")?;
            Ok::<_, String>(bytes.iter().rev().fold(0u64, |v, &b| v << 8 | u64::from(b)))
        };
        let step = (word(0)? & 1) * 4 + 4;
        let (mut result, mut at) = (Vec::new(), 4);
        while at < s.size - 1 {
            let start = word(at)?;
            if start == 0 || start == 0xffff_ffff {
                break;
            }
            result.extend(w.thread_chain(start, step)?);
            at += 4;
        }
        Ok(hash_order(result, None))
    }

    /// DyldChainedFixups.fixupChainedPointers (DyldChainedFixups.java:155-250): each fixup
    /// writes its value. A bind whose symbol the program lacks gets a pointer's room of the
    /// EXTERNAL block, with a label and a thunk of the external function there.
    fn apply(&mut self, fixups: &[Pending], chained: Option<&Chained>) -> Result<(), String> {
        if fixups.is_empty() {
            return Ok(());
        }
        let name = |f: &Pending| chained.zip(f.import).map(|(c, i)| c.names[c.imports[i].name].text.clone());
        let missing = || fixups.iter().filter(|f| f.value.is_none()).filter_map(|f| Some((f.size, name(f)?)));
        let named = missing().map(|(_, n)| n.len()).filter(|&n| n <= MAX_SYMBOL_NAME).sum::<usize>();
        if named > MAX_MISSING_NAMES {
            return Err("chained fixups: too many binds to symbols the symbol table does not have".into());
        }
        let mut slot = match missing().map(|(size, _)| u64::from(size)).sum() {
            0 => None,
            size => self.external_space(size),
        };
        // the names whose external location is in the unknown library: fixupExternalLibrary moves
        // it to the library of the bind, and the next bind of the name then makes another
        let (libraries, mut unknown) = (self.libraries(), HashSet::new());
        let mut applied = 0;
        for f in fixups {
            let out = || format!("a chained fixup at offset {:#x} is past the last address", f.offset);
            let addr = self.m.image_base.checked_add(f.offset).ok_or_else(out)?;
            let (symbol, mut value, mut status) = (name(f), f.value, Status::Unsupported);
            if let (None, Some(name), Some(at)) = (value, &symbol, slot) {
                slot = Some(at + u64::from(f.size));
                if name.is_empty() || name.len() > MAX_SYMBOL_NAME {
                    status = Status::Failure;
                } else {
                    self.missing_symbol(name, at, !unknown.contains(name));
                    let ordinal = chained.zip(f.import).map_or(0, |(c, i)| c.imports[i].ordinal);
                    if (1..=libraries).contains(&ordinal) {
                        unknown.remove(name);
                    } else {
                        unknown.insert(name.clone());
                    }
                    value = Some(at);
                }
            }
            if let Some(v) = value {
                let ok = self.write(addr, &v.to_le_bytes()[..f.size as usize]);
                status = if ok { Status::Applied } else { Status::Failure };
                applied += u64::from(ok);
            }
            // Java keeps the length of an applied one only
            let len = if status == Status::Applied { f.size } else { 0 };
            let (kind, external, high8) = (RELOCATION_TYPE, f.external, f.high8);
            self.m.fixups.push(Fixup { addr, status, kind, len, symbol, external, high8 });
        }
        self.m.notes.push(format!("Fixed up {applied} chained pointers."));
        Ok(())
    }

    /// processLibraries (MachoProgramBuilder.java:1265-1307): how many libraries the binds can name.
    /// lean: Java leaves out a library with the name of the program, which is not known here.
    /// Upgrade: with the libraries themselves
    fn libraries(&self) -> i32 {
        let library = |c: &&Command| matches!(c, Command::Other(cmd) if LIBRARY_COMMANDS.contains(cmd));
        self.cmds.iter().filter(library).count() as i32
    }

    fn missing_symbol(&mut self, name: &str, at: u64, new_location: bool) {
        self.label(None, at, name);
        if let Some(f) = self.one_byte_function(Some(name), at) {
            if new_location {
                self.new_external_location(name, true);
            }
            self.m.functions[f].thunk = Some(name.into());
        }
    }

    /// MemoryBlockUtils.addExternalBlock: more room at the end of the EXTERNAL block, or a new
    /// one. None, with a note, where there is no room.
    fn external_space(&mut self, size: u64) -> Option<u64> {
        let old = self.m.blocks.iter().position(|b| b.artificial && b.name == "EXTERNAL");
        let last = old.map_or_else(
            || self.m.blocks.iter().filter(|b| b.space.is_none()).map(|b| b.end()).max().unwrap_or(0),
            |i| self.m.blocks[i].end(),
        );
        let end = last.checked_add(0x1000).and_then(|a| a.checked_add(size));
        let taken =
            |a: u64| self.m.blocks.iter().any(|b| b.space.is_none() && b.start <= a + (size - 1) && a <= b.end());
        match (old, end) {
            (None, Some(_)) => Some(self.artificial_block("EXTERNAL", size, true)),
            (Some(i), Some(_)) if !taken(last + 1) => {
                self.m.blocks[i].size += size;
                Some(last + 1)
            }
            _ => {
                self.m.notes.push("Failed to create space in EXTERNAL block for chained fixups".into());
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Every format Java knows, one plain and one marked link each: DyldChainedPtr.java
    #[test]
    fn links_of_the_formats() {
        let link = |format, v| {
            let l = Format::of(format).unwrap().link(v);
            (l.bind, l.auth, l.target, l.next)
        };
        let next = 3 << 51;
        // rebases: the byte at the top of the target, and the tag 0x80 dropped
        assert_eq!(link(2, next | 0x12 << 36 | 0x1000), (None, false, 0x1200_0000_0000_1000, 3));
        assert_eq!(link(6, 0x80 << 36 | 0x1000), (None, false, 0x1000, 0));
        assert_eq!(link(1, next | 0x12 << 43 | 0x1000), (None, false, 0x1200_0000_0000_1000, 3));
        assert_eq!(link(9, 1 << 63 | 0xabcd << 32 | next | 0x1000), (None, true, 0x1000, 3));
        assert_eq!(link(13, 1 << 63 | 5 << 52 | 0x3_0000_1000), (None, true, 0x3_0000_1000, 5));
        assert_eq!(link(8, next | 0xffff_ffff), (None, false, 0x3fff_ffff, 3));
        assert_eq!(link(10, u64::MAX), (None, true, 0, 0));
        assert_eq!(link(4, 0xc000_1000), (None, false, 0x1000, 3));
        assert_eq!(link(5, 0xfc00_1000), (None, false, 0x1000, 0x3f));
        // binds: the ordinal and the addend, that of arm64e signed
        assert_eq!(link(2, 1 << 63 | next | 0x10 << 24 | 7).0, Some((7, 0x10)));
        assert_eq!(link(3, 1 << 31 | 2 << 20 | 7).0, Some((7, 2)));
        assert_eq!(link(1, 1 << 62 | 0x7_fff8 << 32 | 0xff_0007).0, Some((7, -8i64 as u64)));
        assert_eq!(link(12, 1 << 62 | 8 << 32 | 0xff_0007).0, Some((0xff_0007, 8)));
        assert_eq!(link(9, 3 << 62 | 0xabcd << 32 | 7).0, Some((7, 0)));
        assert_eq!(link(7, 1 << 62 | 8 << 32 | 7).0, Some((7, 0)));
        assert!([0, 14, -1].into_iter().all(|f| Format::of(f).is_none()));
    }
}
