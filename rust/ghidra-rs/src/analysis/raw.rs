//! The loaders of a file without a container. Such a file names no machine: the language is the
//! one the caller names (`--processor`, Java's `-processor`). Java's BinaryLoader ("Raw Binary":
//! the bytes of the file at a base address) is here, with what it shares with the two hex
//! loaders (`hex.rs`) through AbstractProgramLoader: the image of the blocks, and the default
//! memory blocks and default symbols of the processor spec laid over it.
//!
//! docs/ports/raw-hex.md has the measurements against Java and what is not ported.

use super::hex::{self, Block};
use super::{Format, Image, Section};
use crate::lang::{self, Language};
use crate::xml::Element;
use std::path::{Path, PathBuf};

/// One of the three loaders, by the name of its Java class (`-loader`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Loader {
    /// BinaryLoader, "Raw Binary"
    Binary,
    /// IntelHexLoader, "Intel Hex"
    IntelHex,
    /// MotorolaHexLoader, "Motorola Hex"
    MotorolaHex,
}

/// A label one of the three loaders makes: Java's symbol of source IMPORTED.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Label {
    pub addr: u32,
    pub name: String,
    /// an entry point (SymbolTable.addExternalEntryPoint)
    pub entry: bool,
}

/// The options of the three loaders, each under the name `analyzeHeadless` gives it.
#[derive(Default)]
pub struct Options {
    /// `--processor` (Java's `-processor`): the language id
    pub processor: Option<String>,
    /// `--loader`: the loader, where the file is not to be told by its first line
    pub loader: Option<Loader>,
    /// `--loader-baseAddr`: where the first byte of a raw binary goes, and what the addresses
    /// of a hex file are counted from (an Intel HEX file: up to its first extended address
    /// record). Without it, 0
    pub base: Option<u64>,
    /// `--loader-blockName`: the name of the blocks. Without it, the default space's
    pub block_name: Option<String>,
    /// `--loader-fileOffset`: the first byte of a raw binary that is loaded
    pub file_offset: Option<u64>,
    /// `--loader-length`: how many bytes of a raw binary are loaded. Without it, or 0: the rest
    /// of the file
    pub length: Option<u64>,
}

impl Options {
    /// Whether `flag` sets one of the options; each takes a value.
    pub fn takes(flag: &str) -> bool {
        const FLAGS: [&str; 6] = [
            "--processor",
            "--loader",
            "--loader-baseAddr",
            "--loader-blockName",
            "--loader-fileOffset",
            "--loader-length",
        ];
        FLAGS.contains(&flag)
    }

    /// Set the option of `flag` from its value. A number is hexadecimal with or without `0x`,
    /// as Java reads the values of `-loader-baseAddr`, `-loader-fileOffset` and `-loader-length`.
    pub fn set(&mut self, flag: &str, value: &str) -> Result<(), String> {
        let number = || {
            let digits = value.strip_prefix("0x").or_else(|| value.strip_prefix("0X")).unwrap_or(value);
            u64::from_str_radix(digits, 16).map_err(|e| format!("{flag} {value}: {e}"))
        };
        match flag {
            "--processor" => self.processor = Some(value.to_string()),
            "--loader" => {
                self.loader = Some(match value {
                    "BinaryLoader" => Loader::Binary,
                    "IntelHexLoader" => Loader::IntelHex,
                    "MotorolaHexLoader" => Loader::MotorolaHex,
                    _ => {
                        return Err(format!("--loader {value}: not BinaryLoader, IntelHexLoader or MotorolaHexLoader"))
                    }
                })
            }
            "--loader-baseAddr" => self.base = Some(number()?),
            "--loader-blockName" => self.block_name = Some(value.to_string()),
            "--loader-fileOffset" => self.file_offset = Some(number()?),
            "--loader-length" => self.length = Some(number()?),
            _ => return Err(format!("{flag}: no option of the raw and hex loaders")),
        }
        Ok(())
    }

    /// The loader that takes a file with these bytes; None for a file of another loader.
    /// `container`: the file is an ELF, a PE or another container by its magic, which names
    /// its own language. `--loader` goes before everything; then a hex file is told by its
    /// first line (`hex::sniff`); then, with `--processor`, the file is a raw binary.
    pub fn loader_for(&self, data: &[u8], container: bool) -> Result<Option<Loader>, String> {
        let loader = match self.loader {
            Some(l) => Some(l),
            None if container => None,
            None => hex::sniff(data).or(self.processor.is_some().then_some(Loader::Binary)),
        };
        let given = self.processor.is_some()
            || self.base.is_some()
            || self.block_name.is_some()
            || self.file_offset.is_some()
            || self.length.is_some();
        match loader {
            None if given => Err("--processor and the --loader options take a raw or hex file; this one has a \
                                  container that names its language (--loader BinaryLoader loads its bytes as they are)"
                .into()),
            Some(_) if self.processor.is_none() => Err(format!(
                "a raw or hex file names no processor: give --processor <language id> ({})",
                lang::ids()
            )),
            loader => Ok(loader),
        }
    }

    /// The image `loader` makes of `data`, and the messages of the load (Java's MessageLog).
    /// `sla`: the `.sla` given in place of the language's (`--sla`).
    pub fn load(&self, loader: Loader, data: &[u8], sla: Option<&Path>) -> Result<(Image, Vec<String>), String> {
        let id = self.processor.as_deref().ok_or("a raw or hex file names no processor: give --processor")?;
        let lang = lang::by_id(id)
            .ok_or_else(|| format!("--processor {id}: no language of the processor registry ({})", lang::ids()))?;
        // the `.sla`, as `analyze` takes it
        let sla = match (sla, std::env::var_os("GHIDRA_RS_SLA").map(PathBuf::from)) {
            (Some(p), _) => p.to_path_buf(),
            (None, Some(p)) => lang.sla_beside_x86(&p).unwrap_or(p),
            (None, None) => lang.sla_path(),
        };
        // the default space of the language names the blocks and bounds their addresses
        // lean: the `.sla` is read here for that alone, and again by the caller for the
        // analysis. Upgrade: the caller's `Sleigh`, handed in
        let sl = lang.load_sleigh(&sla)?;
        let space = &sl.spaces[sl.code_space() as usize];
        let spec = match lang.pspec_path(&sla) {
            Some(p) => {
                let text = std::fs::read_to_string(&p).map_err(|e| format!("{}: {e}", p.display()))?;
                Some(crate::xml::parse(&text).map_err(|e| format!("{}: {e}", p.display()))?)
            }
            None => None,
        };
        build(self, loader, data, lang, (&space.name, space.size), spec.as_ref())
    }
}

/// `Options::load`, with what it reads of the language's files: `space` is the name of the
/// default space and the bytes of its addresses, `spec` the processor spec.
fn build(
    opts: &Options,
    loader: Loader,
    data: &[u8],
    lang: &'static Language,
    space: (&str, u32),
    spec: Option<&Element>,
) -> Result<(Image, Vec<String>), String> {
    let (space, space_bytes) = space;
    let max = hex::last_address(space_bytes);
    let mut log = Vec::new();
    let base = opts.base.unwrap_or(0);
    if base > max {
        return Err(format!("--loader-baseAddr {base:#x}: past the {space} space"));
    }
    if loader != Loader::Binary && (opts.file_offset.is_some() || opts.length.is_some()) {
        return Err("--loader-fileOffset and --loader-length take a raw binary (BinaryLoader) only".into());
    }
    let (blocks, entry, format) = match loader {
        Loader::Binary => (vec![binary(opts, data, max, &mut log)?], None, Format::Raw),
        Loader::IntelHex => {
            let file = hex::intel(&String::from_utf8_lossy(data), base, space_bytes, &mut log);
            (file.blocks, file.entry, Format::IntelHex)
        }
        Loader::MotorolaHex => {
            let blocks = hex::motorola(&String::from_utf8_lossy(data), base, space_bytes, &mut log)?;
            (blocks, None, Format::MotorolaHex)
        }
    };
    if blocks.is_empty() {
        let why = log.first().map(|l| format!(" ({} lines reported, the first: {l})", log.len()));
        return Err(format!("no bytes to load{}", why.unwrap_or_default()));
    }
    // AbstractProgramLoader.generateBlockName: the name of the space
    let name = opts.block_name.as_deref().filter(|n| !n.is_empty()).unwrap_or(space);
    let mut img = Image { lang, format, ..Image::default() };
    for b in blocks {
        let s = section(name, b.addr, b.data, b.rwx)?;
        add_block(&mut img, s, &mut log);
    }
    // AbstractProgramLoader.createDefaultMemoryBlocks
    if let Some(spec) = spec {
        for s in default_blocks(spec, space, &mut log)? {
            add_block(&mut img, s, &mut log);
        }
    }
    img.sections.sort_by_key(|s| s.addr);
    // the labels: IntelHexLoader's `entry`, then AbstractProgramLoader.applyProcessorLabels
    let mut labels: Vec<(u64, String, bool)> = entry.map(|e| (e, "entry".to_string(), true)).into_iter().collect();
    if let Some(spec) = spec {
        labels.extend(default_symbols(spec, space, &mut log)?);
    }
    for (addr, name, entry) in labels {
        let Ok(addr) = u32::try_from(addr) else {
            log.push(format!("the label {name} at {addr:#x} is past 32 bits: not kept"));
            continue;
        };
        // an entry point in a block is a start of the analysis, under the first name it has
        if entry && img.block_of(addr.into()).is_some() && img.exports.iter().all(|x| x.0 != addr.into()) {
            img.exports.push((addr.into(), name.clone()));
        }
        img.labels.push(Label { addr, name, entry });
    }
    img.entry = entry.and_then(|e| u32::try_from(e).ok()).map(u64::from);
    Ok((img, log))
}

/// BinaryLoader.loadProgramInto with its validateOptions: the block of a raw binary, the bytes
/// of the file from `--loader-fileOffset` on, `--loader-length` of them, at the base address.
/// Java wants a length with every offset (its default is the length of the whole file); here
/// the default is what the file has from the offset on.
fn binary(opts: &Options, data: &[u8], max: u64, log: &mut Vec<String>) -> Result<Block, String> {
    let (size, base) = (data.len() as u64, opts.base.unwrap_or(0));
    let offset = opts.file_offset.unwrap_or(0);
    if offset >= size {
        return Err(format!("--loader-fileOffset {offset:#x}: the file has {size:#x} bytes"));
    }
    let mut length = opts.length.filter(|n| *n > 0).unwrap_or(size - offset);
    if length > size - offset {
        return Err(format!(
            "--loader-fileOffset {offset:#x} with --loader-length {length:#x} is past the file's {size:#x} bytes: a length of {:#x} fits",
            size - offset
        ));
    }
    // the space holds `max - base + 1` bytes from the base on
    if length - 1 > max - base {
        if opts.base.is_some() {
            return Err(format!(
                "{length:#x} bytes at {base:#x} run past the address space: a length of {:#x} fits",
                max - base + 1
            ));
        }
        // BinaryLoader.clipToMemorySpace
        log.push("Clipped file to fit into memory space".into());
        length = max + 1;
    }
    let at = offset as usize;
    Ok(Block { addr: base, data: data[at..at + length as usize].to_vec(), rwx: true })
}

/// A block as a section of the image. One that ends past 32 bits is refused still: the analysis
/// takes 64-bit addresses, this loader was left as it was.
fn section(name: &str, addr: u64, data: Vec<u8>, rwx: bool) -> Result<Section, String> {
    let fits = u32::try_from(addr).ok().filter(|a| u64::from(*a) + data.len() as u64 <= 1 << 32);
    let at = fits.ok_or(format!(
        "the block at {addr:#x}, {:#x} bytes, ends past 32 bits (an image keeps 32-bit addresses)",
        data.len()
    ))?;
    Ok(Section { name: name.to_string(), exec: rwx, readonly: !rwx, zero_tail: 0, addr: at.into(), data })
}

/// Add a block as Java's Memory does: none where a block is (MemoryConflictException, which the
/// loaders report and go on).
fn add_block(img: &mut Image, s: Section, log: &mut Vec<String>) {
    let end = |s: &Section| s.addr + s.data.len() as u64;
    if img.sections.iter().any(|o| s.addr < end(o) && o.addr < end(&s)) {
        log.push(format!(
            "the block {} at {:#x}, {:#x} bytes, is not made: a block is there",
            s.name,
            s.addr,
            s.data.len()
        ));
    } else {
        img.sections.push(s);
    }
}

/// An address of a processor spec, `<space>:<offset>` or an offset alone: the space it names
/// and the offset. Java reads the digits as hexadecimal, with or without `0x`
/// (AddressSpace.getAddress). None for anything else.
fn spec_address(text: &str) -> Option<(Option<&str>, u64)> {
    let (space, digits) = match text.rsplit_once(':') {
        Some((s, d)) => (Some(s), d),
        None => (None, text),
    };
    let digits = digits.strip_prefix("0x").or_else(|| digits.strip_prefix("0X")).unwrap_or(digits);
    Some((space, u64::from_str_radix(digits, 16).ok()?))
}

/// AbstractProgramLoader.createDefaultMemoryBlocks: the `<memory_block>`s of the processor
/// spec's `<default_memory_blocks>` as MemoryBlockDefinition makes them, those in `space`:
/// zero bytes, uninitialized unless the spec says otherwise (`zero_tail`), with the
/// permissions of `mode` (`rw` without one; a section is always readable). A block in another
/// space, a mapped one and an overlay are reported and not made.
fn default_blocks(spec: &Element, space: &str, log: &mut Vec<String>) -> Result<Vec<Section>, String> {
    let Some(list) = spec.find("default_memory_blocks") else { return Ok(Vec::new()) };
    let mut out = Vec::new();
    for b in list.kids_named("memory_block") {
        let name = b.attr("name").ok_or("Missing default memory block 'name'")?;
        let start = b.attr("start_address").ok_or("Missing default memory block 'start_address'")?;
        let length = b.attr("length").and_then(crate::xml::parse_int).filter(|n| (1..=i64::from(i32::MAX)).contains(n));
        let length = length.ok_or(format!(
            "default memory block {name}: {} is not a valid 'length'",
            b.attr("length").unwrap_or("none")
        ))? as usize;
        let mode = b.attr("mode").unwrap_or("rw").to_lowercase();
        let mut skip =
            |why: &str| log.push(format!("the processor spec's memory block {name} at {start} is not made: {why}"));
        if b.attr("bit_mapped_address").is_some() || b.attr("byte_mapped_address").is_some() || b.flag("overlay") {
            skip("a mapped block or an overlay is not ported");
            continue;
        }
        let Some((named, addr)) = spec_address(start) else {
            skip("its start is no address");
            continue;
        };
        if named.is_some_and(|n| n != space) {
            skip(&format!("it is not in {space}, the one space of an image"));
            continue;
        }
        match section(name, addr, vec![0; length], false) {
            Ok(mut s) => {
                (s.exec, s.readonly) = (mode.contains('x'), !mode.contains('w'));
                s.zero_tail = if b.flag("initialized") { 0 } else { length as u32 };
                out.push(s);
            }
            Err(e) => skip(&e),
        }
    }
    Ok(out)
}

/// The `<symbol>`s of the processor spec's `<default_symbols>` as the loader takes them
/// (SleighLanguage reads them, AbstractProgramLoader.applyProcessorLabels makes each a label;
/// "Apply Processor Defined Labels" is on for all three loaders): the address, the name and
/// whether it is an entry point, of those in `space`. `next` is the address after the symbol
/// before it, by that symbol's `size`.
fn default_symbols(spec: &Element, space: &str, log: &mut Vec<String>) -> Result<Vec<(u64, String, bool)>, String> {
    let Some(list) = spec.find("default_symbols") else { return Ok(Vec::new()) };
    let (mut out, mut other) = (Vec::new(), 0);
    // the space of the symbol before and the address after it
    let mut after: Option<(Option<&str>, u64)> = None;
    for s in list.kids_named("symbol") {
        let (name, text) = (s.req("name")?, s.req("address")?);
        let at = if text.eq_ignore_ascii_case("next") { after } else { spec_address(text) };
        let Some((named, addr)) = at else {
            log.push(format!("the default symbol {name} of the processor spec has no address ({text}): not kept"));
            after = None;
            continue;
        };
        let size = s.attr("size").and_then(crate::xml::parse_int).unwrap_or(0);
        after = Some((named, addr.wrapping_add(size as u64)));
        if named.is_some_and(|n| n != space) {
            other += 1;
        } else {
            out.push((addr, name.to_string(), s.flag("entry")));
        }
    }
    if other > 0 {
        log.push(format!(
            "{other} default symbols of the processor spec are in other spaces than {space}: not kept (an image has one space)"
        ));
    }
    Ok(out)
}

impl Image {
    /// What stands in for `.text` in an image of one of the three loaders, whose blocks have no
    /// section names: its first executable block with bytes of the file.
    pub(crate) fn flat_text(&self) -> Option<&Section> {
        let flat = matches!(self.format, Format::Raw | Format::IntelHex | Format::MotorolaHex);
        self.sections.iter().find(|s| s.exec && s.zero_tail == 0).filter(|_| flat)
    }
}

/// `analyze --blocks`: the memory blocks of an image and the labels of its loader, the lines of
/// tools/ghidra/DumpBlocks.java: `block <name> <space>:<start> <size> <rwx> <FNV-1a 64 of the
/// bytes, or uninit>` and `symbol <space>:<address> <name> <entry or ->`, with `space` the
/// name of the default space.
pub fn dump_blocks(img: &Image, space: &str, w: &mut impl std::io::Write) -> std::io::Result<()> {
    for s in &img.sections {
        let bytes = match !s.data.is_empty() && s.zero_tail as usize == s.data.len() {
            true => "uninit".to_string(),
            false => {
                let hash = s
                    .data
                    .iter()
                    .fold(0xcbf2_9ce4_8422_2325u64, |h, b| (h ^ u64::from(*b)).wrapping_mul(0x100_0000_01b3));
                format!("{hash:016x}")
            }
        };
        let (write, exec) = (if s.readonly { '-' } else { 'w' }, if s.exec { 'x' } else { '-' });
        writeln!(w, "block {} {space}:{:x} {:x} r{write}{exec} {bytes}", s.name, s.addr, s.data.len())?;
    }
    for l in &img.labels {
        writeln!(w, "symbol {space}:{:x} {} {}", l.addr, l.name, if l.entry { "entry" } else { "-" })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SPEC: &str = r#"<processor_spec>
      <default_symbols>
        <symbol name="Reset" address="ram:0x0" entry="true"/>
        <symbol name="Vector" address="ram:0x1000" size="4"/>
        <symbol name="Start" address="next" entry="true"/>
        <symbol name="PORTA" address="io:0x10"/>
        <symbol name="High" address="ram:FFFF0000" entry="true"/>
      </default_symbols>
      <default_memory_blocks>
        <memory_block name="regs" start_address="ram:0x2000" length="0x10"/>
        <memory_block name="rom" start_address="ram:0x3000" length="2" mode="rx" initialized="true"/>
        <memory_block name="boot" start_address="ram:0x1002" length="4"/>
        <memory_block name="sfr" start_address="io:0x0" length="0x80"/>
      </default_memory_blocks>
    </processor_spec>"#;

    fn load(opts: &Options, loader: Loader, data: &[u8], spec: bool) -> Result<(Image, Vec<String>), String> {
        let root = crate::xml::parse(SPEC).expect("the spec");
        build(opts, loader, data, <&Language>::default(), ("ram", 4), spec.then_some(&root))
    }

    type Shape<'a> = Vec<(&'a str, u64, usize, bool, bool, u32)>;

    fn shape(img: &Image) -> Shape<'_> {
        img.sections.iter().map(|s| (s.name.as_str(), s.addr, s.data.len(), s.exec, s.readonly, s.zero_tail)).collect()
    }

    // A raw binary with every option of BinaryLoader, and the memory blocks and symbols of the
    // processor spec laid over its block: a block of the spec where the file's is, is not made.
    #[test]
    fn raw_binary_with_the_blocks_and_symbols_of_the_processor_spec() {
        let data: Vec<u8> = (0..16).collect();
        let opts = Options { base: Some(0x1000), file_offset: Some(2), length: Some(8), ..Options::default() };
        let (img, log) = load(&opts, Loader::Binary, &data, true).unwrap();
        let blocks: Shape = vec![
            ("ram", 0x1000, 8, true, false, 0),
            ("regs", 0x2000, 0x10, false, false, 0x10),
            ("rom", 0x3000, 2, true, true, 0),
        ];
        assert_eq!(shape(&img), blocks);
        assert_eq!(img.sections[0].data, [2, 3, 4, 5, 6, 7, 8, 9]);
        let labels: Vec<(u32, &str, bool)> = img.labels.iter().map(|l| (l.addr, l.name.as_str(), l.entry)).collect();
        let want =
            [(0, "Reset", true), (0x1000, "Vector", false), (0x1004, "Start", true), (0xffff_0000, "High", true)];
        assert_eq!(labels, want);
        // of the entry points, the one in a block is a start of the analysis
        assert_eq!(img.exports, [(0x1004, "Start".to_string())]);
        assert_eq!((img.entry, img.format), (None, Format::Raw));
        assert_eq!(img.flat_text().map(|s| s.addr), Some(0x1000));
        // `sfr` and `PORTA` are in another space, `boot` is where the file's block is
        assert_eq!(log.len(), 3, "{log:?}");
        let mut out = Vec::new();
        dump_blocks(&img, "ram", &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 7);
        assert!(lines[0].starts_with("block ram ram:1000 8 rwx "), "{text}");
        assert_eq!(lines[1], "block regs ram:2000 10 rw- uninit");
        assert!(lines[2].starts_with("block rom ram:3000 2 r-x "), "{text}");
        assert_eq!(lines[3..5], ["symbol ram:0 Reset entry", "symbol ram:1000 Vector -"]);
    }

    // What does not fit is refused: an offset or a length past the file, a base or a block past
    // the space or past 32 bits. A file longer than the space is clipped where no base is given.
    #[test]
    fn raw_binary_bounds() {
        let data = [0x61u8; 16];
        let lang = <&Language>::default();
        let with = |o: Options, bytes: u32| {
            let (img, log) = build(&o, Loader::Binary, &data, lang, ("ram", bytes), None)?;
            let mut dump = Vec::new();
            dump_blocks(&img, "ram", &mut dump).map_err(|e| e.to_string())?;
            Ok::<_, String>((String::from_utf8_lossy(&dump).into_owned(), log))
        };
        assert!(with(Options { file_offset: Some(16), ..Options::default() }, 4).is_err());
        assert!(with(Options { file_offset: Some(8), length: Some(9), ..Options::default() }, 4).is_err());
        assert!(with(Options { base: Some(0x1_0000), ..Options::default() }, 2).is_err());
        assert!(with(Options { base: Some(0xfff8), ..Options::default() }, 2).is_err());
        assert!(with(Options { base: Some(0x1_0000_0000), ..Options::default() }, 8).is_err());
        // the rest of the file from an offset, at 0; the hash is FNV-1a 64 ("a": af63dc4c8601ec8c)
        let one = with(Options { file_offset: Some(15), block_name: Some("rom".into()), ..Options::default() }, 4);
        assert_eq!(one, Ok(("block rom ram:0 1 rwx af63dc4c8601ec8c\n".to_string(), Vec::new())));
        let fits = with(Options { base: Some(0xfff0), ..Options::default() }, 2).unwrap();
        assert!(fits.0.starts_with("block ram ram:fff0 10 rwx "), "{}", fits.0);
        let clipped = build(&Options::default(), Loader::Binary, &[0; 300], lang, ("ram", 1), None).unwrap();
        assert_eq!((clipped.0.sections[0].data.len(), clipped.1.len()), (256, 1));
    }

    // A hex file through the same path: its entry is a label, an entry point and the image's
    // entry; BinaryLoader's file options are refused; a file without a record loads nothing.
    #[test]
    fn hex_file_entry_and_options() {
        let file = b":0400100001020304E2\n:0400000500000012E5\n:00000001FF\n";
        let (img, log) = load(&Options::default(), Loader::IntelHex, file, true).unwrap();
        assert_eq!(shape(&img)[0], ("ram", 0x10, 4, true, false, 0));
        assert_eq!(img.labels[0], Label { addr: 0x12, name: "entry".into(), entry: true });
        assert_eq!((img.entry, img.format), (Some(0x12), Format::IntelHex));
        // `Start` is in the spec's block `boot`, which nothing of this file lies over
        assert_eq!(img.exports, [(0x12, "entry".to_string()), (0x1004, "Start".to_string())]);
        assert_eq!(log.len(), 2, "{log:?}");
        let offset = Options { file_offset: Some(1), ..Options::default() };
        assert!(load(&offset, Loader::IntelHex, file, false).is_err());
        let none = load(&Options::default(), Loader::MotorolaHex, b"S00F000068656C6C6F202020202000003C\n", false);
        assert!(none.is_err_and(|e| e.starts_with("no bytes to load")));
    }

    // Which loader takes a file: `--loader` first, then the first line of a hex file, then
    // `--processor` on a file without a container.
    #[test]
    fn loader_of_a_file() {
        let mut opts = Options::default();
        assert_eq!(opts.loader_for(b"MZ\x90\0", true), Ok(None));
        assert_eq!(opts.loader_for(b"\0\0\0\0", false), Ok(None));
        // a hex file without a processor is an error that says so
        assert!(opts.loader_for(b":00000001FF", false).is_err());
        for (flag, value) in [("--processor", "x86:LE:32:default"), ("--loader-baseAddr", "0x8000")] {
            assert!(Options::takes(flag));
            opts.set(flag, value).unwrap();
        }
        assert_eq!(opts.base, Some(0x8000));
        assert_eq!(opts.loader_for(b":00000001FF", false), Ok(Some(Loader::IntelHex)));
        assert_eq!(opts.loader_for(b"S9030000FC", false), Ok(Some(Loader::MotorolaHex)));
        assert_eq!(opts.loader_for(b"\0\0\0\0", false), Ok(Some(Loader::Binary)));
        // a container names its own language
        assert!(opts.loader_for(b"\x7fELF", true).is_err());
        opts.set("--loader", "BinaryLoader").unwrap();
        assert_eq!(opts.loader_for(b"\x7fELF", true), Ok(Some(Loader::Binary)));
        assert_eq!(opts.loader_for(b":00000001FF", false), Ok(Some(Loader::Binary)));
        assert!(opts.set("--loader", "ElfLoader").is_err());
        assert!(opts.set("--loader-length", "12g").is_err());
        assert!(!Options::takes("--sla"));
    }
}
