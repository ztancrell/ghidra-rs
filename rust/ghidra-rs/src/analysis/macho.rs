//! The Mach-O loader: the first slice of Java's `MachoLoader` and `MachoProgramBuilder`
//! (Ghidra/Features/Base/src/main/java/ghidra/app/util/opinion/), for x86-64 and arm64
//! executables and objects. [`Macho::load`] is the program as Java's import leaves it before
//! auto-analysis, on the file's own 64-bit addresses: the memory blocks with the bytes after
//! the fixups, the symbols, the entry points, the functions and the relocation table.
//! [`Image::from_macho`] gives the analysis that program as an `Image`.
//!
//! What is ported, the measurements against Java 12.3 and what is not ported are in
//! docs/ports/macho.md. Line numbers are those of the Java file a comment names.

use super::{Format, Image, Section};
use crate::lang::Language;
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::fmt;
use std::rc::Rc;

pub mod chained;

// mach-o/loader.h, nlist.h and reloc.h: the values this slice reads
const MH_MAGIC: u32 = 0xfeed_face;
const MH_MAGIC_64: u32 = 0xfeed_facf;
const MH_CIGAM: u32 = 0xcefa_edfe;
const MH_CIGAM_64: u32 = 0xcffa_edfe;
const FAT_MAGIC: u32 = 0xcafe_babe;
const CPU_ARCH_ABI64: u32 = 0x0100_0000;
pub const CPU_TYPE_X86_64: u32 = 0x0100_0007;
pub const CPU_TYPE_ARM64: u32 = 0x0100_000c;
/// The other CPU types Java's opinion files give a language (x86, ARM, PowerPC, PowerPC 64,
/// ARM64_32): a slice of one, before the first x86-64 or arm64 slice of a universal file, is
/// or may be the slice Java loads
const OTHER_JAVA_CPUS: [u32; 5] = [7, 12, 18, 0x0100_0012, 0x0200_000c];
const MH_DYLIB_STUB: u32 = 9;
const MH_FILESET: u32 = 0xc;
/// MachHeader.MAX_LOAD_COMMANDS
const MAX_LOAD_COMMANDS: u32 = 32_768;
pub const LC_SEGMENT: u32 = 0x1;
pub const LC_SYMTAB: u32 = 0x2;
pub const LC_THREAD: u32 = 0x4;
pub const LC_UNIXTHREAD: u32 = 0x5;
pub const LC_DYSYMTAB: u32 = 0xb;
pub const LC_SEGMENT_64: u32 = 0x19;
pub const LC_UUID: u32 = 0x1b;
pub const LC_ENCRYPTION_INFO: u32 = 0x21;
pub const LC_DYLD_INFO: u32 = 0x22;
pub const LC_DYLD_INFO_ONLY: u32 = 0x8000_0022;
pub const LC_MAIN: u32 = 0x8000_0028;
pub const LC_ENCRYPTION_INFO_64: u32 = 0x2c;
pub const LC_DYLD_EXPORTS_TRIE: u32 = 0x8000_0033;
pub const LC_DYLD_CHAINED_FIXUPS: u32 = 0x8000_0034;
pub const S_ZEROFILL: u32 = 0x1;
const S_SYMBOL_STUBS: u32 = 0x8;
const S_ATTR_PURE_INSTRUCTIONS: u32 = 0x8000_0000;
const S_ATTR_SOME_INSTRUCTIONS: u32 = 0x0000_0400;
const N_STAB: u8 = 0xe0;
const N_TYPE: u8 = 0x0e;
const N_EXT: u8 = 0x01;
const N_UNDF: u8 = 0x0;
const N_ABS: u8 = 0x2;
const N_INDR: u8 = 0xa;
const N_PBUD: u8 = 0xc;
const INDIRECT_SYMBOL_LOCAL_OR_ABS: u32 = 0xc000_0000;
const EXPORT_SYMBOL_FLAGS_REEXPORT: u64 = 0x08;
const EXPORT_SYMBOL_FLAGS_STUB_AND_RESOLVER: u64 = 0x10;
/// MachoProgramBuilder.UNDEFINED_SYMBOL_SPACING
const UNDEFINED_SYMBOL_SPACING: u64 = 0x100;
/// Where `Image::from_macho` puts the image base of a file that lies above 4 GiB
pub const REBASED: u64 = 0x1000_0000;

/// The file's bytes read as Java's `BinaryReader` reads them: an offset past the end is an
/// error, which makes a load command corrupt or stops the load.
#[derive(Clone, Copy)]
struct Rd<'a> {
    b: &'a [u8],
    be: bool,
}

impl<'a> Rd<'a> {
    fn bytes(&self, at: u64, len: u64) -> Result<&'a [u8], String> {
        let end = at
            .checked_add(len)
            .filter(|&e| e <= self.b.len() as u64)
            .ok_or_else(|| format!("{len:#x} bytes at {at:#x} lie past the end of the file"))?;
        Ok(&self.b[at as usize..end as usize])
    }

    fn u8(&self, at: u64) -> Result<u8, String> {
        Ok(self.bytes(at, 1)?[0])
    }

    fn u16(&self, at: u64) -> Result<u16, String> {
        let b: [u8; 2] = self.bytes(at, 2)?.try_into().map_err(|_| "short read")?;
        Ok(if self.be { u16::from_be_bytes(b) } else { u16::from_le_bytes(b) })
    }

    fn u32(&self, at: u64) -> Result<u32, String> {
        let b: [u8; 4] = self.bytes(at, 4)?.try_into().map_err(|_| "short read")?;
        Ok(if self.be { u32::from_be_bytes(b) } else { u32::from_le_bytes(b) })
    }

    fn u64(&self, at: u64) -> Result<u64, String> {
        let b: [u8; 8] = self.bytes(at, 8)?.try_into().map_err(|_| "short read")?;
        Ok(if self.be { u64::from_be_bytes(b) } else { u64::from_le_bytes(b) })
    }

    /// A NUL-terminated string and the offset after its NUL.
    fn cstr(&self, at: u64) -> Result<(String, u64), String> {
        let rest = self.bytes(at, (self.b.len() as u64).saturating_sub(at))?;
        let n = rest.iter().position(|&c| c == 0).unwrap_or(rest.len());
        Ok((ascii(&rest[..n]), at + n as u64 + 1))
    }
}

/// Bytes as Java decodes US-ASCII: a byte past 0x7f is U+FFFD.
fn ascii(b: &[u8]) -> String {
    b.iter().map(|&c| if c < 0x80 { c as char } else { '\u{fffd}' }).collect()
}

/// A reader that moves on, as `BinaryReader.readNext*`.
struct Cur<'a> {
    rd: Rd<'a>,
    at: u64,
}

impl Cur<'_> {
    fn u8(&mut self) -> Result<u8, String> {
        let v = self.rd.u8(self.at)?;
        self.at += 1;
        Ok(v)
    }

    fn u32(&mut self) -> Result<u32, String> {
        let v = self.rd.u32(self.at)?;
        self.at += 4;
        Ok(v)
    }

    fn u64(&mut self) -> Result<u64, String> {
        let v = self.rd.u64(self.at)?;
        self.at += 8;
        Ok(v)
    }

    /// A field that is 4 bytes in a 32-bit file and 8 in a 64-bit one.
    fn word(&mut self, is32: bool) -> Result<u64, String> {
        if is32 {
            self.u32().map(u64::from)
        } else {
            self.u64()
        }
    }

    /// A count: `LoadCommand.checkCount` refuses one past `Integer.MAX_VALUE`.
    fn count(&mut self) -> Result<u32, String> {
        let v = self.u32()?;
        if v > i32::MAX as u32 {
            return Err(format!("Count value {v:#x} is greater than Integer.MAX_VALUE"));
        }
        Ok(v)
    }

    /// A 16-byte name: trailing NULs are dropped (`BinaryReader.readNextAsciiString(16)`).
    fn name16(&mut self) -> Result<String, String> {
        let b = self.rd.bytes(self.at, 16)?;
        self.at += 16;
        let n = b.iter().rposition(|&c| c != 0).map_or(0, |i| i + 1);
        Ok(ascii(&b[..n]))
    }

    fn cstr(&mut self) -> Result<String, String> {
        let (s, next) = self.rd.cstr(self.at)?;
        self.at = next;
        Ok(s)
    }

    fn uleb(&mut self) -> Result<u64, String> {
        let (mut v, mut shift) = (0u64, 0u32);
        loop {
            let b = self.u8()?;
            if shift >= 64 {
                return Err("LEB128 value longer than 64 bits".into());
            }
            v |= u64::from(b & 0x7f) << shift;
            if b & 0x80 == 0 {
                return Ok(v);
            }
            shift += 7;
        }
    }

    /// `readNextUnsignedVarIntExact`: an unsigned LEB128 that fits a Java `int`.
    fn uleb_int(&mut self) -> Result<u32, String> {
        let v = self.uleb()?;
        u32::try_from(v).ok().filter(|&v| v <= i32::MAX as u32).ok_or_else(|| format!("LEB128 value {v:#x} is no int"))
    }

    fn sleb(&mut self) -> Result<i64, String> {
        let (mut v, mut shift) = (0i64, 0u32);
        loop {
            let b = self.u8()?;
            if shift >= 64 {
                return Err("LEB128 value longer than 64 bits".into());
            }
            v |= i64::from(b & 0x7f) << shift;
            shift += 7;
            if b & 0x80 == 0 {
                if shift < 64 && b & 0x40 != 0 {
                    v |= -1i64 << shift;
                }
                return Ok(v);
            }
        }
    }
}

/// The Mach-O header (MachHeader.java:113-142).
pub struct Header {
    pub cputype: u32,
    pub cpusubtype: u32,
    pub filetype: u32,
    pub ncmds: u32,
    pub sizeofcmds: u32,
    pub flags: u32,
    /// by the CPU type (no `CPU_ARCH_ABI64`), not by the magic, as Java has it
    pub is32: bool,
    pub big_endian: bool,
    /// where the load commands start
    pub commands_at: u64,
}

impl Header {
    pub fn parse(bytes: &[u8]) -> Result<Header, String> {
        let magic = Rd { b: bytes, be: true }.u32(0).map_err(|_| "no Mach-O header")?;
        let be = match magic {
            MH_MAGIC | MH_MAGIC_64 => true,
            MH_CIGAM | MH_CIGAM_64 => false,
            _ => return Err("Invalid Mach-O binary.".into()),
        };
        let rd = Rd { b: bytes, be };
        let cputype = rd.u32(4)?;
        let is32 = cputype & CPU_ARCH_ABI64 == 0;
        Ok(Header {
            cputype,
            cpusubtype: rd.u32(8)?,
            filetype: rd.u32(12)?,
            ncmds: rd.u32(16)?,
            sizeofcmds: rd.u32(20)?,
            flags: rd.u32(24)?,
            is32,
            big_endian: be,
            commands_at: if is32 { 28 } else { 32 + rd.u32(28).map(|_| 0)? },
        })
    }
}

/// A relocation entry (RelocationInfo.java:81-112).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RelocInfo {
    pub address: i32,
    /// the symbol index or section ordinal; of a scattered entry the value
    pub value: u32,
    pub pcrel: bool,
    pub length: u8,
    pub external: bool,
    pub scattered: bool,
    pub kind: u8,
}

impl RelocInfo {
    fn parse(i1: u32, i2: u32, be: bool) -> RelocInfo {
        let (scattered, address, kind, length, pcrel) = match (be && i1 & 1 != 0, i1 & 0x8000_0000 != 0) {
            (true, _) => (true, (i1 >> 8) & 0xff_ffff, (i1 >> 4) & 0xf, (i1 >> 2) & 3, (i1 >> 1) & 1),
            (false, true) => (true, i1 & 0xff_ffff, (i1 >> 24) & 0xf, (i1 >> 28) & 3, (i1 >> 30) & 1),
            (false, false) => (false, i1, (i2 >> 28) & 0xf, (i2 >> 25) & 3, (i2 >> 24) & 1),
        };
        RelocInfo {
            address: address as i32,
            value: if scattered { i2 } else { i2 & 0xff_ffff },
            pcrel: pcrel != 0,
            length: length as u8,
            external: scattered || (i2 >> 27) & 1 != 0,
            scattered,
            kind: kind as u8,
        }
    }

    fn table(rd: Rd, at: u64, n: u32) -> Result<Vec<RelocInfo>, String> {
        (0..u64::from(n)).map(|i| Ok(RelocInfo::parse(rd.u32(at + 8 * i)?, rd.u32(at + 8 * i + 4)?, rd.be))).collect()
    }
}

/// A section of a segment (Section.java).
pub struct Sect {
    pub name: String,
    pub segname: String,
    addr: u64,
    pub size: u64,
    pub offset: u32,
    pub flags: u32,
    pub reserved1: u32,
    pub reserved2: u32,
    pub relocs: Vec<RelocInfo>,
}

impl Sect {
    fn parse(c: &mut Cur, is32: bool) -> Result<Sect, String> {
        let (name, segname) = (c.name16()?, c.name16()?);
        let (addr, size) = (c.word(is32)?, c.word(is32)?);
        let (offset, _align, reloff, nreloc) = (c.u32()?, c.u32()?, c.u32()?, c.u32()?);
        let (flags, reserved1, reserved2) = (c.u32()?, c.u32()?, c.u32()?);
        if !is32 {
            c.u32()?;
        }
        // read whatever `nreloc` says, as Java does: a count past the file makes the command corrupt
        let relocs = (0..i64::from(nreloc as i32))
            .map(|i| {
                let at = u64::from(reloff) + 8 * i as u64;
                Ok(RelocInfo::parse(c.rd.u32(at)?, c.rd.u32(at + 4)?, c.rd.be))
            })
            .collect::<Result<_, String>>()?;
        Ok(Sect { name, segname, addr, size, offset, flags, reserved1, reserved2, relocs })
    }

    /// Section.getAddress: a kernel address stored without its upper bits gets them back.
    pub fn addr(&self) -> u64 {
        kernel_address(self.addr)
    }

    pub fn kind(&self) -> u32 {
        self.flags & 0xff
    }

    /// Section.isWrite (Section.java:113-125)
    pub fn is_write(&self) -> bool {
        self.name.starts_with("__got")
            || (!["__TEXT", "__TEXT_EXEC", "__PRELINK_TEXT"].contains(&self.segname.as_str()) && self.name != "__const")
    }

    /// Section.isExecute (Section.java:136-145)
    pub fn is_exec(&self) -> bool {
        self.name == "__text"
            || self.segname == "__TEXT_EXEC"
            || self.flags & (S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS) != 0
    }
}

fn kernel_address(a: u64) -> u64 {
    match a & 0xfff0_0000_0000 == 0xfff0_0000_0000 {
        true => a | 0xffff_0000_0000_0000,
        false => a,
    }
}

/// A segment command with its sections (SegmentCommand.java:53-78).
pub struct Segment {
    pub name: String,
    vmaddr: u64,
    pub vmsize: u64,
    pub fileoff: u64,
    pub filesize: u64,
    pub maxprot: u32,
    pub initprot: u32,
    pub flags: u32,
    pub sections: Vec<Sect>,
}

impl Segment {
    fn parse(c: &mut Cur, is32: bool) -> Result<Segment, String> {
        let name = c.name16()?;
        let (vmaddr, vmsize, fileoff, filesize) = (c.word(is32)?, c.word(is32)?, c.word(is32)?, c.word(is32)?);
        let (maxprot, initprot, nsects, flags) = (c.u32()?, c.u32()?, c.count()?, c.u32()?);
        let sections = (0..nsects).map(|_| Sect::parse(c, is32)).collect::<Result<_, _>>()?;
        Ok(Segment { name, vmaddr, vmsize, fileoff, filesize, maxprot, initprot, flags, sections })
    }

    /// SegmentCommand.getVMaddress
    pub fn vmaddr(&self) -> u64 {
        kernel_address(self.vmaddr)
    }
}

/// An entry of the symbol table (NList.java).
pub struct Nlist {
    pub name: String,
    pub n_type: u8,
    pub n_sect: u8,
    pub n_desc: u16,
    pub value: u64,
}

impl Nlist {
    fn no_section(&self, kind: u8) -> bool {
        self.n_sect == 0 && self.n_type & N_TYPE == kind
    }

    pub fn is_undefined(&self) -> bool {
        self.no_section(N_UNDF)
    }

    pub fn is_absolute(&self) -> bool {
        self.no_section(N_ABS)
    }

    pub fn is_stab(&self) -> bool {
        self.n_type & N_STAB != 0
    }

    pub fn is_external(&self) -> bool {
        self.n_type & N_EXT != 0
    }

    /// NList.isLazyBind: any of the reference type bits of `n_desc`
    fn is_lazy_bind(&self) -> bool {
        self.n_desc & 0x7 != 0
    }
}

/// The dynamic symbol table: what the loader reads of it (DynamicSymbolTableCommand.java:76-135).
#[derive(Default)]
pub struct Dysymtab {
    pub indirect: Vec<u32>,
    pub external_relocs: Vec<RelocInfo>,
    pub local_relocs: Vec<RelocInfo>,
}

/// A binding of a bind table (BindingTable.Binding).
#[derive(Clone, Default)]
pub struct Binding {
    pub symbol: Option<String>,
    pub kind: u32,
    pub ordinal: i32,
    pub seg_index: Option<u8>,
    pub seg_off: u64,
    pub addend: i64,
    pub weak: bool,
    /// the opcode byte Java could not read, where the table stops
    pub unknown: Option<u8>,
}

#[derive(Default)]
pub struct BindTable {
    pub bindings: Vec<Binding>,
    /// arm64e's threaded bindings (`BIND_OPCODE_THREADED`)
    pub threaded: Option<Vec<Binding>>,
}

/// An entry of an export trie that is no re-export.
pub struct Export {
    pub name: String,
    pub address: u64,
}

#[derive(Default)]
pub struct DyldInfo {
    pub bind: BindTable,
    pub lazy_bind: BindTable,
    pub weak_bind: BindTable,
    pub exports: Vec<Export>,
}

/// A load command, as far as this slice reads it (LoadCommandFactory.java:50-170).
pub enum Command {
    Segment(Segment),
    Symtab(Vec<Nlist>),
    Dysymtab(Dysymtab),
    /// `LC_THREAD` or `LC_UNIXTHREAD`, and the instruction pointer of a thread state Java reads
    Thread {
        cmd: u32,
        pc: Option<u64>,
    },
    Main {
        entryoff: u64,
    },
    DyldInfo(DyldInfo),
    ExportsTrie(Vec<Export>),
    ChainedFixups(chained::Chained),
    Encryption {
        offset: u32,
        size: u32,
        id: u32,
    },
    /// a command the loader makes nothing of in this slice
    Other(u32),
    /// a command whose reading failed: Java skips it and logs (CorruptLoadCommand)
    Corrupt {
        cmd: u32,
        why: String,
    },
}

/// Where each load command starts and its type, by the number and the sizes the commands give (not
/// `sizeofcmds`), and where the last one whose bytes are all in the file ends.
fn command_heads(rd: Rd, hdr: &Header) -> Result<(Vec<(u64, u32)>, u64), String> {
    let (mut at, mut end, mut heads) = (hdr.commands_at, hdr.commands_at, Vec::new());
    for i in 0..hdr.ncmds {
        let head = rd.u32(at).and_then(|cmd| Ok((cmd, rd.u32(at + 4)?)));
        let (cmd, size) = head.map_err(|e| format!("load command {i}: {e}"))?;
        heads.push((at, cmd));
        let whole = rd.bytes(at, size.into()).is_ok();
        at += u64::from(size);
        if whole {
            end = at;
        }
    }
    Ok((heads, end))
}

/// The load commands, segments first as Java parses them (MachHeader.java:164-198). A command
/// cut short by the end of the file is `Command::Corrupt`; a command whose first 8 bytes are
/// not in the file is an error, as in Java.
pub fn parse_commands(bytes: &[u8], hdr: &Header) -> Result<Vec<Command>, String> {
    if hdr.ncmds > MAX_LOAD_COMMANDS {
        return Err(format!("Invalid number of load commands ({})", hdr.ncmds as i32));
    }
    let rd = Rd { b: bytes, be: hdr.big_endian };
    let (segments, others): (Vec<_>, Vec<_>) =
        command_heads(rd, hdr)?.0.into_iter().partition(|c| matches!(c.1, LC_SEGMENT | LC_SEGMENT_64));
    let mut chained = 0;
    let mut cmds: Vec<Command> = segments
        .into_iter()
        .chain(others)
        .map(|(at, cmd)| {
            chained += u32::from(cmd == LC_DYLD_CHAINED_FIXUPS);
            // Java would take the fixups of each; no linker writes a second one, and thousands of
            // them over the same tables would take that much memory
            let command = match cmd == LC_DYLD_CHAINED_FIXUPS && chained > 1 {
                true => Err("a second LC_DYLD_CHAINED_FIXUPS".into()),
                false => parse_command(rd, hdr, at),
            };
            command.unwrap_or_else(|why| Command::Corrupt { cmd, why })
        })
        .collect();
    // MachHeader.sanitizeSegmentSectionNames (MachHeader.java:475-496)
    let fix = |name: &mut String, fallback: String| {
        *name = name.replace('\0', "_");
        if name.trim().is_empty() || !name.chars().all(|c| (' '..'\u{7f}').contains(&c)) {
            *name = fallback;
        }
    };
    let mut i = 0;
    for c in &mut cmds {
        if let Command::Segment(seg) = c {
            fix(&mut seg.name, format!("__INVALID.{i}"));
            for (j, s) in seg.sections.iter_mut().enumerate() {
                fix(&mut s.segname, format!("__INVALID.{i}"));
                fix(&mut s.name, format!("__invalid.{j}"));
            }
            i += 1;
        }
    }
    Ok(cmds)
}

fn parse_command(rd: Rd, hdr: &Header, at: u64) -> Result<Command, String> {
    let mut c = Cur { rd, at };
    let (cmd, size) = (c.u32()?, c.u32()?);
    Ok(match cmd {
        LC_SEGMENT | LC_SEGMENT_64 => Command::Segment(Segment::parse(&mut c, hdr.is32)?),
        LC_SYMTAB => {
            let (symoff, nsyms, stroff, _strsize) = (c.u32()?, c.count()?, c.u32()?, c.u32()?);
            let mut t = Cur { rd, at: u64::from(symoff) };
            let mut symbols = Vec::new();
            for _ in 0..nsyms {
                let strx = t.u32()? as i32;
                let (n_type, n_sect) = (t.u8()?, t.u8()?);
                let n_desc = t.rd.u16(t.at)?;
                t.at += 2;
                let value = t.word(hdr.is32)?;
                // NList.initString: a string that cannot be read is empty
                let name_at = u64::try_from(i64::from(stroff) + i64::from(strx)).ok().filter(|_| strx != 0);
                let name = name_at.and_then(|a| rd.cstr(a).ok()).map(|s| s.0).unwrap_or_default();
                symbols.push(Nlist { name, n_type, n_sect, n_desc, value });
            }
            Command::Symtab(symbols)
        }
        LC_DYSYMTAB => {
            // the symbol groups, then the tables of contents, of modules and of references: an
            // offset and a count each. lean: these three tables are not read (Java reads them and
            // keeps them for the markup). Upgrade: with the markup of the load commands
            for _ in 0..6 {
                c.u32()?;
                c.count()?;
            }
            let (ind_off, ind_n) = (c.u32()?, c.count()?);
            let (ext_off, ext_n) = (c.u32()?, c.count()?);
            let (loc_off, loc_n) = (c.u32()?, c.count()?);
            let mut d = Dysymtab::default();
            if ind_off > 0 {
                d.indirect =
                    (0..u64::from(ind_n)).map(|i| rd.u32(u64::from(ind_off) + 4 * i)).collect::<Result<_, _>>()?;
            }
            if ext_off > 0 {
                d.external_relocs = RelocInfo::table(rd, ext_off.into(), ext_n)?;
            }
            if loc_off > 0 {
                d.local_relocs = RelocInfo::table(rd, loc_off.into(), loc_n)?;
            }
            Command::Dysymtab(d)
        }
        LC_THREAD | LC_UNIXTHREAD => {
            // ThreadCommand.java:34-77: the state of the flavor Java knows for the CPU, whole.
            // x86_THREAD_STATE64 (4): 21 registers, rip the 17th; ARM_THREAD_STATE64 (6): 33
            // registers and two words, pc the 33rd
            let flavor = c.u32()?;
            let state = c.at + 4;
            let pc = match (hdr.cputype, flavor) {
                (CPU_TYPE_X86_64, 4) => Some(rd.bytes(state, 168).and(rd.u64(state + 16 * 8))?),
                (CPU_TYPE_ARM64, 6) => Some(rd.bytes(state, 272).and(rd.u64(state + 32 * 8))?),
                _ => rd.u32(c.at).map(|_| None)?,
            };
            Command::Thread { cmd, pc }
        }
        LC_MAIN => {
            let entryoff = c.u64()?;
            c.u64()?;
            Command::Main { entryoff }
        }
        LC_DYLD_INFO | LC_DYLD_INFO_ONLY => {
            let mut f = [0u32; 10];
            for v in &mut f {
                *v = c.u32()?;
            }
            let ptr = if hdr.is32 { 4 } else { 8 };
            // the rebase table (f[0], f[1]) is not read: Java reads it and does nothing with it
            let table = |off: u32, size: u32, lazy: bool| match off > 0 && size > 0 {
                true => bind_table(rd, off.into(), size.into(), lazy, ptr),
                false => Ok(BindTable::default()),
            };
            let (bind, weak_bind, lazy_bind) =
                (table(f[2], f[3], false)?, table(f[4], f[5], false)?, table(f[6], f[7], true)?);
            let exports = if f[8] > 0 && f[9] > 0 { export_trie(rd, f[8].into())? } else { Vec::new() };
            Command::DyldInfo(DyldInfo { bind, lazy_bind, weak_bind, exports })
        }
        LC_DYLD_EXPORTS_TRIE => {
            let (off, size) = (c.u32()?, c.u32()?);
            Command::ExportsTrie(if off > 0 && size > 0 { export_trie(rd, off.into())? } else { Vec::new() })
        }
        LC_DYLD_CHAINED_FIXUPS => {
            let off = c.u32()?;
            c.u32()?;
            Command::ChainedFixups(chained::Chained::parse(rd, off.into())?)
        }
        LC_ENCRYPTION_INFO | LC_ENCRYPTION_INFO_64 => {
            Command::Encryption { offset: c.u32()?, size: c.u32()?, id: c.u32()? }
        }
        // lean: Java reads each of these with its own class; here the bytes the command says
        // it has must be in the file. Upgrade: their fields, where a later slice needs them
        _ => rd.bytes(at, size.into()).map(|_| Command::Other(cmd))?,
    })
}

/// BindingTable (commands/dyld/BindingTable.java:57-189).
fn bind_table(rd: Rd, at: u64, size: u64, lazy: bool, ptr: u64) -> Result<BindTable, String> {
    let mut c = Cur { rd, at };
    let (mut t, mut b) = (BindTable::default(), Binding::default());
    while c.at < at + size {
        let byte = c.u8()?;
        let imm = byte & 0x0f;
        match byte & 0xf0 {
            // BIND_OPCODE_DONE ends a table but the lazy one, where it ends an entry
            0x00 if lazy => {}
            0x00 => return Ok(t),
            0x10 => b.ordinal = i32::from(imm),
            0x20 => b.ordinal = c.uleb_int()? as i32,
            0x30 => b.ordinal = if imm == 0 { 0 } else { i32::from((0xf0 | imm) as i8) },
            0x40 => {
                b.symbol = Some(c.cstr()?);
                b.weak = imm & 1 != 0;
            }
            0x50 => b.kind = u32::from(imm),
            0x60 => b.addend = c.sleb()?,
            0x70 => {
                b.seg_off = c.uleb()?;
                b.seg_index = Some(imm);
            }
            0x80 => b.seg_off = b.seg_off.wrapping_add(c.uleb()?),
            0x90 => {
                t.bindings.push(b.clone());
                if t.threaded.is_none() {
                    b.seg_off = b.seg_off.wrapping_add(ptr);
                }
            }
            0xa0 => {
                t.bindings.push(b.clone());
                b.seg_off = b.seg_off.wrapping_add(c.uleb()?).wrapping_add(ptr);
            }
            0xb0 => {
                t.bindings.push(b.clone());
                b.seg_off = b.seg_off.wrapping_add(u64::from(imm) * ptr + ptr);
            }
            0xc0 => {
                let count = c.uleb()?;
                if count > 100_000 {
                    return Err(format!("BIND_OPCODE count exceeds limit (100000): {}", count as i64));
                }
                let skip = c.uleb()?;
                for _ in 0..count {
                    t.bindings.push(b.clone());
                    b.seg_off = b.seg_off.wrapping_add(skip).wrapping_add(ptr);
                }
            }
            0xd0 => match imm {
                0 => {
                    c.uleb_int()?;
                    t.threaded = Some(Vec::new());
                }
                1 => t.threaded.as_mut().ok_or("BIND_SUBOPCODE_THREADED_APPLY before the table size")?.push(b.clone()),
                _ => {
                    t.bindings.push(Binding { unknown: Some(byte), ..b });
                    return Ok(t);
                }
            },
            // BindOpcode.forOpcode gives null and Java's switch throws: the command is corrupt
            op => return Err(format!("unknown bind opcode {op:#x}")),
        }
    }
    Ok(t)
}

/// ExportTrie.parseTrie (commands/ExportTrie.java:91-155): breadth first, each offset once.
fn export_trie(rd: Rd, base: u64) -> Result<Vec<Export>, String> {
    let mut out = Vec::new();
    let mut node = |name: &str, offset: u32| -> Result<Vec<(String, u32)>, String> {
        let mut c = Cur { rd, at: base + u64::from(offset) };
        let terminal = c.uleb_int()?;
        let children_at = c.at + u64::from(terminal);
        if terminal != 0 {
            let flags = c.uleb()?;
            if flags & EXPORT_SYMBOL_FLAGS_REEXPORT != 0 {
                c.uleb()?;
                c.cstr()?;
            } else {
                let address = c.uleb()?;
                if flags & EXPORT_SYMBOL_FLAGS_STUB_AND_RESOLVER != 0 {
                    c.uleb()?;
                }
                out.push(Export { name: name.to_string(), address });
            }
        }
        c.at = children_at;
        (0..c.uleb_int()?).map(|_| Ok((c.cstr()?, c.uleb_int()?))).collect()
    };
    let mut visited = HashSet::from([0]);
    let mut queue: VecDeque<(String, u32)> = node("", 0)?.into();
    while let Some((name, offset)) = queue.pop_front() {
        if visited.insert(offset) {
            queue.extend(node(&name, offset)?.into_iter().map(|(edge, o)| (format!("{name}{edge}"), o)));
        }
    }
    Ok(out)
}

/// The thin Mach-O of a file: the file itself, or of a universal (fat) file the slice Java
/// loads. `MachoLoader.findSupportedLoadSpecs` asks each slice in the order of the fat header
/// and the import takes the first preferred answer, so that is the first slice whose CPU type
/// has a language (MachoLoader.java:59-108, 511-535; FatHeader.java:47-98).
pub fn thin(file: &[u8]) -> Result<&[u8], String> {
    let rd = Rd { b: file, be: true };
    if rd.u32(0) != Ok(FAT_MAGIC) {
        return Ok(file);
    }
    let n = rd.u32(4)?;
    if n > 0x1000 {
        return Err("Invalid UBI file.".into());
    }
    let mut pick = None;
    for i in 0..u64::from(n) {
        let at = 8 + 20 * i;
        let (cpu, offset, size) = (rd.u32(at)?, rd.u32(at + 8)?, rd.u32(at + 12)?);
        let slice =
            rd.bytes(offset.into(), size.into()).map_err(|e| format!("slice {i} of the universal file: {e}"))?;
        if slice.starts_with(b"!<arch>\n") {
            return Err(format!("slice {i} of the universal file is an archive, which is not ported"));
        }
        // FatHeader reads the header of every slice: one that is no Mach-O fails the file
        Header::parse(slice).map_err(|e| format!("slice {i} of the universal file: {e}"))?;
        match cpu {
            _ if pick.is_some() => {}
            CPU_TYPE_X86_64 | CPU_TYPE_ARM64 => pick = Some(slice),
            _ if OTHER_JAVA_CPUS.contains(&cpu) => {
                return Err(format!(
                    "slice {i} of the universal file, CPU type {cpu:#x}, comes before any x86-64 or arm64 slice: \
                     Java may load it, and it is not ported"
                ));
            }
            _ => {}
        }
    }
    pick.ok_or_else(|| "no slice of the universal file is x86-64 or arm64".into())
}

/// A Mach-O file, thin or universal, by its first 4 bytes.
pub fn is_macho(file: &[u8]) -> bool {
    matches!(Rd { b: file, be: true }.u32(0), Ok(MH_MAGIC | MH_MAGIC_64 | MH_CIGAM | MH_CIGAM_64 | FAT_MAGIC))
}

/// Read, write and execute permission.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Perm {
    pub read: bool,
    pub write: bool,
    pub exec: bool,
}

impl fmt::Display for Perm {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let flag = |on, c| if on { c } else { '-' };
        write!(f, "{}{}{}", flag(self.read, 'r'), flag(self.write, 'w'), flag(self.exec, 'x'))
    }
}

/// A memory block of Java's memory map.
pub struct Block {
    pub name: String,
    /// the overlay space it lies in (`__DWARF`, `HEADER`); None in the default space
    pub space: Option<String>,
    pub start: u64,
    pub size: u64,
    pub perm: Perm,
    /// the bytes of an initialized block, after the fixups; None of an uninitialized one
    pub data: Option<Vec<u8>>,
    /// EXTERNAL and ABSOLUTE: made for the symbols that have no address, no part of the file
    pub artificial: bool,
}

impl Block {
    /// The last address.
    pub fn end(&self) -> u64 {
        self.start + (self.size - 1)
    }
}

/// A label or function symbol, or an external location.
pub struct Symbol {
    /// the overlay space of the address; None in the default space
    pub space: Option<String>,
    /// of an external location: its number, from 1, in Java's EXTERNAL space
    pub addr: u64,
    pub name: String,
    pub function: bool,
    pub primary: bool,
    /// an external location (`ExternalManager.addExtLocation`). Java 12.3 keeps it in the
    /// global namespace, so a lookup by name finds it next to the labels
    pub external: bool,
    /// false: a default name (`FUN_...`), not one of the file
    pub imported: bool,
}

/// A function the loader makes: one byte long, at the entry point and at each stub.
pub struct Function {
    pub addr: u64,
    pub name: String,
    /// the external function a stub is a thunk of
    pub thunk: Option<String>,
}

/// How a relocation or binding ended (Java's `Relocation.Status`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Status {
    Applied,
    Failure,
    Skipped,
    Unsupported,
}

impl fmt::Display for Status {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(match self {
            Status::Applied => "APPLIED",
            Status::Failure => "FAILURE",
            Status::Skipped => "SKIPPED",
            Status::Unsupported => "UNSUPPORTED",
        })
    }
}

/// An entry of Java's relocation table.
pub struct Fixup {
    pub addr: u64,
    pub status: Status,
    /// the relocation type (of a pair: the first entry's), the bind type, or of a chained fixup
    /// `chained::RELOCATION_TYPE`
    pub kind: u32,
    /// the bytes written
    pub len: u32,
    /// the bound symbol, or the description of the relocation's target; None of a chained rebase
    pub symbol: Option<Rc<str>>,
    /// of a chained bind: the value is the number of an external location, no address
    pub external: bool,
    /// of a chained rebase whose format has a `high8`: that byte, in bits 56 to 63 of the value
    pub high8: u64,
}

/// A Mach-O file as Java's import leaves it before auto-analysis.
pub struct Macho {
    pub header: Header,
    pub lang: &'static Language,
    /// MachoProgramBuilder.getMachoBaseAddress: the lowest address of a segment with file bytes
    pub image_base: u64,
    /// by space (the default one first), then by address
    pub blocks: Vec<Block>,
    /// in the order Java makes them
    pub symbols: Vec<Symbol>,
    /// the external entry points
    pub entry_points: BTreeSet<u64>,
    /// the end of the header and of the load commands, as an offset in the file: the smallest of
    /// what the commands walked, `sizeofcmds` and the first section say, so that no wrong size
    /// alone takes code for a header
    pub commands_end: u64,
    /// the address of the header, where a segment starts the file
    pub header_addr: Option<u64>,
    /// the address of `entry`
    pub entry: Option<u64>,
    pub functions: Vec<Function>,
    pub fixups: Vec<Fixup>,
    /// what Java writes to its log, and what this port leaves out on this file
    pub notes: Vec<String>,
}

/// What `Builder::create_block` is asked for.
struct Request<'n> {
    name: &'n str,
    /// the space the range is looked up in
    space: Option<&'n str>,
    start: u64,
    file_off: u64,
    len: u64,
    perm: Perm,
    zero_fill: bool,
    /// a block of no other in its range goes to a new overlay space named after it
    overlay: bool,
}

/// What a relocation entry points at (MachoRelocation.java:60-76).
enum Target {
    Symbol(usize),
    Section(u64, String),
    Pointer(u64),
    None(u32),
}

struct Builder<'a> {
    rd: Rd<'a>,
    cmds: &'a [Command],
    symtab: Option<&'a [Nlist]>,
    m: Macho,
    /// the symbols at an address, and of a name, in the order they were made
    at: HashMap<(Option<String>, u64), Vec<usize>>,
    named: HashMap<String, Vec<usize>>,
    function_at: HashMap<u64, usize>,
    externals: u64,
}

fn segments(cmds: &[Command]) -> impl Iterator<Item = &Segment> {
    cmds.iter().filter_map(|c| match c {
        Command::Segment(s) => Some(s),
        _ => None,
    })
}

fn symtabs(cmds: &[Command]) -> impl Iterator<Item = &Vec<Nlist>> {
    cmds.iter().filter_map(|c| match c {
        Command::Symtab(s) => Some(s),
        _ => None,
    })
}

fn dysymtabs(cmds: &[Command]) -> impl Iterator<Item = &Dysymtab> {
    cmds.iter().filter_map(|c| match c {
        Command::Dysymtab(d) => Some(d),
        _ => None,
    })
}

/// SymbolUtilities.replaceInvalidChars: a space or a control character becomes `_`.
fn clean(name: &str) -> String {
    name.chars().map(|c| if c == ' ' || c.is_control() { '_' } else { c }).collect()
}

impl Macho {
    /// The program Java's `MachoProgramBuilder.build` makes of a file (MachoProgramBuilder.java:126-172),
    /// of a universal file the slice [`thin`] picks.
    pub fn load(file: &[u8]) -> Result<Macho, String> {
        let bytes = thin(file)?;
        let header = Header::parse(bytes)?;
        let lang = crate::lang::for_macho_cpu(header.cputype).ok_or_else(|| {
            format!(
                "Mach-O CPU type {:#x} is no language of the processor registry that takes a Mach-O file ({})",
                header.cputype,
                crate::lang::ids()
            )
        })?;
        let cmds = parse_commands(bytes, &header)?;
        let walked = command_heads(Rd { b: bytes, be: header.big_endian }, &header)?.1;
        let sections = segments(&cmds).flat_map(|s| &s.sections);
        let in_file = sections.filter(|s| s.kind() != S_ZEROFILL && s.offset != 0 && s.size != 0);
        let first = in_file.map(|s| u64::from(s.offset)).min().unwrap_or(u64::MAX);
        let commands_end = walked.min(header.commands_at + u64::from(header.sizeofcmds)).min(first);
        // MachoLoader.load gives a prelinked kernel and a file set to MachoPrelinkProgramBuilder
        // (MachoLoader.java:126-129), which is not ported.
        // lean: told by the file type or a `__PRELINK_INFO` segment with file bytes, not by
        // Java's own test (MachoPrelinkUtils). Upgrade: that test, with the builder
        if header.filetype == MH_FILESET || segments(&cmds).any(|s| s.name == "__PRELINK_INFO" && s.filesize > 0) {
            return Err("a prelinked kernel or a file set (Java's MachoPrelinkProgramBuilder) is not ported".into());
        }
        // getMachoBaseAddress (MachoProgramBuilder.java:189-203)
        let image_base = segments(&cmds).filter(|s| (s.filesize as i64) > 0).map(Segment::vmaddr).min().unwrap_or(0);
        let m = Macho {
            header,
            lang,
            commands_end,
            header_addr: None,
            image_base,
            blocks: Vec::new(),
            symbols: Vec::new(),
            entry_points: BTreeSet::new(),
            entry: None,
            functions: Vec::new(),
            fixups: Vec::new(),
            notes: Vec::new(),
        };
        let mut b = Builder {
            rd: Rd { b: bytes, be: m.header.big_endian },
            cmds: &cmds,
            symtab: symtabs(&cmds).next().map(Vec::as_slice),
            m,
            at: HashMap::new(),
            named: HashMap::new(),
            function_at: HashMap::new(),
            externals: 0,
        };
        b.memory_blocks()?;
        b.entry_point();
        let exports = b.exports();
        b.symbol_tables(!exports);
        b.stubs()?;
        b.undefined_symbols();
        b.absolute_symbols();
        b.chained_fixups()?;
        b.dyld_info()?;
        b.relocations()?;
        for c in &cmds {
            match c {
                Command::Encryption { offset, size, id } if *id != 0 => {
                    b.m.notes.push(format!("ENCRYPTION DETECTED: (file offset {offset:#x}, size {size:#x})"))
                }
                Command::Corrupt { cmd, why } => {
                    b.m.notes.push(format!("Skipping corrupt load command: {cmd:#x} ({why})"))
                }
                _ => {}
            }
        }
        b.header_markup()?;
        Ok(b.m)
    }

    /// The default-space block an address lies in.
    pub fn block_at(&self, addr: u64) -> Option<&Block> {
        self.blocks.iter().find(|b| b.space.is_none() && b.start <= addr && addr <= b.end())
    }
}

impl Builder<'_> {
    /// Memory.split: the block from `at` on is a new one, named `<name>.split`.
    fn split(&mut self, i: usize, at: u64) {
        let b = &mut self.m.blocks[i];
        let keep = at - b.start;
        let tail = Block {
            name: format!("{}.split", b.name),
            space: b.space.clone(),
            start: at,
            size: b.size - keep,
            perm: b.perm,
            data: b.data.as_mut().map(|d| d.split_off(keep as usize)),
            artificial: b.artificial,
        };
        b.size = keep;
        self.m.blocks.insert(i + 1, tail);
    }

    /// MachoProgramBuilder.createMemoryBlock (MachoProgramBuilder.java:322-382): a new block
    /// where no block is; else the blocks in the range are cut at its ends and take the name
    /// and the permissions. Gives the space of the block.
    fn create_block(&mut self, q: &Request) -> Result<Option<String>, String> {
        let end = q
            .start
            .checked_add(q.len - 1)
            .ok_or_else(|| format!("block {} at {:#x}, {:#x} bytes, ends past 64 bits", q.name, q.start, q.len))?;
        let space = q.space.map(str::to_string);
        let within = |b: &Block| b.space == space && b.start <= end && q.start <= b.end();
        let hits: Vec<usize> = (0..self.m.blocks.len()).filter(|&i| within(&self.m.blocks[i])).collect();
        let (Some(&first), Some(&last)) = (hits.first(), hits.last()) else {
            let data = match q.zero_fill {
                true => None,
                false => Some(self.rd.bytes(q.file_off, q.len).map_err(|e| format!("block {}: {e}", q.name))?.to_vec()),
            };
            let space = if q.overlay { Some(q.name.to_string()) } else { space };
            let block = Block {
                name: q.name.into(),
                space: space.clone(),
                start: q.start,
                size: q.len,
                perm: q.perm,
                data,
                artificial: false,
            };
            self.m.blocks.push(block);
            self.m.blocks.sort_by(|a, b| (&a.space, a.start).cmp(&(&b.space, b.start)));
            return Ok(space);
        };
        // Java's `endingBlock` is the object it found before the first split. Where that split
        // cut the same block, the object is now the part before the cut, which ends before the
        // range: no second split is made, and the block runs on to the end of the old one.
        let mut ending = last;
        if q.start > self.m.blocks[first].start {
            self.split(first, q.start);
            if last != first {
                ending = last + 1;
            }
        }
        if end < self.m.blocks[ending].end() {
            let name = self.m.blocks[ending].name.clone();
            self.split(ending, end + 1);
            self.m.blocks[ending + 1].name = name;
        }
        for b in self.m.blocks.iter_mut().filter(|b| within(b)) {
            b.name = q.name.to_string();
            b.perm = q.perm;
        }
        Ok(space)
    }

    /// processMemoryBlocks (MachoProgramBuilder.java:215-299): a block per segment, its part
    /// past the file bytes uninitialized; a segment with file bytes and no size in memory is an
    /// overlay; then a block per section, cut out of its segment's.
    fn memory_blocks(&mut self) -> Result<(), String> {
        if self.m.header.filetype == MH_DYLIB_STUB {
            return Ok(());
        }
        let cmds = self.cmds;
        let mut overlays: HashMap<&str, Option<String>> = HashMap::new();
        let mut overlay_segments = HashSet::new();
        for (i, seg) in segments(cmds).enumerate() {
            if seg.name == "__PAGEZERO" {
                continue;
            }
            let perm = Perm { read: seg.initprot & 1 != 0, write: seg.initprot & 2 != 0, exec: seg.initprot & 4 != 0 };
            let plain = Request {
                name: &seg.name,
                space: None,
                start: seg.vmaddr(),
                file_off: seg.fileoff,
                len: seg.filesize,
                perm,
                zero_fill: false,
                overlay: false,
            };
            if (seg.vmsize as i64) > 0 {
                if (seg.filesize as i64) > 0 {
                    self.create_block(&plain)?;
                }
                if (seg.vmsize as i64) > (seg.filesize as i64) {
                    let start = seg.vmaddr().wrapping_add(seg.filesize);
                    let len = seg.vmsize.wrapping_sub(seg.filesize);
                    self.create_block(&Request { start, file_off: 0, len, zero_fill: true, ..plain })?;
                }
            } else if seg.vmaddr() != 0 && seg.vmsize == 0 && (seg.filesize as i64) > 0 {
                let perm = Perm { read: true, write: false, exec: false };
                let space = self.create_block(&Request { perm, overlay: true, ..plain })?;
                overlays.insert(&seg.name, space);
                overlay_segments.insert(i);
            }
        }
        for (i, seg) in segments(cmds).enumerate() {
            for s in &seg.sections {
                let zero_fill = s.kind() == S_ZEROFILL;
                if (s.size as i64) <= 0 || ((s.offset as i32) <= 0 && !zero_fill) {
                    continue;
                }
                let space = match overlay_segments.contains(&i) {
                    true => overlays.get(s.segname.as_str()).ok_or_else(|| {
                        format!(
                            "section {} of an overlay segment names the segment {}, which is none",
                            s.name, s.segname
                        )
                    })?,
                    false => &None,
                };
                self.create_block(&Request {
                    name: &s.name,
                    space: space.as_deref(),
                    start: s.addr(),
                    file_off: s.offset.into(),
                    len: s.size,
                    perm: Perm { read: true, write: s.is_write(), exec: s.is_exec() },
                    zero_fill,
                    overlay: false,
                })?;
            }
        }
        Ok(())
    }

    fn block_index(&self, addr: u64) -> Option<usize> {
        // the blocks of the default space come first, by address, and do not overlap
        let after = self.m.blocks.partition_point(|b| b.space.is_none() && b.start <= addr);
        after.checked_sub(1).filter(|&i| addr <= self.m.blocks[i].end())
    }

    /// Bytes of initialized memory, as `Memory.getBytes`: None where one of them is not.
    fn read(&self, addr: u64, len: usize) -> Option<Vec<u8>> {
        let first = &self.m.blocks[self.block_index(addr)?];
        let at = (addr - first.start) as usize;
        if let Some(whole) = first.data.as_ref()?.get(at..at.checked_add(len)?) {
            return Some(whole.to_vec());
        }
        (0..len as u64)
            .map(|i| {
                let a = addr.checked_add(i)?;
                let b = &self.m.blocks[self.block_index(a)?];
                Some(b.data.as_ref()?[(a - b.start) as usize])
            })
            .collect()
    }

    /// `Memory.setBytes`: false, and nothing written, where a byte is not initialized memory.
    fn write(&mut self, addr: u64, bytes: &[u8]) -> bool {
        if self.read(addr, bytes.len()).is_none() {
            return false;
        }
        for (i, &v) in bytes.iter().enumerate() {
            let a = addr + i as u64;
            if let Some(b) = self.block_index(a).map(|j| &mut self.m.blocks[j]) {
                if let Some(d) = b.data.as_mut() {
                    d[(a - b.start) as usize] = v;
                }
            }
        }
        true
    }

    fn symbols_at(&self, space: Option<&str>, addr: u64) -> &[usize] {
        self.at.get(&(space.map(str::to_string), addr)).map_or(&[], Vec::as_slice)
    }

    /// The symbols of a name in the global namespace, external locations with them, in the
    /// order they were made (`SymbolTable.getGlobalSymbols`, `getLabelOrFunctionSymbols`).
    fn symbols_named(&self, name: &str) -> &[usize] {
        self.named.get(name).map_or(&[], Vec::as_slice)
    }

    /// The first of the symbols of a name, as `SymbolTable.getGlobalSymbols(name).get(0)`: Java's
    /// index of the names goes by the low 32 bits of the address key, then by the age of the
    /// symbol (SymbolDatabaseAdapterV6.java:298-310, 536-547). The key of an address of the
    /// default space counts from the image base; that of an external location is its number.
    fn first_named(&self, name: &str) -> Option<usize> {
        let key = |i: &usize| {
            let s = &self.m.symbols[*i];
            if s.external {
                s.addr as u32
            } else {
                s.addr.wrapping_sub(self.m.image_base) as u32
            }
        };
        self.symbols_named(name).iter().copied().min_by_key(key)
    }

    fn add_symbol(&mut self, s: Symbol) -> usize {
        let i = self.m.symbols.len();
        if !s.external {
            self.at.entry((s.space.clone(), s.addr)).or_default().push(i);
        }
        self.named.entry(s.name.clone()).or_default().push(i);
        self.m.symbols.push(s);
        i
    }

    /// `SymbolTable.createLabel`: the label of that name already at the address, or a new one,
    /// primary where it is the first symbol there.
    fn label(&mut self, space: Option<&str>, addr: u64, name: &str) -> usize {
        let there = self.symbols_at(space, addr);
        if let Some(&i) = there.iter().find(|&&i| self.m.symbols[i].name == name) {
            return i;
        }
        let primary = there.is_empty();
        self.add_symbol(Symbol {
            space: space.map(str::to_string),
            addr,
            name: name.into(),
            function: false,
            primary,
            external: false,
            imported: true,
        })
    }

    /// `ExternalManager.addExtLocation` in the unknown library: one location per name.
    fn external_location(&mut self, name: &str, function: bool) {
        match self.symbols_named(name).iter().find(|&&i| self.m.symbols[i].external) {
            Some(&i) => self.m.symbols[i].function |= function,
            None => self.new_external_location(name, function),
        }
    }

    fn new_external_location(&mut self, name: &str, function: bool) {
        self.externals += 1;
        self.add_symbol(Symbol {
            space: None,
            addr: self.externals,
            name: name.into(),
            function,
            primary: true,
            external: true,
            imported: true,
        });
    }

    /// MachoProgramBuilder.createOneByteFunction (MachoProgramBuilder.java:1641-1658): the
    /// function already at the address, or a new one whose symbol is the primary one there.
    fn one_byte_function(&mut self, name: Option<&str>, addr: u64) -> Option<usize> {
        if let Some(&f) = self.function_at.get(&addr) {
            return Some(f);
        }
        if self.block_index(addr).is_none() {
            self.m.notes.push(format!("no function at {addr:#x}: the address is in no memory block"));
            return None;
        }
        let primary = self.symbols_at(None, addr).iter().copied().find(|&i| self.m.symbols[i].primary);
        let sym = match (name, primary) {
            (Some(n), _) => self.label(None, addr, n),
            (None, Some(p)) => p,
            (None, None) => self.add_symbol(Symbol {
                space: None,
                addr,
                name: format!("FUN_{addr:08x}"),
                function: true,
                primary: true,
                external: false,
                imported: false,
            }),
        };
        for i in self.symbols_at(None, addr).to_vec() {
            self.m.symbols[i].primary = i == sym;
        }
        self.m.symbols[sym].function = true;
        self.function_at.insert(addr, self.m.functions.len());
        self.m.functions.push(Function { addr, name: self.m.symbols[sym].name.clone(), thunk: None });
        Some(self.m.functions.len() - 1)
    }

    /// processEntryPoint (MachoProgramBuilder.java:482-528): `LC_MAIN` before `LC_UNIXTHREAD`
    /// before `LC_THREAD`; the first is `entry`.
    fn entry_point(&mut self) {
        let text = segments(self.cmds).find(|s| s.name == "__TEXT").map(Segment::vmaddr);
        let mut found: Vec<(u8, u64)> = Vec::new();
        for c in self.cmds {
            match (c, text) {
                (Command::Main { entryoff }, Some(text)) if (*entryoff as i64) > 0 => {
                    found.push((1, text.wrapping_add(*entryoff)))
                }
                (Command::Thread { cmd, pc: Some(pc) }, _) if *pc != u64::MAX => {
                    found.push((if *cmd == LC_UNIXTHREAD { 2 } else { 3 }, *pc))
                }
                _ => {}
            }
        }
        found.sort_by_key(|f| f.0);
        for (i, &(_, addr)) in found.iter().enumerate() {
            if i > 0 {
                self.m.notes.push(format!("Ignoring entry point at {addr:#x}"));
                continue;
            }
            self.label(None, addr, "entry");
            self.m.entry_points.insert(addr);
            self.one_byte_function(Some("entry"), addr);
            self.m.entry = Some(addr);
        }
    }

    /// processExports (MachoProgramBuilder.java:530-581): the export tries of `LC_DYLD_INFO`
    /// and `LC_DYLD_EXPORTS_TRIE`, from the start of `__TEXT`. True where there are exports:
    /// then the symbol table gives no entry points.
    fn exports(&mut self) -> bool {
        let dyld = self.cmds.iter().filter_map(|c| match c {
            Command::DyldInfo(d) => Some(&d.exports),
            _ => None,
        });
        let tries = self.cmds.iter().filter_map(|c| match c {
            Command::ExportsTrie(e) => Some(e),
            _ => None,
        });
        let exports: Vec<&Export> = dyld.chain(tries).flatten().collect();
        if exports.is_empty() {
            return false;
        }
        let Some(base) = segments(self.cmds).find(|s| s.name == "__TEXT").map(Segment::vmaddr) else {
            self.m.notes.push("Cannot process exports, __TEXT segment not found!".into());
            return false;
        };
        for e in exports {
            match base.checked_add(e.address) {
                Some(addr) => {
                    self.m.entry_points.insert(addr);
                    self.label(None, addr, &clean(&e.name));
                }
                None => self.m.notes.push(format!("Failed to process export '{}'", e.name)),
            }
        }
        true
    }

    /// processSymbolTables (MachoProgramBuilder.java:583-651): a label per defined symbol, and
    /// an entry point per external one unless the export trie gave them.
    fn symbol_tables(&mut self, entries: bool) {
        for n in symtabs(self.cmds).flatten() {
            let no_address = n.no_section(N_PBUD) || n.is_lazy_bind() || n.is_stab() || n.is_absolute();
            if no_address || n.is_undefined() || n.no_section(N_INDR) {
                continue;
            }
            let addr = n.value;
            if entries && n.is_external() {
                self.m.entry_points.insert(addr);
            }
            if n.name.is_empty() {
                continue;
            }
            let name = clean(&n.name);
            let there = self.symbols_at(None, addr);
            if there.iter().any(|&i| self.m.symbols[i].name == name) || (n.is_external() && !entries) {
                continue;
            }
            // a label made over a `<redacted>` one is the primary one
            let redacted =
                there.iter().copied().find(|&i| self.m.symbols[i].primary && self.m.symbols[i].name == "<redacted>");
            let new = self.label(None, addr, &name);
            if let Some(old) = redacted {
                self.m.symbols[old].primary = false;
                self.m.symbols[new].primary = true;
            }
        }
    }

    /// processStubs (MachoProgramBuilder.java:653-704): a one-byte function per entry of a
    /// symbol stubs section, named by its indirect symbol, a thunk of the external function.
    fn stubs(&mut self) -> Result<(), String> {
        let cmds = self.cmds;
        let Some(indirect) = dysymtabs(cmds).next().map(|d| &d.indirect).filter(|i| !i.is_empty()) else {
            return Ok(());
        };
        for s in segments(cmds).flat_map(|seg| &seg.sections) {
            if s.size == 0 || s.kind() != S_SYMBOL_STUBS {
                continue;
            }
            let (first, each) = (s.reserved1 as i32, s.reserved2 as i32);
            let count = (s.size as i32)
                .checked_div(each)
                .ok_or_else(|| format!("stubs section {}: stubs of 0 bytes", s.name))?;
            let mut addr = s.addr();
            for i in first..first.saturating_add(count) {
                let index = usize::try_from(i).ok().and_then(|i| indirect.get(i)).ok_or_else(|| {
                    format!("stubs section {}: no indirect symbol {i} (the table has {})", s.name, indirect.len())
                })?;
                // SymbolTableCommand.getSymbolAt: none for a local or absolute entry
                let symbol = self
                    .symtab
                    .filter(|_| index & INDIRECT_SYMBOL_LOCAL_OR_ABS == 0)
                    .and_then(|t| t.get(*index as usize));
                let name = symbol.filter(|n| !n.name.trim().is_empty()).map(|n| clean(&n.name));
                if let (Some(f), Some(name)) = (self.one_byte_function(name.as_deref(), addr), &name) {
                    self.external_location(name, true);
                    self.m.functions[f].thunk = Some(name.clone());
                }
                addr = addr.wrapping_add(each as u64);
            }
        }
        Ok(())
    }

    /// MemoryBlockUtils.getNextAvailableAddress: the page after the last address of the
    /// default space.
    fn next_available(&self) -> u64 {
        match self.m.blocks.iter().filter(|b| b.space.is_none()).map(Block::end).max() {
            Some(max) => max + 0x1000 - max % 0x1000,
            None => 0x1000,
        }
    }

    fn artificial_block(&mut self, name: &str, size: u64, write: bool) -> u64 {
        let start = self.next_available();
        self.m.blocks.push(Block {
            name: name.into(),
            space: None,
            start,
            size,
            perm: Perm { read: true, write, exec: false },
            data: None,
            artificial: true,
        });
        self.m.blocks.sort_by(|a, b| (&a.space, a.start).cmp(&(&b.space, b.start)));
        start
    }

    /// processUndefinedSymbols (MachoProgramBuilder.java:706-759): the undefined symbols no
    /// symbol is named as (a stub is) get 0x100 bytes each of an EXTERNAL block, a label
    /// there and an external location.
    fn undefined_symbols(&mut self) {
        let undefined: Vec<&Nlist> = symtabs(self.cmds)
            .flatten()
            .filter(|n| !n.is_stab() && n.is_undefined() && self.symbols_named(&n.name).is_empty())
            .collect();
        if undefined.is_empty() {
            return;
        }
        let mut addr = self.artificial_block("EXTERNAL", undefined.len() as u64 * UNDEFINED_SYMBOL_SPACING, true);
        for n in undefined {
            let name = clean(&n.name);
            if !name.is_empty() {
                self.label(None, addr, &name);
                self.external_location(&name, false);
            }
            addr += UNDEFINED_SYMBOL_SPACING;
        }
    }

    /// processAbsoluteSymbols (MachoProgramBuilder.java:761-806): a pointer each of an
    /// ABSOLUTE block.
    fn absolute_symbols(&mut self) {
        let absolute: Vec<&Nlist> = symtabs(self.cmds).flatten().filter(|n| !n.is_stab() && n.is_absolute()).collect();
        if absolute.is_empty() {
            return;
        }
        let ptr = if self.m.header.is32 { 4 } else { 8 };
        let mut addr = self.artificial_block("ABSOLUTE", absolute.len() as u64 * ptr, false);
        for n in absolute {
            let name = clean(&n.name);
            if !name.is_empty() {
                self.label(None, addr, &name);
            }
            addr += ptr;
        }
    }

    /// processDyldInfo and processBindings (MachoProgramBuilder.java:870-976): each binding
    /// writes the address of the first symbol of its name (`first_named`). In Java 12.3 that is
    /// the external location of the import, whose address is its number in the EXTERNAL space,
    /// and neither its stub nor its entry of the EXTERNAL block: a bound slot holds 1, 2, 3 and
    /// so on, here as there. The addend is not added, as in Java. The rebases do nothing: the
    /// file is loaded where it was linked.
    fn dyld_info(&mut self) -> Result<(), String> {
        let cmds = self.cmds;
        let segs: Vec<&Segment> = segments(cmds).collect();
        let ptr = if self.m.header.is32 { 4 } else { 8 };
        for c in cmds {
            let Command::DyldInfo(d) = c else { continue };
            for table in [&d.bind, &d.lazy_bind, &d.weak_bind] {
                if table.threaded.is_some() {
                    return Err(
                        "threaded bindings (BIND_OPCODE_THREADED, arm64e) are not ported (docs/ports/macho.md)".into(),
                    );
                }
                for b in &table.bindings {
                    if let Some(op) = b.unknown {
                        self.m.notes.push(format!("Unknown bind opcode: {op:#x}"));
                        continue;
                    }
                    let name = b.symbol.as_deref().ok_or("a binding without a symbol name")?;
                    let Some(sym) = self.first_named(name) else { continue };
                    let value = self.m.symbols[sym].addr.to_le_bytes();
                    let seg = b.seg_index.and_then(|i| segs.get(usize::from(i)));
                    let seg =
                        seg.ok_or_else(|| format!("the binding of {name} names a segment the file does not have"))?;
                    let addr = seg.vmaddr().wrapping_add(b.seg_off);
                    let ok = self.write(addr, &value[..ptr]);
                    if !ok {
                        self.m.notes.push(format!("Relocation failure at address {addr:#x}: error accessing memory."));
                    }
                    let status = if ok { Status::Applied } else { Status::Failure };
                    self.m.fixups.push(Fixup {
                        addr,
                        status,
                        kind: b.kind,
                        len: ptr as u32,
                        symbol: Some(name.into()),
                        external: true,
                        high8: 0,
                    });
                }
            }
        }
        Ok(())
    }

    /// processSectionRelocations, processExternalRelocations and processLocalRelocations
    /// (MachoProgramBuilder.java:1198-1263).
    fn relocations(&mut self) -> Result<(), String> {
        let cmds = self.cmds;
        let mut of_sections = Vec::new();
        for s in segments(cmds).flat_map(|seg| &seg.sections) {
            // the block the section starts in: its own, or the one a later section cut it out of
            match self.block_index(s.addr()).map(|i| self.m.blocks[i].start) {
                Some(start) => {
                    of_sections.extend(s.relocs.iter().map(|r| (*r, start.wrapping_add(r.address as i64 as u64))))
                }
                None if !s.relocs.is_empty() => self
                    .m
                    .notes
                    .push(format!("Unable to process relocations for {}. No memory block was created.", s.name)),
                None => {}
            }
        }
        self.perform(of_sections)?;
        let absolute = |list: &[RelocInfo]| list.iter().map(|r| (*r, r.address as i64 as u64)).collect::<Vec<_>>();
        self.perform(dysymtabs(cmds).flat_map(|d| absolute(&d.external_relocs)).collect())?;
        self.perform(dysymtabs(cmds).flat_map(|d| absolute(&d.local_relocs)).collect())
    }

    /// performRelocations (MachoProgramBuilder.java:1366-1427): an entry that is the first of
    /// a pair takes the next one with it.
    fn perform(&mut self, list: Vec<(RelocInfo, u64)>) -> Result<(), String> {
        let arm64 = self.m.header.cputype == CPU_TYPE_ARM64;
        let mut it = list.into_iter();
        while let Some((info, addr)) = it.next() {
            // X86_64_RELOC_SUBTRACTOR; ARM64_RELOC_SUBTRACTOR and ARM64_RELOC_ADDEND
            let paired = if arm64 { info.kind == 1 || info.kind == 10 } else { info.kind == 5 };
            let extra = match paired {
                true => Some(
                    it.next()
                        .ok_or_else(|| {
                            format!("the relocation at {addr:#x} is the first of a pair and the last entry")
                        })?
                        .0,
                ),
                false => None,
            };
            let target = self.target(&info)?;
            let extra = match extra {
                Some(e) => Some((e, self.target(&e)?)),
                None => None,
            };
            let result = match arm64 {
                true => self.relocate_arm64(&info, addr, &target, extra.as_ref()),
                false => self.relocate_x86_64(&info, addr, &target, extra.as_ref()),
            };
            let (status, len) = match result {
                Ok(r) => r,
                Err(why) => {
                    self.m.notes.push(format!("Relocation failure at address {addr:#x}: {why}"));
                    (Status::Failure, 0)
                }
            };
            if status == Status::Unsupported {
                self.m.notes.push(format!("Relocation type {:#x} at address {addr:#x} is not supported", info.kind));
            }
            let mut symbol = self.describe(&target);
            if let Some((_, t)) = &extra {
                symbol = format!("{symbol} / {}", self.describe(t));
            }
            self.m.fixups.push(Fixup {
                addr,
                status,
                kind: info.kind.into(),
                len,
                symbol: Some(symbol.into()),
                external: false,
                high8: 0,
            });
        }
        Ok(())
    }

    /// MachoRelocation's target (MachoRelocation.java:60-76, 259-291): the address of a
    /// scattered entry; the symbol of an external one, by name and address and else by name
    /// alone, where exactly one symbol has the name; the section of any other.
    fn target(&self, r: &RelocInfo) -> Result<Target, String> {
        if r.scattered {
            return Ok(Target::Pointer(r.value as i32 as i64 as u64));
        }
        if !r.external {
            let section =
                (r.value as usize).checked_sub(1).and_then(|i| segments(self.cmds).flat_map(|s| &s.sections).nth(i));
            return Ok(section.map_or(Target::None(r.value), |s| Target::Section(s.addr(), s.name.clone())));
        }
        let symtab = self.symtab.ok_or("a relocation names a symbol and the file has no symbol table")?;
        let Some(n) = symtab.get(r.value as usize) else { return Ok(Target::None(r.value)) };
        let name = clean(&n.name);
        let there = self.symbols_at(None, n.value).iter().copied().find(|&i| self.m.symbols[i].name == name);
        // an undefined symbol has its EXTERNAL label and its external location: two of the
        // name, so Java finds no target and the relocation fails
        let found = there.or(match self.symbols_named(&n.name) {
            [one] => Some(*one),
            _ => None,
        });
        Ok(found.map_or(Target::None(r.value), Target::Symbol))
    }

    fn target_address(&self, t: &Target) -> Result<u64, String> {
        match t {
            Target::Symbol(i) if self.m.symbols[*i].external => Err("the target is an external location".into()),
            Target::Symbol(i) => Ok(self.m.symbols[*i].addr),
            Target::Section(addr, _) | Target::Pointer(addr) => Ok(*addr),
            Target::None(_) => Err("Relocation target not found".into()),
        }
    }

    /// MachoRelocation.getTargetDescription
    fn describe(&self, t: &Target) -> String {
        match t {
            Target::Symbol(i) => self.m.symbols[*i].name.clone(),
            Target::Section(_, name) => name.clone(),
            Target::Pointer(p) => format!("{p:08x}"),
            Target::None(value) => format!("{value:#x}"),
        }
    }

    /// MachoRelocationHandler.read: 1, 2, 4 or 8 bytes by the entry's length, signed.
    fn read_int(&self, length: u8, addr: u64) -> Result<i64, String> {
        let bytes = self.read(addr, 1 << length).ok_or("error accessing memory.")?;
        let mut v = [0u8; 8];
        v[..bytes.len()].copy_from_slice(&bytes);
        let shift = 64 - 8 * bytes.len() as u32;
        Ok(i64::from_le_bytes(v) << shift >> shift)
    }

    /// MachoRelocationHandler.write
    fn write_int(&mut self, length: u8, addr: u64, value: i64) -> Result<(Status, u32), String> {
        let n = 1usize << length;
        match self.write(addr, &value.to_le_bytes()[..n]) {
            true => Ok((Status::Applied, n as u32)),
            false => Err("error accessing memory.".into()),
        }
    }

    /// MachoRelocation.requiresRelocation: only an entry that names a symbol is applied; one
    /// that names a section already holds its address.
    fn requires(r: &RelocInfo, extra: Option<&(RelocInfo, Target)>) -> bool {
        let named = |r: &RelocInfo| r.external && !r.scattered;
        named(r) || extra.is_some_and(|e| named(&e.0))
    }

    /// X86_64_MachoRelocationHandler.relocate (Ghidra/Processors/x86, lines 45-88)
    fn relocate_x86_64(
        &mut self,
        r: &RelocInfo,
        at: u64,
        target: &Target,
        extra: Option<&(RelocInfo, Target)>,
    ) -> Result<(Status, u32), String> {
        if !Self::requires(r, extra) {
            return Ok((Status::Skipped, 0));
        }
        let target = self.target_address(target)? as i64;
        let addend = self.read_int(r.length, at)?;
        let value = match r.kind {
            // X86_64_RELOC_UNSIGNED
            0 => target.wrapping_add(addend),
            // SIGNED, BRANCH, GOT_LOAD, GOT, SIGNED_1, SIGNED_2, SIGNED_4: the GOT ones point
            // at the symbol itself, no GOT is made
            1..=4 | 6..=8 => target.wrapping_add(addend).wrapping_sub(at as i64).wrapping_sub(4),
            // X86_64_RELOC_SUBTRACTOR, with the entry after it
            5 => {
                let other = self.target_address(&extra.ok_or("Extra relocation target not found")?.1)? as i64;
                match addend > 0 {
                    true => other.wrapping_add(addend).wrapping_sub(target),
                    false => target.wrapping_add(addend).wrapping_sub(other),
                }
            }
            // X86_64_RELOC_TLV and the unknown ones
            _ => return Ok((Status::Unsupported, 0)),
        };
        self.write_int(r.length, at, value)
    }

    /// AARCH64_MachoRelocationHandler.relocate (Ghidra/Processors/AARCH64, lines 46-148)
    fn relocate_arm64(
        &mut self,
        r: &RelocInfo,
        at: u64,
        target: &Target,
        extra: Option<&(RelocInfo, Target)>,
    ) -> Result<(Status, u32), String> {
        if !Self::requires(r, extra) {
            return Ok((Status::Skipped, 0));
        }
        // ARM64_RELOC_ADDEND carries the addend of the entry after it, which names the target
        let (kind, target, reloc_addend) = match (r.kind, extra) {
            (10, Some((e, t))) => (e.kind, self.target_address(t)? as i64, i64::from(r.value)),
            _ => (r.kind, self.target_address(target)? as i64, 0),
        };
        let orig = self.read_int(r.length, at)?;
        let value = match kind {
            // ARM64_RELOC_UNSIGNED, ARM64_RELOC_POINTER_TO_GOT
            0 | 7 => target.wrapping_add(orig),
            // ARM64_RELOC_SUBTRACTOR
            1 => {
                let other = self.target_address(&extra.ok_or("Extra relocation target not found")?.1)? as i64;
                match orig > 0 {
                    true => other.wrapping_add(orig).wrapping_sub(target),
                    false => target.wrapping_add(orig).wrapping_sub(other),
                }
            }
            // ARM64_RELOC_BRANCH26
            2 => {
                let value = (target.wrapping_sub(at as i64) >> 2).wrapping_add(orig & 0x3ff_ffff);
                orig | (value & 0x3ff_ffff)
            }
            // ARM64_RELOC_PAGE21, ARM64_RELOC_GOT_LOAD_PAGE21: the GOT ones point at the symbol
            3 | 5 => {
                let (immlo, immhi) = ((orig >> 29) & 3, (orig >> 5) & 0x7_ffff);
                let addend = (((immhi << 2) | immlo) << 12).wrapping_add(reloc_addend);
                let page = |a: i64| a & !0xfff;
                let value = ((page(target.wrapping_add(addend)).wrapping_sub(page(at as i64))) >> 12) & 0x1f_ffff;
                (orig & i64::from(0x9f00_001fu32 as i32)) | ((value << 3) & 0x7ff_ffe0) | ((value & 3) << 29)
            }
            // ARM64_RELOC_PAGEOFF12, ARM64_RELOC_GOT_LOAD_PAGEOFF12: a load or store scales
            // the offset by its size
            4 | 6 => {
                let low = target.wrapping_add(reloc_addend).wrapping_add((orig >> 10) & 0xfff) & 0xfff;
                let scale = if orig & 0x0800_0000 != 0 { (orig >> 30) & 3 } else { 0 };
                orig | ((low >> scale) << 10)
            }
            // ARM64_RELOC_AUTHENTICATED_POINTER
            11 => target.wrapping_add(orig & 0xffff_ffff),
            // the TLVP ones, an ADDEND without its pair, the unknown ones
            _ => return Ok((Status::Unsupported, 0)),
        };
        self.write_int(r.length, at, value)
    }

    /// setupHeaderAddr and markupHeaders (MachoProgramBuilder.java:978-1122): `MACH_HEADER`
    /// at the segment that starts the file, or at a HEADER overlay block of the bytes before
    /// the first segment's.
    fn header_markup(&mut self) -> Result<(), String> {
        let mut lowest = u64::MAX;
        for seg in segments(self.cmds) {
            match (seg.fileoff, seg.filesize) {
                (0, 0) => {}
                (0, _) => {
                    self.label(None, seg.vmaddr(), "MACH_HEADER");
                    self.m.header_addr = Some(seg.vmaddr());
                    return Ok(());
                }
                (off, _) => lowest = lowest.min(off),
            }
        }
        let data = self.rd.bytes(0, lowest).map_err(|e| format!("the HEADER block: {e}"))?.to_vec();
        self.m.blocks.push(Block {
            name: "HEADER".into(),
            space: Some("HEADER".into()),
            start: 0,
            size: lowest,
            perm: Perm { read: false, write: false, exec: false },
            data: Some(data),
            artificial: false,
        });
        self.m.blocks.sort_by(|a, b| (&a.space, a.start).cmp(&(&b.space, b.start)));
        self.label(Some("HEADER"), 0, "MACH_HEADER");
        Ok(())
    }
}

impl Image {
    /// A Mach-O file as [`Macho::load`] loads it: a section per memory block of the default
    /// space (not EXTERNAL and ABSOLUTE, which are no part of the file), the entry point, the
    /// external entry points as exports and the functions of the loader.
    pub fn from_macho(bytes: &[u8]) -> Result<Image, String> {
        let m = Macho::load(bytes)?;
        let blocks = || m.blocks.iter().filter(|b| b.space.is_none() && !b.artificial && b.size > 0);
        let top = blocks().map(Block::end).max().unwrap_or(0);
        // lean: `Image` keeps u32 addresses, and an arm64 or clang x86-64 executable is linked
        // at 4 GiB. Such an image is moved down as Java's `Program.setImageBase` moves one:
        // every address by the same amount. The pointers of its chained fixups move with it (Java
        // changes no byte); any other pointer in its data still holds the address of the file.
        // Upgrade: 64-bit addresses in `Image` (wave 1 item 2), then no move
        let rebase = match top > u64::from(u32::MAX) {
            true => m.image_base.checked_sub(REBASED).ok_or("an image past 4 GiB with a base below 0x10000000")?,
            false => 0,
        };
        let moved = |a: u64| a.checked_sub(rebase).and_then(|a| u32::try_from(a).ok()).map(u64::from);
        let mut img = Image { lang: m.lang, format: Format::MachO, macho_rebase: rebase, ..Image::default() };
        for b in blocks() {
            let fits = moved(b.start).filter(|_| moved(b.end()).is_some());
            let addr = fits.ok_or_else(|| {
                format!("block {} at {:#x}, {:#x} bytes, does not fit in 32 bits", b.name, b.start, b.size)
            })?;
            img.sections.push(Section {
                name: b.name.clone(),
                exec: b.perm.exec,
                readonly: !b.perm.write,
                zero_tail: if b.data.is_none() { b.size as u32 } else { 0 },
                addr,
                data: b.data.clone().unwrap_or_else(|| vec![0; b.size as usize]),
            });
        }
        let pointers = img.chained_pointers(&m, moved);
        img.entry = m.entry.and_then(moved);
        let primary = |a: u64| m.symbols.iter().find(|s| !s.external && s.space.is_none() && s.addr == a && s.primary);
        // Java has the structures of the header and the load commands at the start of `__TEXT`, so no
        // code is disassembled there (`Image::in_header`), neither at the export
        // `__mh_execute_header` nor where a pointer happens to lead
        let header = m
            .header_addr
            .and_then(|h| Some((h, h.saturating_add(m.commands_end).min(m.block_at(h)?.end().saturating_add(1)))));
        let in_header = |a: u64| header.is_some_and(|(h, end)| h <= a && a < end);
        if let Some((h, end)) = header.and_then(|(h, end)| Some((moved(h)?, end))) {
            img.elf_headers.push((h, end - rebase));
        }
        let entry_points = m.entry_points.iter().filter(|&&a| !in_header(a));
        img.exports = entry_points.filter_map(|&a| Some((moved(a)?, primary(a)?.name.clone()))).collect();
        // a function of the EXTERNAL block is no part of the image
        let in_file = |a: u64| m.block_at(a).is_some_and(|b| !b.artificial);
        let functions = m.functions.iter().filter(|f| in_file(f.addr));
        img.elf_funcs = functions.filter_map(|f| Some((moved(f.addr)?, f.name.clone()))).collect();
        img.macho_notes = m.notes;
        if rebase != 0 {
            img.macho_notes.push(format!(
                "the image is moved down by {rebase:#x}, from {:#x} to {REBASED:#x} (addresses are 32 bits here): \
                 {}",
                m.image_base,
                match pointers {
                    (0, _) => "the pointers in its data still hold the addresses of the file".into(),
                    (_, 0) => "the pointers of its chained fixups are moved with it".into(),
                    (n, left) => format!(
                        "{n} pointers of its chained fixups are moved with it, {left} still hold the address of the file"
                    ),
                }
            ));
        }
        Ok(img)
    }

    /// What the chained fixups wrote, for the analysis. One that points into the file, a rebase or
    /// a bind to a symbol the file defines, is moved with the image, its `high8` unchanged. Returns
    /// how many are, and how many are not (the numbers of external locations are in neither). Any
    /// other of the `__got` is an import. The number of an external location is an address in a
    /// library linked at 0, and Java looks for code at it, but not where another pointer leads into
    /// the middle of the instruction (measured, docs/ports/macho.md).
    /// lean: that rule on the shortest instruction of the language, so it leaves x86-64 with code
    /// Java does not have. Upgrade: Data Reference on 64-bit images, which asks `valid_subroutine`
    fn chained_pointers(&mut self, m: &Macho, moved: impl Fn(u64) -> Option<u64>) -> (usize, usize) {
        let (mut done, mut pointers, mut count) = (HashSet::new(), 0, 0);
        let (mut targets, mut numbers) = (BTreeSet::new(), Vec::new());
        let applied = |f: &&Fixup| f.kind == chained::RELOCATION_TYPE && f.status == Status::Applied;
        for f in m.fixups.iter().filter(applied).filter(|f| done.insert(f.addr)) {
            pointers += usize::from(!f.external);
            if f.len != 8 {
                continue;
            }
            let Some(at) = moved(f.addr) else { continue };
            let Some(i) = self.section_at(at) else { continue };
            let offset = (at - self.sections[i].addr) as usize;
            let Some(&bytes) = self.sections[i].data.get(offset..).and_then(|d| d.first_chunk::<8>()) else { continue };
            let value = u64::from_le_bytes(bytes).wrapping_sub(f.high8);
            let own = moved(value).filter(|&v| !f.external && self.section_at(v).is_some());
            if let Some(v) = own {
                self.sections[i].data[offset..offset + 8].copy_from_slice(&(v | f.high8).to_le_bytes());
                count += 1;
            } else if let (Some(name), "__got" | "__auth_got") = (&f.symbol, self.sections[i].name.as_str()) {
                self.imports.insert(at, ("<EXTERNAL>".into(), name.to_string()));
            }
            targets.insert(own.unwrap_or(value));
            if f.external {
                numbers.push((at, value));
            }
        }
        let shortest = u64::from(self.lang.insn_align);
        let cut =
            |v: u64| targets.range(v.saturating_add(1)..v.saturating_add(shortest).max(v.saturating_add(1))).next();
        self.no_pointers = numbers.into_iter().filter(|n| cut(n.1).is_some()).map(|n| (n.0, n.0 + 8)).collect();
        (count, pointers - count)
    }

    /// The section an address lies in, of an image whose sections are by address.
    fn section_at(&self, a: u64) -> Option<usize> {
        let i = self.sections.partition_point(|s| s.addr <= a).checked_sub(1)?;
        (a - self.sections[i].addr < self.sections[i].data.len() as u64).then_some(i)
    }
}
