//! The loader of a PE (`Image::from_pe`): a 32-bit one (PE32) and a 64-bit one of x86-64 (PE32+),
//! as Java's PeLoader imports them. docs/ports/pe64.md has what of the 64-bit import is ported.

use super::{Image, Section};
use crate::lang::{x86, Language};
use object::read::pe::{ImageNtHeaders, ImageOptionalHeader, PeFile, PeFile32, PeFile64};
use object::{pe, LittleEndian as LE, Object};

/// What PeLoader.CompilerOpinion tells of the compiler, as far as an opinion of x86.opinion goes by
/// it: `gcc` and `clang` are the secondary keys of a 64-bit PE; any other answer (Visual Studio,
/// Borland, CLI, unknown) leaves the `windows` compiler spec.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Compiler {
    VisualStudio,
    Gcc,
    Clang,
    Other,
}

/// PeLoader.CompilerOpinion.getOpinion (PeLoader.java, class CompilerOpinion): the compiler by the
/// offset of the PE header, the Rich header, the DOS stub and its message, the symbol table
/// pointer of the file header, and the names of the sections. `lfanew` is `e_lfanew`, `cli` is
/// `is_cli`, `sections` the section names. The loader asks it for the compiler spec, the RTTI analyzer
/// whether it runs (`rtti::visual_studio_or_clang`).
// lean: Go's build id and build info are not looked for (isGolang), so a Go program is taken as
// gcc's, as Java takes one without them. Upgrade: GoBuildId.read and GoBuildInfo
pub(crate) fn compiler(bytes: &[u8], lfanew: u32, cli: bool, sections: &[String]) -> Compiler {
    #[derive(PartialEq)]
    enum Hint {
        Unknown,
        Borland,
        GccVs,
        GccVsClang,
        Clang,
    }
    const STUB_BORLAND: &[u8] =
        &[0xba, 0x10, 0x00, 0x0e, 0x1f, 0xb4, 0x09, 0xcd, 0x21, 0xb8, 0x01, 0x4c, 0xcd, 0x21, 0x90, 0x90];
    const STUB: &[u8] = &[0x0e, 0x1f, 0xba, 0x0e, 0x00, 0xb4, 0x09, 0xcd, 0x21, 0xb8, 0x01, 0x4c, 0xcd, 0x21];
    let int = |at: usize| bytes.get(at..at + 4).map_or(0, |b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
    if cli {
        return Compiler::Other;
    }
    let mut offset = Hint::Unknown;
    if lfanew == 0x80 {
        offset = Hint::GccVs;
    } else if lfanew == 0x78 {
        offset = Hint::Clang;
    } else if lfanew > 0x80 {
        // the Rich header: "DanS" under its XOR key
        let (a, b) = (int(0x80), int(0x84));
        if a != 0 && b != 0 && a ^ b == 0x536e_6144 {
            return Compiler::VisualStudio;
        }
        if lfanew == 0x100 || lfanew == 0x200 {
            offset = Hint::Borland;
        } else if lfanew > 0x300 {
            return Compiler::Other;
        }
    }
    let Some(asm) = bytes.get(0x40..0x140) else { return Compiler::Other };
    let mut stub = if asm.starts_with(STUB_BORLAND) {
        Hint::Borland
    } else if asm.starts_with(STUB) {
        Hint::GccVsClang
    } else {
        Hint::Unknown
    };
    // compareBytesToChars: the whole message, and a byte after it, inside the 256 bytes
    let says = |at: usize, text: &[u8]| at + text.len() < asm.len() && asm[at..].starts_with(text);
    let mut message = Hint::Unknown;
    match asm.windows(4).position(|w| w == b"This") {
        None => stub = Hint::Unknown,
        Some(at) if says(at, b"This program must be run under Win32\r\n$") => {
            if offset == Hint::Borland {
                return Compiler::Other;
            }
            message = Hint::Borland;
        }
        Some(at) if says(at, b"This program cannot be run in DOS mode.\r\r\n$") => message = Hint::GccVs,
        Some(at) if says(at, b"This program cannot be run in DOS mode.$") => message = Hint::Clang,
        Some(_) => {}
    }
    if message == Hint::GccVs && stub == Hint::GccVsClang && lfanew == 0x80 {
        // PointerToSymbolTable of the file header: 0 for Visual Studio
        if int(lfanew as usize + 12) != 0 {
            return Compiler::Gcc;
        }
    } else if (offset == Hint::Clang || message == Hint::Clang) && stub == Hint::GccVsClang {
        return Compiler::Clang;
    } else if message == Hint::Unknown || stub == Hint::Unknown {
        return Compiler::Other;
    }
    let has = |name: &str| sections.iter().any(|s| s == name);
    if message == Hint::Borland || stub == Hint::Borland || has("CODE") {
        Compiler::Other
    } else if has(".bss") {
        Compiler::Gcc
    } else if !has(".idata") {
        Compiler::VisualStudio
    } else {
        Compiler::Other
    }
}

/// OptionalHeader.isCLI: the header the COM descriptor directory leads to is of IL code only and has
/// no managed native header. A C++/CLI program with machine code is no such one. `directory` is the
/// RVA and the size of the directory, `int` reads a word of the image at an RVA.
pub(crate) fn is_cli(directory: (u32, u32), int: impl Fn(u32) -> Option<u32>) -> bool {
    let (rva, size) = directory;
    let at = |o: u32| rva.checked_add(o).and_then(&int);
    rva != 0 && size as i32 >= 0 && at(16).is_some_and(|flags| flags & 1 != 0) && at(64) == Some(0)
}

/// The language and compiler spec of a 64-bit PE: x86.opinion's for the machine 34404 (AMD64),
/// by the compiler (`secondary`): `gcc`, `clangwindows`, else `windows`.
fn language64(machine: u16, compiler: Compiler) -> Result<&'static Language, String> {
    if machine != pe::IMAGE_FILE_MACHINE_AMD64 {
        return Err(format!("a 64-bit PE of machine {machine:#x}: only x86-64 (0x8664) is ported"));
    }
    Ok(match compiler {
        Compiler::Gcc => &x86::X86_64_PE_GCC,
        Compiler::Clang => &x86::X86_64_CLANG,
        Compiler::VisualStudio | Compiler::Other => &x86::X86_64_WIN,
    })
}

/// Whether the file is a PE32+: the magic of its optional header.
fn is_pe64(bytes: &[u8]) -> bool {
    let word = |at: usize, n: usize| bytes.get(at..at.checked_add(n)?);
    let Some(&[a, b, c, d]) = word(0x3c, 4) else { return false };
    let opt = (u32::from_le_bytes([a, b, c, d]) as usize).saturating_add(24);
    word(opt, 2) == Some(&pe::IMAGE_NT_OPTIONAL_HDR64_MAGIC.to_le_bytes())
}

impl Image {
    /// The language `from_pe` gives the file, without loading it: the 32-bit PE's for any file
    /// that is no PE32+.
    pub fn pe_language(bytes: &[u8]) -> Result<&'static Language, String> {
        if !is_pe64(bytes) {
            return Ok(<&Language>::default());
        }
        let file = PeFile64::parse(bytes).map_err(|e| e.to_string())?;
        pe_language64(&file, bytes)
    }

    pub fn from_pe(bytes: &[u8]) -> Result<Image, String> {
        if is_pe64(bytes) {
            let file = PeFile64::parse(bytes).map_err(|e| e.to_string())?;
            let lang = pe_language64(&file, bytes)?;
            return load(&file, bytes, lang);
        }
        let file = PeFile32::parse(bytes).map_err(|e| e.to_string())?;
        // the language by the machine of the file header (`lang::Language::pe_machine`).
        // lean: a PE32 of a machine that is not in the registry is still taken as x86, as before
        // the registry. Upgrade: refuse it
        // lean: a 32-bit PE keeps the `windows` compiler spec whatever its compiler; Java gives
        // one of gcc or clang its own (x86.opinion). Upgrade: `compiler` here too, measured
        let lang = crate::lang::for_pe(file.nt_headers().file_header().machine.get(LE)).unwrap_or_default();
        load(&file, bytes, lang)
    }
}

fn pe_language64(file: &PeFile64, bytes: &[u8]) -> Result<&'static Language, String> {
    let names: Vec<String> = file.section_table().iter().map(section_name).collect();
    let int = |rva| Some(u32::from_le_bytes(*file.section_table().pe_data_at(bytes, rva)?.first_chunk()?));
    let cli = file.data_directory(pe::IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR);
    let cli = cli.is_some_and(|d| is_cli((d.virtual_address.get(LE), d.size.get(LE)), int));
    let lfanew = file.dos_header().nt_headers_offset();
    language64(file.nt_headers().file_header().machine.get(LE), compiler(bytes, lfanew, cli, &names))
}

fn section_name(s: &pe::ImageSectionHeader) -> String {
    String::from_utf8_lossy(s.raw_name()).trim_end_matches('\0').to_string()
}

/// SectionHeader.readName: a name `/<decimal>` is the string at that offset of the COFF string
/// table, which follows the symbol table (`.eh_frame` and `.debug_info` of a MinGW file); the
/// name as it is where the file has no such string.
fn long_section_name<Pe: ImageNtHeaders>(file: &PeFile<Pe>, bytes: &[u8], name: String) -> String {
    let header = file.nt_headers().file_header();
    let symbols = header.pointer_to_symbol_table.get(LE) as usize;
    let long = name.strip_prefix('/').and_then(|n| n.parse::<usize>().ok()).filter(|_| symbols != 0).and_then(|at| {
        let strings = symbols.checked_add(18usize.checked_mul(header.number_of_symbols.get(LE) as usize)?)?;
        let text = bytes.get(strings.checked_add(at)?..)?;
        let end = text.iter().position(|&c| c == 0)?;
        Some(String::from_utf8_lossy(&text[..end]).into_owned())
    });
    long.unwrap_or(name)
}

/// PeLoader.getHeaderSize, in Java's signed numbers, which wrap: SizeOfHeaders, or up to the end of the
/// section table behind an optional header of at least the standard size where that is more, rounded up
/// to the file alignment.
fn header_size<Pe: ImageNtHeaders>(file: &PeFile<Pe>) -> i32 {
    let (header, opt) = (file.nt_headers().file_header(), file.nt_headers().optional_header());
    let standard = if file.nt_headers().is_type_64() { 240 } else { 224 };
    let optional = i32::from(header.size_of_optional_header.get(LE) as i16).max(standard);
    let sections = 40 * i32::from(header.number_of_sections.get(LE));
    let table_end = (file.dos_header().nt_headers_offset() as i32).wrapping_add(24 + optional + sections);
    align_up(table_end.max(opt.size_of_headers() as i32), opt.file_alignment() as i32)
}

/// PeUtils.alignUp: `Math.ceilDiv(value, alignment) * alignment`.
fn align_up(value: i32, alignment: i32) -> i32 {
    if alignment == 0 {
        return value;
    }
    let down = value.wrapping_div(alignment);
    let up = (value ^ alignment) >= 0 && down.wrapping_mul(alignment) != value;
    down.wrapping_add(up.into()).wrapping_mul(alignment)
}

/// PeLoader's import of the file: `file` is the PE32 or the PE32+ reading of `bytes`.
fn load<Pe: ImageNtHeaders>(file: &PeFile<Pe>, bytes: &[u8], lang: &'static Language) -> Result<Image, String> {
    let opt = file.nt_headers().optional_header();
    let wide = file.nt_headers().is_type_64();
    // An address of the image: 64 bits in a PE32+, and 32 bits that wrap in a PE32
    let add = move |a: u64, n: u64| if wide { a.wrapping_add(n) } else { u64::from((a as u32).wrapping_add(n as u32)) };
    let base = add(opt.image_base(), 0);
    let va = move |rva: u32| add(base, rva.into());
    // PeLoader.processMemoryBlocks: the block of the headers ends with the file at the latest. One of no bytes or
    // less can't be made, and the import fails (MemoryMapDB.checkFileBytesRange)
    let java_size = header_size(file);
    let headers = u64::try_from(java_size).unwrap_or(0).min(bytes.len() as u64) as usize;
    if headers == 0 {
        return Err(format!(
            "the headers: a block of {} bytes, by SizeOfHeaders {:#x} and FileAlignment {:#x}",
            java_size,
            opt.size_of_headers(),
            opt.file_alignment()
        ));
    }
    let mut img = Image { lang, ..Image::default() };
    // A block lies inside the address space, in both classes: an address of the image that wraps
    // past the top is refused. Java's import fails there too (PeLoader.processMemoryBlocks:
    // `imageBase.add` and the end of the block throw past the last address). A block of a PE32+
    // also ends below the last 0x1000 bytes, as an ELF's does (`place`, analysis/elf.rs): the
    // analyzers add a length to an address of a block unchecked
    let top = if wide { u64::MAX - 0x1000 } else { 1 << 32 };
    let placed = |name: &str, rva: u32, len: usize| -> Result<u64, String> {
        let addr = base.checked_add(rva.into());
        let fits = addr.and_then(|a| a.checked_add(len as u64)).is_some_and(|end| end <= top);
        // (an empty block too starts inside: `imageBase.add`, PeLoader.java:633)
        addr.filter(|&a| fits && a < top)
            .ok_or(format!("{name}: {len:#x} bytes at {base:#x} + {rva:#x} leave the address space"))
    };
    placed("the headers", 0, headers)?;
    // PeLoader.processMemoryBlocks, the block of a section: the bytes of the file where the
    // section has a raw pointer and a raw size, then zeros up to the virtual size. The raw size
    // ends at the virtual size and at the end of the file; a virtual size of 0 stands for the raw
    // size as the header has it, not cut to the file: the block of a file cut inside the section,
    // or of a section without a raw pointer, has zeros up to it (SectionHeader.getAlignedVirtualSize,
    // java:349, on the value getAlignedSizeOfRawData holds at java:416). Java takes the sizes as
    // signed (java:423-433): a raw size of 2 GiB or more stands for the virtual size; with a virtual
    // size of 2 GiB or more the raw size is negative, whatever the header says, and the import fails
    // where the section has a raw pointer ("Failed to create memory block", PeLoader.java:647-655);
    // without one it makes no block. SizeOfImage has no part.
    // lean: Java rounds the virtual size up to the section alignment and the raw size up to the
    // file alignment, and reads from the start of the file for a raw pointer past its end; here
    // the sizes are the header's, as they were, and such a pointer gives no bytes.
    // Upgrade: Java's sizes
    // lean: the zeros are allocated, so a file may have MAX_PADDING of them in all, and its
    // sections less than 4 GiB together: a few bytes of a damaged header ask for no more. Java
    // makes a section without bytes an uninitialized block, which costs nothing.
    // Upgrade: a block without bytes
    const MAX_PADDING: u64 = 1 << 30;
    // lean: a virtual size of 0 stands for the raw size only where that asks for no more than
    // MAX_RAW_PADDING of zeros; past it the section has the bytes of the file, none without a raw
    // pointer, as before: a raw size is large in files that loaded at once, and the zeros of an
    // executable section are disassembled. Upgrade: a block without bytes
    const MAX_RAW_PADDING: usize = 16 << 20;
    let (mut room, mut padding) = (u64::from(u32::MAX), 0u64);
    img.sections.push(Section {
        name: "Headers".into(),
        exec: false,
        readonly: false, // not a section of the file, so not in bfd's list
        zero_tail: 0,
        addr: base,
        data: bytes[..headers].to_vec(),
    });
    for s in file.section_table().iter() {
        // lean: the long names of a PE32+ only; a PE32 keeps `/4`, as before. Upgrade: both, with
        // the facts of a 32-bit MinGW file measured
        let name = if wide { long_section_name(file, bytes, section_name(s)) } else { section_name(s) };
        let (raw, virt) = (s.size_of_raw_data.get(LE), s.virtual_size.get(LE));
        let pointer = s.pointer_to_raw_data.get(LE) as usize;
        let raw_size = if (raw as i32) < 0 { virt as i32 } else { raw as i32 };
        let virt_size = if virt != 0 { virt as i32 } else { raw_size };
        let raw_size = raw_size.min(virt_size);
        if pointer != 0 && raw_size < 0 {
            return Err(format!("section {name}: a virtual size of 2 GiB or more ({virt:#x})"));
        }
        // the raw bytes the file has (a raw pointer past its end: none)
        let in_file = pointer != 0 && raw_size > 0;
        let from_file = if in_file { bytes.len().saturating_sub(pointer).min(raw_size as usize) } else { 0 };
        let size = virt_size.max(0) as u32;
        let size = if virt == 0 && size as usize - from_file > MAX_RAW_PADDING { from_file as u32 } else { size };
        padding += u64::from(size) - from_file as u64;
        if padding > MAX_PADDING {
            return Err(format!(
                "section {name}: the sections have more than {MAX_PADDING:#x} bytes that are not in the file"
            ));
        }
        room = room.checked_sub(size.into()).ok_or(format!("section {name}: the sections have more than 4 GiB"))?;
        let addr = placed(&format!("section {name}"), s.virtual_address.get(LE), size as usize)?;
        // the address behind the bytes of the file is one too (`addr.add(alignedRawSize)`,
        // PeLoader.java:658): a PE32 section whose bytes of the file end at exactly 4 GiB is refused
        if from_file > 0 && addr + from_file as u64 >= top {
            return Err(format!(
                "section {name}: its {from_file:#x} bytes of the file at {addr:#x} leave the address space"
            ));
        }
        let mut data = bytes[pointer.min(bytes.len())..][..from_file].to_vec();
        data.resize(size as usize, 0);
        let exec = s.characteristics.get(LE) & (pe::IMAGE_SCN_CNT_CODE | pe::IMAGE_SCN_MEM_EXECUTE) != 0;
        let flags = s.characteristics.get(LE);
        let readonly = flags & pe::IMAGE_SCN_MEM_WRITE == 0;
        // bfd (_bfd_XXi_swap_scnhdr_in) takes the virtual size when the raw size is larger, or
        // for uninitialized data without raw bytes; else the raw size
        let uninit = flags & pe::IMAGE_SCN_CNT_UNINITIALIZED_DATA != 0;
        let bfd_size = if raw > size || uninit && raw == 0 { size } else { raw };
        let zero_tail = size.saturating_sub(bfd_size);
        img.sections.push(Section { name, exec, readonly, zero_tail, addr, data });
    }
    let entry = opt.address_of_entry_point();
    img.entry = (entry != 0).then_some(va(entry));
    // A data directory at an address outside the image is skipped (DataDirectory.processDataDirectory,
    // DataDirectory.java:70-75, and NTHeader.checkRVA): the exports, the imports, the relocations
    let image_size = opt.size_of_image().min(1 << 31);
    let inside = |i: usize| file.data_directory(i).filter(|d| d.virtual_address.get(LE) < image_size);
    if inside(pe::IMAGE_DIRECTORY_ENTRY_EXPORT).is_some() {
        for x in file.exports().map_err(|e| e.to_string())? {
            img.exports.push((add(x.address(), 0), String::from_utf8_lossy(x.name()).into_owned()));
        }
    }
    // The loader types the export address table as image-base offsets (ibo32): each slot
    // references base + RVA.
    if let Some(d) = inside(pe::IMAGE_DIRECTORY_ENTRY_EXPORT) {
        let dir = d.virtual_address.get(LE);
        let at = va(dir);
        img.export_dir = (at, d.size.get(LE).into());
        let (n, funcs) = (img.read_u32(add(at, 0x14)).unwrap_or(0), img.read_u32(add(at, 0x1c)).unwrap_or(0));
        for i in 0..n.min(0x10000) {
            let slot = add(va(funcs), u64::from(4 * i));
            if let Some(rva) = img.read_u32(slot).filter(|&r| r != 0) {
                img.eat.push((slot, va(rva)));
            }
        }
    }
    // BaseRelocationDataDirectory.parse, BaseRelocation: blocks of a page, a size and 16-bit entries,
    // each a type and an offset. Java's table has every entry, the padding of type 0 too, and none of
    // a block whose page is past 2 GiB or whose size is past 0x10000 (MAX_SANE_COUNT).
    // None of a directory at an address outside the image or of a negative size
    // (DataDirectory.processDataDirectory, DataDirectory.java:70-81, and NTHeader.checkRVA)
    let relocs = file.data_directory(pe::IMAGE_DIRECTORY_ENTRY_BASERELOC);
    if let Some(d) = relocs.filter(|d| d.virtual_address.get(LE) < image_size && d.size.get(LE) as i32 >= 0) {
        let mut at = base.wrapping_add(u64::from(d.virtual_address.get(LE)));
        let end = at.wrapping_add(u64::from(d.size.get(LE)));
        while let Some((page, size)) = img.read_u32(at).zip(img.read_u32(at.wrapping_add(4))).filter(|_| at < end) {
            if page == 0 || (size as i32) < 8 {
                break;
            }
            if page as i32 > 0 && size <= 0x10000 {
                let entries = img.block_of(at).and_then(|s| s.data.get((at - s.addr) as usize + 8..));
                let entries = entries.unwrap_or_default().as_chunks().0.iter().take((size as usize - 8) / 2);
                let offset = |e: &[u8; 2]| u32::from(u16::from_le_bytes(*e) & 0xfff);
                let slots: Vec<u64> = entries.map(|e| va(page.wrapping_add(offset(e)))).collect();
                img.relocations.extend(slots);
            }
            at = at.wrapping_add(u64::from(size));
        }
    }
    // Import descriptors, read through the loaded image: names and thunks may lie in other
    // sections than the directory (the mercs2 image keeps its IAT in .rdata and the
    // directory in .securom), which object's section-bound ImportTable cannot read.
    // A thunk is a word of the image: 8 bytes in a PE32+, whose top bit names an ordinal
    // (ThunkData: IMAGE_ORDINAL_FLAG64)
    // (a directory at an address outside the image is skipped, as the relocations' above)
    let dir = file.data_directory(pe::IMAGE_DIRECTORY_ENTRY_IMPORT).map_or(0, |d| d.virtual_address.get(LE));
    let dir = if dir < image_size { dir } else { 0 };
    let (word, by_ordinal) = if wide { (8, 1u64 << 63) } else { (4, 1u64 << 31) };
    // A zero directory means no imports; otherwise the table ends at an all-zero descriptor.
    // ImportDataDirectory.parse stops at more than NTHeader.MAX_SANE_COUNT (0x10000,
    // NTHeader.java:42) imports with "Too many imports", and the program has no import then
    const MAX_SANE_COUNT: usize = 0x10000;
    let (mut total, mut descriptors) = (0, 0);
    let mut d = va(dir);
    // (the count ends the loop in its body, at the descriptor after the last one Java takes)
    'descriptors: while dir != 0 && descriptors <= MAX_SANE_COUNT + 1 {
        let f = |i: u64| img.read_u32(add(d, 4 * i)).unwrap_or(0);
        let (orig, name, first) = (f(0), f(3), f(4));
        if name == 0 || first == 0 {
            break;
        }
        // and at more than MAX_SANE_COUNT descriptors, with "Too many import descriptors"
        if descriptors > MAX_SANE_COUNT {
            img.imports.clear();
            break;
        }
        descriptors += 1;
        let lib = img.c_string(va(name)).to_uppercase();
        let names = if orig != 0 { orig } else { first };
        let mut i = 0u64;
        while let Some(th) = img.read_word(add(va(names), word * i)).filter(|&t| t != 0) {
            let name = if th & by_ordinal != 0 {
                format!("Ordinal_{}", th & 0xffff)
            } else {
                img.c_string(add(va(th as u32), 2))
            };
            if total > MAX_SANE_COUNT {
                img.imports.clear();
                break 'descriptors;
            }
            total += 1;
            img.imports.insert(add(va(first), word * i), (lib.clone(), name));
            i += 1;
        }
        d = add(d, 20);
    }
    if wide {
        runtime_functions(file, &mut img, va, image_size);
    }
    Ok(img)
}

/// ExceptionDataDirectory and ImageRuntimeFunctionEntries_X86: the exception directory (`.pdata`)
/// is a table of RUNTIME_FUNCTION entries of 12 bytes (begin, end, unwind info, each an RVA).
/// Java makes a function at each begin that is not 0 and whose unwind info is not chained to
/// another entry's (UNW_FLAG_CHAININFO: a fragment of a function, not its start), in the table's
/// order (ImageRuntimeFunctionEntry_X86.markup, AbstractProgramLoader.markAsFunction): they go to
/// `elf_funcs`, the functions of the loader, without a name (Java gives them the default name);
/// one at an export or at the entry point is not listed again.
// lean: read through the loaded image, where Java reads the file (NTHeader.rvaToPointer); they
// differ for a table or unwind info outside every section's raw bytes. Not on a PE32, whose
// exception directory Java reads the same way (FileHeader.isX86): none was seen with one.
// Upgrade: the file's bytes, and the PE32
fn runtime_functions<Pe: ImageNtHeaders>(file: &PeFile<Pe>, img: &mut Image, va: impl Fn(u32) -> u64, image_size: u32) {
    const CHAININFO: u8 = 4;
    let Some(d) = file.data_directory(pe::IMAGE_DIRECTORY_ENTRY_EXCEPTION) else { return };
    let (dir, size) = (d.virtual_address.get(LE), d.size.get(LE));
    // a directory outside the image is skipped (DataDirectory.processDataDirectory,
    // DataDirectory.java:70-81)
    if dir == 0 || dir >= image_size || size as i32 <= 0 {
        return;
    }
    // A file with a CHPE metadata pointer in its load configuration (ARM64EC, whose machine is
    // AMD64 too) has ARM entries there (ExceptionDataDirectory.parse, `isChpe`).
    // lean: no function is made from them. Upgrade: ImageRuntimeFunctionEntries_ARM
    let config = file.data_directory(pe::IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG).map_or(0, |d| d.virtual_address.get(LE));
    let chpe = || img.read_word(va(config).wrapping_add(0xc8)).is_some_and(|p| p != 0);
    if config != 0 && img.read_u32(va(config)).is_some_and(|n| n >= 0xd0) && chpe() {
        return;
    }
    // an export or the entry point keeps its place among the functions of the image: no entry
    // without a name stands for it here
    let mut made: std::collections::HashSet<u64> = img.exports.iter().map(|e| e.0).chain(img.entry).collect();
    for i in 0..size / 12 {
        let field = |k: u32| img.read_u32(va(dir.wrapping_add(12 * i + 4 * k)));
        // Java stops at the end of the file with no entry made; here the table ends there
        let (Some(begin), Some(unwind)) = (field(0), field(2)) else { break };
        // the flags are the top five bits of the first byte of UNWIND_INFO
        let flags = img.block_of(va(unwind)).map_or(0, |s| s.data[(va(unwind) - s.addr) as usize] >> 3);
        let chained = unwind != 0 && flags & CHAININFO != 0;
        if begin != 0 && !chained && made.insert(va(begin)) {
            img.elf_funcs.push((va(begin), String::new()));
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::analysis::{Analysis, Image};
    use crate::sleigh::Sleigh;

    /// The base relocation blocks of an image: each one's page and entries.
    type Blocks<'a> = &'a [(u32, &'a [u16])];

    /// A PE32 with `.text` at 0x401000, `.data` at 0x402000 and a base relocation block for the
    /// page of each `(page, entries)`. Its pointers are the word at 0x401010 (undefined bytes of
    /// the code), the word at 0x402000 and the table of two at 0x402010.
    fn pe(blocks: Blocks) -> Vec<u8> {
        const CODE: [(usize, &[u8]); 7] = [
            (0x200, &[0x35, 0x10, 0x10, 0x40, 0x00]),             // 401000 XOR EAX,0x401010
            (0x205, &[0xc7, 0x01, 0x00, 0x20, 0x40, 0x00, 0xc3]), // 401005 MOV [ECX],0x402000; RET
            (0x210, &[0x20, 0x10, 0x40, 0x00]),
            (0x220, &[0x8b, 0xc1, 0xc3]), // 401020 MOV EAX,ECX; RET
            (0x230, &[0x8b, 0xc2, 0xc3]), // 401030 MOV EAX,EDX; RET
            (0x240, &[0x8b, 0xc3, 0xc3]), // 401040 MOV EAX,EBX; RET
            (0x250, &[0x8b, 0xc6, 0xc3]), // 401050 MOV EAX,ESI; RET
        ];
        let relocs: Vec<u8> = blocks
            .iter()
            .flat_map(|(page, entries)| {
                let size = 8 + 2 * entries.len() as u32;
                let head = [page.to_le_bytes(), size.to_le_bytes()].concat();
                head.into_iter().chain(entries.iter().flat_map(|e| e.to_le_bytes()))
            })
            .collect();
        let mut b = vec![0u8; 0x600];
        let mut put = |at: usize, bytes: &[u8]| b[at..at + bytes.len()].copy_from_slice(bytes);
        let (opt, sec) = (0x58, 0x58 + 0xe0);
        let words: [(usize, u32); 30] = [
            (0, 0x5a4d),                                                    // MZ
            (0x3c, 0x40),                                                   // e_lfanew
            (0x40, 0x4550),                                                 // PE\0\0
            (0x44, 0x0002_014c),                                            // i386, two sections
            (0x54, 0x0102_00e0),   // size of the optional header, characteristics
            (opt, 0x10b),          // PE32
            (opt + 16, 0x1000),    // entry point
            (opt + 28, 0x40_0000), // image base
            (opt + 32, 0x1000),    // section alignment
            (opt + 36, 0x200),     // file alignment
            (opt + 56, 0x3000),    // size of image
            (opt + 60, 0x200),     // size of headers
            (opt + 92, 16),        // data directories
            (opt + 96 + 8 * 5, if relocs.is_empty() { 0 } else { 0x2100 }), // base relocations
            (opt + 96 + 8 * 5 + 4, relocs.len() as u32),
            (sec, u32::from_le_bytes(*b".tex")),
            (sec + 4, u32::from(b't')),
            (sec + 8, 0x200),        // virtual size
            (sec + 12, 0x1000),      // virtual address
            (sec + 16, 0x200),       // raw size
            (sec + 20, 0x200),       // raw pointer
            (sec + 36, 0x6000_0020), // code, execute, read
            (sec + 40, u32::from_le_bytes(*b".dat")),
            (sec + 44, u32::from(b'a')),
            (sec + 48, 0x200),
            (sec + 52, 0x2000),
            (sec + 56, 0x200),
            (sec + 60, 0x400),
            (sec + 76, 0xc000_0040), // data, read, write
            (0x400, 0x40_1030),      // 402000
        ];
        words.iter().for_each(|&(at, v)| put(at, &v.to_le_bytes()));
        CODE.iter().for_each(|(at, code)| put(*at, code));
        put(0x410, &[0x40, 0x10, 0x40, 0x00, 0x50, 0x10, 0x40, 0x00]); // 402010
        put(0x500, &relocs);
        b
    }

    /// Java's `isValidRelocationAddress` (OperandReferenceAnalyzer.java:1045-1056,
    /// AddressTable.java:1434-1445): a PE with base relocations has pointers only where it has one,
    /// in a block of code or of data, alone or in a table.
    #[test]
    fn a_relocatable_pe_has_pointers_at_its_relocations() {
        let sl = Sleigh::load(&Sleigh::sla_path("x86")).unwrap();
        // HIGHLOW is type 3; the words of the operands at 0x401001 and 0x401007 are relocated too
        let cases: [(Blocks, &[u64]); 6] = [
            (&[], &[0x401020, 0x401030, 0x401040, 0x401050]),
            (&[(0x1000, &[0x3001, 0x3007])], &[]),
            (&[(0x1000, &[0x3001, 0x3007, 0x3010])], &[0x401020]),
            (&[(0x1000, &[0x3001, 0x3007]), (0x2000, &[0x3000, 0x3010])], &[0x401030]),
            (&[(0x2000, &[0x3010, 0x3014])], &[0x401040, 0x401050]),
            // an entry of type 0 (padding) is in Java's table as any other
            (&[(0x1000, &[0x0010])], &[0x401020]),
        ];
        for (blocks, want) in cases {
            let img = Image::from_pe(&pe(blocks)).unwrap();
            let an = Analysis::run(&img, &sl, &[0x401000], true).unwrap();
            let got: Vec<u64> =
                [0x401020, 0x401030, 0x401040, 0x401050].into_iter().filter(|a| an.insns.contains_key(a)).collect();
            assert_eq!(got, want, "{blocks:x?}");
        }
    }

    /// DataDirectory.processDataDirectory (DataDirectory.java:70-81): a directory at an address outside
    /// the image, or of a negative size, is skipped, and the program has no relocations then.
    #[test]
    fn a_base_relocation_directory_java_skips() {
        // the size of the image and the directory's, as they are in `pe`
        for (size_of_image, size, taken) in
            [(0x3000u32, 10u32, true), (0x2000, 10, false), (0x3000, 0x8000_000a, false)]
        {
            let mut b = pe(&[(0x1000, &[0x3001])]);
            b[0x90..0x94].copy_from_slice(&size_of_image.to_le_bytes());
            b[0xe4..0xe8].copy_from_slice(&size.to_le_bytes());
            let img = Image::from_pe(&b).unwrap();
            assert_eq!(img.relocations.contains(&0x401001), taken, "{size_of_image:#x} {size:#x}");
        }
    }

    /// A PE32+ of x86-64 at 0x140000000 with `.text` at RVA 0x1000 and `.rdata` at 0x2000; the PE
    /// header is at `lfanew`. `.rdata` holds an import descriptor of `k.dll` (`Foo`, then ordinal
    /// 7), an exception directory of four entries (0x1010; 0x1020, whose unwind info is chained;
    /// one of zeros; 0x1030 without unwind info) and a base relocation block with a DIR64 entry
    /// for the first IAT slot.
    fn pe64(lfanew: usize) -> Vec<u8> {
        let mut b = vec![0u8; 0x800];
        let mut put = |at: usize, bytes: &[u8]| b[at..at + bytes.len()].copy_from_slice(bytes);
        let (opt, r) = (lfanew + 24, |rva: usize| rva - 0x1a00); // `.rdata` in the file
        let sec = opt + 0xf0;
        let words: [(usize, u32); 49] = [
            (0, 0x5a4d),
            (0x3c, lfanew as u32),
            (lfanew, 0x4550),
            (lfanew + 4, 0x0002_8664),  // AMD64, two sections
            (lfanew + 20, 0x0022_00f0), // size of the optional header, characteristics
            (opt, 0x20b),               // PE32+
            (opt + 16, 0x1000),         // entry point
            (opt + 24, 0x4000_0000),    // image base 0x140000000
            (opt + 28, 1),
            (opt + 32, 0x1000),
            (opt + 36, 0x200),
            (opt + 56, 0x3000),      // size of image
            (opt + 60, 0x400),       // size of headers
            (opt + 108, 16),         // data directories
            (opt + 112 + 8, 0x2000), // imports
            (opt + 112 + 12, 40),
            (opt + 112 + 8 * 3, 0x20a0), // exceptions
            (opt + 112 + 8 * 3 + 4, 48),
            (opt + 112 + 8 * 5, 0x20e0), // base relocations
            (opt + 112 + 8 * 5 + 4, 12),
            (sec, u32::from_le_bytes(*b".tex")),
            (sec + 4, u32::from(b't')),
            (sec + 8, 0x200),
            (sec + 12, 0x1000),
            (sec + 16, 0x200),
            (sec + 20, 0x400),
            (sec + 36, 0x6000_0020), // code, execute, read
            (sec + 40, u32::from_le_bytes(*b".rda")),
            (sec + 44, u32::from_le_bytes(*b"ta\0\0")),
            (sec + 48, 0x200),
            (sec + 52, 0x2000),
            (sec + 56, 0x200),
            (sec + 60, 0x600),
            (sec + 76, 0x4000_0040), // data, read
            (r(0x2000), 0x2040),     // the descriptor: the names, the library, the IAT
            (r(0x200c), 0x2080),
            (r(0x2010), 0x2060),
            (r(0x2040), 0x2090), // the name thunks: a hint and name, then ordinal 7
            (r(0x2048), 7),
            (r(0x204c), 0x8000_0000),
            (r(0x2060), 0x2090), // the IAT
            (r(0x20a0), 0x1010), // RUNTIME_FUNCTION entries
            (r(0x20a8), 0x20d0),
            (r(0x20ac), 0x1020),
            (r(0x20b4), 0x20d4),
            (r(0x20c4), 0x1030),
            (r(0x20d0), 0x01),   // UNWIND_INFO: version 1, no flags
            (r(0x20d4), 0x21),   // version 1, UNW_FLAG_CHAININFO
            (r(0x20e0), 0x2000), // the relocation block of page 0x2000
        ];
        words.iter().for_each(|&(at, v)| put(at, &v.to_le_bytes()));
        put(r(0x20e4), &[12, 0, 0, 0, 0x60, 0xa0, 0, 0]); // its size; DIR64 at 0x060; padding
        put(r(0x2080), b"k.dll\0");
        put(r(0x2092), b"Foo\0");
        put(0x400, &[0xc3]); // 140001000 RET
        for (at, code) in [(0x410, 0xc8), (0x420, 0xd0), (0x430, 0xd8)] {
            put(at, &[0x48, 0x89, code, 0xc3]); // MOV RAX,reg; RET
        }
        b
    }

    /// PeLoader on a PE32+: addresses of 64 bits, import thunks of 8 bytes whose top bit names an
    /// ordinal, base relocations, the language of x86.opinion for the machine AMD64.
    #[test]
    fn a_pe32_plus_loads_at_its_64_bit_base() {
        const BASE: u64 = 0x1_4000_0000;
        let img = Image::from_pe(&pe64(0x80)).unwrap();
        assert_eq!((img.lang.id, img.lang.ptr_size), ("x86:LE:64:default", 8));
        let blocks: Vec<(&str, u64, usize)> =
            img.sections.iter().map(|s| (s.name.as_str(), s.addr, s.data.len())).collect();
        assert_eq!(
            blocks,
            [("Headers", BASE, 0x400), (".text", BASE + 0x1000, 0x200), (".rdata", BASE + 0x2000, 0x200)]
        );
        assert_eq!(img.entry, Some(BASE + 0x1000));
        // a section named `/4` has its name in the string table, after the symbol table (here at
        // 0x7c0, with no symbols)
        let mut long = pe64(0x80);
        long[0x8c..0x90].copy_from_slice(&0x7c0u32.to_le_bytes());
        long[0x80 + 24 + 0xf0 + 40..][..8].copy_from_slice(b"/4\0\0\0\0\0\0");
        long[0x7c4..0x7ce].copy_from_slice(b".eh_frame\0");
        let names: Vec<String> = Image::from_pe(&long).unwrap().sections.into_iter().map(|s| s.name).collect();
        assert_eq!(names, ["Headers", ".text", ".eh_frame"]);
        let mut imports: Vec<_> = img.imports.iter().map(|(a, (l, n))| (*a, l.as_str(), n.as_str())).collect();
        imports.sort_unstable();
        assert_eq!(imports, [(BASE + 0x2060, "K.DLL", "Foo"), (BASE + 0x2068, "K.DLL", "Ordinal_7")]);
        let mut relocations: Vec<u64> = img.relocations.iter().copied().collect();
        relocations.sort_unstable();
        assert_eq!(relocations, [BASE + 0x2000, BASE + 0x2060]);
        // a PE32+ of another machine is refused; the 32-bit reading of the file is not tried
        let mut arm = pe64(0x80);
        arm[0x84..0x86].copy_from_slice(&0xaa64u16.to_le_bytes());
        assert!(Image::from_pe(&arm).is_err_and(|e| e.contains("0xaa64")));
    }

    /// ImageRuntimeFunctionEntry_X86.markup: a function at each entry of the exception directory
    /// whose begin is not 0 and whose unwind info is not chained, and the analysis disassembles it.
    #[test]
    fn the_exception_directory_makes_functions() {
        const BASE: u64 = 0x1_4000_0000;
        let img = Image::from_pe(&pe64(0x80)).unwrap();
        let made: Vec<u64> = img.elf_funcs.iter().map(|f| f.0).collect();
        assert_eq!(made, [BASE + 0x1010, BASE + 0x1030]);
        let sl = img.lang.load_sleigh(&img.lang.sla_path()).unwrap();
        let an = Analysis::run(&img, &sl, &[], false).unwrap();
        let funcs: Vec<u64> = an.funcs.iter().copied().collect();
        assert_eq!(funcs, [BASE + 0x1000, BASE + 0x1010, BASE + 0x1030]);
        assert!(!an.insns.contains_key(&(BASE + 0x1020)));
    }

    /// PeLoader.CompilerOpinion and x86.opinion: the compiler spec of a PE32+ by its compiler.
    #[test]
    fn the_compiler_of_a_pe32_plus_picks_its_compiler_spec() {
        const STUB: &[u8] = &[0x0e, 0x1f, 0xba, 0x0e, 0x00, 0xb4, 0x09, 0xcd, 0x21, 0xb8, 0x01, 0x4c, 0xcd, 0x21];
        let spec = |b: &[u8]| Image::from_pe(b).map(|i| (i.lang.compiler, i.lang.cspec)).unwrap();
        let stub = |lfanew: usize, message: &[u8]| {
            let mut b = pe64(lfanew);
            b[0x40..0x40 + STUB.len()].copy_from_slice(STUB);
            b[0x4e..0x4e + message.len()].copy_from_slice(message);
            b
        };
        // no DOS stub: unknown, which is the `windows` spec
        assert_eq!(spec(&pe64(0x80)), ("windows", "x86-64-win.cspec"));
        // the stub of gcc and Visual Studio at 0x80: gcc by the symbol table pointer or `.bss`
        let mut gcc = stub(0x80, b"This program cannot be run in DOS mode.\r\r\n$");
        assert_eq!(spec(&gcc), ("windows", "x86-64-win.cspec"));
        gcc[0x8c] = 1;
        assert_eq!(spec(&gcc), ("gcc", "x86-64-gcc.cspec"));
        // clang's header offset and message
        assert_eq!(
            spec(&stub(0x78, b"This program cannot be run in DOS mode.$")),
            ("clangwindows", "x86-64-win.cspec")
        );
        // a Rich header: Visual Studio, whatever else the file has
        let mut vs = stub(0x100, b"This program cannot be run in DOS mode.\r\r\n$");
        vs[0x80..0x88].copy_from_slice(&[0x44 ^ 1, 0x61, 0x6e, 0x53, 1, 0, 0, 0]);
        vs[0x10c] = 1;
        assert_eq!(spec(&vs), ("windows", "x86-64-win.cspec"));
    }

    /// A 64-bit PE has facts with the compiler specs of Windows, not with gcc's; and a function of the exception directory at the entry point is not listed again without
    /// a name.
    #[test]
    fn a_pe32_plus_has_facts_by_its_compiler_and_no_unnamed_entry() {
        use crate::lang::x86;
        for lang in [&x86::X86_64_WIN, &x86::X86_64_CLANG, &x86::X86_64_PE_GCC] {
            assert_eq!((lang.facts, lang.store), (lang.compiler != "gcc", false), "{}", lang.compiler);
        }
        let mut b = pe64(0x80);
        b[0x98 + 16..0x98 + 20].copy_from_slice(&0x1010u32.to_le_bytes()); // the entry point
        let img = Image::from_pe(&b).unwrap();
        assert_eq!(img.entry, Some(0x1_4000_1010));
        assert_eq!(img.elf_funcs, [(0x1_4000_1030, String::new())]);
    }

    /// A PE32+ whose section reaches the top of the address space is refused.
    #[test]
    fn a_pe32_plus_at_the_top_of_the_address_space() {
        let mut b = pe64(0x80);
        b[0x98 + 24..0x98 + 32].copy_from_slice(&0xffff_ffff_ffff_e000u64.to_le_bytes());
        assert!(Image::from_pe(&b).is_err_and(|e| e.contains("section .text") && e.contains("leave the address space")));
    }

    /// ImportDataDirectory.parse: more than NTHeader.MAX_SANE_COUNT + 1 imports, and the program
    /// has none.
    #[test]
    fn too_many_imports_are_none() {
        // `.rdata` grows to hold a thunk table of `n` names at RVA 0x3000, which the descriptor
        // takes for its names and for its IAT
        let with = |n: usize| {
            let mut b = pe64(0x80);
            b.resize(0x800 + 0x90000, 0);
            let mut put = |at: usize, v: u32| b[at..at + 4].copy_from_slice(&v.to_le_bytes());
            put(0x98 + 56, 0x10_0000); // size of image
            put(0x1b0 + 8, 0x90200); // `.rdata`: virtual size, raw size
            put(0x1b0 + 16, 0x90200);
            put(0x600, 0x3000);
            put(0x610, 0x3000);
            (0..n).for_each(|i| put(0x1600 + 8 * i, 0x2090));
            Image::from_pe(&b).unwrap().imports.len()
        };
        assert_eq!(with(0x10001), 0x10001);
        assert_eq!(with(0x10002), 0);
    }

    /// ImportDataDirectory.parse: more than NTHeader.MAX_SANE_COUNT + 1 import descriptors, and
    /// the program has no import.
    #[test]
    fn too_many_import_descriptors_are_no_imports() {
        // the directory moves to RVA 0x3000, in a `.rdata` that grows to hold `n` descriptors of
        // k.dll: the first has the IAT of `pe64`, with one name, the others an empty one
        let with = |n: usize| {
            let mut b = pe64(0x80);
            b.resize(0x800 + 0x15_0000, 0);
            let mut put = |at: usize, v: u32| b[at..at + 4].copy_from_slice(&v.to_le_bytes());
            put(0x98 + 56, 0x20_0000); // size of image
            put(0x98 + 112 + 8, 0x3000); // the import directory
            put(0x1b0 + 8, 0x15_0200); // `.rdata`: virtual size, raw size
            put(0x1b0 + 16, 0x15_0200);
            for i in 0..n {
                put(0x1600 + 20 * i + 12, 0x2080);
                put(0x1600 + 20 * i + 16, if i == 0 { 0x2060 } else { 0x2068 });
            }
            Image::from_pe(&b).unwrap().imports.len()
        };
        assert_eq!(with(0x10001), 1);
        assert_eq!(with(0x10002), 0);
    }

    fn put32(b: &mut [u8], at: usize, v: u32) {
        b[at..at + 4].copy_from_slice(&v.to_le_bytes());
    }

    /// PeLoader.getHeaderSize takes the fields of the header as signed: a file whose headers' block has no
    /// bytes or less is refused, as Java's import fails.
    #[test]
    fn the_size_of_the_headers_is_signed() {
        const LFANEW: usize = 0x40;
        // what is changed: the size of the optional header, the file alignment, SizeOfHeaders
        let size = |optional: u16, alignment: u32, headers: u32| {
            let mut b = pe(&[]);
            b.resize(0x9000, 0);
            // the section table lies behind the optional header, as long as it says
            let table = b[0x138..0x138 + 80].to_vec();
            let at = LFANEW + 24 + usize::from(optional);
            b[at..at + 80].copy_from_slice(&table);
            b[LFANEW + 20..LFANEW + 22].copy_from_slice(&optional.to_le_bytes());
            put32(&mut b, LFANEW + 24 + 36, alignment);
            put32(&mut b, LFANEW + 24 + 60, headers);
            Image::from_pe(&b).map(|img| img.sections[0].data.len()).map_err(|e| e[..11].to_string())
        };
        let refused = Err("the headers".to_string());
        let got = [
            size(0xe0, 0x200, 0x300),
            size(0xe0, 0, 0x300),
            size(0xe0, 0x8000_0000, 0x400),
            size(0xe0, 0xffff_fe00, 0x400),
            size(0xe0, 0x200, 0x7fff_ffff),
            size(0x8000, 0x200, 0x200),
        ];
        assert_eq!(got, [Ok(0x400), Ok(0x300), refused.clone(), Ok(0x400), refused, Ok(0x200)]);
        // no field makes the load panic
        const ODD: [u32; 9] = [0, 1, 3, 0x200, 0x7fff_fe01, 0x7fff_ffff, 0x8000_0000, 0xffff_fe00, u32::MAX];
        for (alignment, headers) in ODD.into_iter().flat_map(|a| ODD.map(|h| (a, h))) {
            for optional in [0x60, 0xe0, 0x7fff, 0x8000] {
                let _ = size(optional, alignment, headers);
            }
        }
    }

    /// PeLoader.processMemoryBlocks, the bytes of a section: the size of the image has no part;
    /// a virtual size of 0 stands for the raw size, up to MAX_RAW_PADDING of zeros; one Java reads
    /// as negative is refused where the section has a raw pointer.
    #[test]
    fn the_bytes_of_a_section_are_java_s() {
        let size = |b: &[u8], name: &str| {
            let img = Image::from_pe(b).unwrap();
            let s = img.sections.iter().find(|s| s.name == name).unwrap();
            (s.data.len(), s.data.first().copied())
        };
        // a size of the image of 0, and `.rdata` with more virtual than raw bytes
        let mut image = pe64(0x80);
        put32(&mut image, 0x98 + 56, 0);
        put32(&mut image, 0x1b0 + 8, 0x1000);
        assert_eq!(size(&image, ".rdata").0, 0x1000);
        // `.text` with a virtual size of 0: its 0x200 bytes of the file; of 2 GiB: refused
        let mut b = pe64(0x80);
        put32(&mut b, 0x188 + 8, 0);
        assert_eq!(size(&b, ".text"), (0x200, Some(0xc3)));
        put32(&mut b, 0x188 + 8, 0x8000_0000);
        assert!(Image::from_pe(&b).is_err_and(|e| e.contains("section .text") && e.contains("2 GiB")));
        // a file that ends inside `.text`: the bytes it has, then zeros; none of `.rdata`
        let cut = &pe64(0x80)[..0x500];
        assert_eq!(size(cut, ".text"), (0x200, Some(0xc3)));
        assert_eq!(size(cut, ".rdata"), (0x200, Some(0)));
        // without a raw pointer the bytes are zeros, of the raw size for a virtual size of 0
        let mut zeros = pe64(0x80);
        put32(&mut zeros, 0x188 + 20, 0);
        assert_eq!(size(&zeros, ".text"), (0x200, Some(0)));
        put32(&mut zeros, 0x188 + 8, 0);
        assert_eq!(size(&zeros, ".text"), (0x200, Some(0)));
        // a virtual size of 0 in a file that ends inside `.text`: the raw size, zeros at the end
        let mut short = pe64(0x80);
        put32(&mut short, 0x188 + 8, 0);
        assert_eq!(size(&short[..0x500], ".text"), (0x200, Some(0xc3)));
        // a raw size of 2 GiB or more with a virtual size of 0: no block
        put32(&mut short, 0x188 + 16, 0x8000_0000);
        assert_eq!(size(&short, ".text"), (0, None));
        // a raw pointer, a raw size of 0 and a virtual size of 2 GiB: refused
        let mut b = pe64(0x80);
        put32(&mut b, 0x188 + 8, 0x8000_0000);
        put32(&mut b, 0x188 + 16, 0);
        assert!(Image::from_pe(&b).is_err_and(|e| e.contains("section .text") && e.contains("2 GiB")));
        // a virtual size of 0 and a raw size that asks for MAX_RAW_PADDING of zeros: the raw size;
        // for more, the bytes of the file (0x400 to its end), and none without a raw pointer
        let mut large = pe64(0x80);
        put32(&mut large, 0x188 + 8, 0);
        put32(&mut large, 0x188 + 16, 0x400 + (16 << 20));
        assert_eq!(size(&large, ".text"), (0x400 + (16 << 20), Some(0xc3)));
        put32(&mut large, 0x188 + 16, 0x401 + (16 << 20));
        assert_eq!(size(&large, ".text"), (0x400, Some(0xc3)));
        put32(&mut large, 0x188 + 20, 0);
        assert_eq!(size(&large, ".text"), (0, None));
        put32(&mut large, 0x188 + 16, 16 << 20);
        assert_eq!(size(&large, ".text"), (16 << 20, Some(0)));
        // an import directory outside the image is skipped (DataDirectory.processDataDirectory)
        let mut outside = pe64(0x80);
        assert!(!Image::from_pe(&outside).unwrap().imports.is_empty());
        put32(&mut outside, 0x98 + 56, 0x2000); // size of image
        assert!(Image::from_pe(&outside).unwrap().imports.is_empty());
    }

    /// The zeros of a file have a limit, whatever its size of the image says, in a PE32 and in a
    /// PE32+: they are refused before they are allocated.
    #[test]
    fn the_zeros_of_a_file_have_a_limit() {
        let mut narrow = pe(&[]);
        put32(&mut narrow, 0x58 + 56, 0xffff_f000); // size of image
        put32(&mut narrow, 0x138 + 48, 0x7000_0000); // `.data`
        assert!(Image::from_pe(&narrow).is_err_and(|e| e.contains("section .data") && e.contains("not in the file")));
        let mut wide = pe64(0x80);
        put32(&mut wide, 0x98 + 56, 0xffff_f000);
        put32(&mut wide, 0x1b0 + 8, 0x7000_0000); // `.rdata`
        assert!(Image::from_pe(&wide).is_err_and(|e| e.contains("section .rdata") && e.contains("not in the file")));
    }

    /// A section whose address wraps past the top of the address space is refused, in a PE32 and
    /// in a PE32+: it was loaded at the bottom.
    #[test]
    fn a_section_that_wraps_past_the_top_is_refused() {
        let mut narrow = pe(&[]);
        put32(&mut narrow, 0x58 + 28, 0xffff_e000); // image base: `.data` at 4 GiB
        assert!(Image::from_pe(&narrow).is_err_and(|e| e.contains("section .data") && e.contains("address space")));
        // an empty section at 4 GiB too
        put32(&mut narrow, 0x138 + 48, 0);
        put32(&mut narrow, 0x138 + 56, 0);
        assert!(Image::from_pe(&narrow).is_err_and(|e| e.contains("section .data") && e.contains("address space")));
        // bytes of the file that end at exactly 4 GiB are refused; zeros may end there
        let mut ends = pe(&[]);
        put32(&mut ends, 0x138 + 48, 0x10); // `.data`: virtual size, raw size
        put32(&mut ends, 0x138 + 56, 0x10);
        put32(&mut ends, 0x58 + 28, 0xffff_dff0); // image base: `.data` ends at 4 GiB
        assert!(Image::from_pe(&ends).is_err_and(|e| e.contains("section .data") && e.contains("bytes of the file")));
        put32(&mut ends, 0x138 + 48, 0x20);
        put32(&mut ends, 0x58 + 28, 0xffff_dfe0);
        assert!(Image::from_pe(&ends).is_ok());
        let mut wide = pe64(0x80);
        wide[0x98 + 24..0x98 + 32].copy_from_slice(&0xffff_ffff_ffff_d000u64.to_le_bytes());
        put32(&mut wide, 0x1b0 + 12, 0x4000); // `.rdata` at RVA 0x4000: 0x1000 after the wrap
        assert!(Image::from_pe(&wide).is_err_and(|e| e.contains("section .rdata") && e.contains("address space")));
    }

    /// DataDirectory.processDataDirectory: an exception directory outside the image is skipped.
    /// ExceptionDataDirectory.parse: a file with a CHPE metadata pointer has ARM entries there,
    /// and no function is made from them.
    #[test]
    fn an_exception_directory_that_makes_no_function() {
        let mut outside = pe64(0x80);
        outside[0x98 + 56..0x98 + 60].copy_from_slice(&0x2000u32.to_le_bytes()); // size of image
        assert!(Image::from_pe(&outside).unwrap().elf_funcs.is_empty());
        let mut chpe = pe64(0x80);
        chpe[0x98 + 112 + 80..0x98 + 112 + 88].copy_from_slice(&[0, 0x21, 0, 0, 0, 1, 0, 0]); // load configuration at 0x2100
        chpe[0x700..0x704].copy_from_slice(&0x100u32.to_le_bytes()); // its size
        assert_eq!(Image::from_pe(&chpe).unwrap().elf_funcs.len(), 2);
        chpe[0x7c8] = 1; // CHPEMetadataPointer
        assert!(Image::from_pe(&chpe).unwrap().elf_funcs.is_empty());
    }
}
