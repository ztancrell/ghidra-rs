//! The loaded image the analysis works on: its blocks (`Section`), what a loader found
//! (`Image`) and the reads of its bytes. The loaders fill it: `pe.rs`, `prx.rs`, `elf.rs`,
//! `macho.rs`, `raw.rs`.

use super::{ptr_value, raw};
use crate::lang::Language;
use crate::sleigh::Sleigh;
use std::collections::{HashMap, HashSet};

pub struct Section {
    pub name: String,
    /// holds code: of an ELF its SHF_EXECINSTR, not its segment's flag (`Image::block_exec`)
    pub exec: bool,
    /// not writable (no `IMAGE_SCN_MEM_WRITE`; of an ELF by its segment and PT_GNU_RELRO): bfd's `SEC_READONLY`, which the decompiler reads as constant
    pub readonly: bool,
    /// how many bytes at the end of `data` lie past the section as bfd loads it (its `size`: the
    /// raw size when that is smaller than the virtual size, else the virtual size), which the
    /// decompiler treats as unmapped (`LoadImageBfd`)
    pub zero_tail: u32,
    pub addr: u64,
    pub data: Vec<u8>, // virtual size, zero filled past the raw data
}

/// The file format an image was loaded from.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub enum Format {
    /// a PE (`Image::from_pe`): a PE32, or a PE32+ of x86-64
    #[default]
    Pe,
    /// an ELF (`Image::from_elf`, analysis/elf.rs)
    Elf,
    /// a PSP PRX (`Image::from_prx`), or the `<binaryimage>` file of one
    Prx,
    /// a raw binary (analysis/raw.rs: Java's BinaryLoader)
    Raw,
    /// an Intel HEX file (analysis/hex.rs: Java's IntelHexLoader)
    IntelHex,
    /// a Motorola S-record file (analysis/hex.rs: Java's MotorolaHexLoader)
    MotorolaHex,
    /// a Mach-O file (`Image::from_macho`, analysis/macho.rs)
    MachO,
}

#[derive(Default)]
pub struct Image {
    pub sections: Vec<Section>, // first entry: the "Headers" block, as Ghidra names it
    pub entry: Option<u64>,
    pub exports: Vec<(u64, String)>,
    pub imports: HashMap<u64, (String, String)>, // IAT slot -> (library, function)
    pub export_dir: (u64, u64), // export directory (address, size): its tables hold RVAs, not addresses
    pub eat: Vec<(u64, u64)>,   // export address table: (slot, function it names)
    /// PE: the addresses of the base relocations (PeLoader.processRelocations). Java calls a PE that has
    /// any relocatable (PeLoader.java:308), and only a word with a relocation is a pointer there
    /// (`may_point`)
    // lean: a PE's only. Java calls an ELF of type ET_DYN or ET_REL relocatable as well
    // (ElfProgramBuilder.java:406-435); `from_elf` keeps no list of what it relocates. Upgrade: that
    // list here
    pub relocations: HashSet<u64>,
    /// PE: the addresses at which a symbol of the COFF table is Java's primary one (analysis/pe.rs,
    /// `coff_symbols`)
    pub coff_symbols: HashSet<u64>,
    /// The language of the image: its entry in the processor registry (`lang.rs`), where every
    /// rule that depends on the processor is read from. Of an image no loader made:
    /// x86:LE:32:default, the 32-bit PE's
    pub lang: &'static Language,
    /// The file format the image was loaded from
    pub format: Format,
    /// The context-register values the loader stores at an address (address, register, value),
    /// as ARM_ElfExtension stores TMode 1 for a function symbol or an entry with the low bit
    /// set (Thumb), and TMode by the `$t`/`$a` symbols. `program_context` gives them to the decoder
    pub context_marks: Vec<(u64, &'static str, u32)>,
    /// ELF: the functions the loader makes, in its order (ElfProgramBuilder: the symbol-table
    /// STT_FUNC symbols, then the entry point and the dynamic entries); the exports hold the
    /// global and weak ones and the entries
    /// Mach-O: `entry` and the stubs (MachoProgramBuilder.processEntryPoint, processStubs)
    /// PE32+: the functions of the exception directory that are no export and not the entry, each
    /// with an empty name: they have none (analysis/pe.rs, `runtime_functions`). No reader takes
    /// the name of a PE's entry: `--facts` refuses a PE32+
    pub elf_funcs: Vec<(u64, String)>,
    /// ELF: dynamic relocations `from_elf` does not apply (Ghidra applies them)
    pub unapplied_relocs: usize,
    /// ELF (PowerPC): the entries of the `.got*` blocks, which ElfDefaultGotPltMarkup makes
    /// pointers of, that keep their reference: (slot, value), the value an address of the image
    /// (processGOT, createPointer, isValidPointer)
    pub elf_pointers: Vec<(u64, u64)>,
    /// ELF: what the image base was moved by (ElfHeader.findImageBase: 0x100000 for a PIE linked
    /// at 0); bfd loads the file where it is linked, so the prelude moves it (`adjust vma`)
    pub elf_adjust: u64,
    /// ELF: whether the segment a block lies in is executable, by the block's start; no entry for
    /// a section in no PT_LOAD. Java's execute flag of the block (`block_exec`)
    // lean: for reports and comparisons with Java only: the analyzers read `Section::exec`, the
    // section's own flag, and move to this one at a time (docs/plans/breadth.md, wave 2 items 1
    // and 4)
    pub segment_exec: HashMap<u64, bool>,
    /// ELF: `e_flags` of the file header, for the rules of its machine (PowerPC64: the ABI version)
    pub elf_flags: u32,
    /// ELF: Java's EXTERNAL block, first and last address (ElfProgramBuilder.createExternalBlock,
    /// ElfProgramBuilder.java:1546-1568: uninitialized, writable). Not a section here: the
    /// analyzers see no block there. The facts writer reads it, and the decompiler, which finds no
    /// instruction there (decomp/flow.rs)
    pub external_block: Option<(u64, u64)>,
    /// ELF: where the file header, the program headers and the section headers are loaded, as
    /// (start, end); Java defines their structures there (`pointer_data`)
    /// Mach-O: the header and the load commands (`in_header`)
    pub elf_headers: Vec<(u64, u64)>,
    /// Mach-O: chained binds in data that lead Java to no code, as (start, end) (`pointer_data`)
    pub no_pointers: Vec<(u64, u64)>,
    /// ELF: what the loader leaves out on this file
    pub elf_notes: Vec<String>,
    /// ELF: the entries of the EXTERNAL block, in allocation order
    pub externals: Vec<External>,
    /// ELF: GOT slots a GLOB_DAT or JUMP_SLOT relocation binds to an EXTERNAL entry, and the
    /// value Java writes there (X86_64_ElfRelocationHandler.java:168-171: the entry plus the
    /// addend), which the slot holds here too
    pub got_external: HashMap<u64, u64>,
    /// ELF: the addresses of the named symbols the symbol tables define (Java's labels there)
    pub elf_named: HashSet<u64>,
    /// ELF: every named symbol the symbol tables define at an address, of any type but a
    /// section's or a file's: Java's labels and function names there
    /// (ApplyFunctionDataTypesCmd looks a function definition up among them)
    pub elf_symbols: Vec<(u64, String)>,
    /// ELF: the entry function, which Java gives the `processEntry` calling convention
    /// (ElfProgramBuilder.processEntryPoints, ElfProgramBuilder.java:651-668: an executable or
    /// shared object whose OS/ABI is Linux or none)
    pub elf_process_entry: Option<u64>,
    /// PRX: why `sceModuleInfo` was not read, or the notes of its tables (`psp::Module::notes`)
    pub psp_notes: Vec<String>,
    /// a raw or hex file: the labels its loader makes (analysis/raw.rs: the default symbols of
    /// the processor spec, an Intel HEX file's `entry`), in Java's order; the entry points among
    /// them that lie in a block are in `exports` too
    pub labels: Vec<raw::Label>,
    /// Mach-O: what `from_macho` moved every address down by, for an image linked past 4 GiB
    /// (analysis/macho.rs); 0 for any other
    pub macho_rebase: u64,
    /// Mach-O: what the loader logs, as Java's does, and what it leaves out on this file
    pub macho_notes: Vec<String>,
    /// what the PDB of the program says of it (`pdb::applied`)
    pub pdb: Option<Box<crate::pdb::applied::Applied>>,
}

/// An entry of Java's EXTERNAL block (ElfProgramBuilder.allocateExternalSymbol).
pub struct External {
    pub addr: u64,
    pub name: String,
    /// an STT_FUNC symbol: Java makes a one-byte thunk to the external function there
    /// (evaluateElfSymbol, ElfProgramBuilder.java:2140-2152)
    pub func: bool,
    /// the versioned names (`puts@GLIBC_2.2.5`) that make its PRE comment
    /// (processVersionedExternal, ElfProgramBuilder.java:2031-2041)
    pub versions: Vec<String>,
}

impl Image {
    /// Where the language keeps the context by address (`lang::Language::context_by_address`:
    /// ARM's TMode), make `sl` do so (`Sleigh::use_program_context`) and store the loader's
    /// marks in it. `Analysis::run` needs it done for such an image; nothing for any other.
    pub fn program_context(&self, sl: &mut Sleigh) -> Result<(), String> {
        if !self.lang.context_by_address {
            return Ok(());
        }
        sl.use_program_context();
        self.context_marks.iter().try_for_each(|&(a, name, v)| sl.set_context_at(a, name, v))
    }

    /// A pointer of the image: 4 bytes, or 8 for a 64-bit language (None for one past 32 bits
    /// that no block holds: `in_reach`).
    pub fn read_ptr(&self, a: u64) -> Option<u64> {
        self.read_word(a).filter(|&v| self.lang.ptr_size == 4 || self.in_reach(v))
    }

    /// The word of a pointer's size at `a`, wherever it points: None only where the image has
    /// no such bytes.
    pub(crate) fn read_word(&self, a: u64) -> Option<u64> {
        if self.lang.ptr_size == 4 {
            return self.read_u32(a).map(u64::from);
        }
        let s = self.block_of(a)?;
        let o = (a - s.addr) as usize;
        ptr_value(s.data.get(o..o + 8)?, self.lang.big_endian)
    }

    /// The value the walk loads from the image at `a`: a pointer, and None for a zero, as
    /// VarnodeContext.getValue trusts no zero loaded out of memory (VarnodeContext.java:581-584).
    pub(super) fn loaded_value(&self, a: u64) -> Option<u64> {
        self.read_ptr(a).filter(|&v| v != 0)
    }

    /// Whether `a` can be an address of this image: any address below 4 GiB, and above it only
    /// one a block holds.
    /// lean: until the analysis kept 64-bit addresses, a flow or a pointer past 32 bits was
    /// refused. One that leaves the image still is, so nothing changes for an image below
    /// 4 GiB. Upgrade: Java's rule at each caller (it keeps a reference outside memory)
    pub(crate) fn in_reach(&self, a: u64) -> bool {
        a <= u64::from(u32::MAX) || self.block_of(a).is_some()
    }

    /// The pointer size in bytes.
    pub fn ptr_size(&self) -> u32 {
        self.lang.ptr_size
    }

    /// An ELF image (`from_elf`).
    pub fn is_elf(&self) -> bool {
        self.format == Format::Elf
    }

    pub fn c_string(&self, a: u64) -> String {
        let Some(s) = self.block_of(a) else { return String::new() };
        let b = &s.data[(a - s.addr) as usize..];
        String::from_utf8_lossy(&b[..b.iter().position(|&c| c == 0).unwrap_or(b.len())]).into_owned()
    }

    pub fn section(&self, name: &str) -> Option<&Section> {
        self.sections.iter().find(|s| s.name == name)
    }

    /// The header and the load commands of a Mach-O file, which lie in the executable `__TEXT`
    /// (an ELF's are kept out of code by the execute flag of their block, a section's own).
    pub(crate) fn in_header(&self, a: u64) -> bool {
        self.format == Format::MachO && self.elf_headers.iter().any(|h| h.0 <= a && a < h.1)
    }

    /// Java's execute flag of the block `s`: the one of its segment in an ELF (`segment_exec`),
    /// else `Section::exec`.
    pub fn block_exec(&self, s: &Section) -> bool {
        self.segment_exec.get(&s.addr).copied().unwrap_or(s.exec)
    }

    /// The bytes of the image that may hold pointers no analyzer has defined yet, as (address,
    /// bytes): the sections without code, less the file's headers, where Java has structures (the
    /// "Headers" block of a PE; `elf_headers`, not the rest of their block, in an ELF).
    /// A piece starts at a multiple of 4, whatever the size of a pointer: AddressTableAnalyzer's
    /// "Table Alignment" (`tableAlignment`, 4), which counts from address 0, not from the block.
    pub fn pointer_data(&self) -> Vec<(u64, &[u8])> {
        let mut headers = [&self.elf_headers[..], &self.no_pointers].concat();
        headers.sort_unstable();
        let mut out = Vec::new();
        for s in self.sections.iter().filter(|s| !s.exec && s.name != "Headers") {
            let aligned = |a: u64| a.next_multiple_of(4) - s.addr;
            let (mut at, end) = (aligned(s.addr), s.data.len() as u64);
            for &(lo, hi) in headers.iter().filter(|h| h.0 < s.addr + end && h.1 > s.addr) {
                let lo = lo.saturating_sub(s.addr);
                if lo > at {
                    out.push((s.addr + at, &s.data[at as usize..lo as usize]));
                }
                at = at.max(aligned(hi.min(s.addr + end)));
            }
            if at < end {
                out.push((s.addr + at, &s.data[at as usize..]));
            }
        }
        out
    }

    pub fn block_of(&self, a: u64) -> Option<&Section> {
        self.sections.iter().find(|s| a >= s.addr && ((a - s.addr) as usize) < s.data.len())
    }

    /// isValidRelocationAddress (OperandReferenceAnalyzer.java:1045-1056, AddressTable.java:1434-1445):
    /// whether the word at `slot` may be a pointer. In a relocatable program every pointer has a
    /// relocation.
    pub(crate) fn may_point(&self, slot: u64) -> bool {
        self.relocations.is_empty() || self.relocations.contains(&slot)
    }

    /// Where the `n` bytes at `a` lie: the section that holds them all, and their offset in it.
    pub(crate) fn span(&self, a: u64, n: usize) -> Option<(usize, usize)> {
        self.sections.iter().enumerate().find_map(|(i, s)| {
            let o = usize::try_from(a.checked_sub(s.addr)?).ok()?;
            (n <= s.data.len().checked_sub(o)?).then_some((i, o))
        })
    }
    pub fn read_u32(&self, a: u64) -> Option<u32> {
        let s = self.block_of(a)?;
        let o = (a - s.addr) as usize;
        let b = s.data.get(o..o + 4)?.try_into().ok()?;
        Some(if self.lang.big_endian { u32::from_be_bytes(b) } else { u32::from_le_bytes(b) })
    }
}

#[cfg(test)]
mod tests {

    /// VarnodeContext.getValue's zero rule: a zero loaded from the image is no value, a
    /// non-zero one is, and an address past 32 bits or outside every block is no value.
    #[test]
    fn zero_loaded_from_memory_is_no_value() {
        use super::{Image, Section};
        let data = vec![0, 0, 0, 0, 0x10, 0x20, 0, 0];
        let text = Section { name: ".data".into(), exec: false, readonly: true, zero_tail: 0, addr: 0x100, data };
        let img = Image { sections: vec![text], ..Image::default() };
        assert_eq!(img.loaded_value(0x100), None);
        assert_eq!(img.loaded_value(0x104), Some(0x2010));
        assert_eq!(img.loaded_value(0x200), None);
        assert_eq!(img.loaded_value(0x1_0000_0104), None);
    }
}
