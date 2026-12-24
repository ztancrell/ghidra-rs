//! The processor registry: one [`Language`] per Ghidra language ghidra-rs takes, each in its
//! own file under `lang/`. What depends on the processor is read from its entry: which files
//! are the language's (ELF machine, class and byte order, PE machine, PSP PRX), its `.sla`,
//! `.pspec` and `.cspec`, and the rules and hooks of the loader, of a sweep and of the
//! analysis. Adding a processor is a new file here and one line in [`LANGUAGES`]:
//! rust/README.md, "Adding a processor".

use crate::analysis::elf::ElfMachine;
use crate::analysis::{Analysis, Image};
use crate::sleigh::Sleigh;
use object::Architecture;
use std::collections::{BTreeSet, HashSet};
use std::path::{Path, PathBuf};

pub mod aarch64;
pub mod arm;
pub mod mips;
pub mod ppc;
pub mod riscv;
pub mod x86;

/// Every language ghidra-rs takes, one line each, by the alphabet. The order decides nothing;
/// it keeps two branches that each add a language off the same line.
#[rustfmt::skip]
pub static LANGUAGES: &[&Language] = &[
    &aarch64::AARCH64,
    &aarch64::AARCH64_APPLE,
    &arm::ARM,
    &mips::ALLEGREX,
    &mips::MIPS32BE,
    &mips::MIPS32LE,
    &mips::MIPS64LE,
    &ppc::PPC32BE,
    &ppc::PPC64BE,
    &ppc::PPC64LE,
    &riscv::RV32,
    &riscv::RV64,
    &x86::X86,
    &x86::X86_64,
];

/// The processor spec of a language, a file next to its `.sla`.
#[derive(Clone, Copy)]
pub enum Pspec {
    /// `<name of the .sla>.pspec`, where there is one (`Sleigh::load`)
    SameName,
    /// this file, always (ARM: `ARMt.pspec`)
    Named(&'static str),
    /// this file, where no `.pspec` has the name of the `.sla` (PowerPC: `ppc_32.pspec`)
    Fallback(&'static str),
}

/// How the fold of the analysis finds the stack pointer and the registers a call kills.
#[derive(Clone, Copy)]
pub enum CallRules {
    /// x86win.cspec's, written out where `Analysis::run` makes its state: ESP; EAX, ECX, EDX
    X86Win,
    /// read from the default prototype of the compiler spec, whose text this is: its
    /// `<killedbycall>` registers, extrapop and stackshift
    Cspec(&'static str),
    /// these registers, with a stack shift of 0 (a compiler spec that is not in this repository)
    Named(&'static [&'static str]),
}

/// The ported form of Function Start Search for a language.
#[derive(Clone, Copy)]
pub enum StartSearch {
    /// not ported: no search
    None,
    /// x86win_patterns.xml as `analysis/start_search.rs` has it written out (the 32-bit PE), with the search
    /// again after code and the Reference analyzer on the instructions each task adds
    X86Win,
    /// x86-64gcc_patterns.xml (`Analysis::start_search_gcc64`)
    Gcc64,
    /// the `<patternpairs>` of this pattern file, as possible function starts; its `<pattern>`s
    /// are not applied (`Analysis::start_search_mips`)
    Pairs(&'static str),
    /// the patterns of this pattern file with their attributes, searched again after code
    /// (`Analysis::start_hits_aarch64`; checked on AArch64 only)
    Patterns(&'static str),
}

/// A switch table a hook recovered at an indirect jump: its address, the targets of its cases
/// and the bytes of one entry.
pub struct SwitchTable {
    pub table: u64,
    pub cases: Vec<u64>,
    pub width: u32,
}

/// The switch idiom of a language, asked at the indirect jump at an address: the instructions
/// that led to the start of this run of code (kept with `switch_history`), then those of the run.
pub type SwitchFn = fn(&mut Analysis, &Image, u64, &[u64], &[u64]) -> Option<SwitchTable>;
/// The thunks of the PLT stubs, made before any other analyzer runs: the functions made.
pub type PltThunksFn = fn(&mut Analysis, &Image) -> Result<BTreeSet<u64>, String>;
/// The GOT slot the PLT stub at an address jumps through.
pub type PltSlotFn = fn(&Image, u64) -> Option<u64>;
/// The constant analyzer of a processor as a task of the queue: the bytes of the executable
/// blocks by what holds them (`owner`) and the addresses to disassemble; returns the addresses
/// of the data it defined.
pub type ConstantsFn = fn(
    &mut Analysis,
    &Image,
    &Sleigh,
    &mut crate::sleigh::Parse,
    &mut [u8],
    &mut Vec<u64>,
    &mut HashSet<u64>,
) -> BTreeSet<u64>;

/// The check of an ELF header that a language has of its own, on the bytes of the file: an Err
/// refuses the file.
pub type ElfCheckFn = fn(&Language, &[u8]) -> Result<(), String>;

/// One language: a row of the registry. An entry names what differs from [`Language::BASE`].
pub struct Language {
    // --- the language and its files
    /// Ghidra's language id (`x86:LE:64:default`)
    pub id: &'static str,
    /// the description of its `.ldefs`, which the console prints; empty where `decompiler` is off
    pub desc: &'static str,
    /// its `.sla`, as `rust/build-sla.sh` makes it: the path from `rust/ghidra-rs`
    pub sla: &'static str,
    /// its processor spec, next to the `.sla`
    pub pspec: Pspec,
    /// its compiler spec, a file name next to the `.sla`
    pub cspec: &'static str,

    // --- which files are the language's
    /// `disasm`: the architecture of the file as the `object` crate names it (with `big_endian`
    /// and `prx`)
    pub arch: Option<Architecture>,
    /// ELF: `e_machine`, and whether the class is 64-bit (with `big_endian`)
    pub elf: Option<(u16, bool)>,
    /// ELF: the machine's relocation handler and extension; None: `analyze` does not load the file
    pub elf_machine: Option<&'static dyn ElfMachine>,
    /// ELF: a further check of the header (the bytes of the file) where machine, class and byte
    /// order do not tell the language (MIPS: `e_flags`); an Err refuses the file
    pub elf_check: Option<ElfCheckFn>,
    /// PE: the `Machine` of the file header
    pub pe_machine: Option<u16>,
    /// the CPU type of the Mach-O files that are the language's, as Java's opinion file has it
    /// (`primary`, loader "Mac OS X Mach-O"): `analysis::macho`
    pub macho_cpu: Option<u32>,
    /// the language of a PSP PRX (`psp::is_prx`)
    pub prx: bool,

    // --- decoding
    pub big_endian: bool,
    /// the bytes of a pointer in the image
    pub ptr_size: u32,
    /// the bytes of a general register: the width of the values the fold of the analysis keeps
    pub reg_size: u32,
    /// the instruction alignment the disassembly enforces (Java's Disassembler refuses another
    /// address). lean: 1 for Allegrex, whose flows are not checked; ARM has Thumb's 2, so an ARM
    /// start at 2 past a multiple of 4 is not refused
    pub insn_align: u32,
    /// the bytes a sweep (`disasm`, the MCP server) skips at a word that does not decode
    pub bad_step: u32,
    /// a sweep that starts with this context register at this value skips this many bytes
    /// instead (ARM: `TMode` 1, Thumb, 2 bytes)
    pub short_step: Option<(&'static str, u32, u32)>,
    /// a branch and the instruction in its delay slot are decoded as one unit
    pub delay_slot: bool,
    /// the context is kept by address and goes with the flow (ARM's TMode): the loader's marks
    /// (`Image::context_marks`) and `Sleigh::use_program_context`
    pub context_by_address: bool,

    // --- what else takes the language
    /// the console and the MCP server load its files (`load file`), and `analyze` takes
    /// `--decomp-prelude` on them
    pub decompiler: bool,
    /// `analyze` takes `--facts` on its files (and `--decomp-prelude`, as with `decompiler`)
    pub facts: bool,
    /// how `analyze` names a file of the language where it refuses `--facts`, `--decomp-prelude`,
    /// `--store` and `--abi-callers`: the file and the step its port is at
    pub stage: &'static str,
    /// `analyze` takes `--store` and `--abi-callers` on its files (the 32-bit PE only)
    pub store: bool,
    /// the Function ID databases are applied (they are x86:LE:32's)
    pub fid: bool,

    // --- the analysis (`Analysis::run`)
    /// the stack pointer register
    pub sp: &'static str,
    pub call_rules: CallRules,
    /// the warning of `analyze`: what of Ghidra's analysis is not ported for the language
    pub not_ported: Option<&'static str>,
    pub start_search: StartSearch,
    /// ElfDefaultGotPltMarkup.processPLTSection: `.plt` is disassembled at load, past this many
    /// bytes
    pub plt_code: Option<u32>,
    pub plt_thunks: Option<PltThunksFn>,
    /// used where a `thunk="true"` pattern of `StartSearch::Patterns` matches at a function
    pub plt_slot: Option<PltSlotFn>,
    /// a byte that tells the no-return analyzer a call does not come back (x86: INT3, 0xcc)
    pub trap_byte: Option<u8>,
    /// the X86 Function Callee Purge analyzer runs (Java's canAnalyze: 32-bit x86)
    pub callee_purge: bool,
    /// the stack purge of each function is derived after the queue (`Analysis::stack_purges`)
    pub stack_purges: bool,
    /// GCC Exception Handlers as a task of the queue (PowerPC, AArch64, RISC-V): its references to code
    /// (`.eh_frame_hdr`'s table, the PcBegin of each FDE) and the loader's `.got*` pointers
    /// (`Image::elf_pointers`) are the listing's, and the code at each FDE's PcBegin is
    /// disassembled. lean: off for the other languages. On x86-64 `ls` is nearer to Java with it, and eight
    /// smaller samples lose a few records (docs/ports/plain-parity.md). Upgrade: on every ELF language
    pub eh_frame_refs: bool,
    /// `StartSearch::Pairs`: a `<possiblefuncstart/>` match at an instruction in no function is
    /// a possible start too (FunctionStartAnalyzer.java:296-323). lean: off for Allegrex
    pub pairs_in_code: bool,
    /// Shared Return Calls reads a call of a function the no-return analyzer has flagged by then
    /// as not falling through (checkIfCouldHaveFallThruTo reads the listing, where
    /// FindNoReturnFunctionsAnalyzer's CALL_RETURN overrides are). lean: on for AArch64 only,
    /// where it is measured; elsewhere the task goes by the imports' flags. Upgrade: every
    /// language, measured on mercs2 and Hatred
    pub shared_returns_noreturn: bool,
    /// the stand-in for the processor's constant analyzer, as MIPS has it (MipsAddressAnalyzer):
    /// a register set to a constant plus an immediate is a reference, a call through a register
    /// the fold knows makes a function, and the Reference analyzer runs on each batch of functions
    pub const_analyzer: bool,
    /// what the processor's Java analyzer overrides of ConstantPropagationAnalyzer, where that is
    /// ported (`analysis/constprop.rs`); none: Constant Propagation is the older walk of
    /// `analysis/propagate.rs`
    pub constant_evaluator: Option<&'static dyn crate::analysis::constprop::Evaluator>,
    /// a p-code branch to the instruction's own address is a jump (`b .`), not a loop inside the
    /// instruction (x86's REP)
    pub self_branch_jumps: bool,
    /// a jump the p-code of its instruction may skip is conditional
    pub skip_jumps: bool,
    /// and so is a return or a computed jump: a conditionally executed instruction (ARM)
    pub skip_returns: bool,
    pub switch_table: Option<SwitchFn>,
    /// the switch idiom reads the instructions that led to a jump target
    pub switch_history: bool,
    /// the context register the low bit of a code address stands for (ARM: `TMode`, Thumb), as
    /// PseudoDisassembler.hasLowBitCodeModeInAddrValues has it: a code pointer in data is the
    /// address without the bit, and the patterns of Function Start Search set the register
    /// (`<setcontext>`; the search is `Analysis::start_hits_arm`)
    pub mode_bit: Option<&'static str>,
    /// the processor's constant analyzer and the Reference analyzers behind it, as a task of
    /// the queue on each batch of functions (ARM: `analysis::arm::constants`)
    pub constants: Option<ConstantsFn>,
    /// Shared Return Calls assumes contiguous functions (SharedReturnAnalyzer: the property
    /// `enableContiguousFunctionsOnly` of the `.pspec`, on where it is not given; ARM's is
    /// off): a jump out of its function to no function makes one there
    pub contiguous_functions: bool,
}

impl Language {
    /// A language with nothing but decoding ported: x86's sizes, every rule and hook off.
    pub const BASE: Language = Language {
        id: "",
        desc: "",
        sla: "",
        pspec: Pspec::SameName,
        cspec: "",
        arch: None,
        elf: None,
        elf_machine: None,
        elf_check: None,
        pe_machine: None,
        macho_cpu: None,
        prx: false,
        big_endian: false,
        ptr_size: 4,
        reg_size: 4,
        insn_align: 1,
        bad_step: 1,
        short_step: None,
        delay_slot: false,
        context_by_address: false,
        decompiler: false,
        facts: false,
        stage: "a file of this language (step 1)",
        store: false,
        fid: false,
        sp: "",
        call_rules: CallRules::Named(&[]),
        not_ported: None,
        start_search: StartSearch::None,
        plt_code: None,
        plt_thunks: None,
        plt_slot: None,
        trap_byte: None,
        callee_purge: false,
        stack_purges: true,
        eh_frame_refs: false,
        pairs_in_code: false,
        shared_returns_noreturn: false,
        const_analyzer: false,
        constant_evaluator: None,
        self_branch_jumps: false,
        skip_jumps: false,
        skip_returns: false,
        switch_table: None,
        switch_history: false,
        mode_bit: None,
        constants: None,
        contiguous_functions: true,
    };

    /// Where `rust/build-sla.sh` puts the language's `.sla`.
    pub fn sla_path(&self) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join(self.sla)
    }

    /// The processor spec the language names for `sla` (the language's `.sla`, or one given in
    /// its place); None where it names none and no `.pspec` has the name of the `.sla`.
    pub fn pspec_path(&self, sla: &Path) -> Option<PathBuf> {
        let same = sla.with_extension("pspec");
        match self.pspec {
            Pspec::Named(name) => Some(sla.with_file_name(name)),
            Pspec::Fallback(name) if !same.exists() => Some(sla.with_file_name(name)),
            _ => same.exists().then_some(same),
        }
    }

    /// Load `sla` (the language's, or one given in its place) with the processor spec the
    /// language names.
    pub fn load_sleigh(&self, sla: &Path) -> crate::sla::Result<Sleigh> {
        Sleigh::load_with_pspec(sla, self.pspec_path(sla).as_deref())
    }

    /// The `.sla` to use where `x86_sla` is x86's (`GHIDRA_RS_SLA` names it): that file for
    /// x86 itself, the file of this language's name next to it for a language Ghidra keeps in
    /// the same directory (x86-64). None for any other language.
    pub fn sla_beside_x86(&self, x86_sla: &Path) -> Option<PathBuf> {
        let (own, x86) = (Path::new(self.sla), Path::new(x86::X86.sla));
        match own.parent() == x86.parent() {
            true if own == x86 => Some(x86_sla.to_path_buf()),
            true => Some(x86_sla.with_file_name(own.file_name()?)),
            false => None,
        }
    }

    /// The bytes a sweep skips at a word that does not decode, with the context it starts in
    /// (`disasm --context`).
    pub fn sweep_step(&self, context: &[(String, u32)]) -> u32 {
        let short = self.short_step.filter(|s| context.iter().any(|c| c.0 == s.0 && c.1 == s.1));
        short.map_or(self.bad_step, |s| s.2)
    }
}

/// x86:LE:32:default, the language of an image no loader made (`Image::default()`).
impl Default for &'static Language {
    fn default() -> Self {
        &x86::X86
    }
}

/// The language `disasm` takes a file of this architecture and byte order as; `prx`: a PSP PRX.
pub fn for_object(arch: Architecture, little_endian: bool, prx: bool) -> Option<&'static Language> {
    LANGUAGES.iter().copied().find(|l| l.arch == Some(arch) && l.big_endian != little_endian && l.prx == prx)
}

/// The language of an ELF file: the one its header names (`by_elf_header`), where the language's
/// own check of the header takes the file (`Language::elf_check`).
pub fn for_elf(bytes: &[u8]) -> Result<&'static Language, String> {
    let lang = by_elf_header(bytes)?;
    lang.elf_check.map_or(Ok(()), |check| check(lang, bytes))?;
    Ok(lang)
}

/// The language of an ELF file, by the class and byte order of its `e_ident` and its `e_machine`.
fn by_elf_header(bytes: &[u8]) -> Result<&'static Language, String> {
    let (Some(&[class, data]), Some(&[m0, m1])) = (bytes.get(4..6), bytes.get(18..20)) else {
        return Err("no ELF header".into());
    };
    let (class64, big) = (class == object::elf::ELFCLASS64, data == object::elf::ELFDATA2MSB);
    let machine = if big { u16::from_be_bytes([m0, m1]) } else { u16::from_le_bytes([m0, m1]) };
    LANGUAGES.iter().copied().find(|l| l.elf == Some((machine, class64)) && l.big_endian == big).ok_or_else(|| {
        format!(
            "ELF machine {machine}, {}-bit, {} endian, is no language of the processor registry ({})",
            if class64 { 64 } else { 32 },
            if big { "big" } else { "little" },
            ids()
        )
    })
}

/// The language of a PE with this `Machine`.
pub fn for_pe(machine: u16) -> Option<&'static Language> {
    LANGUAGES.iter().copied().find(|l| l.pe_machine == Some(machine))
}

/// The language of a Mach-O file by the CPU type of its header (`Language::macho_cpu`).
pub fn for_macho_cpu(cpu: u32) -> Option<&'static Language> {
    LANGUAGES.iter().copied().find(|l| l.macho_cpu == Some(cpu))
}

/// The language of a Mach-O file; of a universal one, that of the slice Java loads
/// (`analysis::macho::thin`).
pub fn for_macho(bytes: &[u8]) -> Result<&'static Language, String> {
    use crate::analysis::macho;
    let cpu = macho::Header::parse(macho::thin(bytes)?)?.cputype;
    for_macho_cpu(cpu).ok_or_else(|| {
        format!(
            "Mach-O CPU type {cpu:#x} is no language of the processor registry that takes a Mach-O file ({})",
            ids()
        )
    })
}

/// The language of a PSP PRX.
pub fn for_prx() -> Option<&'static Language> {
    LANGUAGES.iter().copied().find(|l| l.prx)
}

/// The language with this id, which `--processor` names for a file without a container.
pub fn by_id(id: &str) -> Option<&'static Language> {
    LANGUAGES.iter().copied().find(|l| l.id == id)
}

/// The ids of the registry, for a message.
pub fn ids() -> String {
    LANGUAGES.iter().map(|l| l.id).collect::<Vec<_>>().join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;

    // Each entry is complete, no two share an id or what names their files, and each lookup
    // finds its language.
    #[test]
    fn registry_keys_are_unique_and_found() {
        for (i, l) in LANGUAGES.iter().enumerate() {
            assert!(!l.id.is_empty() && l.sla.ends_with(".sla") && !l.cspec.is_empty() && !l.sp.is_empty(), "{}", l.id);
            for m in &LANGUAGES[i + 1..] {
                assert_ne!(l.id, m.id);
                assert!(l.elf.is_none() || (l.elf, l.big_endian) != (m.elf, m.big_endian), "{} {}", l.id, m.id);
                assert!(l.arch.is_none() || (l.arch, l.big_endian, l.prx) != (m.arch, m.big_endian, m.prx), "{}", l.id);
                assert!(l.pe_machine.is_none() || l.pe_machine != m.pe_machine, "{} {}", l.id, m.id);
                assert!(l.macho_cpu.is_none() || l.macho_cpu != m.macho_cpu, "{} {}", l.id, m.id);
            }
        }
        assert_eq!(for_pe(object::pe::IMAGE_FILE_MACHINE_I386).map(|l| l.id), Some("x86:LE:32:default"));
        assert_eq!(for_macho_cpu(0x0100_0007).map(|l| l.id), Some("x86:LE:64:default"));
        assert_eq!(for_macho_cpu(0x0100_000c).map(|l| l.id), Some("AARCH64:LE:64:AppleSilicon"));
        assert_eq!(for_prx().map(|l| l.id), Some("Allegrex:LE:32:default"));
        assert_eq!(for_object(Architecture::Mips, true, false).map(|l| l.id), Some("MIPS:LE:32:default"));
        // ELFCLASS64, little endian, EM_AARCH64; the same bytes as a big-endian file are no language
        let mut h = [0u8; 20];
        (h[4], h[5], h[18]) = (2, 1, 183);
        assert_eq!(for_elf(&h).map(|l| l.id), Ok("AARCH64:LE:64:v8A"));
        h[5] = 2;
        assert!(for_elf(&h).is_err());
        // `GHIDRA_RS_SLA` names x86's .sla: x86-64's is next to it, AArch64's is not
        let given = Path::new("/a/custom.sla");
        assert_eq!(x86::X86.sla_beside_x86(given), Some(given.to_path_buf()));
        assert_eq!(x86::X86_64.sla_beside_x86(given), Some(PathBuf::from("/a/x86-64.sla")));
        assert_eq!(aarch64::AARCH64.sla_beside_x86(given), None);
        // a Thumb sweep skips 2 bytes at a bad word, an ARM one 4
        assert_eq!(arm::ARM.sweep_step(&[("TMode".to_string(), 1)]), 2);
        assert_eq!(arm::ARM.sweep_step(&[]), 4);
    }
}
