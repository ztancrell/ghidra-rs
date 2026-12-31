//! Milestone 3: the decompiler, a port of Ghidra's C++ decompiler
//! (`Ghidra/Features/Decompiler/src/decompile/cpp`). See `docs/plans/m3-decompiler.md`.
//!
//! Stages S1a to S2: the IR (ops and varnodes in arenas, [`Funcdata`]), flow following on
//! the SLEIGH engine of milestone 1 ([`flow`]) with call fixups ([`inject`]), basic blocks
//! ([`block`]), the compiler spec ([`cspec`]) and prototypes ([`fspec`]), the action framework
//! ([`actiontree`]) and the actions up to `paramdouble` ([`action`]), SSA construction
//! ([`heritage`]) and `print raw` ([`print`]). Stage S3: jump-table recovery on a partial
//! function ([`jumptable`], with [`rangeutil`] and [`emulate`]).

pub mod action;
pub mod actiontree;
mod block;
mod blocktransform;
mod cast;
mod collapse;
mod comment;
mod condconst;
mod condexe;
mod coreaction;
mod cover;
mod cparse;
mod cspec;
mod emulate;
mod facts;
mod finalstructure;
mod flow;
mod fspec;
mod funcdata;
mod heritage;
mod heritage_guard;
mod infertypes;
mod inject;
mod isletter;
mod jumptable;
mod lanedivide;
mod lateres;
mod locked;
mod mapstate;
mod merge;
mod namevars;
mod nodejoin;
mod op;
mod opcode;
mod params;
mod prettyprint;
mod print;
mod printc;
mod printlanguage;
mod rangemap;
mod rangeutil;
mod readers;
mod returnsplit;
mod rules;
mod scope;
mod splitflow;
mod stdsort;
mod structure;
mod subfloat;
mod subflow;
mod transform;
mod types;
mod userop;
mod valueset;
mod variable;
mod varmap;
mod varnode;

use crate::analysis::Image;
use crate::sleigh::Sleigh;
use cspec::{CompilerSpec, SleighNames};
use fspec::FuncProto;
use std::collections::{BTreeMap, HashMap};

pub use funcdata::Funcdata;
pub(crate) use infertypes::symbol_types;
pub(crate) use inject::callfixup_pcode;
pub(crate) use params::{Found, ParamFinder};
pub use print::print_raw;
pub(crate) use printc::is_string;
pub use printc::print_c;
pub(crate) use printc::raw_addr;

/// The jump tables the decompiler recovers in the function at `entry` (`Funcdata::followFlow`
/// with its jump-table recovery): the address of each indirect jump and the addresses its
/// table holds. What Java's Decompiler Switch Analysis reads off the decompiled function
/// (DecompilerSwitchAnalysisCmd, `HighFunction.getJumpTables`).
pub fn jump_tables(arch: &mut Arch, entry: u64) -> Result<Vec<(u64, Vec<u64>)>> {
    if !arch.functions.contains_key(&entry) {
        arch.add_function(entry, format!("func_{}", raw_addr(entry)));
    }
    let mut fd = Funcdata::new(entry);
    fd.types = arch.types.clone();
    if let Some(p) = arch.function_proto(entry)? {
        fd.proto = p;
    }
    fd.start_processing(arch)?;
    Ok(fd.jumptables.iter().map(|jt| (fd.op(jt.op).seq.addr, jt.targets.clone())).collect())
}

/// `print map` (`IfcPrintMap` without a name): the bounds and symbols of the local scope.
pub fn print_map(fd: &Funcdata, arch: &Arch, name: &str) -> std::result::Result<String, LowlevelError> {
    scope::print_map(fd, arch, name)
}

/// `Funcdata::printBlockTree` (`print tree block`): the structured hierarchy, empty before
/// `ActionBlockStructure` ran. Fails as `printCaseExtra` of the reference patch does.
pub fn print_block_tree(fd: &Funcdata) -> std::result::Result<String, LowlevelError> {
    fd.structure.print_tree(fd)
}

/// Port of `LowlevelError` (error.hh): a decompilation that cannot go on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LowlevelError(pub String);

impl LowlevelError {
    /// The error comes from a path ghidra-rs does not port (its text says so), not from the
    /// decompiled code: the reference would not fail there.
    pub(crate) fn is_unported(&self) -> bool {
        ["not implemented", "not ported", "is not supported"].iter().any(|m| self.0.contains(m))
    }
}

impl std::fmt::Display for LowlevelError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for LowlevelError {}

/// Spec-reading errors (`crate::xml`) end a decompile like any other.
impl From<String> for LowlevelError {
    fn from(msg: String) -> LowlevelError {
        LowlevelError(msg)
    }
}

pub type Result<T> = std::result::Result<T, LowlevelError>;

pub(crate) fn err<T>(msg: impl Into<String>) -> Result<T> {
    Err(LowlevelError(msg.into()))
}

/// A register as `SleighBase::varnode_xref` keys it: space, offset, then size with big sizes
/// first (`VarnodeData::operator<`).
type RegKey = (u32, u64, std::cmp::Reverse<u32>);

/// How much of a section bfd loads (`Section::zero_tail`).
fn loaded_len(s: &crate::analysis::Section) -> usize {
    s.data.len().saturating_sub(s.zero_tail as usize)
}

/// A function the console mapped (`map function`): its name and prototype (the scope's
/// `Funcdata`, as `queryFunction` finds it).
#[derive(Debug, Clone)]
pub(crate) struct Function {
    pub(crate) name: String,
    pub(crate) proto: FuncProto,
    /// `FunctionSymbol::consumeSize`: the bytes its symbol covers from the entry (1, or with the
    /// facts the function's size when it is 2 to 8)
    pub(crate) consume: u32,
}

impl Function {
    /// Fails for a declared prototype that could not be locked (`FuncProto::unread`).
    fn readable(&self) -> Result<()> {
        match &self.proto.unread {
            Some(why) => err(format!("the prototype of {}: {why}", self.name)),
            None => Ok(()),
        }
    }
}

/// A `<symbol>` of the processor spec's `<default_symbols>` (ARMt.pspec: the exception vectors,
/// `Reset` at 0, `SupervisorCall` at 8): `Scope::addSymbol` with an unknown data-type of `size`
/// bytes, so neither its type nor its name is locked.
pub(crate) struct DefaultSymbol {
    pub(crate) name: String,
    pub(crate) space: u32,
    pub(crate) addr: u64,
    pub(crate) size: u32,
}

/// The program-wide state a decompilation reads (the parts of C++ `Architecture` used so far):
/// the loaded image, the SLEIGH engine, the compiler spec, the functions and symbols the console
/// mapped and the read-only ranges. Shared read-only by every [`Funcdata`].
pub struct Arch {
    pub(crate) sleigh: Sleigh,
    pub(crate) image: Image,
    pub(crate) spec: CompilerSpec,
    /// the segment and jump-assist user ops of the specs (`Architecture::userops`)
    pub(crate) userops: userop::UserOps,
    /// `map function`: entry -> the function
    pub(crate) functions: HashMap<u64, Function>,
    /// the register names, for `Address::printRaw`
    registers: BTreeMap<RegKey, String>,
    /// `<tracked_set>` registers: space, offset, size, value (ActionConstbase)
    pub(crate) tracked: Vec<(u32, u64, u32, u64)>,
    /// the `<incidentalcopy>` registers (space, offset, size): varnodes starting in them are
    /// `incidental_copy` (`Database::setPropertyRange`)
    pub(crate) incidental: Vec<(u32, u64, u32)>,
    /// the `<volatile>` ranges of the processor spec (space, first, last): a varnode starting
    /// in one is volatile (`Database::setPropertyRange`)
    pub(crate) volatile: Vec<(u32, u64, u64)>,
    /// the laned register records by whole size, smallest first (`Architecture::lanerecords`)
    pub(crate) laned: Vec<transform::LanedRegister>,
    /// ram ranges `[start, end)` with the `readonly` property: the loader's read-only sections
    /// (`fillinReadOnlyFromLoader`) and the console's `readonly` commands
    readonly: Vec<(u64, u64)>,
    /// `map externalref`: the slots holding a reference to an external function
    /// external-reference slots and the address each refers to (`map externalref`)
    externrefs: HashMap<u64, u64>,
    /// the names `map externalref` gives its slots (`ExternRefSymbol`; without one the symbol
    /// is named after the address it refers to)
    externref_names: HashMap<u64, String>,
    /// `option readonly`: read-only memory propagates as constants (`readonlypropagate`)
    pub(crate) readonly_propagate: bool,
    /// `option nanignore all`: every FLOAT_NAN is taken as false (`nan_ignore_all`)
    pub(crate) nan_ignore_all: bool,
    /// the program-wide data-types (`Architecture::types`): the core types and those `parse
    /// line` defines; each decompile starts from a copy
    pub(crate) types: types::TypeFactory,
    /// `load facts` (stage S10): the facts of a Ghidra program, which stand in for the Java
    /// side of Ghidra's decompiler (names, data symbols, prototypes, memory properties)
    pub(crate) facts: Option<Box<facts::Facts>>,
    /// the `<default_symbols>` of the processor spec, symbols of the console's global scope
    /// (`SleighArchitecture::buildSymbols`)
    default_symbols: Vec<DefaultSymbol>,
}

impl Arch {
    /// `load facts <file>`: from here on the program is what the facts say, as Java Ghidra
    /// tells its decompiler: Ghidra's core types replace the console's, the functions and
    /// external references are the listing's, and read-only memory is the listing's too.
    pub fn load_facts(&mut self, text: String) -> Result<()> {
        let f = facts::Facts::load(self, text)?;
        self.facts = Some(Box::new(f));
        Ok(())
    }

    /// What a decompile of `fd` starts from with facts (`Funcdata::decode` of the function's
    /// record and the queries Java answers for it): its prototype, the names recommended for
    /// its variables, the listing's comments, and the tracked registers at its entry
    /// (`ContextGhidra::getTrackedSet`), which replace the processor spec's. Nothing without
    /// facts.
    pub fn start_function(&mut self, fd: &mut Funcdata) -> Result<()> {
        let Some(facts) = &self.facts else { return Ok(()) };
        let f = facts.function(self, &mut fd.types, fd.entry, true)?;
        fd.proto = f.proto;
        fd.name_recs = f.name_recs;
        fd.listing_comments = facts.comments(fd.entry)?;
        self.tracked = facts.tracked(self, fd.entry)?;
        Ok(())
    }

    /// The `<default_symbols>` symbol of the processor spec that holds `addr` in the space
    /// (`Scope::queryContainer` on the console's global scope). None with facts: there the
    /// symbols are those of Java's program.
    pub(crate) fn default_symbol(&self, space: u32, addr: u64) -> Option<&DefaultSymbol> {
        if self.facts.is_some() {
            return None;
        }
        self.default_symbols.iter().find(|s| s.space == space && s.addr <= addr && addr - s.addr < u64::from(s.size))
    }

    /// Whether a data symbol of the facts holds the whole of `size` bytes at `off`
    /// (`Scope::queryContainer`): such a varnode is linked to the symbol when it is made, every
    /// data symbol Java Ghidra sends being type-locked.
    pub(crate) fn data_holds(&self, off: u64, size: u32) -> bool {
        let range = self.facts.as_ref().and_then(|f| f.data_range(off));
        range.is_some_and(|(first, len)| off + u64::from(size) <= first + len)
    }

    /// The prototype a call to the function at `entry` starts from (`Scope::queryFunction`
    /// and its `FuncProto`), none without a function there. With facts it is decoded from the
    /// function's record, its data-types into `types`.
    pub(crate) fn callee_proto(&self, types: &mut types::TypeFactory, entry: u64) -> Result<Option<FuncProto>> {
        let Some(f) = self.functions.get(&entry) else { return Ok(None) };
        f.readable()?;
        match &self.facts {
            Some(facts) => Ok(Some(facts.function(self, types, entry, false)?.proto)),
            None => Ok(Some(f.proto.clone())),
        }
    }

    /// An architecture for `image` decoded by `sleigh`, with the compiler spec `cspec` (the
    /// text of a `.cspec` file).
    pub fn new(sleigh: Sleigh, image: Image, cspec: &str) -> Result<Arch> {
        let mut syms = sleigh.varnode_syms();
        // SymbolTree iterates by name, and the first name wins for a shared varnode
        syms.sort_by(|a, b| a.0.cmp(b.0));
        let mut registers = BTreeMap::new();
        for (name, space, off, size) in &syms {
            registers.entry((*space, *off, std::cmp::Reverse(*size))).or_insert_with(|| name.to_string());
        }
        let names = SleighNames::new(&sleigh);
        let tracked = sleigh
            .tracked
            .iter()
            .map(|(name, val)| names.register(name).map(|(s, o, z)| (s, o, z, u64::from(*val))))
            .collect::<Result<_>>()?;
        // `parseProcessorConfig` (the `.pspec` user ops), then `parseCompilerConfig`
        let mut userops = userop::UserOps::default();
        let mut volatile = Vec::new();
        for el in &sleigh.userop_specs {
            // Architecture::decodeVolatile: the ranges with the `volatil` property.
            // lean: the user ops of a volatile read and write (UserOpManage::decodeVolatile) are
            // not made; `varnode_props` stops at a volatile varnode. Upgrade: with replaceVolatile
            if el.name == "volatile" {
                for r in el.kids_named("range") {
                    let first = if r.attr("first").is_some() { r.int("first")? as u64 } else { 0 };
                    let last = if r.attr("last").is_some() { r.int("last")? as u64 } else { u64::MAX };
                    volatile.push((names.space(r.req("space")?)?, first, last));
                }
                continue;
            }
            userops.decode(el, &sleigh, &names)?;
        }
        let spec = CompilerSpec::parse(cspec, &sleigh, &names, &mut userops)?;
        let mut type_factory = types::TypeFactory::new();
        if let Some(m) = &spec.align_map {
            type_factory.align_map = m.clone();
        }
        (type_factory.size_of_int, type_factory.size_of_long) = (spec.int_size, spec.long_size);
        let incidental = sleigh.incidental.iter().map(|n| names.register(n)).collect::<Result<_>>()?;
        // SleighArchitecture::buildSymbols (sleigh_arch.cc:265-319): each `<symbol>` of the
        // processor spec's `<default_symbols>` is a symbol of the global scope, at its address
        // (`parseAddressSimple`; `next`: right after the symbol before)
        let mut default_symbols: Vec<DefaultSymbol> = Vec::new();
        for (name, address, size, volatile) in &sleigh.default_symbols {
            let bad = |why: &str| LowlevelError(format!("<default_symbols>: <symbol name=\"{name}\">: {why}"));
            if *volatile {
                return Err(bad("the volatile attribute is not ported"));
            }
            let (space, addr) = match (address.as_str(), default_symbols.last()) {
                ("next", Some(last)) => (last.space, last.addr + u64::from(last.size)),
                _ => {
                    let (space, offset) = address.split_once(':').ok_or_else(|| bad("an address without a space"))?;
                    let parsed = match offset.strip_prefix("0x").or_else(|| offset.strip_prefix("0X")) {
                        Some(hex) => u64::from_str_radix(hex, 16),
                        None => offset.parse(),
                    };
                    (names.space(space)?, parsed.map_err(|e| bad(&e.to_string()))?)
                }
            };
            // without a size: the word size of the space.
            // lean: 1, the word size of every space of the languages read here. Upgrade: the space's
            let size = if *size == 0 { 1 } else { *size };
            default_symbols.push(DefaultSymbol { name: name.clone(), space, addr, size });
        }
        let laned = laned_records(&sleigh, &names)?;
        let readonly =
            image.sections.iter().filter(|s| s.readonly).map(|s| (s.addr, s.addr + loaded_len(s) as u64)).collect();
        Ok(Arch {
            sleigh,
            image,
            spec,
            userops,
            functions: HashMap::new(),
            registers,
            tracked,
            incidental,
            volatile,
            laned,
            readonly,
            externrefs: HashMap::new(),
            externref_names: HashMap::new(),
            readonly_propagate: false,
            nan_ignore_all: false,
            types: type_factory,
            facts: None,
            default_symbols,
        })
    }

    /// `AddrSpace::isBigEndian` of the space of a varnode: every space of a big-endian language
    /// (ram, register, unique, join and the stack) but the constant space, whose byte order is
    /// the host's (space.cc:369-375, 440-465; translate.cc:59).
    pub(crate) fn big_endian(&self, space: varnode::Space) -> bool {
        self.sleigh.big_endian && space != varnode::CONST_SPACE
    }

    /// `TypeFactory::getSizeOfPointer`: the size of the default code space's addresses.
    pub(crate) fn pointer_size(&self) -> u32 {
        self.sleigh.spaces.get(self.sleigh.code_space() as usize).map_or(4, |s| s.size)
    }

    /// The space the stack lives in and, when that space has a segment op, the op's base size
    /// and the space's address size (`Funcdata::createStackRef` wraps a stack address in a
    /// SEGMENTOP there).
    pub(crate) fn stack_segment(&self) -> (u32, Option<(u32, u32)>) {
        let ram = self.spec.stack_container;
        let size = self.sleigh.spaces.get(ram as usize).map_or(0, |s| s.size);
        (ram, self.userops.segment_op(ram).map(|s| (s.base_size, size)))
    }

    /// Fails loudly for `what` when a spec declares a segment op: near and far pointers are not
    /// ported (`SegmentedResolver` behind `Architecture::resolveConstant`, `markNearPointers`,
    /// and `TypeFactory`'s `sizeOfPointer` / `sizeOfAltPointer` with the far-pointer rules of
    /// PIECE and SUBPIECE), so types and constant pointers would differ silently.
    pub(crate) fn no_segment_resolver(&self, what: &str) -> Result<()> {
        match self.userops.segment_ops().next() {
            Some(s) => err(format!(
                "{what} with the segment op {}: near and far pointers are not implemented in ghidra-rs yet",
                s.name
            )),
            None => Ok(()),
        }
    }

    /// Fails loudly when the stack space is narrower than the space it lives in (16-bit x86: a
    /// 2-byte `SP` in the 4-byte `ram`): stack offsets wrap and print at the container's size
    /// here, where the C++ `SpacebaseSpace` has the stack pointer's.
    pub(crate) fn no_narrow_stack(&self) -> Result<()> {
        let (sp, container) = (self.spec.stack_pointer.2, self.stack_segment().0);
        match self.sleigh.spaces.get(container as usize) {
            Some(s) if s.size != sp => err(format!(
                "a stack space of {sp} bytes inside the {}-byte space {} is not implemented in ghidra-rs yet",
                s.size, s.name
            )),
            _ => Ok(()),
        }
    }

    /// `map function`: a function at `entry` with the default (empty) prototype.
    /// The locked prototype of the function at `entry` (`parse line extern`), which a decompile
    /// starts from; an unlocked one starts fresh, as every corpus script decompiles once.
    pub(crate) fn function_proto(&self, entry: u64) -> Result<Option<FuncProto>> {
        let Some(f) = self.functions.get(&entry) else { return Ok(None) };
        f.readable()?;
        Ok(f.proto.locked.is_some().then(|| f.proto.clone()))
    }

    /// The name of the function at `entry`, if one is mapped there.
    pub fn function_name(&self, entry: u64) -> Option<&str> {
        self.functions.get(&entry).map(|f| f.name.as_str())
    }

    pub(crate) fn add_function(&mut self, entry: u64, name: String) {
        // Funcdata's constructor gives its prototype the default model (`FuncProto::setScope`,
        // fspec.cc:3874-3880), and with it the model's extrapop (x86-64-gcc.cspec's 8), which
        // `isCompatible` compares when an indirect call is resolved to this function
        let mut proto = FuncProto::default();
        proto.set_model(&self.spec.models, self.spec.models.default);
        // `glb->min_funcsymbol_size`, the alignment of the SLEIGH spec (architecture.cc:640), as
        // the registry has it: a Thumb function pointer, the entry plus 1, lies in the symbol.
        // lean: `insn_align` is 1 for Allegrex, whose spec has 4. Upgrade: the `.sla`'s own
        let consume = self.image.lang.insn_align;
        self.functions.insert(entry, Function { name, proto, consume });
    }

    /// `map externalref <slot> ...`
    pub(crate) fn add_externref(&mut self, slot: u64, target: u64) {
        self.externrefs.insert(slot, target);
    }

    /// The name `map externalref <slot> <refaddr> <name>` gives the slot's symbol.
    pub(crate) fn name_externref(&mut self, slot: u64, name: String) {
        self.externref_names.insert(slot, name);
    }

    /// The name given to the symbol of an external-reference slot, if any.
    pub(crate) fn externref_name(&self, slot: u64) -> Option<&str> {
        self.externref_names.get(&slot).map(String::as_str)
    }

    /// The address an external-reference slot refers to (`queryExternalRefFunction`).
    pub(crate) fn externref_target(&self, slot: u64) -> Option<u64> {
        self.externrefs.get(&slot).copied()
    }

    /// `readonly <addr>:<size>` (`Database::setPropertyRange(readonly, ...)`).
    pub(crate) fn add_readonly(&mut self, start: u64, size: u64) {
        self.readonly.push((start, start + size));
    }

    /// `fixup apply <fixup> <function>` (`IfcFixupApply`): calls to the function at `entry`
    /// become the call fixup's p-code.
    pub(crate) fn apply_fixup(&mut self, fixup: &str, entry: u64) -> Result<()> {
        let id =
            self.spec.injects.callfixup_id(fixup).ok_or_else(|| LowlevelError(format!("Unknown fixup: {fixup}")))?;
        let f = self.functions.get_mut(&entry).ok_or_else(|| LowlevelError(format!("no function at 0x{entry:x}")))?;
        f.proto.inject = Some(id);
        Ok(())
    }

    /// Size of an external-reference symbol: a pointer (`ExternRefSymbol::buildNameType`).
    pub(crate) fn externref_size(&self) -> u32 {
        self.spec.stack_pointer.2
    }

    /// Whether a ram varnode at `off` of `size` bytes is read-only, as `Funcdata::newVarnode`
    /// flags it (`Scope::queryProperties`): the property of its first byte, unless an
    /// external-reference symbol contains it (`ScopeInternal::addExternalRef` clears its
    /// read-only flag). A function symbol containing it gives the same answer as the property:
    /// its flags are the property at its entry, and being 1 byte long it contains only a 1-byte
    /// varnode at that entry.
    pub(crate) fn is_readonly(&self, off: u64, size: u32) -> bool {
        let end = off + u64::from(size);
        let ptr = u64::from(self.externref_size());
        let in_externref =
            (off.saturating_sub(ptr - 1)..=off).any(|slot| self.externrefs.contains_key(&slot) && end <= slot + ptr);
        if let Some(facts) = &self.facts {
            return !in_externref && facts.readonly(off);
        }
        !in_externref && self.readonly.iter().any(|&(s, e)| s <= off && off < e)
    }

    /// Port of `SleighBase::getRegisterName`: the register holding the range, as its name, offset
    /// and size.
    pub(crate) fn register_name(&self, space: u32, off: u64, size: u32) -> Option<(&str, u64, u32)> {
        let key = (space, off, std::cmp::Reverse(size));
        let it = self.registers.range(..=key).rev();
        let ((s, base, _), _) = it.clone().next()?;
        if *s != space {
            return None;
        }
        let base = *base;
        // the last entry at or below the key, then larger registers at the same offset
        it.take_while(|((s, o, _), _)| *s == space && *o == base)
            .find(|((_, o, std::cmp::Reverse(z)), _)| o + u64::from(*z) >= off + u64::from(size))
            .map(|((_, o, std::cmp::Reverse(z)), name)| (name.as_str(), *o, *z))
    }

    /// `SleighBase::getExactRegisterName` as a test: a register is exactly this range.
    pub(crate) fn exact_register(&self, space: u32, off: u64, size: u32) -> bool {
        self.registers.contains_key(&(space, off, std::cmp::Reverse(size)))
    }

    /// Port of `LoadImageBfd::loadFill`: `buf.len()` bytes from `addr`, which must be loaded;
    /// past it the read goes on into later sections, and bytes no section holds are zero.
    /// `None` when `addr` itself is not loaded (`DataUnavailError`).
    pub(crate) fn fill_bytes(&self, addr: u64, buf: &mut [u8]) -> Option<()> {
        let byte = |a: u64| {
            // ELF: bfd reads a section without contents (`.bss`) as zeros (LoadImageBfd::loadFill)
            let len = |s: &crate::analysis::Section| if self.image.is_elf() { s.data.len() } else { loaded_len(s) };
            let s = self.image.sections.iter().find(|s| s.addr <= a && ((a - s.addr) as usize) < len(s))?;
            s.data.get((a - s.addr) as usize).copied()
        };
        buf[0] = byte(addr)?;
        for (i, b) in buf.iter_mut().enumerate().skip(1) {
            *b = byte(addr + i as u64).unwrap_or(0);
        }
        Some(())
    }

    /// The bytes of the loaded image from `addr` on, as the instruction decoder reads them.
    pub(crate) fn bytes_at(&self, addr: u64) -> Option<&[u8]> {
        let sec = self.image.block_of(addr)?;
        sec.data.get((addr - sec.addr) as usize..)
    }
}

/// The laned register records (`Architecture::decodeRegisterData` part): each `.pspec`
/// register with `vector_lane_sizes` adds its lane sizes to the record of its size.
fn laned_records(sleigh: &Sleigh, names: &SleighNames) -> Result<Vec<transform::LanedRegister>> {
    let mut by_size: BTreeMap<u32, u32> = BTreeMap::new();
    for (name, sizes) in &sleigh.laned {
        let (_, _, size) = names.register(name)?;
        if sizes.is_empty() {
            continue; // `Architecture::decodeRegisterData` skips an empty attribute
        }
        let reg = transform::LanedRegister::parse(size, sizes)?;
        *by_size.entry(size).or_default() |= reg.mask;
    }
    Ok(by_size.into_iter().map(|(whole_size, mask)| transform::LanedRegister { whole_size, mask }).collect())
}

/// Port of `IfcParseLine` (`parse_C`): a C declaration. Types (`struct`, `union`, `enum`,
/// `typedef`) join the architecture's types; an `extern` function declaration locks the prototype
/// of the function `find` names (`FuncProto::setPieces`).
pub fn parse_line(arch: &mut Arch, text: &str, find: &dyn Fn(&str) -> Option<u64>) -> Result<()> {
    let ptr_size = arch.spec.stack_pointer.2;
    match cparse::parse_line(&mut arch.types, text, ptr_size)? {
        cparse::Decl::Type(_) => Ok(()),
        cparse::Decl::Function { name, model, output, inputs, dotdotdot } => {
            let addr = find(&name).ok_or_else(|| LowlevelError(format!("Unknown function name: {name}")))?;
            let proto = locked::lock_prototype(arch, model.as_deref(), (String::new(), output), inputs, dotdotdot)?;
            match arch.functions.get_mut(&addr) {
                Some(f) => f.proto = proto,
                None => return err(format!("Unknown function name: {name}")),
            }
            Ok(())
        }
    }
}

/// A function declaration as `parse line extern` reads it (`[<model>] <type> <name>(<params>)`,
/// the name not looked up), as a locked prototype.
fn parse_proto(arch: &mut Arch, text: &str) -> Result<fspec::FuncProto> {
    let ptr_size = arch.spec.stack_pointer.2;
    match cparse::parse_line(&mut arch.types, &format!("extern {text};"), ptr_size)? {
        cparse::Decl::Function { model, output, inputs, dotdotdot, .. } => {
            locked::lock_prototype(arch, model.as_deref(), (String::new(), output), inputs, dotdotdot)
        }
        cparse::Decl::Type(_) => err(format!("{text}: not a function declaration")),
    }
}

/// `parse_type`: a variable declaration (`int4 *x`, `char buf[16]`), its name and data-type.
// lean: read as the one parameter of a function declaration, which has the same grammar
fn parse_var_decl(arch: &mut Arch, text: &str) -> Result<(String, types::TypeId)> {
    let ptr_size = arch.spec.stack_pointer.2;
    match cparse::parse_line(&mut arch.types, &format!("extern void f({text});"), ptr_size)? {
        cparse::Decl::Function { mut inputs, dotdotdot: false, .. } if inputs.len() == 1 => Ok(inputs.remove(0)),
        _ => err(format!("{text}: not a variable declaration")),
    }
}

/// The store's `proto` record (and what `retype` of a parameter commits): the function at
/// `entry` has the locked prototype of the declaration.
pub fn lock_function(arch: &mut Arch, entry: u64, decl: &str) -> Result<()> {
    let proto = parse_proto(arch, decl)?;
    match arch.functions.get_mut(&entry) {
        Some(f) => f.proto = proto,
        None => return err(format!("no function at 0x{entry:x}")),
    }
    Ok(())
}

/// The store's `local` record and `map address` on a stack address (`IfcMapaddress` with a
/// current function): a name- and type-locked local at the stack offset, declared `<type> <name>`.
pub(crate) fn locked_local(arch: &mut Arch, offset: u64, decl: &str) -> Result<locked::LockedLocal> {
    let (name, ty) = parse_var_decl(arch, decl)?;
    if name.is_empty() || arch.types.size(ty) == 0 {
        return err(format!("{decl}: a local needs a name and a data-type with a size"));
    }
    Ok(locked::LockedLocal { offset, ty, name })
}

/// What `retype` commits: the function's locked prototype as a declaration, or a locked local
/// at a stack offset declared `<type> <name>`.
#[derive(Debug, PartialEq)]
pub enum Retype {
    Proto(String),
    Local(u32, String),
}

/// The variable `var` of the decompiled function takes the data-type `ty`, as Ghidra commits
/// it: a parameter as the recovered signature with that one type changed, locked (the storage
/// comes from the model again, so a signature the model does not give back fails); a stack
/// local as a locked symbol. Returns the record and the variable names it carries. A local in a
/// register or a temporary is not ported.
pub fn retype(fd: &Funcdata, arch: &mut Arch, fname: &str, var: &str, ty: &str) -> Result<(Retype, Vec<String>)> {
    use fspec::Storage;
    use varnode::Space;
    let Some(sym) = fd.symtab.find_first_by_name(scope::LOCAL, var) else {
        return err(format!("retype: the function has no variable {var}"));
    };
    let decl = format!("{ty} {var}");
    parse_var_decl(arch, &decl)?;
    let params = fd.symtab.category(scope::LOCAL, 0);
    if !params.contains(&sym) {
        let s = fd.symtab.symbol(sym);
        let [e] = s.entries.as_slice() else {
            return err(format!("retype: {var} is not one stack variable: not ported"));
        };
        if e.space != Space::Stack || !s.flags.addr_tied {
            return err(format!("retype: {var} is a local outside the stack (a register or a temporary): not ported"));
        }
        let off = u32::try_from(e.offset).map_err(|_| LowlevelError(format!("retype: {var} is beyond 32 bits")))?;
        return Ok((Retype::Local(off, decl), vec![var.to_string()]));
    }
    let (mut decls, mut names) = (Vec::new(), Vec::new());
    for &p in &params {
        let s = fd.symtab.symbol(p);
        let t = s.ty.ok_or_else(|| LowlevelError(format!("retype: parameter {} has no data-type", s.name)))?;
        decls.push(if p == sym { decl.clone() } else { format!("{} {}", fd.types.print_raw(t), s.name) });
        names.push(s.name.clone());
    }
    if fd.proto.locked.as_ref().is_some_and(|l| l.dotdotdot) {
        decls.push("...".to_string());
    }
    let out = match (fd.proto.locked_output(), fd.proto.out_param) {
        (Some(o), _) => fd.types.print_raw(o.ty),
        (None, Some((_, _, t))) => fd.types.print_raw(t),
        (None, None) => "void".to_string(),
    };
    let models = &arch.spec.models;
    let model = models.get(fd.proto.model.unwrap_or(models.default)).name.clone();
    let text = format!("{model} {out} {fname}({})", decls.join(","));
    // the declaration must give the signature back: each parameter where it is, and each one
    // but the retyped with the data-type it has
    let proto = parse_proto(arch, &text)?;
    if let Some(why) = proto.unread {
        return err(format!("retype: `{text}`: {why}"));
    }
    let inputs = proto.locked.as_ref().map_or(&[][..], |l| &l.inputs[..]);
    for (i, &p) in params.iter().enumerate() {
        let s = fd.symtab.symbol(p);
        let same = match (inputs.get(i), s.entries.first()) {
            (Some(l), Some(e)) => {
                let at = match l.storage {
                    Some(Storage::Stack { offset, size }) => (Space::Stack, offset, size),
                    Some(Storage::Space { space, offset, size }) => (Space::Sleigh(space), offset, size),
                    _ => return err(format!("retype: `{text}`: a parameter without plain storage: not ported")),
                };
                (e.space, e.offset) == (at.0, at.1)
                    && (p == sym
                        || e.size == at.2 && s.ty.map(|t| fd.types.print_raw(t)) == Some(arch.types.print_raw(l.ty)))
            }
            _ => false,
        };
        if !same {
            return err(format!(
                "retype: `{text}` does not give parameter {} the storage and data-type it has: not ported",
                i + 1
            ));
        }
    }
    Ok((Retype::Proto(text), names))
}

/// The edits of the project store (`crate::store`, the console's `rename`, `comment` and
/// `retype`) as the decompiler takes them.
///
/// Renames the variable `from` of the decompiled function's local scope to `to` (`IfcRename`);
/// false when it has no variable `from`. A name taken in the scope is an error.
pub fn rename_variable(fd: &mut Funcdata, from: &str, to: &str) -> Result<bool> {
    let Some(sym) = fd.symtab.find_first_by_name(scope::LOCAL, from) else { return Ok(false) };
    if fd.symtab.find_first_by_name(scope::LOCAL, to).is_some() {
        return err(format!("rename: {to} is already a variable of the function"));
    }
    fd.symtab.rename_symbol(sym, to);
    Ok(true)
}

/// A user's comment at `addr`: a pre comment of the listing (`user2`), which `print C` shows.
pub fn add_comment(fd: &mut Funcdata, addr: u64, text: &str) {
    fd.listing_comments.push(facts::ListingComment { kind: "user2".into(), addr, text: text.into() });
}
