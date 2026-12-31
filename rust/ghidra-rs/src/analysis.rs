//! Function discovery, bodies and references for 32-bit x86 PE images (and ELF x86-64 ones,
//! `Image::from_elf`, and PSP PRX ones, MIPS, `Image::from_prx`), modelled on what
//! Ghidra's auto-analysis produces for the scripts in `main.rs` (ExportFunctions, ExportGaps).
//! Every executable section is disassembled; results are reported for `.text`. See rust/README.md "Analysis" for what is and isn't covered.
//!
//! This file holds what the loaders and the analyzers share: an instruction (`Ins`), the
//! state of a run (`Analysis`) and a few helpers. Each loader and each analyzer is a module of
//! its own under `analysis/`; rust/README.md "Layout" has the map.

mod address_tables;
pub(crate) mod arm;
pub mod classes;
pub mod constprop;
mod disasm;
mod driver;
pub mod elf;
mod functions;
pub mod hex;
pub(crate) mod hooks;
mod image;
pub mod macho;
mod noreturn;
mod operands;
pub(crate) mod param_id;
mod patterns;
pub(crate) mod pe;
mod plt_thunks;
mod propagate;
mod prx;
mod pseudo;
mod purge;
pub mod raw;
mod repair;
pub mod rtti;
mod shared_returns;
mod start_search;
mod switch;
mod thunks;
mod vftables;

pub use disasm::{Fixups, Fold, Mark, Val};
pub use image::{External, Format, Image, Section};
pub(crate) use operands::{ascii_len, utf16_len};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Flow {
    Fall,
    Jump,     // unconditional, direct
    CondJump, // conditional, direct
    JumpInd,
    Call,
    CallInd,
    Return,
}

#[derive(Clone, Debug)]
pub struct Ins {
    pub len: u8,
    pub flow: Flow,
    pub target: Option<u64>,   // direct flow target
    pub slot: Option<u64>,     // memory operand of an indirect call/jump through a constant address
    pub computed: Option<u64>, // code target of another indirect call/jump, from the local fold
    pub refs: Vec<u64>,        // data references: constant addresses inside the image
    pub rw: Vec<u64>,          // a memory operand's READ and WRITE references: `refs` (the rest are DATA) or `load`'s
    pub code_imms: Vec<u64>,   // immediates that point into an executable section
    pub nop: bool,             // no p-code (ENDBR64), which getThunkedAddr steps over
    pub inner: bool,           // a p-code branch inside the instruction (MINSS, CMOVcc): it splits a basic block
    pub load: u8,              // bytes of a LOAD, not a pointer's size, through a folded address: READ in `rw` only
    pub own_refs: bool, // constprop.rs: `refs`, `rw`, `code_imms` and `computed` are its operands' and the walks', not the local fold's
    pub walked: bool,   // Constant Propagation has had it (a walk, or its turn in the analyzer's set)
    pub regs: RegUse,   // what a thunk may hold of it (CreateThunkFunctionCmd.getThunkedAddr)
    pub direct: u8,     // bit k: `rw[k]` is an operand's own address (Java's DEFAULT reference), not a folded one
}

/// The registers an instruction's p-code reads and writes, as CreateThunkFunctionCmd's
/// getThunkedAddr asks them of each instruction it walks (addRegisterUsage,
/// CreateThunkFunctionCmd.java:865-913): up to four events in p-code order, packed in 32
/// bits each (kind, offset, size). A register of one byte is left out: a flag
/// (`allow8bitNonUse`).
// lean: an instruction with more than four events, or with a register past 63 bytes or past
// 16 MiB in the register space, is `BAD` as one with a STORE or a COPY into memory is: no
// thunk holds it. Upgrade: a list of events
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct RegUse([u32; 4]);

impl RegUse {
    /// No thunk holds the instruction; also where its p-code is not known.
    pub const BAD: RegUse = RegUse([u32::MAX; 4]);
    const READ: u32 = 1; // read by an op with a smaller output: the value does not count as used
    const USE: u32 = 2;
    const WRITE: u32 = 3;

    /// `ops`: the instruction's p-code as decoded (`Instruction.getPcode(false)`); `reg`,
    /// `ram`: the register space and the default one.
    pub fn of(ops: &[crate::sleigh::PcodeOp], reg: u32, ram: u32) -> RegUse {
        let mut events: Vec<(u32, u32)> = Vec::new(); // the register (offset and size), the kind
        let wide = |v: &crate::sleigh::Varnode| v.space == reg && v.size > 1;
        let key = |v: &crate::sleigh::Varnode| {
            (v.size <= 63 && v.offset < 1 << 24).then_some((v.offset as u32) << 6 | v.size)
        };
        for op in ops {
            match (op.opc, op.out) {
                (3, _) => return Self::BAD,                                 // a STORE
                (1, Some(out)) if out.space == ram => return Self::BAD,     // a COPY into memory
                (1, Some(out)) if op.ins.first() == Some(&out) => continue, // a COPY onto itself
                _ => {}
            }
            for v in op.ins.iter().filter(|v| wide(v)) {
                let Some(k) = key(v) else { return Self::BAD };
                let kind = if op.out.is_none_or(|o| o.size >= v.size) { Self::USE } else { Self::READ };
                // a read after a read of the same register is that read: the set only grows
                match events.iter_mut().rev().find(|e| e.0 == k) {
                    Some(e) if e.1 != Self::WRITE => e.1 = e.1.max(kind),
                    _ => events.push((k, kind)),
                }
            }
            if let Some(out) = op.out.filter(wide) {
                let Some(k) = key(&out) else { return Self::BAD };
                if events.iter().rev().find(|e| e.0 == k).is_none_or(|e| e.1 != Self::WRITE) {
                    events.push((k, Self::WRITE));
                }
            }
        }
        let mut packed = [0; 4];
        if events.len() > packed.len() {
            return Self::BAD;
        }
        packed.iter_mut().zip(&events).for_each(|(x, e)| *x = e.1 << 30 | e.0);
        RegUse(packed)
    }

    /// addRegisterUsage with the registers `set` and `used` so far (offset, size). False where
    /// the instruction reads a register that nothing set, or is `BAD`.
    pub fn apply(self, set: &mut Vec<(u64, u64)>, used: &mut Vec<(u64, u64)>) -> bool {
        if self == Self::BAD {
            return false;
        }
        for e in self.0 {
            let (kind, v) = (e >> 30, (u64::from(e >> 6 & 0xff_ffff), u64::from(e & 63)));
            match kind {
                0 => break,
                Self::WRITE => {
                    // "we set it, now it needs a new use"
                    if !set.contains(&v) {
                        set.push(v);
                    }
                    used.retain(|u| *u != v);
                }
                _ => {
                    // containsRegister: the register, or its parent, is set.
                    // lean: any set register that holds it, where Java asks the parent alone
                    if !set.iter().any(|s| s.0 <= v.0 && v.0 + v.1 <= s.0 + s.1) {
                        return false;
                    }
                    if kind == Self::USE && !used.contains(&v) {
                        used.push(v);
                    }
                }
            }
        }
        true
    }
}

/// The references the Reference analyzer goes by: every destination, and the destinations a memory
/// operand reads or writes (Ghidra's READ and WRITE references, `hasDataAccessReferences`), not the
/// slot of a computed jump or call (INDIRECTION).
#[derive(Default)]
struct Refs {
    dests: BTreeSet<u64>,
    reads: HashSet<u64>,
}

impl Ins {
    pub fn falls_through(&self) -> bool {
        !matches!(self.flow, Flow::Jump | Flow::JumpInd | Flow::Return)
    }
}

#[derive(Clone)]
pub struct Analysis {
    pub text_start: u64,
    pub text_end: u64,
    code_lo: u64, // span of the executable sections, which `owner` covers
    code_hi: u64,
    pub insns: BTreeMap<u64, Ins>,
    pub tables: HashMap<u64, Vec<u64>>, // switch jump -> case targets
    pub funcs: BTreeSet<u64>,
    pub noreturn: HashSet<u64>, // functions and IAT slots that do not return
    /// Calls of a non-returning function that keep their fallthrough: Java's setNoFallThru
    /// overrides only the calls of the address the no-return analyzer found, so the calls made
    /// before the mark to another thunk of the same function, or to the thunked function, fall
    /// through still (the disassembler overrides the calls it makes later: isNoReturnCall).
    pub fallthru: HashSet<u64>,
    /// The COMPUTED_JUMP references at jumps through a pointer or a register that no switch and no
    /// `Ins::computed` has: the target by the jump (`slot_references`, resolveComputableFlow).
    pub(crate) jump_refs: BTreeMap<u64, u64>,
    /// a second target of such a jump, which a later walk found: Java has two flow references then, and
    /// CreateThunkFunctionCmd takes a jump with more than one for no thunk
    pub(crate) jump_more: BTreeMap<u64, u64>,
    /// the functions a `thunk="true"` start pattern matched at, until the driver makes them thunks
    start_thunks: BTreeSet<u64>,
    /// the functions an edit made at a start pattern (`start_at_made`): whether the pattern's label and its
    /// `noreturn` mark came with the function, and so go with it
    pub(crate) start_made: BTreeMap<u64, (bool, bool)>,
    /// the slots of `Image::imports`, for the thunks through one
    import_slots: HashSet<u64>,
    /// a branch and its delay slot are one instruction here (`Language::delay_slot`)
    delay_slot: bool,
    /// during `run` with a function list: the only functions made
    allowed: Option<std::sync::Arc<HashSet<u64>>>,
    /// during `run`: the functions at the targets of calls are Subroutine References' to make
    /// (`called`), not the disassembly's
    queued: bool,
    /// PIC switch jumps (`pic_switch_table`) whose table, bound or cases were not found.
    pub pic_switch_misses: BTreeSet<u64>,
    /// MIPS: computed jumps (`jr` of a register other than `ra`) `mips_switch_table` found no
    /// table and bound for.
    pub mips_switch_misses: BTreeSet<u64>,
    /// AArch64: the `br` of a switch whose table or bound `aarch64_switch_table` did not find.
    pub aarch64_switch_misses: BTreeSet<u64>,
    /// ARM: the `tbb`/`tbh` of a switch whose bound or cases `arm::switch` did not find.
    pub arm_switch_misses: BTreeSet<u64>,
    /// MIPS: every code address a walk of `propagate` found a `jalr` to call. An instruction
    /// has one `computed`; Java makes a COMPUTED_CALL reference for each value a flow brings
    /// (cases of a switch that set a register and share one `jalr`).
    computed_calls: BTreeSet<u64>,
    /// the COMPUTED_CALL references the walks of constprop.rs made, by the call: all of them, where
    /// `Ins::computed` holds the first. An instruction taken away loses its own
    pub(crate) call_refs: HashMap<u64, BTreeSet<u64>>,
    /// The `<possiblefuncstart/>` matches of the last Function Start Search, for its delayed
    /// task (PossibleDelayedFunctionCreator).
    possible_starts: BTreeSet<u64>,
    /// Function Start Search's code locations (FunctionStartAnalyzer.codeLocations, which it
    /// hands to the analysis manager as protected): Repair Flow Damage clears none of them.
    protected: BTreeSet<u64>,
    /// what the walks of Constant Propagation share (`constprop.rs`); none where the processor's
    /// analyzer is not ported
    conventions: Option<std::sync::Arc<constprop::Conventions>>,
    /// what the PowerPC switch hook keeps between jumps (`hooks::decompiler_switch`)
    pub(crate) decomp_switch: hooks::DecompSwitch,
    /// Function Start Search's breadcrumbs (potentialMatchAddressSetPropertyMap,
    /// FunctionStartAnalyzer.java:241-248): where a `validcode="function"` pattern matched and
    /// no function was; the function variant comes back once one is made (`start_task`).
    pub(crate) start_potential: BTreeSet<u64>,
    /// The labels Function Start Search made, by address (setFunctionLabel, :350-373): the
    /// primary symbol there.
    pub(crate) start_labels: BTreeMap<u64, String>,
    /// The functions a `noreturn` start pattern matched in (func.setNoReturn, :327-329).
    pub(crate) start_noreturn: BTreeSet<u64>,
    pub bodies: BTreeMap<u64, Vec<u64>>, // function -> sorted instruction addresses
    /// Pointer data, slot -> pointer: Create Address Tables' (`disassemble` with constants) and,
    /// on PowerPC, the ELF loader's `.got*` pointers (`Image::elf_pointers`)
    pub table_slots: BTreeMap<u64, u64>,
    /// GCC Exception Handlers' references to code (PowerPC; `gccexcept::frames`), (from, to,
    /// flow): the INDIRECTION references of `.eh_frame_hdr`'s table, a flow type, and the DATA
    /// references of the FDEs' PcBegin fields
    pub frame_refs: Vec<(u64, u64, bool)>,
    /// The pointers in the RTTI analyzer's data (`rtti`): slot -> what it points to
    pub vf_slots: BTreeMap<u64, u64>,
    /// What the RTTI analyzer made (`rtti_analyzer`)
    pub rtti: rtti::Rtti,
    fpu_ip: Option<(u32, u64)>, // FPUInstructionPointer, which x87 constructors set to inst_start
    purge: HashMap<u64, u32>,   // function -> bytes its RETs pop (RET n), where they agree
    /// The purge X86 Function Callee Purge set, by function (`callee_purge`); none is unknown.
    pub callee_purges: HashMap<u64, u32>,
    /// The call fixups of the facts' walks (`call_fixups`; empty otherwise): a direct call to
    /// one runs it in place of the CALL.
    fixups: Fixups,
    reg_space: u32,
    /// the local fold: register and pointer width, the stack pointer's offset, and the
    /// registers a call kills besides it (the default prototype's `<killedbycall>`)
    width: u32,
    sp: u64,
    killed: Vec<u64>,
    /// the default prototype's stackshift where its extrapop is known (x86-64-gcc.cspec: 8); the
    /// PE's `__stdcall` has an unknown one
    stackshift: Option<u32>,
    /// Flow overrides of the project store (`store.rs`), by instruction: CALL_RETURN (true) or
    /// none (false) in place of what `call_return` derives. Empty without a store.
    pub overrides: HashMap<u64, bool>,
    /// Bodies the store sets (inclusive address ranges) in place of the flow from the entry.
    pub fixed_bodies: BTreeMap<u64, Vec<(u64, u64)>>,
    /// Thunk marks of the store: the thunked function, or `None` for "not a thunk".
    pub thunks: HashMap<u64, Option<u64>>,
    /// The thunks CreateFunctionCmd made (`resolve_thunk`): thunk -> thunked function.
    pub thunk_of: BTreeMap<u64, u64>,
    /// AArch64: the thunks of an external function that `plt_thunks` and `pattern_thunk` made:
    /// thunk -> the import slot its PLT entry jumps through.
    pub ext_thunks: HashMap<u64, u64>,
    /// During `run`: the function whose body holds each instruction (Ghidra's bodies do not
    /// overlap); emptied when `run` ends.
    body_owner: HashMap<u64, u64>,
    /// What `run` met that is not ported, one line each, for the caller to print.
    pub warnings: Vec<String>,
    /// decodes of a direct flow whose target is past 32 bits (out of the image), for a warning
    wide_flows: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

/// The x86-64 System V compiler spec of x86:LE:64:default:gcc, read as data at build time
pub(crate) const X86_WIN_CSPEC: &str = include_str!("../../../Ghidra/Processors/x86/data/languages/x86win.cspec");
pub const X86_64_GCC_CSPEC: &str = include_str!("../../../Ghidra/Processors/x86/data/languages/x86-64-gcc.cspec");

/// The compiler spec of AARCH64:LE:64:v8A (`default` in AARCH64.ldefs), read as data at build time
/// The compiler spec of ARM:LE:32:v8 (`default` in ARM.ldefs), read as data at build time
pub(crate) const ARM_CSPEC: &str = include_str!("../../../Ghidra/Processors/ARM/data/languages/ARM.cspec");
pub(crate) const AARCH64_CSPEC: &str = include_str!("../../../Ghidra/Processors/AARCH64/data/languages/AARCH64.cspec");

/// The compiler spec of PowerPC:BE:32:default (`default` in ppc.ldefs), read as data at build time
pub(crate) const PPC32_CSPEC: &str = include_str!("../../../Ghidra/Processors/PowerPC/data/languages/ppc_32.cspec");

/// ElfSymbol.isColdSymbol's pattern `.+\.cold((\.[0-9]+)?)` (ElfSymbol.java:96-98), a whole match.
fn is_cold(name: &str) -> bool {
    let tail = |t: &str| {
        t.is_empty() || t.strip_prefix('.').is_some_and(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()))
    };
    name.match_indices(".cold").any(|(i, _)| i > 0 && tail(&name[i + 5..]))
}

/// A pointer of 4 or 8 bytes in the byte order given.
pub(crate) fn ptr_value(b: &[u8], big_endian: bool) -> Option<u64> {
    match (b.len(), big_endian) {
        (4, false) => Some(u32::from_le_bytes(b.try_into().ok()?).into()),
        (4, true) => Some(u32::from_be_bytes(b.try_into().ok()?).into()),
        (_, false) => Some(u64::from_le_bytes(b.try_into().ok()?)),
        (_, true) => Some(u64::from_be_bytes(b.try_into().ok()?)),
    }
}

/// Disjoint inclusive address ranges (Ghidra's AddressSet, for one space), first -> last.
#[derive(Default)]
struct RangeSet(BTreeMap<u64, u64>);

impl RangeSet {
    fn add(&mut self, mut lo: u64, mut hi: u64) {
        // merge every range that overlaps or touches [lo, hi]
        let touching: Vec<(u64, u64)> = self
            .0
            .range(..=hi.saturating_add(1))
            .rev()
            .take_while(|&(_, &h)| h.saturating_add(1) >= lo)
            .map(|(&l, &h)| (l, h))
            .collect();
        for (l, h) in touching {
            self.0.remove(&l);
            lo = lo.min(l);
            hi = hi.max(h);
        }
        self.0.insert(lo, hi);
    }

    fn remove(&mut self, lo: u64, hi: u64) {
        let hit: Vec<(u64, u64)> =
            self.0.range(..=hi).rev().take_while(|&(_, &h)| h >= lo).map(|(&l, &h)| (l, h)).collect();
        for (l, h) in hit {
            self.0.remove(&l);
            if l < lo {
                self.0.insert(l, lo - 1);
            }
            if h > hi {
                self.0.insert(hi + 1, h);
            }
        }
    }

    fn ranges(&self) -> impl Iterator<Item = (u64, u64)> + '_ {
        self.0.iter().map(|(&l, &h)| (l, h))
    }

    fn contains(&self, a: u64) -> bool {
        self.0.range(..=a).next_back().is_some_and(|(_, &h)| h >= a)
    }
}

impl Analysis {
    pub fn is_text(&self, a: u64) -> bool {
        a >= self.text_start && a < self.text_end
    }

    fn is_code(&self, img: &Image, a: u64) -> bool {
        a >= self.code_lo && a < self.code_hi && img.block_of(a).is_some_and(|s| s.exec) && !img.in_header(a)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::{repair, Analysis, Flow, Image, Ins, RangeSet, Section};
    use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

    #[test]
    fn range_set_add_remove() {
        let mut s = RangeSet::default();
        s.add(10, 20);
        s.add(30, 40);
        s.add(21, 29); // touches both
        assert_eq!(s.ranges().collect::<Vec<_>>(), [(10, 40)]);
        s.remove(15, 35);
        assert_eq!(s.ranges().collect::<Vec<_>>(), [(10, 14), (36, 40)]);
        s.add(0, u64::MAX);
        s.remove(0, 5);
        assert_eq!(s.ranges().collect::<Vec<_>>(), [(6, u64::MAX)]);
    }

    /// An analysis of `insns` alone (no image), with a function at each of `funcs` made in
    /// order as CreateFunctionCmd makes it.
    pub(crate) fn bare(insns: &[(u64, Flow, Option<u64>)], funcs: &[u64]) -> (Analysis, BTreeSet<u64>) {
        let ins = |&(a, flow, target): &(u64, Flow, Option<u64>)| {
            let i = Ins {
                len: 1,
                flow,
                target,
                slot: None,
                computed: None,
                refs: vec![],
                rw: vec![],
                code_imms: vec![],
                nop: false,
                inner: false,
                load: 0,
                own_refs: false,
                walked: false,
                regs: super::RegUse::BAD,
                direct: 0,
            };
            (a, i)
        };
        let mut an = Analysis {
            text_start: 0,
            text_end: 0,
            code_lo: 0,
            code_hi: 0,
            insns: insns.iter().map(ins).collect(),
            tables: HashMap::new(),
            funcs: BTreeSet::new(),
            noreturn: HashSet::new(),
            fallthru: HashSet::new(),
            jump_refs: BTreeMap::new(),
            jump_more: BTreeMap::new(),
            start_thunks: BTreeSet::new(),
            start_made: BTreeMap::new(),
            import_slots: HashSet::new(),
            delay_slot: false,
            allowed: None,
            queued: false,
            pic_switch_misses: BTreeSet::new(),
            mips_switch_misses: BTreeSet::new(),
            aarch64_switch_misses: BTreeSet::new(),
            arm_switch_misses: BTreeSet::new(),
            computed_calls: BTreeSet::new(),
            call_refs: HashMap::new(),
            possible_starts: BTreeSet::new(),
            protected: BTreeSet::new(),
            conventions: None,
            decomp_switch: Default::default(),
            start_potential: BTreeSet::new(),
            start_labels: BTreeMap::new(),
            start_noreturn: BTreeSet::new(),
            bodies: BTreeMap::new(),
            table_slots: BTreeMap::new(),
            frame_refs: Vec::new(),
            vf_slots: BTreeMap::new(),
            rtti: Default::default(),
            fpu_ip: None,
            purge: HashMap::new(),
            callee_purges: HashMap::new(),
            fixups: HashMap::new(),
            reg_space: 0,
            width: 4,
            sp: 0x10,
            killed: vec![0, 4, 8],
            stackshift: None,
            overrides: HashMap::new(),
            fixed_bodies: BTreeMap::new(),
            thunks: HashMap::new(),
            thunk_of: BTreeMap::new(),
            ext_thunks: HashMap::new(),
            body_owner: HashMap::new(),
            warnings: Vec::new(),
            wide_flows: Default::default(),
        };
        let mut changed = BTreeSet::new();
        for &f in funcs {
            an.create_function(f, None, &mut Vec::new(), &mut changed);
        }
        (an, changed)
    }

    #[test]
    fn repair_flow_damage_clears_only_unreferenced_fallthroughs() {
        for protect in [false, true] {
            // 0x10 and 0x20 call the non-returning 0x40; 0x30 jumps to 0x21, so only 0x11..0x12
            // (and the call 0x60 makes from there) is damage
            let (mut an, mut changed) = bare(
                &[
                    (0x10, Flow::Call, Some(0x40)),
                    (0x11, Flow::Call, Some(0x60)),
                    (0x12, Flow::Return, None),
                    (0x20, Flow::Call, Some(0x40)),
                    (0x21, Flow::Fall, None),
                    (0x22, Flow::Return, None),
                    (0x30, Flow::Jump, Some(0x21)),
                    (0x40, Flow::Jump, Some(0x40)),
                    (0x60, Flow::Return, None),
                ],
                &[0x10, 0x20, 0x30, 0x40, 0x60],
            );
            an.noreturn.insert(0x40);
            for f in [0x10, 0x20] {
                an.fixup_body(f, &mut changed);
            }
            an.code_hi = 0x80;
            let mut owner = vec![0u8; 0x80];
            for &a in an.insns.keys() {
                owner[a as usize] = 1;
            }
            let text = Section {
                name: ".text".into(),
                exec: true,
                readonly: true,
                zero_tail: 0,
                addr: 0,
                data: vec![0x90; 0x80],
            };
            let img = Image { sections: vec![text], ..Image::default() };
            let sl = crate::sleigh::Sleigh::load(&crate::sleigh::Sleigh::sla_path("x86")).unwrap();
            let mut counts = repair::RepairCounts::default();
            let found = BTreeSet::from([0x40]);
            let mut p = sl.new_parse();
            let mut cx = repair::Repair::new(&img, &sl, &mut p, &mut owner, None, &mut changed, &mut counts);
            // a location Function Start Search found is protected: nothing behind the call goes
            if protect {
                an.protected.insert(0x11);
                an.repair_flow_damage(&mut cx, &found).unwrap();
                assert!(an.insns.contains_key(&0x11) && an.insns.contains_key(&0x12) && an.bodies.contains_key(&0x60));
                continue;
            }
            let again = an.repair_flow_damage(&mut cx, &found).unwrap();
            assert_eq!(again, BTreeSet::from([0x11, 0x12, 0x60]));
            assert!(an.insns.contains_key(&0x21) && !an.insns.contains_key(&0x11));
            // 0x60 was called from the cleared code only: its function goes (ClearCmd)
            assert!(!an.bodies.contains_key(&0x60) && an.bodies.contains_key(&0x40));
            assert_eq!(owner[0x11..0x13], [0, 0]);
        }
    }
}
