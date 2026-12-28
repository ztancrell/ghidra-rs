//! ConstantPropagationAnalyzer with SymbolicPropogator and VarnodeContext: the constants of a
//! function followed over its flows, and the references they make (docs/ports/constprop.md).
//!
//! `Walk` is one `SymbolicPropogator.flowConstants` with its `VarnodeContext`; `Evaluator` is
//! what a processor's analyzer overrides (`Basic`: none of it, `X86`: X86Analyzer).

use super::propagate::threads;
use super::{Analysis, Fixups, Flow, Format, Image, Ins, Refs};
use crate::abi::{FxMap, FxSet};
use crate::lang::CallRules;
use crate::sleigh::{Parse, PcodeOp, Sleigh, Varnode};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::hash::Hash;
use std::rc::Rc;

/// SymbolicPropogator.MAX_EXTRA_INSTRUCTION_FLOW and MAX_EXACT_INSTRUCTIONS
const MAX_EXTRA_INSTRUCTION_FLOW: u32 = 16;
const MAX_EXACT_INSTRUCTIONS: u32 = 100;
/// the analyzer's minStoreLoadRefAddress
const MIN_STORE_LOAD: u64 = 4;

/// The type of a reference the walk makes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RefKind {
    Read,
    Write,
    Data,
    Param,
    ComputedCall,
    ComputedJump,
}

impl RefKind {
    fn is_flow(self) -> bool {
        matches!(self, RefKind::ComputedCall | RefKind::ComputedJump)
    }
}

/// A reference of the walk: the instruction, its target and its type.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ConstRef {
    pub from: u64,
    pub to: u64,
    pub kind: RefKind,
    /// `to` is an import slot, and the target the external function bound to it
    pub external: bool,
    /// the bytes of a LOAD through an address, 0 for any other reference
    pub load: u32,
}

/// The address space of a value (VarnodeContext's `OffsetAddressFactory`).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Sp {
    Const,
    /// "SuspectConst": a constant that makes no known reference
    Suspect,
    Ram,
    Reg,
    Uniq,
    /// BAD_ADDRESS: no value
    Bad,
    /// "(Bad Address Offset)": no value, plus an offset
    BadOffset,
    /// the external address of an import slot
    External,
    /// a register's unknown value plus an offset: the register's (offset, size), and the
    /// instruction that left it unknown; none for its value at the start of the walk
    Symbol(u64, u32, Option<u64>),
}

impl Sp {
    /// isSymbolicSpace: a space of TYPE_SYMBOL
    fn symbolic(self) -> bool {
        matches!(self, Sp::Bad | Sp::BadOffset | Sp::Symbol(..))
    }
}

/// A Varnode that stands for a value: a constant, a register itself (its unknown value), or an
/// offset into a symbolic space.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Val {
    sp: Sp,
    off: u64,
    size: u32,
}

const BAD: Val = Val { sp: Sp::Bad, off: 0, size: 0 };

impl Val {
    /// createConstantVarnode: the offset keeps its 64 bits, but for a byte
    fn constant(off: u64, size: u32) -> Val {
        Val { sp: Sp::Const, off: if size == 1 { off & 0xff } else { off }, size }
    }

    /// isConstant: a plain or a suspect constant
    fn constant_value(self) -> Option<u64> {
        matches!(self.sp, Sp::Const | Sp::Suspect).then_some(self.off)
    }

    /// the constant's sign extended from the value's size (none past 8 bytes)
    fn sign_extended(self) -> Val {
        Val { off: sign_extend(self.off, self.size), ..self }
    }
}

fn sign_extend(v: u64, size: u32) -> u64 {
    if (1..8).contains(&size) {
        let shift = 64 - 8 * size;
        ((v << shift) as i64 >> shift) as u64
    } else {
        v
    }
}

/// `0xffffffffffffffffL >>> ((8 - size) * 8)`, with Java's shift distance modulo 64
fn size_mask(size: u32) -> u64 {
    u64::MAX.wrapping_shr(8u32.wrapping_sub(size).wrapping_mul(8))
}

/// A map that can go back to an earlier state. Java stacks a new map on the old ones at each
/// fork of the flow; the saved states are taken last in, first out, so undoing the changes since
/// the fork gives the same state.
struct Journal<K, V> {
    map: FxMap<K, V>,
    undo: Vec<(K, Option<V>)>,
}

impl<K: Copy + Eq + Hash, V: Copy> Journal<K, V> {
    fn new() -> Self {
        Journal { map: FxMap::default(), undo: Vec::new() }
    }

    fn insert(&mut self, k: K, v: V) {
        self.undo.push((k, self.map.insert(k, v)));
    }

    fn rollback(&mut self, mark: usize) {
        for (k, old) in self.undo.drain(mark..).rev() {
            match old {
                Some(v) => self.map.insert(k, v),
                None => self.map.remove(&k),
            };
        }
    }
}

/// getMemoryValue: the value of `size` bytes put together from the ones stored; every byte must
/// be there. Constant bytes make a constant, any other value must have been stored whole.
/// lean: two equal values stored apart count as one (Java compares the objects). It takes a read
/// across both. Upgrade: a number for each store in `Val`
fn assemble(size: u32, signed: bool, big: bool, byte: impl Fn(u64) -> Option<Val>) -> Option<Val> {
    let first = byte(0)?;
    let constant = first.sp == Sp::Const;
    if !constant && first.size != 0 && first.size != size {
        return None;
    }
    let mut value = 0u64;
    for i in 0..size {
        let b = byte(u64::from(i))?;
        if b.sp != first.sp || !constant && b != first {
            return None;
        }
        value |= b.off.wrapping_shl(8 * if big { size - i - 1 } else { i });
    }
    if constant {
        return Some(Val::constant(if signed { sign_extend(value, size) } else { value }, size));
    }
    Some(if signed && first.size != 0 { first.sign_extended() } else { first })
}

/// putMemoryValue: a constant is stored as its bytes, any other value whole at every byte.
fn scatter(size: u32, value: Val, big: bool, mut put: impl FnMut(u64, Val)) {
    for i in 0..size {
        let v = if size > 1 && value.sp == Sp::Const {
            Val::constant(value.off.wrapping_shr(8 * if big { size - i - 1 } else { i }), 1)
        } else {
            value
        };
        put(u64::from(i), v);
    }
}

/// A p-code varnode as a value, or as the place of one.
fn to_val(v: &Varnode, code: u32, uniq: u32) -> Val {
    let sp = match v.space {
        0 => return Val::constant(v.offset, v.size),
        s if s == code => Sp::Ram,
        s if s == uniq => Sp::Uniq,
        _ => Sp::Reg,
    };
    Val { sp, off: v.offset, size: v.size }
}

/// What a processor's constant analyzer overrides (ConstantPropagationContextEvaluator).
pub trait Evaluator: Sync {
    /// evaluateContext, after the p-code of the instruction at `at`; `bytes` are its bytes
    fn evaluate_context(&self, _walk: &mut Walk, _at: u64, _bytes: &[u8]) {}

    /// evaluateReference, before the base class's own checks: whether a flow reference may go to
    /// `to`. `mapped`: a memory block or an external function is there
    fn allows_flow(&self, _to: Option<u64>, _mapped: bool) -> bool {
        true
    }
}

/// ConstantPropagationAnalyzer itself, for a processor no other analyzer claims (AArch64).
pub struct Basic;

impl Evaluator for Basic {}

/// X86Analyzer.
pub struct X86;

impl Evaluator for X86 {
    /// The address a LEA makes is a DATA reference where it is past 4096 and in memory, and its
    /// operand has no reference yet.
    fn evaluate_context(&self, walk: &mut Walk, at: u64, bytes: &[u8]) {
        let prefixes =
            bytes.iter().take_while(|b| matches!(b, 0x26 | 0x2e | 0x36 | 0x3e | 0x64..=0x67 | 0xf0 | 0xf2 | 0xf3));
        let narrow = prefixes.clone().any(|&b| b == 0x66);
        let mut op = &bytes[prefixes.count()..];
        let long = walk.an.width == 8;
        let rex = op.first().copied().filter(|b| long && b & 0xf0 == 0x40).unwrap_or(0);
        op = &op[usize::from(rex != 0)..];
        let &[0x8d, modrm, ..] = op else { return };
        let number = u64::from(modrm >> 3 & 7 | (rex & 4) << 1);
        let size = if rex & 8 != 0 {
            8
        } else if narrow {
            2
        } else {
            4
        };
        // the general registers lie one after the other from 0, R8 to R15 from 0x80 (ia.sinc)
        let off = if number < 8 { number * u64::from(walk.an.width) } else { 0x80 + (number - 8) * 8 };
        let reg = Val { sp: Sp::Reg, off, size };
        let Some(v) = walk.value(reg, false, false).and_then(Val::constant_value) else { return };
        let to = walk.truncate(v);
        if !(0..=4096).contains(&(v as i64)) && walk.mapped(to) && !walk.refs.iter().any(|r| r.from == at) {
            walk.refs.push(ConstRef { from: at, to, kind: RefKind::Data, external: false, load: 0 });
        }
    }

    /// "don't allow flow references to locations not in memory if the location is not external"
    fn allows_flow(&self, _to: Option<u64>, mapped: bool) -> bool {
        mapped
    }
}

/// What the walks of one analysis share: the registers of the language and the default calling
/// convention of its compiler spec.
pub struct Conventions {
    evaluator: &'static dyn Evaluator,
    /// register (offset, size) -> the smallest register around it (Register.getParentRegister)
    registers: HashMap<(u64, u32), Option<(u64, u32)>>,
    /// the registers the first eight pointer-sized parameters take
    params: Vec<(u64, u32)>,
    /// the register of a returned pointer, then the ones a call kills
    killed: Vec<(u64, u32)>,
    /// registers with a value at every entry: the tracked set of the `.pspec` (DF), and the
    /// FS_OFFSET of the TEB analyzer on a 32-bit PE
    initial: Vec<((u64, u32), u64)>,
    /// the call fixups of the compiler spec: the fixup of each target name, and its p-code
    fixup_names: HashMap<String, String>,
    fixup_pcode: HashMap<String, Vec<PcodeOp>>,
}

impl Conventions {
    pub(super) fn new(img: &Image, sl: &Sleigh, evaluator: &'static dyn Evaluator) -> Result<Conventions, String> {
        let list = sl.registers().1;
        let reg = |name: &str| list.iter().find(|r| r.0 == name).map(|r| (r.1, r.2));
        let known = |name: &str| reg(name).ok_or_else(|| format!("constant propagation: no register {name}"));
        let mut spans: Vec<(u64, u32)> = list.iter().map(|r| (r.1, r.2)).collect();
        spans.sort_unstable();
        spans.dedup();
        let around = |&(off, size): &(u64, u32)| {
            let holds = |r: &&(u64, u32)| r.1 > size && r.0 <= off && off + u64::from(size) <= r.0 + u64::from(r.1);
            spans.iter().filter(holds).min_by_key(|r| r.1).copied()
        };
        let registers = spans.iter().map(|r| (*r, around(r))).collect();
        let (mut params, mut killed) = (Vec::new(), Vec::new());
        match img.lang.call_rules {
            // x86win.cspec's `__stdcall`: every parameter on the stack
            CallRules::X86Win => {
                for name in ["EAX", "ECX", "EDX", "ST0", "ST1"] {
                    killed.push(known(name)?);
                }
            }
            CallRules::Cspec(text) => {
                let name = img.lang.cspec;
                let root = crate::xml::parse(text).map_err(|e| format!("{name}: {e}"))?;
                let proto = root.kid("default_proto").and_then(|d| d.kid("prototype"));
                let proto = proto.ok_or_else(|| format!("{name}: no default prototype"))?;
                // the registers of the entries for any data-type, not those for floats or for
                // the address of a hidden return value
                let entries = |side: &str| -> Result<Vec<(u64, u32)>, String> {
                    let entries = proto.kid(side).into_iter().flat_map(|k| k.kids_named("pentry"));
                    entries
                        .filter(|e| e.attr("metatype").is_none() && e.attr("storage").is_none())
                        .filter_map(|e| e.kid("register")?.attr("name"))
                        .map(known)
                        .collect()
                };
                params = entries("input")?;
                params.truncate(8);
                killed.extend(entries("output")?.first());
                for r in proto.kid("killedbycall").into_iter().flat_map(|k| k.kids_named("register")) {
                    killed.push(known(r.attr("name").unwrap_or_default())?);
                }
            }
            CallRules::Named(names) => {
                for name in names {
                    killed.push(known(name)?);
                }
            }
        }
        let mut initial = Vec::new();
        initial.extend(reg("DF").map(|r| (r, 0)));
        if img.format == Format::Pe && img.lang.ptr_size == 4 {
            initial.extend(reg("FS_OFFSET").map(|r| (r, crate::factsout::TEB.0)));
        }
        let cspec = match img.lang.call_rules {
            CallRules::X86Win => Some(super::X86_WIN_CSPEC),
            CallRules::Cspec(text) => Some(text),
            CallRules::Named(_) => None,
        };
        let fixup_names = cspec.map(crate::factsout::callfixups).unwrap_or_default();
        let fixup_pcode = cspec.map(|c| crate::decomp::callfixup_pcode(sl, c)).transpose().map_err(|e| e.0)?;
        let fixup_pcode = fixup_pcode.unwrap_or_default();
        Ok(Conventions { evaluator, registers, params, killed, initial, fixup_names, fixup_pcode })
    }
}

/// How the flow reached a saved state (SavedFlowState.flowType).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Reached {
    Start,
    Fall,
    Jump,
    CondJump,
}

/// SavedFlowState: a flow to follow later, and the state it starts with.
struct Saved {
    reached: Reached,
    from: u64,
    to: u64,
    /// the p-code op to go on with, inside the instruction at `to`
    index: usize,
    /// the instructions run since the path hit visited code
    extra: Option<u32>,
    values: usize,
    last_set: usize,
    uniq: FxMap<u64, Val>,
}

struct Decoded {
    ops: Rc<[PcodeOp]>,
    len: u64,
}

/// What the walks of one batch go by besides the listing.
pub(super) struct Shared<'a> {
    conv: &'a Conventions,
    /// the call fixups installed by now
    fixups: Fixups,
    /// the purge X86 Function Callee Purge has set by now, by entry
    purges: HashMap<u64, u32>,
    /// the functions that do not return
    noreturn: &'a HashSet<u64>,
}

/// The listing a batch may add to: `Analysis::descend`'s state, and the references the Reference
/// analyzer goes by.
pub(super) struct Listing<'a> {
    pub p: &'a mut Parse,
    pub owner: &'a mut [u8],
    pub refs: &'a mut Refs,
    pub noreturn: &'a HashSet<u64>,
    /// the instructions decoded at the computed targets
    pub log: Vec<u64>,
}

/// What a walk that stops for the disassembly of a computed target, to start again, remembers.
#[derive(Default)]
struct Seen {
    /// the addresses where it found no instruction: SymbolicPropogator's caches keep the miss, so
    /// it does not see the code that a computed jump brings there later
    missed: FxSet<u64>,
    /// the targets it stopped for
    tried: FxSet<u64>,
    /// the one it stopped for now
    stop: Option<u64>,
}

/// One walk: SymbolicPropogator and its VarnodeContext.
pub struct Walk<'a> {
    an: &'a Analysis,
    img: &'a Image,
    sl: &'a Sleigh,
    shared: &'a Shared<'a>,
    parse: Parse,
    decoded: FxMap<u64, Option<Rc<Decoded>>>,
    /// regVals and memoryVals, a value a byte
    values: Journal<(Sp, u64), Val>,
    /// lastSet: where a location was last set, by (space, offset, size)
    last_set: Journal<(Sp, u64, u32), u64>,
    /// tempVals: the registers the current instruction set
    temp: FxMap<u64, Val>,
    uniq: FxMap<u64, Val>,
    current: u64,
    stack: Vec<Saved>,
    visited: FxSet<u64>,
    refs: Vec<ConstRef>,
    /// for a walk that may disassemble on its way
    seen: Option<Seen>,
}

impl<'a> Walk<'a> {
    fn new(an: &'a Analysis, img: &'a Image, sl: &'a Sleigh, shared: &'a Shared<'a>) -> Walk<'a> {
        Walk {
            an,
            img,
            sl,
            shared,
            parse: sl.new_parse(),
            decoded: FxMap::default(),
            values: Journal::new(),
            last_set: Journal::new(),
            temp: FxMap::default(),
            uniq: FxMap::default(),
            current: 0,
            stack: Vec::new(),
            visited: FxSet::default(),
            refs: Vec::new(),
            seen: None,
        }
    }

    /// getInstructionAt, by the cache
    fn instruction(&mut self, at: u64) -> Option<&'a Ins> {
        let an = self.an;
        let Some(seen) = &mut self.seen else { return an.insns.get(&at) };
        let i = an.insns.get(&at).filter(|_| !seen.missed.contains(&at));
        if i.is_none() {
            seen.missed.insert(at);
        }
        i
    }

    /// Whether the walk stops: it made a flow reference to undefined bytes.
    fn stopped(&self) -> bool {
        self.seen.as_ref().is_some_and(|s| s.stop.is_some())
    }

    fn call_return(&self, at: u64, i: &Ins) -> bool {
        self.an.call_return_by(at, i, self.shared.noreturn, |t| self.an.bodies.contains_key(&t))
    }

    /// flowConstants from `start` over the addresses `inside` accepts: the references made, and
    /// the instructions visited.
    pub(crate) fn run(mut self, start: u64, inside: impl Fn(u64) -> bool) -> (Vec<ConstRef>, FxSet<u64>) {
        self.follow(start, inside);
        (self.refs, self.visited)
    }

    fn follow(&mut self, start: u64, inside: impl Fn(u64) -> bool) {
        self.current = start;
        for &((off, size), v) in &self.shared.conv.initial {
            self.put(Val { sp: Sp::Reg, off, size }, Some(Val::constant(v, size)));
        }
        self.settle(false);
        self.push(Reached::Start, start, start, 0, None);
        let mut edges: HashMap<u64, HashSet<Option<u64>>> = HashMap::new();
        while let Some(flow) = self.stack.pop() {
            self.values.rollback(flow.values);
            self.last_set.rollback(flow.last_set);
            self.uniq = flow.uniq;
            self.temp.clear();
            let mut at = flow.to;
            // a jump to another function is a call ("handle jump as if it were a call")
            if flow.reached == Reached::Jump {
                if let Some(body) = self.an.bodies.get(&at).filter(|b| b.binary_search(&start).is_err()) {
                    debug_assert!(!body.is_empty());
                    self.current = at;
                    self.call_effects(flow.from, Some(at), false);
                    continue;
                }
            }
            let mut extra = flow.extra;
            let from = (flow.reached != Reached::Start).then_some(flow.from);
            let seen = edges.contains_key(&at);
            if !edges.entry(at).or_default().insert(from) {
                continue; // already flowed here from there
            }
            if seen || self.visited.contains(&at) {
                extra = extra.or(Some(0));
            }
            let (mut popped, mut index) = (true, flow.index);
            let (mut same, mut last_bytes): (u32, &[u8]) = (0, &[]);
            loop {
                self.current = at;
                if !self.visited.contains(&at) {
                    extra = None;
                }
                if !inside(at) {
                    break;
                }
                let Some(ins) = self.instruction(at) else { break };
                let Some(code) = self.decode(at) else { break };
                let img = self.img;
                let Some(bytes) =
                    img.block_of(at).and_then(|s| s.data[(at - s.addr) as usize..].get(..code.len as usize))
                else {
                    break;
                };
                // checkSameInstructionRun
                // lean: Java compares the prototype first, which lets a run be two longer
                same = if bytes == last_bytes { same + 1 } else { 0 };
                last_bytes = bytes;
                if same > MAX_EXACT_INSTRUCTIONS + 1 {
                    break;
                }
                let go_on = self.apply(at, ins, &code, std::mem::take(&mut index), extra);
                if self.stopped() {
                    return;
                }
                self.shared.conv.evaluator.evaluate_context(self, at, bytes);
                let overridden = self.call_return(at, ins);
                if self.visited.contains(&at) && !popped {
                    let n = extra.map_or(0, |n| n + 1);
                    extra = Some(n);
                    if n >= MAX_EXTRA_INSTRUCTION_FLOW || overridden || matches!(ins.flow, Flow::Call | Flow::CallInd) {
                        break;
                    }
                }
                self.visited.insert(at);
                popped = false;
                if !go_on || !ins.falls_through() || overridden {
                    break;
                }
                at += code.len;
            }
        }
    }

    /// new SavedFlowState: the state is what the settled values are now; the temporaries go with
    /// it only into the middle of an instruction.
    fn push(&mut self, reached: Reached, from: u64, to: u64, index: usize, extra: Option<u32>) {
        let uniq = if index != 0 { self.uniq.clone() } else { FxMap::default() };
        let (values, last_set) = (self.values.undo.len(), self.last_set.undo.len());
        self.stack.push(Saved { reached, from, to, index, extra, values, last_set, uniq });
    }

    fn decode(&mut self, at: u64) -> Option<Rc<Decoded>> {
        if let Some(d) = self.decoded.get(&at) {
            return d.clone();
        }
        let d = self.img.block_of(at).and_then(|s| {
            let len = self.sl.decode(&mut self.parse, at, &s.data[(at - s.addr) as usize..]).ok()?;
            let ops = self.sl.pcode(&self.parse).ok()?;
            Some(Rc::new(Decoded { ops: ops.into(), len: len as u64 }))
        });
        self.decoded.insert(at, d.clone());
        d
    }

    // ------------------------------------------------------------ VarnodeContext

    fn varnode(&self, v: &Varnode) -> Val {
        to_val(v, self.sl.code_space(), self.sl.uniq_space())
    }

    /// getTruncatedAddress in a space as wide as a pointer
    fn truncate(&self, off: u64) -> u64 {
        off & size_mask(self.img.lang.ptr_size)
    }

    /// createVarnode
    fn create(&self, off: u64, sp: Sp, size: u32) -> Val {
        match sp {
            Sp::Const => Val::constant(off, size),
            Sp::Suspect => Val { sp, off, size },
            Sp::Bad => Val { size, ..BAD },
            // a symbolic space is as wide as its register, and at least as a pointer
            Sp::Symbol(_, width, None) if width > self.img.lang.ptr_size => {
                Val { sp, off: off & size_mask(width.min(8)), size }
            }
            _ => Val { sp, off: self.truncate(off), size },
        }
    }

    /// Whether a block of the program holds `a`: the image's, the EXTERNAL block of an ELF or the
    /// TEB of a 32-bit PE.
    fn mapped(&self, a: u64) -> bool {
        let teb = crate::factsout::TEB;
        self.img.block_of(a).is_some()
            || self.img.external_block.is_some_and(|(lo, hi)| (lo..=hi).contains(&a))
            || self.img.format == Format::Pe && self.img.lang.ptr_size == 4 && (teb.0..teb.0 + teb.1).contains(&a)
    }

    /// getValue; `evaluated`: with the evaluator, whose unknownValue has no value, so that an
    /// unknown location other than a temporary or memory stands for itself
    fn value(&self, v: Val, signed: bool, evaluated: bool) -> Option<Val> {
        let big = self.img.lang.big_endian;
        match v.sp {
            Sp::Const | Sp::Suspect => Some(v),
            Sp::Uniq => {
                assemble(v.size, signed, big, |i| self.uniq.get(&(v.off + i)).copied()).filter(|r| r.sp != Sp::Bad)
            }
            Sp::Reg => {
                if let Some(r) = assemble(v.size, signed, big, |i| self.temp.get(&(v.off + i)).copied()) {
                    return Some(r).filter(|r| r.sp != Sp::Bad);
                }
                match assemble(v.size, signed, big, |i| self.values.map.get(&(Sp::Reg, v.off + i)).copied()) {
                    // "-1 and zero constants pulled from a register are suspect"
                    Some(r) if r.sp == Sp::Const && matches!(r.off, 0 | u64::MAX) => Some(Val { sp: Sp::Suspect, ..r }),
                    Some(r) if r.sp != Sp::Bad => Some(r),
                    _ => Some(v),
                }
            }
            // "don't ever trust a load from memory location 0/-1 even if we wrote it"
            Sp::Ram if matches!(v.off, 0 | u64::MAX) => None,
            Sp::Ram | Sp::Symbol(..) | Sp::Bad | Sp::BadOffset => {
                let byte = |i| self.values.map.get(&(v.sp, self.truncate(v.off.wrapping_add(i)))).copied();
                if let Some(r) = assemble(v.size, signed, big, byte) {
                    let flag = v.sp.symbolic() && matches!(r.constant_value(), Some(0 | u64::MAX));
                    return (!flag).then_some(r);
                }
                if v.sp.symbolic() {
                    return None;
                }
                self.loaded(v, signed)
            }
            Sp::External => evaluated.then_some(v),
        }
    }

    /// The part of getValue that reads the program's memory. The analyzer trusts writable memory
    /// (trustWriteMemOption), so no value is suspect for where it came from.
    fn loaded(&self, v: Val, signed: bool) -> Option<Val> {
        // the external reference the PE loader puts on an import slot
        if self.img.format == Format::Pe && self.img.imports.contains_key(&v.off) {
            return Some(Val { sp: Sp::External, off: v.off, size: 0 });
        }
        let s = self.img.block_of(v.off)?;
        let at = (v.off - s.addr) as usize;
        let bytes = s.data.get(at..at + v.size as usize).filter(|b| matches!(b.len(), 1 | 2 | 4 | 8))?;
        let push = |n: u64, b: &u8| n << 8 | u64::from(*b);
        let n = if self.img.lang.big_endian { bytes.iter().fold(0, push) } else { bytes.iter().rev().fold(0, push) };
        // "Don't trust zero values loaded out of memory"; `getInt(addr) & 0xffffffff` keeps the sign
        let n = if signed || v.size == 4 { sign_extend(n, v.size) } else { n };
        (n != 0).then(|| Val::constant(n, v.size))
    }

    /// putValue
    fn put(&mut self, out: Val, result: Option<Val>) {
        let big = self.img.lang.big_endian;
        let result = result.unwrap_or(BAD);
        match out.sp {
            Sp::Uniq => scatter(out.size, result, big, |i, v| {
                self.uniq.insert(out.off + i, v);
            }),
            Sp::Reg => {
                let mut result = result;
                let key = (out.off, out.size);
                if result.sp == Sp::Bad {
                    // shouldTrackRegister: not a flag
                    if self.shared.conv.registers.get(&key).is_some_and(|parent| out.size > 1 || parent.is_some()) {
                        result = Val { sp: Sp::Symbol(out.off, out.size, Some(self.current)), off: 0, size: out.size };
                    }
                }
                self.set_here(out);
                scatter(out.size, result, big, |i, v| {
                    self.temp.insert(out.off + i, v);
                });
            }
            Sp::Ram | Sp::Symbol(..) | Sp::Bad | Sp::BadOffset => {
                self.set_here(out);
                if out.sp == Sp::BadOffset {
                    return;
                }
                let width = size_mask(self.img.lang.ptr_size);
                scatter(out.size, result, big, |i, v| {
                    self.values.insert((out.sp, out.off.wrapping_add(i) & width), v);
                });
            }
            Sp::Const | Sp::Suspect | Sp::External => {}
        }
    }

    /// addSetVarnodeToLastSetLocations: the location, and the registers of up to 8 bytes around it
    fn set_here(&mut self, out: Val) {
        self.last_set.insert((out.sp, out.off, out.size), self.current);
        let mut inner = (out.off, out.size);
        while out.sp == Sp::Reg && inner.1 <= 8 {
            match self.shared.conv.registers.get(&inner).copied().flatten() {
                Some(parent) if parent.1 <= 8 => {
                    self.last_set.insert((Sp::Reg, parent.0, parent.1), self.current);
                    inner = parent;
                }
                _ => break,
            }
        }
    }

    /// propogateResults: the registers the instruction set become the state of the flow
    fn settle(&mut self, clear: bool) {
        for (&off, &v) in &self.temp {
            self.values.insert((Sp::Reg, off), v);
        }
        if clear {
            self.temp.clear();
            self.uniq.clear();
        }
    }

    /// getVarnode(space, offset, size): the location a LOAD or STORE goes to
    fn location(&self, offset: Val, size: u32) -> Option<Val> {
        let (sp, off) = match offset.sp {
            Sp::Reg if !self.shared.conv.registers.contains_key(&(offset.off, offset.size)) => return None,
            Sp::Reg => (Sp::Symbol(offset.off, offset.size, None), 0),
            Sp::Const | Sp::Suspect => (Sp::Ram, offset.off),
            s if s.symbolic() => (s, offset.off),
            _ => return None,
        };
        Some(Val { size, ..self.create(off, sp, size) })
    }

    /// The space and the offset `add`, `and` and `subtract` start from: none where Java has no
    /// value. `other` is the second operand.
    fn base(&self, v: Val, other: Val) -> Option<(Sp, u64)> {
        match v.sp {
            Sp::Reg if !self.shared.conv.registers.contains_key(&(v.off, v.size)) => None,
            Sp::Reg => Some((Sp::Symbol(v.off, v.size, None), 0)),
            Sp::Suspect => Some((Sp::Suspect, v.off)),
            Sp::Const => Some((other.sp, v.off)),
            s if s.symbolic() => Some((s, v.off)),
            _ => None,
        }
    }

    fn add(&self, a: Val, b: Val) -> Option<Val> {
        let (a, b) = if a.constant_value().is_some() || a.sp == Sp::Ram { (b, a) } else { (a, b) };
        let (sp, off) = if a.sp == Sp::Bad { (Sp::BadOffset, 0) } else { self.base(a, b)? };
        let sum = off.wrapping_add(b.constant_value()?) & size_mask(a.size);
        Some(self.create(sum, sp, a.size))
    }

    fn subtract(&self, a: Val, b: Val) -> Option<Val> {
        if a == b {
            return Some(if matches!(a.sp, Sp::Bad | Sp::BadOffset) { a } else { Val::constant(0, a.size.max(1)) });
        }
        let (sp, off) = self.base(a, b)?;
        Some(self.create(off.wrapping_sub(b.constant_value()?) & size_mask(a.size), sp, a.size))
    }

    fn and(&self, a: Val, b: Val) -> Option<Val> {
        if a == b {
            return Some(a);
        }
        let (a, b) = if a.constant_value().is_some() || a.sp == Sp::Ram { (b, a) } else { (a, b) };
        if a.sp == Sp::External {
            return Some(a); // "can't mess with an external address"
        }
        if a.sp == Sp::Suspect {
            return None;
        }
        let (sp, off) = self.base(a, b)?;
        let mask = b.constant_value()?;
        // an offset from an unknown value: only an alignment mask
        if sp.symbolic() && a.sp != Sp::Reg && b.sp == Sp::Const && mask & 1 != 0 && mask & 3 != 0 {
            return None;
        }
        Some(self.create(off & mask & size_mask(a.size), sp, a.size))
    }

    fn or(&self, a: Val, b: Val) -> Option<Val> {
        if a == b {
            return Some(a);
        }
        let (a, b) = if a.constant_value().is_some() || a.sp == Sp::Ram { (b, a) } else { (a, b) };
        let mask = b.constant_value()?;
        let mut sp = a.sp;
        if mask == 0 {
            if b.sp != Sp::Suspect {
                return Some(a);
            }
            sp = b.sp;
        }
        Some(self.create(a.constant_value()? | mask, sp, a.size))
    }

    /// extendValue
    fn extend(&self, out: u32, input: &Varnode, signed: bool) -> Option<Val> {
        let v = self.value(self.varnode(input), signed, true)?;
        if let Some(c) = v.constant_value().filter(|_| input.size < out) {
            let c = match v.size {
                1..=8 if signed => sign_extend(c, v.size),
                1..=8 => c & size_mask(v.size),
                _ => c,
            };
            return Some(self.create(c, v.sp, out));
        }
        if v.sp == Sp::Reg && v.size < out {
            self.shared.conv.registers.get(&(v.off, v.size))?;
            return Some(self.create(0, Sp::Symbol(v.off, v.size, None), out));
        }
        Some(v)
    }

    // ------------------------------------------------------------ SymbolicPropogator

    /// applyPcode: whether the flow goes on to the next instruction.
    fn apply(&mut self, at: u64, ins: &Ins, code: &Decoded, start: usize, extra: Option<u32>) -> bool {
        let mut ops = Rc::clone(&code.ops);
        if ops.is_empty() {
            return true;
        }
        let single = ops.len() == 1;
        let (ram, uniq) = (self.sl.code_space(), self.sl.uniq_space());
        // Shared Return Calls' CALL_RETURN override makes a CALL of the jump
        let jump_calls = ins.flow == Flow::Jump && self.call_return(at, ins);
        let flow_kind =
            if matches!(ins.flow, Flow::Call | Flow::CallInd) { RefKind::ComputedCall } else { RefKind::ComputedJump };
        let mut injected = None;
        let mut i = start;
        while let Some(op) = ops.get(i) {
            i += 1;
            let out = op.out.as_ref().map(|v| to_val(v, ram, uniq));
            let input = |n: usize| op.ins.get(n).map_or(BAD, |v| to_val(v, ram, uniq));
            match op.opc {
                // COPY
                1 => {
                    let v = input(0);
                    if v.sp == Sp::Ram {
                        self.reference(at, single, v, RefKind::Read, op.opc, true);
                    }
                    let Some(out) = out.filter(|o| *o != v) else { continue };
                    let mut r = self.value(v, false, true);
                    if v.size > out.size {
                        r = r.map(|r| match r.constant_value() {
                            Some(c) => self.create(c, r.sp, out.size),
                            None => r,
                        });
                    }
                    self.put(out, r);
                }
                // LOAD
                2 => {
                    let Some(out) = out else { continue };
                    let mut loaded = None;
                    if let Some(p) = self.value(input(1), false, true) {
                        if let Some(l) = self.location(p, out.size) {
                            self.access(at, ins, single, l, RefKind::Read, p.sp != Sp::Suspect);
                            loaded = self.value(l, false, true);
                        }
                    }
                    self.put(out, loaded);
                }
                // STORE
                3 => {
                    let stored = input(2);
                    let p = self.value(input(1), true, true);
                    let l = p.and_then(|p| self.location(p, stored.size));
                    if let (Some(p), Some(l)) = (p, l) {
                        self.access(at, ins, single, l, RefKind::Write, p.sp != Sp::Suspect);
                    }
                    let v = self.value(stored, false, false);
                    if let Some(c) = v.and_then(Val::constant_value).filter(|_| injected.is_none()) {
                        self.speculative(at, single, c, RefKind::Data, op.opc, false);
                        // addStoredReferences
                    }
                    if let Some(l) = l {
                        self.put(l, v);
                    }
                }
                // BRANCH, inside the instruction
                4 if op.ins[0].space == 0 => {
                    let skip = op.ins[0].offset as i32;
                    if skip <= 0 {
                        break; // "avoid internal looping"
                    }
                    i += skip as usize - 1;
                }
                4 if !jump_calls => {
                    self.settle(true);
                    self.push(Reached::Jump, at, op.ins[0].offset, 0, extra);
                    return false;
                }
                // CBRANCH: both ways are followed, the one the condition takes first
                5 => {
                    let inner = (op.ins[0].space == 0).then_some(op.ins[0].offset as i32);
                    // the index of the op the branch goes to; none for a loop inside the instruction
                    let target = inner.and_then(|skip| usize::try_from(skip).ok()).map(|skip| i - 1 + skip);
                    if inner.is_none() || target.is_some_and(|t| t >= ops.len()) {
                        self.settle(false);
                    }
                    let taken = self.value(input(1), false, false).and_then(Val::constant_value);
                    let taken = taken.is_some_and(|c| c != 0);
                    match (inner, target) {
                        (Some(_), Some(t)) if t >= i => {
                            let (now, later) = if taken { (t, i) } else { (i, t) };
                            self.push(Reached::Fall, at, at, later, extra);
                            i = now;
                        }
                        (Some(_), _) => {}
                        (None, _) if taken => {
                            self.push(Reached::Fall, at, at, i, extra);
                            self.push(Reached::CondJump, at, op.ins[0].offset, 0, extra);
                            return false;
                        }
                        (None, _) => self.push(Reached::CondJump, at, op.ins[0].offset, 0, extra),
                    }
                }
                // BRANCHIND
                6 => {
                    let v = self.value(input(0), false, true);
                    if let Some(v) = v.filter(|v| v.sp == Sp::External || v.constant_value().is_some()) {
                        let t = if v.sp == Sp::External { v } else { self.create(v.off, Sp::Ram, 0) };
                        self.reference(at, single, t, flow_kind, op.opc, v.sp != Sp::Suspect);
                    }
                    if self.stopped() {
                        return false;
                    }
                    self.settle(true);
                    let cases = self.an.tables.get(&at).into_iter().flatten().copied();
                    let made = self.refs.iter().filter(|r| r.from == at && r.kind == RefKind::ComputedJump);
                    let mut targets: Vec<u64> = cases.chain(made.filter(|r| !r.external).map(|r| r.to)).collect();
                    let mut seen = HashSet::new();
                    targets.retain(|t| seen.insert(*t));
                    for t in targets {
                        self.push(Reached::Jump, at, t, 0, extra);
                    }
                }
                // CALL (a BRANCH with the override among them) and CALLIND
                4 | 7 | 8 => {
                    let (mut target, mut external) = (Some(op.ins[0].offset), false);
                    if op.opc == 8 {
                        let v = self.value(input(0), false, true);
                        external = v.is_some_and(|v| v.sp == Sp::External);
                        let v = v.filter(|v| external || v.constant_value().is_some());
                        target = v.map(|v| if external { v.off } else { self.truncate(v.off) });
                        if let (Some(v), Some(t)) = (v, target) {
                            let first = ins.slot.or(self.refs.iter().find(|r| r.from == at).map(|r| r.to));
                            // "make sure we aren't replacing a read ref with a call to the same place"
                            if external || first != Some(t) {
                                let sp = if external { Sp::External } else { Sp::Ram };
                                let to = Val { sp, off: t, size: v.size };
                                self.reference(at, single, to, flow_kind, op.opc, v.sp != Sp::Suspect);
                            }
                        }
                        if self.stopped() {
                            return false;
                        }
                        // no function there: the slot the call goes through stands for the target
                        if target.is_some_and(|t| !external && !self.an.bodies.contains_key(&t)) {
                            target = ins.slot.or(target);
                        }
                    }
                    if target.is_some() && !external {
                        self.settle(false);
                    }
                    // checkForCallFixup: the fixup's p-code in place of the call, once a target
                    let fixup = target.and_then(|t| self.shared.fixups.get(&t)).filter(|f| f.0);
                    if let Some((_, fixup)) = fixup.filter(|f| !f.1.is_empty() && injected != target) {
                        injected = target;
                        ops = fixup.iter().chain(&ops[i..]).cloned().collect();
                        i = 0;
                        continue;
                    }
                    self.call_effects(at, target, external);
                    if op.opc == 4 {
                        break;
                    }
                }
                // RETURN: addReturnReferences
                10 => {
                    if let Some(&reg) = self.shared.conv.killed.first() {
                        self.held(at, reg, 0, RefKind::Data);
                    }
                }
                // INT_ZEXT, INT_SEXT
                17 | 18 => {
                    if input(0).sp == Sp::Ram {
                        self.reference(at, single, input(0), RefKind::Read, op.opc, true);
                    }
                    let Some(out) = out else { continue };
                    let r = self.extend(out.size, &op.ins[0], op.opc == 18);
                    self.put(out, r);
                }
                // CALLOTHER: the compiler specs here have no injection for one.
                // lean: the segment op of 16-bit x86 is not run. Upgrade: `segment_pcode`
                _ => {
                    let Some(out) = out else { continue };
                    let r = self.arithmetic(op, out);
                    self.put(out, r);
                }
            }
        }
        self.settle(true);
        true
    }

    /// The operations that only make a value.
    fn arithmetic(&self, op: &PcodeOp, out: Val) -> Option<Val> {
        let v = |n: usize, signed: bool| self.value(self.varnode(op.ins.get(n)?), signed, true);
        // the operations Java reads signed: SRIGHT its first operand, these both
        let signed = matches!(op.opc, 13 | 14 | 32 | 34 | 36 | 63);
        match op.opc {
            19 => {
                let (a, b) = (v(0, false).unwrap_or(BAD), v(1, false).unwrap_or(BAD));
                return match a.constant_value() {
                    Some(c) if a == b => self.add(Val::constant(c, a.size), Val::constant(c, a.size)),
                    _ => self.add(a, b),
                };
            }
            20 => return self.subtract(v(0, false)?, v(1, false)?),
            27 => return self.and(v(0, false)?, v(1, false)?),
            28 => return self.or(v(0, false)?, v(1, false)?),
            26 if op.ins[0] == op.ins[1] && self.varnode(&op.ins[0]).sp == Sp::Reg => {
                return Some(Val::constant(0, out.size));
            }
            _ => {}
        }
        let a = v(0, signed || op.opc == 31)?;
        if op.opc == 63 && a.sp.symbolic() {
            // a SUBPIECE that only makes a pointer of a wider register
            return (op.ins[1].offset == 0 && out.size == self.img.lang.ptr_size).then_some(a);
        }
        let x = a.constant_value()?;
        let constant = |n: u64| Some(Val::constant(n, a.size));
        let truth = |b: bool| Some(Val::constant(u64::from(b), a.size));
        match op.opc {
            24 => return constant(x.wrapping_neg() & size_mask(op.ins[0].size)),
            25 => return constant(!x),
            37 => return truth(x == 0),
            _ => {}
        }
        let y = v(1, signed)?.constant_value()?;
        let (sx, sy) = (x as i64, y as i64);
        let input = size_mask(op.ins[0].size);
        let sign = |n: u64| n.wrapping_shr(8 * op.ins[0].size - 1) & 1 != 0;
        match op.opc {
            11 => truth(x == y),
            12 => truth(x != y),
            13 => truth(sx < sy),
            14 => truth(sx <= sy),
            15 => truth(x < y),
            16 => truth(x <= y),
            21 => truth(x > x.wrapping_add(y) & input),
            22 => truth(sign(x) == sign(y) && sign(x) != sign(x.wrapping_add(y))),
            23 => truth(sign(x) != sign(y) && sign(x) != sign(x.wrapping_sub(y))),
            26 | 38 => constant(x ^ y),
            29 => Some(self.create(x.wrapping_shl(y as u32) & size_mask(a.size), a.sp, a.size)),
            30 => constant(x.wrapping_shr(y as u32)),
            31 => constant(sx.wrapping_shr(y as u32) as u64),
            32 => constant(x.wrapping_mul(y)),
            33 => constant(x.checked_div(y)?),
            34 if y != 0 => constant(sx.wrapping_div(sy) as u64),
            35 => constant(x.checked_rem(y)?),
            36 if y != 0 => constant(sx.wrapping_rem(sy) as u64),
            39 => constant(x & y),
            40 => constant(x | y),
            63 if out.size <= 8 => {
                Some(Val::constant(sx.wrapping_shr((8 * y) as u32) as u64 & size_mask(out.size), out.size))
            }
            _ => None,
        }
    }

    /// handleFunctionSideEffects of the call at `at` (`external`: `target` is an import slot).
    fn call_effects(&mut self, at: u64, target: Option<u64>, external: bool) {
        let Some(ins) = self.an.insns.get(&at) else { return };
        let falls = ins.falls_through() && !self.call_return(at, ins);
        let next = falls.then_some(at + u64::from(ins.len));
        if next.is_none() || target != next {
            let mapped = external || target.is_some_and(|t| self.mapped(t));
            if self.shared.conv.evaluator.allows_flow(target, mapped) {
                // addParamReferences for a callee without a signature: the registers of its first
                // eight parameters.
                // lean: a signature known before 596 (DWARF, a demangled name) is not used, so no
                // parameter on the stack is looked at. Upgrade: the prototypes of the facts here
                let conv = self.shared.conv;
                for &reg in &conv.params {
                    self.held(at, reg, target.unwrap_or(u64::MAX), RefKind::Param);
                }
            }
            for &(off, size) in &self.shared.conv.killed {
                self.put(Val { sp: Sp::Reg, off, size }, None);
            }
        }
        if target.is_some_and(|t| self.shared.noreturn.contains(&t)) {
            self.settle(false);
        }
        // getFunctionPurge: the prototype's stack shift, and the purge of the function where the
        // prototype leaves it open
        let sp = Val { sp: Sp::Reg, off: self.an.sp, size: self.an.width };
        let purge = target.and_then(|t| self.shared.purges.get(&t)).map(|n| self.an.width + n);
        match self.an.stackshift.or(purge) {
            Some(0) => {}
            Some(n) => {
                let v = self.value(sp, true, true).and_then(|v| self.add(v, Val::constant(n.into(), sp.size)));
                self.put(sp, v);
            }
            None if ins.len != 1 => self.put(sp, None),
            None => {}
        }
    }

    /// createVariableStorageReference: a constant in the register `reg` at a call or a return is
    /// a reference of the instruction that set it.
    fn held(&mut self, at: u64, reg: (u64, u32), call: u64, kind: RefKind) {
        let v = Val { sp: Sp::Reg, off: reg.0, size: reg.1 };
        let Some(c) = self.value(v, false, false).and_then(Val::constant_value).filter(|&c| c != call) else { return };
        let from = self.last_set.map.get(&(Sp::Reg, reg.0, reg.1)).copied().unwrap_or(at);
        let to = self.truncate(c);
        // the references the disassembler made, and the walk's
        let ram = self.sl.code_space();
        let operand = |v: &Varnode| v.space == ram && v.offset == to;
        let found = self.refs.iter().any(|r| r.from == from && r.to == to && !r.external)
            || self.decode(from).is_some_and(|d| d.ops.iter().any(|op| op.ins.iter().chain(&op.out).any(operand)));
        self.speculative(from, false, c, kind, 0, found);
    }

    /// addLoadStoreReference
    fn access(&mut self, at: u64, ins: &Ins, single: bool, l: Val, kind: RefKind, known: bool) {
        let opc = if kind == RefKind::Read { 2 } else { 3 };
        let call = matches!(ins.flow, Flow::Call | Flow::CallInd);
        // a large offset from an unknown value may be the address (`[EAX*4 + table]`); not one
        // from the stack pointer at the entry
        if !call && l.sp.symbolic() {
            let stack = matches!(l.sp, Sp::Symbol(off, size, None)
                if off >= self.an.sp && off + u64::from(size) <= self.an.sp + u64::from(self.an.width));
            if !stack && self.plausible(l.off, size_mask(self.img.lang.ptr_size)) {
                self.make(at, single, Val { sp: Sp::Ram, size: 0, ..l }, RefKind::Data, opc, false, true, false);
            }
            return;
        }
        self.reference(at, single, l, kind, opc, known);
    }

    /// ConstantPropagationContextEvaluator.evaluateConstant: not near either end of the address
    /// space (`last` its last address), nor a -1 of 16 or 32 bits.
    fn plausible(&self, off: u64, last: u64) -> bool {
        // canAnalyze: 16 and 8 times the bits of the default space
        let bits = i64::from(self.img.lang.ptr_size) * 8;
        let low = (0..16 * bits).contains(&(off as i64));
        let high = (last as i64).wrapping_sub(off as i64).wrapping_abs() < 8 * bits;
        !low && !high && !matches!(off, 0xffff_ffff | 0xffff | u64::MAX)
    }

    /// makeReference to a location: only memory and an external function have one.
    fn reference(&mut self, at: u64, single: bool, to: Val, kind: RefKind, opc: u8, known: bool) {
        if matches!(to.sp, Sp::Ram | Sp::External) {
            self.make(at, single, to, kind, opc, known, true, false);
        }
    }

    /// makeReference to an offset alone (getReferenceSpaceID).
    fn speculative(&mut self, at: u64, single: bool, off: u64, kind: RefKind, opc: u8, found: bool) {
        if !(-1..=4).contains(&(off as i64)) {
            self.make(at, single, Val { sp: Sp::Ram, off, size: 0 }, kind, opc, false, false, found);
        }
    }

    /// makeReference and the evaluator's checks. `opc` is the p-code op behind it, 0 for a
    /// parameter or a return value; `spaced`: the space was known, not only the offset.
    #[allow(clippy::too_many_arguments)] // SymbolicPropogator.makeReference's own
    fn make(&mut self, at: u64, single: bool, to: Val, kind: RefKind, opc: u8, known: bool, spaced: bool, found: bool) {
        let external = to.sp == Sp::External;
        let last = size_mask(self.img.lang.ptr_size);
        let mut t = to.off;
        if !external {
            if t == 0 || t as i64 > 0 && t > last {
                return;
            }
            t = self.truncate(t);
            // lean: Java also takes a target outside memory that something refers to already
            // (hasReferencesTo). It makes no reference inside the image. Upgrade: a reference store
            if !known && !kind.is_flow() && !self.mapped(t) {
                return;
            }
        }
        if !(known && spaced) && !self.plausible(t, u64::MAX) {
            return;
        }
        // evaluateReference
        if kind.is_flow() && !self.shared.conv.evaluator.allows_flow(Some(t), external || self.mapped(t)) {
            return;
        }
        if !external && opc != 1 && !single {
            let near = (last as i64).wrapping_sub(t as i64).unsigned_abs() < MIN_STORE_LOAD;
            if t < MIN_STORE_LOAD || near {
                return;
            }
        }
        // evaluateReference disassembles at a flow target that is undefined
        if kind.is_flow() && !external && self.an.is_code(self.img, t) && !self.an.insns.contains_key(&t) {
            if let Some(seen) = self.seen.as_mut().filter(|s| !s.tried.contains(&t)) {
                seen.tried.insert(t);
                seen.stop = Some(t);
                return;
            }
        }
        if found || matches!(kind, RefKind::Data | RefKind::Param) && !self.pure_data(at, t) {
            return;
        }
        if kind == RefKind::ComputedJump && !external {
            // the cases of the switch are there already
            if self.an.tables.get(&at).is_some_and(|cases| cases.len() > 1 || cases.contains(&t)) {
                return;
            }
        }
        let load = if opc == 2 && kind == RefKind::Read { to.size } else { 0 };
        let r = ConstRef { from: at, to: t, kind, external, load };
        if !self.refs.iter().rev().take_while(|r| r.from == at).any(|x| *x == r) {
            self.refs.push(r);
        }
    }

    /// evaluatePureDataRef: not to the next instruction, and in code only to the start of an
    /// instruction that no function holds, or to a function's entry.
    fn pure_data(&mut self, at: u64, to: u64) -> bool {
        let an = self.an;
        if let Some(i) = an.insns.get(&at) {
            if (i.falls_through() || self.call_return(at, i)) && at + u64::from(i.len) == to {
                return false;
            }
        }
        // getInstructionContaining
        if self.seen.as_ref().is_some_and(|s| s.missed.contains(&to)) {
            return true;
        }
        match an.insns.range(..=to).next_back() {
            Some((&s, i)) if s + u64::from(i.len) > to => {
                s == to && (an.bodies.contains_key(&to) || !self.an.body_owner.contains_key(&to))
            }
            _ => {
                if let Some(seen) = &mut self.seen {
                    seen.missed.insert(to);
                }
                true
            }
        }
    }
}

impl Analysis {
    /// ConstantPropagationAnalyzer.added on the instructions `set`: a walk over the body of every
    /// function that has one of them, then over the ones none of these walks reached, from the
    /// targets of calls and the first instruction of each range
    /// (findLocationsRemoveFunctionBodies), then from whatever instruction is left (analyzeSet).
    /// The references the walks make are added to the ones the operands of each instruction make by
    /// themselves, in place of the local fold's. The code at a computed target is disassembled
    /// (evaluateReference).
    // lean: the code a function's walks bring is decoded after all of them, where Java's two threads
    // decode it as they go, so a walk of a function sees no code of another's. Upgrade: none
    // while the result must not depend on the threads
    pub(super) fn constant_references(&mut self, img: &Image, sl: &Sleigh, cx: &mut Listing, set: &BTreeSet<u64>) {
        // getFunctionsOverlapping: in the queue an instruction is in one body
        let funcs: BTreeSet<u64> = set.iter().filter_map(|a| self.body_owner.get(a).copied()).collect();
        self.walk_functions(img, sl, cx, set, funcs.into_iter().collect());
    }

    /// `constant_references` where the functions that hold one of `set` are `funcs`.
    fn walk_functions(&mut self, img: &Image, sl: &Sleigh, cx: &mut Listing, set: &BTreeSet<u64>, funcs: Vec<u64>) {
        let Some(conv) = self.conventions.clone() else { return };
        let threads = threads();
        let starts: Vec<u64> = set.iter().copied().filter(|a| self.insns.contains_key(a)).collect();
        if starts.is_empty() {
            return;
        }
        self.own_references(img, sl, threads, &starts);
        let purge = |&f: &u64| Some((f, *self.callee_purges.get(&self.thunked_end(f))?));
        let shared = Shared {
            conv: &conv,
            fixups: crate::factsout::early_fixups(img, self, &conv.fixup_names, &conv.fixup_pcode),
            purges: self.bodies.keys().filter_map(purge).collect(),
            noreturn: cx.noreturn,
        };
        let mut reached: FxSet<u64> = FxSet::default();
        let mut targets = Vec::new();
        for chunk in funcs.chunks(1 << 14) {
            let this = &*self;
            let found = parallel(threads, chunk, |part| {
                let walk = |&f: &u64| {
                    let body = &this.bodies[&f];
                    // "don't override flow set if only one address"
                    let whole = this.body_size(f) > 1;
                    Walk::new(this, img, sl, &shared).run(f, |a| !whole || body.binary_search(&a).is_ok())
                };
                part.iter().map(walk).collect()
            });
            for (refs, visited) in found {
                self.take_references(img, cx, refs, &mut targets);
                reached.extend(visited);
            }
        }
        self.had(starts.iter().chain(&reached));
        self.decode_targets(img, sl, cx, targets);
        // The code no walk reached: outside every function, or in a body past a flow the walk does
        // not follow (a jump into a thunk that comes back by a computed jump). Java walks only the
        // first, but the function has the smaller body there, so the rest is outside it.
        let mut left: BTreeSet<u64> = starts.into_iter().filter(|a| !reached.contains(a)).collect();
        if left.is_empty() {
            return;
        }
        let called: BTreeSet<u64> = self
            .insns
            .values()
            .filter_map(|i| match i.flow {
                Flow::Call => i.target,
                Flow::CallInd => i.computed,
                _ => None,
            })
            .collect();
        let mut end = None;
        let mut locations: Vec<u64> = Vec::new();
        for &a in &left {
            if end != Some(a) || called.contains(&a) {
                locations.push(a);
            }
            end = Some(a + u64::from(self.insns[&a].len));
        }
        // lean: in address order, one after the other; Java takes them in a hash set's order on two
        // threads and skips a location an earlier walk visited
        for a in locations {
            if left.contains(&a) {
                let visited = self.walk_loose(img, sl, cx, &shared, a, |_| true);
                visited.iter().for_each(|x| {
                    left.remove(x);
                });
            }
        }
        while let Some(&a) = left.first() {
            let visited = self.walk_loose(img, sl, cx, &shared, a, |x| left.contains(&x));
            left.remove(&a);
            visited.iter().for_each(|x| {
                left.remove(x);
            });
        }
    }

    /// A walk outside the functions, whose references are kept: the code at a computed target is
    /// disassembled as the walk makes the reference, and the walk goes on into it. It stops there
    /// and starts again with that code, since it cannot change the listing it reads.
    fn walk_loose(
        &mut self,
        img: &Image,
        sl: &Sleigh,
        cx: &mut Listing,
        shared: &Shared,
        start: u64,
        inside: impl Fn(u64) -> bool,
    ) -> FxSet<u64> {
        let mut seen = Seen::default();
        loop {
            let mut walk = Walk::new(self, img, sl, shared);
            walk.seen = Some(std::mem::take(&mut seen));
            walk.follow(start, &inside);
            let (refs, visited) = (walk.refs, walk.visited);
            seen = walk.seen.unwrap_or_default();
            let Some(t) = seen.stop.take() else {
                self.take_references(img, cx, refs, &mut Vec::new());
                self.had(&visited);
                return visited;
            };
            self.decode_targets(img, sl, cx, vec![t]);
        }
    }

    /// Constant Propagation has had these instructions.
    fn had<'a>(&mut self, insns: impl IntoIterator<Item = &'a u64>) {
        for a in insns {
            if let Some(i) = self.insns.get_mut(a) {
                i.walked = true;
            }
        }
    }

    /// Constant Propagation has yet to have the instructions `edited`, and the ones that flow to a
    /// function of `moved` or to a thunk of one: a store changed what a walk makes of them.
    pub(crate) fn walk_again(&mut self, img: &Image, edited: &BTreeSet<u64>, moved: &BTreeSet<u64>) {
        let ends: BTreeSet<u64> = moved.iter().map(|&f| self.thunked_end(f)).collect();
        let hit = |t: u64| moved.contains(&t) || ends.contains(&self.thunked_end(t));
        // `CALL [global]` flows to the function the pointer holds, an import's to its slot
        let flows = |i: &Ins| {
            let held = i.slot.and_then(|s| img.read_ptr(s));
            [i.target, i.computed, i.slot, held].into_iter().flatten().any(hit)
        };
        let again: Vec<u64> =
            self.insns.iter().filter(|(a, i)| edited.contains(a) || flows(i)).map(|(&a, _)| a).collect();
        for a in again {
            self.insns.entry(a).and_modify(|i| i.walked = false);
        }
    }

    /// The instructions Constant Propagation has not had.
    pub(super) fn not_walked(&self) -> Vec<u64> {
        self.insns.iter().filter(|(_, i)| !i.walked).map(|(&a, _)| a).collect()
    }

    /// Constant Propagation after the queue: on the instructions `log[from..]`, then on what it
    /// disassembled, which joins `log`, until it brings no more. Functions are not made here.
    #[allow(clippy::too_many_arguments)] // `operand_targets`'s, with the log
    pub(super) fn walk_new(
        &mut self,
        img: &Image,
        sl: &Sleigh,
        p: &mut Parse,
        owner: &mut [u8],
        refs: &mut Refs,
        log: &mut Vec<u64>,
        mut from: usize,
    ) {
        let noreturn = self.noreturn.clone();
        // `run` drops it at its end
        self.body_owner = self.bodies.iter().flat_map(|(&f, b)| b.iter().map(move |&a| (a, f))).collect();
        while from < log.len() {
            let set: BTreeSet<u64> = log[from..].iter().copied().collect();
            from = log.len();
            // the bodies a store set may share instructions: every function that holds one
            let holds = |b: &Vec<u64>| b.iter().any(|a| set.contains(a));
            let funcs = self.bodies.iter().filter(|(_, b)| holds(b)).map(|(&f, _)| f).collect();
            let mut cx = Listing { p, owner, refs, noreturn: &noreturn, log: Vec::new() };
            self.walk_functions(img, sl, &mut cx, &set, funcs);
            log.append(&mut cx.log);
        }
        self.call_refs = HashMap::new(); // no Reference analyzer after the queue
        self.body_owner = HashMap::new();
    }

    /// Give each of `starts` the references its own operands make, once, in place of the local fold's.
    fn own_references(&mut self, img: &Image, sl: &Sleigh, threads: usize, starts: &[u64]) {
        let starts: Vec<u64> = starts.iter().copied().filter(|a| !self.insns[a].own_refs).collect();
        for chunk in starts.chunks(1 << 18) {
            let this = &*self;
            let own = parallel(threads, chunk, |part| {
                let mut p = sl.new_parse();
                part.iter().map(|&a| this.decode(img, sl, &mut p, a, &mut Default::default())).collect()
            });
            for (a, d) in chunk.iter().zip(own) {
                if let (Some(i), Some(d)) = (self.insns.get_mut(a), d) {
                    (i.refs, i.rw, i.code_imms) = (d.refs, d.rw, d.code_imms);
                    (i.computed, i.load, i.own_refs) = (d.computed, 0, true);
                }
            }
        }
    }

    /// Keep the references of a walk; `targets` gets the computed ones with no code yet.
    fn take_references(&mut self, img: &Image, cx: &mut Listing, refs: Vec<ConstRef>, targets: &mut Vec<u64>) {
        for r in refs.into_iter().filter(|r| !r.external && img.block_of(r.to).is_some()) {
            self.add_const_ref(img, r);
            // a READ whatever its size (SymbolicPropogator.java:927-947, hasDataAccessReferences)
            if matches!(r.kind, RefKind::Read | RefKind::Write) {
                cx.refs.reads.insert(r.to);
            }
            // of another size than a pointer: kept out of the destinations (`add_const_ref`)
            if r.kind == RefKind::Read && r.load != 0 && r.load != self.width {
                continue;
            }
            cx.refs.dests.insert(r.to);
            if !self.is_code(img, r.to) {
                continue;
            }
            match r.kind {
                RefKind::Read | RefKind::Write | RefKind::Data | RefKind::Param => {}
                RefKind::ComputedCall | RefKind::ComputedJump => {
                    if cx.owner[(r.to - self.code_lo) as usize] == 0 {
                        targets.push(r.to);
                    }
                    if r.kind == RefKind::ComputedCall {
                        self.call_refs.entry(r.from).or_default().insert(r.to);
                    }
                }
            }
        }
    }

    /// The functions the Reference analyzer (600) has Subroutine References make at the computed calls
    /// of the instructions `set`, by the references they have at that moment
    /// (OperandReferenceAnalyzer.java:274-284). Its set holds the instructions added since its last
    /// turn, so a call an earlier batch brought and a later walk resolved is among them. Returns the calls,
    /// for a one-time turn of Subroutine References (`called`).
    pub(super) fn called_by_reference(&self, set: &BTreeSet<u64>) -> BTreeSet<u64> {
        let called = |a: &&u64| self.call_refs.get(a).is_some_and(|r| r.iter().any(|t| !self.bodies.contains_key(t)));
        set.iter().filter(called).copied().collect()
    }

    /// Disassemble at `targets`, the first first.
    fn decode_targets(&mut self, img: &Image, sl: &Sleigh, cx: &mut Listing, mut targets: Vec<u64>) {
        let before = cx.log.len();
        targets.reverse();
        self.descend(img, sl, cx.p, cx.owner, &mut targets, &mut cx.log);
        self.own_references(img, sl, 1, &cx.log[before..]);
    }

    /// Give the instruction the reference, where the target is in the image.
    // lean: `Ins` holds one computed target, the first, and no external one (an import reached
    // through a register). Upgrade: typed references in `Ins`
    fn add_const_ref(&mut self, img: &Image, r: ConstRef) {
        let code = self.is_code(img, r.to);
        let Some(i) = self.insns.get_mut(&r.from).filter(|_| !r.external && img.block_of(r.to).is_some()) else {
            return;
        };
        let add = |list: &mut Vec<u64>| {
            if !list.contains(&r.to) {
                list.push(r.to);
            }
        };
        match r.kind {
            // as `decode_ops`: a LOAD of another size than a pointer is a memory access, and kept out of
            // `refs`, the data references. Java has the READ in its listing; as a data reference here it
            // makes more records of the facts wrong than right (rust/README.md, "Not kept from change 1")
            RefKind::Read if r.load != 0 && r.load != self.width => {
                add(&mut i.rw);
                i.load = i.load.max(r.load.min(255) as u8);
            }
            RefKind::Read | RefKind::Write => {
                add(&mut i.refs);
                add(&mut i.rw);
            }
            RefKind::Data | RefKind::Param if code => add(&mut i.code_imms),
            RefKind::Data | RefKind::Param => add(&mut i.refs),
            RefKind::ComputedCall | RefKind::ComputedJump => {
                if code && i.slot.is_none() {
                    let jump = r.kind == RefKind::ComputedJump && !self.tables.contains_key(&r.from);
                    match i.computed {
                        // a second target of a jump through a register is a flow reference in Java too:
                        // `Ins` holds the first, `jump_more` this one
                        Some(t) if t != r.to && jump => drop(self.jump_more.entry(r.from).or_insert(r.to)),
                        Some(_) => {}
                        None => i.computed = Some(r.to),
                    }
                } else if code && r.kind == RefKind::ComputedJump && !self.tables.contains_key(&r.from) {
                    // the COMPUTED_JUMP of a jump through a pointer, as the calls have theirs in `call_refs`:
                    // `flows_of` reads it, and with it CreateThunkFunctionCmd.isThunk
                    match self.jump_refs.get(&r.from) {
                        Some(&t) if t != r.to => drop(self.jump_more.entry(r.from).or_insert(r.to)),
                        Some(_) => {}
                        None => drop(self.jump_refs.insert(r.from, r.to)),
                    }
                }
            }
        }
    }
}

/// `work` on slices of `items`, one a thread; the results in the order of the items.
fn parallel<T: Sync, R: Send>(threads: usize, items: &[T], work: impl Fn(&[T]) -> Vec<R> + Sync) -> Vec<R> {
    let threads = threads.min(items.len()).max(1);
    // small slices, taken as threads get free: a function's walk can take a thousand times another's
    let parts: Vec<&[T]> = items.chunks((items.len() / (threads * 32)).max(1)).collect();
    let next = std::sync::atomic::AtomicUsize::new(0);
    let mut done: Vec<(usize, Vec<R>)> = std::thread::scope(|s| {
        let run = || {
            let mut out = Vec::new();
            loop {
                let n = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                match parts.get(n) {
                    Some(part) => out.push((n, work(part))),
                    None => return out,
                }
            }
        };
        let handles: Vec<_> = (0..threads).map(|_| s.spawn(run)).collect();
        handles.into_iter().flat_map(|h| h.join().expect("a constant propagation thread panicked")).collect()
    });
    done.sort_unstable_by_key(|d| d.0);
    done.into_iter().flat_map(|d| d.1).collect()
}

#[cfg(test)]
mod tests {
    use super::{ConstRef, Listing, RefKind, Shared, Walk};
    use crate::abi::FxSet;
    use crate::analysis::{Analysis, Format, Image, Section};
    use crate::sleigh::Sleigh;
    use crate::store::{Basis, Store};
    use std::collections::BTreeSet;

    /// A constant built over two instructions makes a READ where it is loaded through, a DATA
    /// where it is stored, and one more on the instruction that set it, as the function returns
    /// it. One that points into the middle of a function makes none (evaluatePureDataRef).
    #[test]
    fn references_of_a_constant_built_over_instructions() {
        let text = vec![
            0xb8, 0x00, 0x20, 0x00, 0x00, // 401000 MOV EAX,0x2000
            0x05, 0x00, 0x00, 0x40, 0x00, // 401005 ADD EAX,0x400000
            0x8b, 0x08, // 40100a MOV ECX,dword ptr [EAX]
            0x89, 0x06, // 40100c MOV dword ptr [ESI],EAX
            0xba, 0x00, 0x10, 0x00, 0x00, // 40100e MOV EDX,0x1000
            0x81, 0xc2, 0x0a, 0x00, 0x40, 0x00, // 401013 ADD EDX,0x40000a
            0x89, 0x16, // 401019 MOV dword ptr [ESI],EDX
            0xc3, // 40101b RET
        ];
        let section = |name: &str, exec, addr, data| Section {
            name: name.into(),
            exec,
            readonly: true,
            zero_tail: 0,
            addr,
            data,
        };
        let img = Image {
            sections: vec![
                section(".text", true, 0x401000, text),
                section(".rdata", false, 0x402000, vec![0x44, 0x33, 0x22, 0x11, 0, 0, 0, 0]),
            ],
            ..Image::default()
        };
        let sl = Sleigh::load(&Sleigh::sla_path("x86")).unwrap();
        let mut an = Analysis::run(&img, &sl, &[0x401000], true).unwrap();
        an.body_owner = an.bodies[&0x401000].iter().map(|&a| (a, 0x401000)).collect();
        let held = an.bodies[&0x401000].iter().copied().collect::<FxSet<u64>>();
        let shared = Shared {
            conv: an.conventions.as_deref().unwrap(),
            fixups: Default::default(),
            purges: Default::default(),
            noreturn: &an.noreturn,
        };
        let (refs, visited) = Walk::new(&an, &img, &sl, &shared).run(0x401000, |a| held.contains(&a));
        let made = |from, kind, load| ConstRef { from, to: 0x402000, kind, external: false, load };
        assert_eq!(
            refs,
            [made(0x40100a, RefKind::Read, 4), made(0x40100c, RefKind::Data, 0), made(0x401005, RefKind::Data, 0)]
        );
        assert_eq!(visited, held);
    }

    /// An instruction a body holds and the walk from its entry does not reach has the references of
    /// a walk of its own: the READ, and the target of the computed call.
    #[test]
    fn references_in_a_body_past_the_walk() {
        let text = vec![
            0xc3, // 401000 RET
            0xb8, 0x00, 0x20, 0x00, 0x00, // 401001 MOV EAX,0x2000
            0x05, 0x00, 0x00, 0x40, 0x00, // 401006 ADD EAX,0x400000
            0x8b, 0x08, // 40100b MOV ECX,dword ptr [EAX]
            0xff, 0xd1, // 40100d CALL ECX
            0xc3, // 40100f RET
        ];
        let section = |name: &str, exec, addr, data| Section {
            name: name.into(),
            exec,
            readonly: true,
            zero_tail: 0,
            addr,
            data,
        };
        let img = Image {
            sections: vec![
                section(".text", true, 0x401000, text),
                section(".rdata", false, 0x402000, vec![0x00, 0x10, 0x40, 0]),
            ],
            ..Image::default()
        };
        let sl = Sleigh::load(&Sleigh::sla_path("x86")).unwrap();
        let mut an = Analysis::run(&img, &sl, &[0x401000, 0x401001], true).unwrap();
        let rest = an.bodies.remove(&0x401001).unwrap();
        an.funcs.remove(&0x401001);
        an.bodies.get_mut(&0x401000).unwrap().extend(rest);
        // as if no walk had been
        an.insns.values_mut().for_each(|i| i.walked = false);
        an.propagate(&img, &sl);
        assert_eq!(an.insns[&0x40100b].refs, [0x402000]);
        assert_eq!(an.insns[&0x40100d].computed, Some(0x401000));
    }

    /// An image with this code at 0x401000 and this data at 0x402000.
    fn image(text: Vec<u8>, rdata: Vec<u8>) -> Image {
        let section = |name: &str, exec, addr, data| Section {
            name: name.into(),
            exec,
            readonly: true,
            zero_tail: 0,
            addr,
            data,
        };
        let sections = vec![section(".text", true, 0x401000, text), section(".rdata", false, 0x402000, rdata)];
        Image { sections, ..Image::default() }
    }

    /// The function only a computed call reaches is made, as the task queue runs the walk.
    #[test]
    fn function_at_a_computed_call() {
        let mut text = vec![
            0xb8, 0x00, 0x10, 0x40, 0x00, // 401000 MOV EAX,0x401000
            0x83, 0xc0, 0x20, // 401005 ADD EAX,0x20
            0xff, 0xd0, // 401008 CALL EAX
            0xc3, // 40100a RET
        ];
        text.resize(0x20, 0);
        text.extend([0x31, 0xc0, 0xc3]); // 401020 XOR EAX,EAX; RET
        let sl = Sleigh::load(&Sleigh::sla_path("x86")).unwrap();
        let an = Analysis::run(&image(text, vec![0; 8]), &sl, &[0x401000], false).unwrap();
        assert_eq!(an.bodies.get(&0x401020), Some(&vec![0x401020, 0x401022]));
    }

    /// The code only a pointer in data reaches, decoded after the queue, has the references of a
    /// walk: the DATA of a LEA.
    #[test]
    fn code_behind_a_pointer_is_walked() {
        let mut text = vec![
            0x48, 0x8b, 0x04, 0x25, 0x00, 0x20, 0x40, 0x00, // 401000 MOV RAX,qword ptr [0x402000]
            0xc3, // 401008 RET
        ];
        text.resize(0x20, 0);
        text.extend([
            0xb8, 0x10, 0x20, 0x40, 0x00, // 401020 MOV EAX,0x402010
            0x48, 0x8d, 0x48, 0x10, // 401025 LEA RCX,[RAX + 0x10]
            0xc3, // 401029 RET
        ]);
        let mut data = 0x401020u64.to_le_bytes().to_vec();
        data.resize(0x30, 0);
        let img = Image { lang: &crate::lang::x86::X86_64, format: Format::Elf, ..image(text, data) };
        let sl = Sleigh::load(&Sleigh::sla_path("x86-64")).unwrap();
        let mut an = Analysis::run(&img, &sl, &[0x401000], false).unwrap();
        an.disassemble(&img, &sl, &[], true);
        assert_eq!(an.insns[&0x401025].refs, [0x402020]);
    }

    /// A call of a function that has its call fixup by then (`__chkstk` in the exports) keeps ECX;
    /// without the loader's name, as where Function ID names it later, ECX is lost.
    #[test]
    fn early_call_fixup_keeps_a_constant() {
        let mut text = vec![
            0xb9, 0x00, 0x20, 0x40, 0x00, // 401000 MOV ECX,0x402000
            0xb8, 0x04, 0x00, 0x00, 0x00, // 401005 MOV EAX,4
            0xe8, 0x11, 0x00, 0x00, 0x00, // 40100a CALL 0x401020
            0x8b, 0x11, // 40100f MOV EDX,dword ptr [ECX]
            0xc3, // 401011 RET
        ];
        text.resize(0x20, 0);
        text.push(0xc3);
        let mut img = image(text, vec![0x44; 8]);
        let sl = Sleigh::load(&Sleigh::sla_path("x86")).unwrap();
        let mut refs = |exports: Vec<(u64, String)>| {
            img.exports = exports;
            let mut an = Analysis::run(&img, &sl, &[0x401000], false).unwrap();
            an.propagate(&img, &sl);
            an.insns[&0x40100f].refs.clone()
        };
        assert_eq!(refs(vec![(0x401020, "__chkstk".into())]), [0x402000]);
        assert_eq!(refs(Vec::new()), []);
    }

    /// A walk outside the functions goes on into the code its computed jump brings, but not where it
    /// asked for the instruction there before (SymbolicPropogator's cache keeps the miss): here as
    /// it stored the target. The LEA there has its reference only from a walk that brings EDX.
    #[test]
    fn walk_enters_code_it_disassembles() {
        for (store, want) in [([0x90, 0x90], vec![0x402010]), ([0x89, 0x06], vec![])] {
            let mut text = vec![0xc3]; // 401000 RET
            text.resize(0x10, 0);
            text.extend([
                0xba, 0x00, 0x20, 0x40, 0x00, // 401010 MOV EDX,0x402000
                0xb8, 0x00, 0x10, 0x40, 0x00, // 401015 MOV EAX,0x401000
                0x83, 0xc0, 0x30, // 40101a ADD EAX,0x30
            ]);
            text.extend(store); // 40101d NOP; NOP or MOV dword ptr [ESI],EAX
            text.extend([0xff, 0xe0]); // 40101f JMP EAX
            text.resize(0x30, 0);
            text.extend([0x8d, 0x4a, 0x10, 0xc3]); // 401030 LEA ECX,[EDX + 0x10]; RET
            let img = image(text, vec![0; 0x20]);
            let sl = Sleigh::load(&Sleigh::sla_path("x86")).unwrap();
            let mut an = Analysis::run(&img, &sl, &[0x401000], true).unwrap();
            an.disassemble(&img, &sl, &[0x401010], false);
            an.propagate(&img, &sl);
            assert_eq!(an.insns[&0x401030].refs, want);
        }
    }

    /// `store` over the analysis `an`, from its records.
    fn edit(an: &mut Analysis, img: &Image, sl: &Sleigh, records: &str) {
        let empty = Store::new(Basis { binary: 0, seeds: 0 });
        Store::parse(&format!("{empty}{records}")).unwrap().apply(an, img, sl).unwrap();
    }

    /// A call the walk of its own function does not resolve gets its target from the walk of code a
    /// later batch brought: the Reference analyzer comes after both, and makes the function.
    #[test]
    fn function_at_a_call_a_later_walk_resolves() {
        let mut text = vec![
            0x85, 0xc9, // 401000 TEST ECX,ECX
            0x74, 0x0a, // 401002 JZ 0x40100e
            0xb8, 0x00, 0x10, 0x40, 0x00, // 401004 MOV EAX,0x401000
            0x83, 0xc0, 0x20, // 401009 ADD EAX,0x20
            0xff, 0xe0, // 40100c JMP EAX
            0xff, 0xd2, // 40100e CALL EDX
            0xc3, // 401010 RET
        ];
        text.resize(0x20, 0);
        text.extend([
            0xba, 0x00, 0x10, 0x40, 0x00, // 401020 MOV EDX,0x401000
            0x83, 0xc2, 0x40, // 401025 ADD EDX,0x40
            0xeb, 0xe4, // 401028 JMP 0x40100e
        ]);
        text.resize(0x40, 0);
        text.extend([0x31, 0xc0, 0xc3]); // 401040 XOR EAX,EAX; RET
        let sl = Sleigh::load(&Sleigh::sla_path("x86")).unwrap();
        let mut an = Analysis::run(&image(text, vec![0; 8]), &sl, &[0x401000], false).unwrap();
        assert_eq!(an.insns[&0x40100e].computed, Some(0x401040));
        assert!(an.bodies.contains_key(&0x401040));
        // and only an instruction still there makes one (Repair Flow Damage may have cleared it)
        let set = BTreeSet::from([0x40100e]);
        an.bodies.remove(&0x401040);
        an.call_refs.insert(0x40100e, BTreeSet::from([0x401040]));
        assert_eq!(an.called(&set, false), BTreeSet::from([0x401040]));
        assert_eq!(an.called_by_reference(&set), set);
        an.bodies.insert(0x401010, vec![0x401010]);
        an.call_refs.get_mut(&0x40100e).unwrap().remove(&0x401040);
        assert_eq!(an.called_by_reference(&set), BTreeSet::new());
        an.insns.remove(&0x40100e);
        assert_eq!(an.called(&set, false), BTreeSet::new());
    }

    /// Each value the flows bring to a call through a register makes a function.
    #[test]
    fn functions_at_every_target_of_a_call() {
        let mut text = vec![
            0xb8, 0x00, 0x10, 0x40, 0x00, // 401000 MOV EAX,0x401000
            0x85, 0xc9, // 401005 TEST ECX,ECX
            0x74, 0x05, // 401007 JZ 0x40100e
            0x83, 0xc0, 0x20, // 401009 ADD EAX,0x20
            0xeb, 0x03, // 40100c JMP 0x401011
            0x83, 0xc0, 0x30, // 40100e ADD EAX,0x30
            0xff, 0xd0, // 401011 CALL EAX
            0xc3, // 401013 RET
        ];
        text.resize(0x20, 0);
        text.push(0xc3); // 401020 RET
        text.resize(0x30, 0);
        text.push(0xc3); // 401030 RET
        let sl = Sleigh::load(&Sleigh::sla_path("x86")).unwrap();
        let an = Analysis::run(&image(text, vec![0; 8]), &sl, &[0x401000], false).unwrap();
        assert!(an.bodies.contains_key(&0x401020) && an.bodies.contains_key(&0x401030));
    }

    /// Code a walk brings has the references of its operands, but no walk had it yet.
    #[test]
    fn code_a_walk_brings_is_not_walked_yet() {
        let mut text = vec![0xb8, 0x20, 0x10, 0x40, 0x00, 0xff, 0xd0, 0xc3]; // 401000 MOV EAX,0x401020; CALL EAX; RET
        text.resize(0x20, 0);
        text.extend([0xb9, 0x00, 0x20, 0x40, 0x00, 0xc3]); // 401020 MOV ECX,0x402000; RET
        let img = image(text, vec![0; 8]);
        let sl = Sleigh::load(&Sleigh::sla_path("x86")).unwrap();
        let mut an = Analysis::run(&img, &sl, &[0x401000], false).unwrap();
        for a in [0x401020, 0x401025] {
            an.insns.remove(&a);
        }
        let (mut p, mut owner, mut refs, noreturn) =
            (sl.new_parse(), an.listing(&img), Default::default(), an.noreturn.clone());
        let mut cx = Listing { p: &mut p, owner: &mut owner, refs: &mut refs, noreturn: &noreturn, log: Vec::new() };
        an.constant_references(&img, &sl, &mut cx, &BTreeSet::from([0x401000]));
        assert!(an.insns[&0x401000].walked);
        assert_eq!((an.insns[&0x401020].own_refs, an.insns[&0x401020].walked), (true, false));
        assert_eq!(an.not_walked(), [0x401020, 0x401025]);
    }

    /// The walks run again on what a store changed: a switch, and the callers of a function that
    /// returns after all.
    #[test]
    fn a_store_brings_new_walks() {
        // 401000 MOV EAX,0x402000; JMP EDX
        let mut switch = vec![0xb8, 0x00, 0x20, 0x40, 0x00, 0xff, 0xe2];
        switch.resize(0x10, 0);
        switch.extend([0x8d, 0x48, 0x10, 0xc3]); // 401010 LEA ECX,[EAX + 0x10]; RET
        let mut call = vec![
            0xbe, 0x00, 0x20, 0x40, 0x00, // 401000 MOV ESI,0x402000
            0xe8, 0x16, 0x00, 0x00, 0x00, // 401005 CALL 0x401020
            0xeb, 0x04, // 40100a JMP 0x401010
        ];
        call.resize(0x10, 0);
        call.extend([0x8d, 0x4e, 0x10, 0xc3]); // 401010 LEA ECX,[ESI + 0x10]; RET
        call.resize(0x20, 0);
        call.push(0xc3); // 401020 RET
        let sl = Sleigh::load(&Sleigh::sla_path("x86")).unwrap();
        for (text, before, records) in [
            (switch, "", "switch 0x00401005 0x00401010\n"),
            (call, "noreturn 0x00401020 on\n", "noreturn 0x00401020 off\n"),
        ] {
            let img = image(text, vec![0; 0x20]);
            let mut an = Analysis::run(&img, &sl, &[0x401000], false).unwrap();
            an.disassemble(&img, &sl, &[0x401010], false);
            edit(&mut an, &img, &sl, before);
            // the references of the walks with the first state only
            an.insns.values_mut().for_each(|i| (i.own_refs, i.walked) = (false, false));
            an.propagate(&img, &sl);
            assert_eq!(an.insns[&0x401010].refs, []);
            edit(&mut an, &img, &sl, records);
            an.propagate(&img, &sl);
            assert_eq!(an.insns[&0x401010].refs, [0x402010], "{records}");
        }
    }

    /// A function a store makes has its purge, so a walk keeps the stack past a call of it.
    #[test]
    fn a_function_of_a_store_has_its_purge() {
        let mut text = vec![0xc3];
        text.resize(0x20, 0);
        text.extend([0xc2, 0x04, 0x00]); // 401020 RET 0x4
        let img = image(text, vec![0; 8]);
        let sl = Sleigh::load(&Sleigh::sla_path("x86")).unwrap();
        let mut an = Analysis::run(&img, &sl, &[0x401000], true).unwrap();
        edit(&mut an, &img, &sl, "code 0x00401020\nfunction 0x00401020 create\n");
        assert_eq!(an.callee_purges.get(&0x401020), Some(&4));
    }

    /// A store's mark reaches the call through a pointer to the function: a walk has it again.
    #[test]
    fn a_store_walks_calls_through_a_pointer_again() {
        let mut text = vec![0xff, 0x15, 0x10, 0x20, 0x40, 0x00, 0xc3]; // 401000 CALL [0x402010]; RET
        text.resize(0x20, 0);
        text.push(0xc3); // 401020 RET
        let mut rdata = vec![0; 0x10];
        rdata.extend(0x401020u32.to_le_bytes());
        let img = image(text, rdata);
        let sl = Sleigh::load(&Sleigh::sla_path("x86")).unwrap();
        let mut an = Analysis::run(&img, &sl, &[0x401000, 0x401020], false).unwrap();
        assert!(an.insns[&0x401000].walked);
        edit(&mut an, &img, &sl, "noreturn 0x00401020 on\n");
        assert!(!an.insns[&0x401000].walked);
    }

    /// Two functions share a call; a store changes what the call does, and both are walked again.
    #[test]
    fn every_function_that_shares_an_edited_call_is_walked_again() {
        let mut text = vec![0xbe, 0x00, 0x20, 0x40, 0x00, 0xeb, 0x19]; // 401000 MOV ESI,0x402000; JMP 0x401020
        text.resize(0x10, 0);
        text.extend([0xbe, 0x08, 0x20, 0x40, 0x00, 0xeb, 0x09]); // 401010 MOV ESI,0x402008; JMP 0x401020
        text.resize(0x20, 0);
        // 401020 CALL 0x401040; LEA ECX,[ESI + 0x10]; RET
        text.extend([0xe8, 0x1b, 0x00, 0x00, 0x00, 0x8d, 0x4e, 0x10, 0xc3]);
        text.resize(0x40, 0);
        text.push(0xc3); // 401040 RET
        let img = image(text, vec![0; 0x20]);
        let sl = Sleigh::load(&Sleigh::sla_path("x86")).unwrap();
        let mut an = Analysis::run(&img, &sl, &[0x401000, 0x401010, 0x401040], true).unwrap();
        edit(&mut an, &img, &sl, "reflow 0x00401000\nreflow 0x00401010\n");
        assert!([0x401000, 0x401010].iter().all(|f| an.bodies[f].contains(&0x401025)));
        edit(&mut an, &img, &sl, "noreturn 0x00401040 on\n");
        // the references of the walks with the mark only
        an.insns.values_mut().for_each(|i| (i.own_refs, i.walked) = (false, false));
        an.propagate(&img, &sl);
        assert_eq!(an.insns[&0x401025].refs, []);
        edit(&mut an, &img, &sl, "noreturn 0x00401040 off\n");
        an.propagate(&img, &sl);
        let mut refs = an.insns[&0x401025].refs.clone();
        refs.sort_unstable();
        assert_eq!(refs, [0x402010, 0x402018]);
    }

    /// What Repair Flow Damage hands to codeDefined goes to the instruction analyzers again, though
    /// they had it before the repair: the constant that names cleared code brings it back.
    #[test]
    fn repaired_code_goes_to_the_analyzers_again() {
        let mut text = vec![
            0x68, 0x60, 0x10, 0x40, 0x00, // 401000 PUSH 0x401060
            0x68, 0x20, 0x10, 0x40, 0x00, // 401005 PUSH 0x401020
            0xe8, 0x31, 0x00, 0x00, 0x00, // 40100a CALL 0x401040
            0xeb, 0x0f, // 40100f JMP 0x401020
        ];
        text.resize(0x20, 0);
        text.extend([0x33, 0xc0, 0xc3]); // 401020 XOR EAX,EAX; RET
        text.resize(0x40, 0);
        text.extend([0xff, 0x15, 0x00, 0x21, 0x40, 0x00]); // 401040 CALL [ExitProcess]
        text.resize(0x60, 0);
        // 401060 CALL 0x401040; INT3; RET: the evidence, decoded by the Reference analyzer
        text.extend([0xe8, 0xdb, 0xff, 0xff, 0xff, 0xcc, 0xc3]);
        text.resize(0x80, 0);
        let mut img = image(text, vec![0; 0x110]);
        img.imports.insert(0x402100, ("KERNEL32.DLL".into(), "ExitProcess".into()));
        let sl = Sleigh::load(&Sleigh::sla_path("x86")).unwrap();
        let an = Analysis::run(&img, &sl, &[0x401000], false).unwrap();
        assert!(an.is_noreturn(0x401040) && !an.insns.contains_key(&0x40100f));
        assert!(an.insns.contains_key(&0x401020));
        assert_eq!(an.not_walked(), []);
    }

    /// A store's `thunk` record is a thunk to the analysis too: its purge is the end's, and its
    /// callers are walked again. `off`, and a function that goes, take it away.
    #[test]
    fn a_thunk_of_a_store_is_a_thunk_of_the_analysis() {
        let run = |body: &[u8], records: &str| {
            let mut text = vec![0xe8, 0x0b, 0x00, 0x00, 0x00, 0xc3]; // 401000 CALL 0x401010; RET
            text.resize(0x10, 0);
            text.extend(body); // 401010
            text.resize(0x20, 0);
            text.extend([0xc2, 0x04, 0x00]); // 401020 RET 0x4
            let img = image(text, vec![0; 8]);
            let sl = Sleigh::load(&Sleigh::sla_path("x86")).unwrap();
            let mut an = Analysis::run(&img, &sl, &[0x401000, 0x401010, 0x401020], true).unwrap();
            assert!(an.insns[&0x401000].walked);
            edit(&mut an, &img, &sl, records);
            an
        };
        // XOR EAX,EAX; RET 0x8
        let an = run(&[0x31, 0xc0, 0xc2, 0x08, 0x00], "thunk 0x00401010 0x00401020\n");
        assert_eq!(an.thunked_end(0x401010), 0x401020);
        assert_eq!(an.callee_purges.get(&0x401010), Some(&4));
        assert!(!an.insns[&0x401000].walked);
        // JMP 0x401020
        assert_eq!(run(&[0xeb, 0x0e], "").thunked_end(0x401010), 0x401020);
        assert_eq!(run(&[0xeb, 0x0e], "thunk 0x00401010 off\n").thunked_end(0x401010), 0x401010);
        assert_eq!(run(&[0xeb, 0x0e], "function 0x00401010 remove\n").thunked_end(0x401010), 0x401010);
        assert_eq!(run(&[0xeb, 0x0e], "function 0x00401020 remove\n").thunked_end(0x401010), 0x401010);
    }

    /// A LOAD of another size than a pointer reads its target, which is no data reference here
    /// (rust/README.md, "Not kept from change 1").
    #[test]
    fn a_narrow_load_is_a_read_and_no_data_reference() {
        // 401000 MOV EAX,0x402000; MOVZX ECX,byte ptr [EAX + 3]; MOV EDX,[EAX + 8]; RET
        let text = vec![0xb8, 0x00, 0x20, 0x40, 0x00, 0x0f, 0xb6, 0x48, 0x03, 0x8b, 0x50, 0x08, 0xc3];
        let img = image(text, vec![0; 0x10]);
        let sl = Sleigh::load(&Sleigh::sla_path("x86")).unwrap();
        let mut an = Analysis::run(&img, &sl, &[0x401000], false).unwrap();
        let (mut p, mut owner, mut refs, noreturn) =
            (sl.new_parse(), an.listing(&img), Default::default(), an.noreturn.clone());
        let mut cx = Listing { p: &mut p, owner: &mut owner, refs: &mut refs, noreturn: &noreturn, log: Vec::new() };
        an.constant_references(&img, &sl, &mut cx, &BTreeSet::from([0x401000]));
        assert_eq!(an.insns[&0x401005].rw, [0x402003]);
        assert!(refs.dests.contains(&0x402008) && !refs.dests.contains(&0x402003));
        assert!(refs.reads.contains(&0x402008) && refs.reads.contains(&0x402003));
    }

    /// A second constant target at a jump through a register is kept beside the first (`jump_more`): two
    /// flow references in Java, so CreateThunkFunctionCmd takes the jump for no thunk.
    #[test]
    fn a_second_target_of_a_register_jump_is_kept() {
        let sl = Sleigh::load(&Sleigh::sla_path("x86")).unwrap();
        // 401000 JMP EAX; 401002 RET; 401003 RET
        let data = vec![0xff, 0xe0, 0xc3, 0xc3];
        let text = Section { name: ".text".into(), exec: true, readonly: true, zero_tail: 0, addr: 0x401000, data };
        let exports = vec![(0x401000, "main".into()), (0x401002, "a".into()), (0x401003, "b".into())];
        let img = Image { sections: vec![text], exports, ..Image::default() };
        let mut an = Analysis::run(&img, &sl, &[], false).unwrap();
        an.insns.get_mut(&0x401000).unwrap().computed = None;
        an.jump_more.clear();
        let to = |to| ConstRef { from: 0x401000, to, kind: RefKind::ComputedJump, external: false, load: 0 };
        an.add_const_ref(&img, to(0x401002));
        an.add_const_ref(&img, to(0x401002));
        assert_eq!((an.insns[&0x401000].computed, an.jump_more.get(&0x401000)), (Some(0x401002), None));
        an.add_const_ref(&img, to(0x401003));
        assert_eq!((an.insns[&0x401000].computed, an.jump_more.get(&0x401000)), (Some(0x401002), Some(&0x401003)));
    }
}
