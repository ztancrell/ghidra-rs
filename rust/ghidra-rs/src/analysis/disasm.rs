//! Decoding and recursive descent: an instruction's flow and references from its p-code, with
//! the local constant fold (`decode_ops`, `Fold`), and `disassemble` and `descend` over them.

use super::{Analysis, Flow, Format, Image, Ins, Refs};
use crate::lang::SwitchTable;
use crate::sleigh::Sleigh;
use std::collections::{HashMap, HashSet};

/// A value of the local fold: a constant, or what a 4-byte register held where the fold
/// began (or before the last call that clobbered it) plus an offset, as Ghidra's
/// SymbolicPropogator keeps unknown registers as symbols.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Val {
    C(u64),
    S(u64, u32),
}

/// How the fold came by a value. `suspect` is VarnodeContext's suspect constant: a 0 or -1
/// read from a register (VarnodeContext.java:466-471), and what arithmetic makes of one
/// (`Mark::of`). A LOAD or STORE through a suspect address is no known reference
/// (SymbolicPropogator.java:932, 954).
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct Mark {
    computed: bool, // not a plain immediate
    suspect: bool,
}

const COMPUTED: Mark = Mark { computed: true, suspect: false };

impl Mark {
    /// The mark of the value `v` read from the fold's state: a constant 0 or -1 that a
    /// register holds is suspect (VarnodeContext.getValue, java:466-471); temporaries and
    /// memory keep the mark they were written with.
    fn read(self, register: bool, v: Val) -> Mark {
        Mark { suspect: self.suspect || register && matches!(v, Val::C(0 | u64::MAX)), ..self }
    }

    /// Whether the constant that the p-code `opc` makes of the constants `x` and `y` is
    /// suspect, as VarnodeContext's `add`, `subtract`, `and`, `or` and `left` carry the
    /// suspect space (VarnodeContext.java:1446, 1680, 1541, 1597, 1630; equal values make a
    /// plain constant, SymbolicPropogator.java:1301-1305). None where Java has no value: an
    /// AND whose second operand is suspect, as the suspect space is no symbol space
    /// (java:2141). Every other operation makes a plain constant (`createConstantVarnode`).
    fn of(opc: u64, (x, mx): (u64, Mark), (y, my): (u64, Mark)) -> Option<bool> {
        let (sx, sy) = (mx.suspect, my.suspect);
        let same = x == y && sx == sy;
        Some(match opc {
            19 | 20 => (sx || sy) && !same,
            27 if !same && sy => return None,
            27 | 29 => sx,
            28 if same => sx,
            28 => sy || x == 0 && sx,
            _ => false,
        })
    }
}

/// The call fixups of the facts' walks: function entry -> (installed before Constant
/// Propagation, the fixup's p-code). The Call-Fixup Installer (301) sets one when the function
/// gets its name: Function ID's names (799) come after Constant Propagation (596).
pub type Fixups = HashMap<u64, (bool, Vec<crate::sleigh::PcodeOp>)>;

/// State of the local fold: (space, offset, size, value or unknown, computed rather than a
/// plain immediate) of registers and temporaries, and memory written through a folded
/// address (address, value or unknown, computed).
#[derive(Clone, Default)]
pub struct Fold {
    pub(super) regs: Vec<(u32, u64, u32, Option<Val>, Mark)>,
    pub(super) mem: Vec<(Val, Option<Val>, Mark)>,
    pub(super) whole: bool, // a whole-function walk (`propagate`): keeps more memory
    /// the stack slots the last instruction read or wrote through a folded address: (offset
    /// from ESP at the entry, bytes, written)
    pub stack: Vec<(u32, u32, bool)>,
    /// for each of `stack`: the registers of the pointer's width that held a stack address
    /// when it was made (register offset, offset from ESP at the entry), for
    /// `NewFunctionStackAnalysisCmd.getStackOpIndex`
    pub stack_regs: Vec<Vec<(u64, u32)>>,
    /// bytes of the last LOAD or STORE of the last instruction, 0 without one
    pub mem_size: u32,
    /// the memory the last instruction read or wrote through an address the fold knows (a
    /// constant a register holds): (address, bytes, written, known: a reference of Java's
    /// even outside every memory block)
    pub data: Vec<(u64, u32, bool, bool)>,
    /// `AND ESP,mask` keeps a stack address (the mask applies to its offset), as Ghidra's
    /// stack analysis has it, and no value comes from writable memory far from the instruction; off for
    /// the walks of `propagate`
    pub(super) stack_and: bool,
    /// the walk came here through a case of a jump table (`flow_walk`)
    pub via_table: bool,
    /// the index of the last instruction's p-code CBRANCH to the next instruction (CMOVcc's
    /// `if (!cc) goto inst_next`), where it has no branch to its own start (REP)
    pub(super) to_next: Option<usize>,
}

impl Fold {
    /// The offset from the stack pointer at the entry that the `w`-byte register at `reg` of
    /// the register space `rs` holds, where it holds a stack address; `sp` is the stack
    /// pointer's offset (ESP 0x10, RSP 0x20).
    pub fn stack_offset(&self, rs: u32, sp: u64, w: u32, reg: u64) -> Option<u32> {
        match self.regs.iter().find(|f| f.0 == rs && f.1 < reg + w as u64 && reg < f.1 + f.2 as u64) {
            Some(&(_, at, size, Some(Val::S(b, d)), _)) if at == reg && size == w && b == sp => Some(d),
            Some(_) => None,
            None => (reg == sp).then_some(0),
        }
    }
}

const MAX_STACK: [usize; 2] = [16, 1024]; // local fold, whole-function walk
const MAX_MEM: [usize; 2] = [64, 1024];

fn mask(x: u64, size: u32) -> u64 {
    if size >= 8 {
        x
    } else {
        x & ((1 << (8 * size)) - 1)
    }
}

impl Analysis {
    pub(super) fn decode(
        &self,
        img: &Image,
        sl: &Sleigh,
        p: &mut crate::sleigh::Parse,
        a: u64,
        fold: &mut Fold,
    ) -> Option<Ins> {
        self.decode_ops(img, sl, p, a, fold, usize::MAX)
    }

    /// `decode`, running only the first `upto` p-code ops on `fold`.
    pub(super) fn decode_ops(
        &self,
        img: &Image,
        sl: &Sleigh,
        p: &mut crate::sleigh::Parse,
        a: u64,
        fold: &mut Fold,
        upto: usize,
    ) -> Option<Ins> {
        let sec = img.block_of(a)?;
        let o = (a - sec.addr) as usize;
        let len = sl.decode(p, a, &sec.data[o..]).ok()?;
        // MIPS: a branch and its delay slot instruction are one unit, as its p-code is.
        // lean: Java keeps the slot instruction as an instruction of its own, which a flow may
        // enter; here such a flow is lost (`run` counts them in a warning). Upgrade: slot
        // instructions as their own `Ins`, with the walks stepping through them
        let len = if img.lang.delay_slot { p.fall } else { len };
        if len == 0 || o + len > sec.data.len() {
            return None;
        }
        let ops = sl.pcode(p).ok()?;
        // lean: x86 alone, where no register wider than a flag has a value at a function's entry
        // (CreateThunkFunctionCmd.addSetRegisters). Upgrade: the program context's registers
        // the addresses the operands name themselves: a varnode in memory that is no flow
        // target. Java has a DEFAULT reference to each as soon as the instruction is there
        let named: Vec<u64> = ops
            .iter()
            .flat_map(|op| {
                let flow = matches!(op.opc, 4 | 5 | 7);
                let ins = op.ins.iter().enumerate().filter(move |(k, _)| !(flow && *k == 0)).map(|(_, v)| v);
                ins.chain(op.out.as_ref()).filter(|v| v.space == sl.code_space()).map(|v| v.offset)
            })
            .collect();
        let regs = match img.lang.id.starts_with("x86:") {
            true => super::RegUse::of(&ops, self.reg_space, sl.code_space()),
            false => super::RegUse::BAD,
        };
        let single = ops.len() == 1; // `Instruction.getPcode`, before any call fixup
        let code = sl.code_space();
        // MIPS: a branch-likely's (and `bc1t`'s) `if (!cond) goto inst_next`
        let mut skips = false;
        // SymbolicPropogator.checkForCallFixup: a direct call to a function with a call fixup
        // runs the fixup's p-code in place of the CALL op, and none of the call's side effects
        // (`ESP = ESP + 4 - EAX;` for `__chkstk`); the CALL's flow stays the instruction's
        let fixup = ops.iter().position(|op| op.opc == 7 && op.ins[0].space == code).and_then(|i| {
            let t = ops[i].ins[0].offset;
            // Constant Propagation (596) runs only the fixups installed before it; the Stack
            // analyzer (903, the `stack_and` walk) runs every one
            self.fixups.get(&t).filter(|f| f.0 || fold.stack_and).map(|f| (i, t, &f.1))
        });
        let ops: Vec<_> = match fixup {
            Some((i, _, f)) => ops[..i].iter().chain(f).chain(&ops[i + 1..]).cloned().collect(),
            None => ops,
        };
        let next = a + len as u64;
        let (mut flow, mut target, mut slot) = (Flow::Fall, None, None);
        let (mut refs, mut code_imms, mut rw) = (Vec::new(), Vec::new(), Vec::new());
        let mut loaded = 0u8;
        // Local constant fold (a stand-in for Ghidra's constant propagation): 4-byte register
        // and temporary values from immediates, initialised memory, ADD/SUB/XOR/AND/OR. A
        // computed value (not a plain immediate) stored to memory that is code is a code
        // constant, e.g. SecuROM's `MOV EDI,[a]; XOR EDI,[b]; XCHG [ESP],EDI`.
        //
        // Unknown 4-byte registers are symbols (`Val::S`), and values stored through a folded
        // address are kept, as Ghidra's SymbolicPropogator does: `MOV [ESI],vtable; MOV
        // ECX,ESI; MOV EAX,[ECX]; MOV EDX,[EAX+0x14]; CALL EDX` gives a READ reference to the
        // slot vtable+0x14 and the call's target (Ghidra's COMPUTED_CALL reference). The fold
        // follows jumps (`descend` hands it to the target) and a call clobbers EAX/ECX/EDX/ESP.
        let (uniq, rs, w, sp) = (sl.uniq_space(), self.reg_space, self.width, self.sp);
        fold.regs.retain(|f| f.0 != uniq);
        fold.stack.clear();
        fold.stack_regs.clear();
        fold.mem_size = 0;
        fold.data.clear();
        // "If the memory is Writeable, then maybe don't trust it" (VarnodeContext.getValue,
        // VarnodeContext.java:543-558): the Stack analyzer's evaluator allows no access
        // (ContextEvaluatorAdapter), so its walk has no value from writable memory before this
        // instruction or more than 4096 bytes past it. Constant Propagation's allows them.
        // lean: a read-only block counts as such; Java's isReadOnly also looks for a WRITE reference
        // to the address. Upgrade: a set of the written addresses in the fold
        let stack_and = fold.stack_and;
        let trusted = |x: u64| !stack_and || (a..=a + 4096).contains(&x) || img.block_of(x).is_some_and(|s| s.readonly);
        let val = |v: &crate::sleigh::Varnode, fold: &Fold| -> Option<(Val, Mark)> {
            // an address past 32 bits is in no block: memory there is unknown
            let mem = |x: u64| match fold.mem.iter().find(|m| m.0 == Val::C(x)) {
                Some(m) => m.1.map(|v| (v, m.2)),
                // "Don't trust zero values loaded out of memory, even if it is read-only memory"
                // (VarnodeContext.getValue, VarnodeContext.java:581-584): a zero read from the
                // image is no value
                None => img.loaded_value(x).filter(|_| trusted(x)).map(|v| (Val::C(v), COMPUTED)),
            };
            match v.space {
                0 => Some((Val::C(mask(v.offset, v.size)), Mark::default())),
                s if s == code => (v.size == w).then(|| mem(v.offset)).flatten(),
                s => match fold
                    .regs
                    .iter()
                    .find(|f| f.0 == s && f.1 < v.offset + v.size as u64 && v.offset < f.1 + f.2 as u64)
                {
                    Some(f) if f.1 == v.offset && f.2 == v.size => f.3.map(|x| (x, f.4.read(s == rs, x))),
                    // a constant's low bytes, `ROL EDX,CL` after `MOV ECX,[a]`
                    Some(f) if f.1 <= v.offset && v.offset + v.size as u64 <= f.1 + f.2 as u64 => match f.3 {
                        Some(Val::C(c)) if v.offset - f.1 < 4 => {
                            let c = Val::C(mask(c >> (8 * (v.offset - f.1)), v.size));
                            Some((c, f.4.read(s == rs, c)))
                        }
                        _ => None,
                    },
                    None if s == rs && v.size == w => Some((Val::S(v.offset, 0), Mark::default())),
                    _ => None,
                },
            }
        };
        let load = |p: Val, fold: &Fold| -> Option<(Val, Mark)> {
            match p {
                Val::C(x) => val(&crate::sleigh::Varnode { space: code, offset: x, size: w }, fold),
                // memory nothing was stored to holds a symbol of its own (its first value), as
                // Ghidra keeps an unknown location: `MOV EBP,[ESP+0xc]` is the third argument
                // a constant 0 read back from a symbolic space is no value, nor is -1 as a 64-bit
                // value (VarnodeContext.getValue, the `isSymbolicAddr` case, java:515-516: the offset
                // is a long, so a 4-byte 0xffffffff stays a value)
                Val::S(b, d) => match fold.mem.iter().find(|m| m.0 == p) {
                    Some(m) => {
                        let trusted = |v: &Val| !matches!(v, Val::C(0 | u64::MAX));
                        m.1.filter(trusted).map(|v| (v, m.2))
                    }
                    None => Some((
                        Val::S(1 << 63 | (b.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ d as u64) >> 1, 0),
                        Mark::default(),
                    )),
                },
            }
        };
        // a folded value as an address of the image
        let addr = |x: u64| Some(x).filter(|&x| img.block_of(x).is_some());
        let code_at = |x: u64| Some(x).filter(|&x| self.is_code(img, x));
        // ponytail: at most MAX_STACK stack stores (ESP-relative) and MAX_MEM others, the newest;
        // Ghidra keeps all. Lookups are linear: a map if a body ever stores far more. (16 and 64,
        // the caps of the local fold, lose 7 gate lines on mercs2 now that walks span functions.)
        let stack = fold.mem.iter().filter(|m| matches!(m.0, Val::S(b, _) if b == sp)).count();
        let (max_stack, max_mem) = (MAX_STACK[fold.whole as usize], MAX_MEM[fold.whole as usize]);
        if stack > max_stack {
            let old = fold.mem.iter().position(|m| matches!(m.0, Val::S(b, _) if b == sp)).unwrap();
            fold.mem.remove(old);
        }
        if fold.mem.len() - stack.min(max_stack) > max_mem {
            let old = fold.mem.iter().position(|m| !matches!(m.0, Val::S(b, _) if b == sp)).unwrap();
            fold.mem.remove(old);
        }
        let mut computed = None;
        fold.to_next = None;
        for (i, op) in ops.iter().enumerate().take(upto) {
            if op.opc == 5 && op.ins[0].space == code && op.ins[0].offset == next && fold.to_next.is_none() {
                fold.to_next = Some(i);
            }
            if matches!(op.opc, 2 | 3) {
                // for the stack variables of `stack_uses`; nothing here reads these
                let size = if op.opc == 2 { op.out.as_ref().map_or(0, |o| o.size) } else { op.ins[2].size };
                fold.mem_size = size;
                match op.ins.get(1).and_then(|v| val(v, fold)) {
                    Some((Val::S(b, d), _)) if b == sp => {
                        let mut held: Vec<(u64, u32)> = fold
                            .regs
                            .iter()
                            .filter(|f| f.0 == rs && f.2 == w)
                            .filter_map(|f| fold.stack_offset(rs, sp, w, f.1).map(|d| (f.1, d)))
                            .collect();
                        if !held.iter().any(|h| h.0 == sp) {
                            held.extend(fold.stack_offset(rs, sp, w, sp).map(|d| (sp, d)));
                        }
                        fold.stack.push((d, size, op.opc == 3));
                        fold.stack_regs.push(held);
                    }
                    Some((Val::C(x), m)) if img.in_reach(x) => {
                        // an address that is not suspect is a reference even outside every
                        // memory block (SymbolicPropogator.makeReference, java:2696), but never
                        // address 0 (java:2670), nor one within 4 of either end of the space
                        // unless the instruction is a single p-code op
                        // (ConstantPropagationContextEvaluator.evaluateReference, java:206-215)
                        let ends = x < 4 || w == 4 && x > u64::from(u32::MAX) - 4;
                        let known = !m.suspect && x != 0 && (!ends || single);
                        fold.data.push((x, size, op.opc == 3, known));
                        // SymbolicPropogator's LOAD makes a READ reference through a folded
                        // address whatever the size loaded (Hatred's 0x1d461d0 `MOVUPS XMM0,[RCX]`);
                        // a pointer's size is the LOAD case below
                        if let Some(x) = addr(x).filter(|_| op.opc == 2 && size != w) {
                            if !rw.contains(&x) {
                                rw.push(x);
                            }
                            loaded = size.min(255) as u8;
                        }
                    }
                    _ => {}
                }
            }
            if op.opc == 3 {
                let v = op.ins.get(2).and_then(|v| val(v, fold));
                // a constant stored through a register, `MOV ECX,fn; MOV [EAX*8+t],ECX`: Ghidra's
                // addStoredReferences (a plain immediate is an operand reference already)
                if let (Some((Val::C(x), _)), true) = (v, op.ins.get(2).is_some_and(|v| v.space != 0)) {
                    if let Some(x) = code_at(x).filter(|x| !code_imms.contains(x)) {
                        code_imms.push(x);
                    }
                }
                if let Some((p, _)) = op.ins.get(1).and_then(|v| val(v, fold)) {
                    if let Val::C(x) = p {
                        if let Some(x) = addr(x) {
                            if !refs.contains(&x) {
                                refs.push(x); // WRITE reference through a folded address
                            }
                            if !rw.contains(&x) {
                                rw.push(x);
                            }
                        }
                    }
                    fold.mem.retain(|m| m.0 != p);
                    let size4 = op.ins.get(2).is_some_and(|v| v.size == w);
                    fold.mem.push((p, v.filter(|_| size4).map(|v| v.0), v.map(|v| v.1).unwrap_or_default()));
                }
            }
            if let Some(o) = op.out.as_ref() {
                let r = match (op.opc, op.ins.as_slice()) {
                    (1, [x]) if o.size == w => val(x, fold),
                    // smaller constants, for the carry of `STC; ADC EBP,[a]` (SecuROM)
                    (1, [x]) if o.size < w => val(x, fold).filter(|v| matches!(v.0, Val::C(_))),
                    (17 | 18, [x]) if o.size == w && x.size < w => match val(x, fold) {
                        // `VarnodeContext.extendValue` keeps the value's space, suspect or not
                        Some((Val::C(c), m)) => {
                            let sh = 64 - 8 * x.size;
                            let c = if op.opc == 17 { c } else { ((c << sh) as i64 >> sh) as u64 };
                            Some((Val::C(mask(c, o.size)), Mark { computed: true, ..m }))
                        }
                        _ => None,
                    },
                    (2, [_, x]) if o.size == w => val(x, fold).and_then(|(p, _)| {
                        if let Val::C(x) = p {
                            if let Some(x) = addr(x) {
                                if !refs.contains(&x) {
                                    refs.push(x); // READ reference through a folded address
                                }
                                if !rw.contains(&x) {
                                    rw.push(x);
                                }
                            }
                        }
                        load(p, fold).map(|(v, m)| (v, Mark { computed: true, ..m }))
                    }),
                    (24 | 25, [x]) if o.size == w => match val(x, fold) {
                        Some((Val::C(x), _)) => {
                            Some((Val::C(mask(if op.opc == 24 { x.wrapping_neg() } else { !x }, o.size)), COMPUTED))
                        }
                        _ => None,
                    },
                    (19 | 20 | 26 | 27 | 28 | 29 | 30 | 31 | 32, [x, y])
                        if o.size <= w
                            && y.size <= w
                            && (o.size == w || op.opc != 31)
                            && (o.size <= 4 || !matches!(op.opc, 30 | 31)) =>
                    {
                        val(x, fold).zip(val(y, fold)).and_then(|((x, mx), (y, my))| {
                            let suspect = match (x, y) {
                                (Val::C(x), Val::C(y)) => Mark::of(u64::from(op.opc), (x, mx), (y, my))?,
                                _ => false,
                            };
                            let r = match (op.opc, x, y) {
                                (_, Val::C(x), Val::C(y)) => Val::C(mask(
                                    match op.opc {
                                        19 => x.wrapping_add(y),
                                        20 => x.wrapping_sub(y),
                                        26 => x ^ y,
                                        27 => x & y,
                                        28 => x | y,
                                        29 => u32::try_from(y).ok().and_then(|y| x.checked_shl(y)).unwrap_or(0),
                                        30 => u32::try_from(y).ok().and_then(|y| x.checked_shr(y)).unwrap_or(0),
                                        31 => {
                                            let sh = 64 - 8 * o.size;
                                            let x = (x << sh) as i64 >> sh;
                                            u32::try_from(y).ok().and_then(|y| x.checked_shr(y)).unwrap_or(x >> 63)
                                                as u64
                                        }
                                        _ => x.wrapping_mul(y),
                                    },
                                    o.size,
                                )),
                                _ if o.size < w => return None,
                                // offsets from a symbol stay 32-bit, modulo 2^32
                                (19, Val::S(b, d), Val::C(c)) | (19, Val::C(c), Val::S(b, d)) => {
                                    Val::S(b, d.wrapping_add(c as u32))
                                }
                                (20, Val::S(b, d), Val::C(c)) => Val::S(b, d.wrapping_sub(c as u32)),
                                (27, Val::S(b, d), Val::C(m)) if b == sp && fold.stack_and => Val::S(sp, d & m as u32),
                                (20 | 26, x, y) if x == y => Val::C(0), // `XOR EDI,EDI`
                                (20, Val::S(b, d), Val::S(b2, d2)) if b == b2 => {
                                    Val::C(mask(d.wrapping_sub(d2) as i32 as u64, w))
                                }
                                _ => return None,
                            };
                            Some((r, Mark { computed: true, suspect }))
                        })
                    }
                    _ => None,
                };
                // MIPS: the address a `lui`/`addiu` or `lui`/`ori` pair makes, a register's
                // constant plus an immediate, is a reference of the instruction
                // (SymbolicPropogator's INT_ADD and INT_OR, through the MIPS address analyzer)
                if let (true, Some((Val::C(x), _))) = (
                    img.lang.const_analyzer
                        && matches!(op.opc, 19 | 28)
                        && o.space == rs
                        && o.size == w
                        && op.ins[1].space == 0,
                    r.filter(|_| op.ins[0].space == rs),
                ) {
                    match (code_at(x).filter(|x| x % 4 == 0), addr(x)) {
                        (Some(x), _) if !code_imms.contains(&x) => code_imms.push(x),
                        (None, Some(x)) if !refs.contains(&x) => refs.push(x),
                        _ => {}
                    }
                }
                if o.space == code {
                    // a direct store, `MOV [g],reg`
                    let p = Val::C(o.offset);
                    fold.mem.retain(|m| m.0 != p);
                    fold.mem.push((p, r.map(|r| r.0), r.map(|r| r.1).unwrap_or_default()));
                } else {
                    let end = o.offset + o.size as u64;
                    fold.regs.retain(|f| f.0 != o.space || f.1 >= end || f.1 + f.2 as u64 <= o.offset);
                    // a register set to no value gets a symbol of its own, named for the register
                    // and the instruction, as VarnodeContext.putValue makes a `REG-<address>`
                    // space for a bad value (VarnodeContext.java:927-929, 961-972), the symbol a
                    // call's clobber gets. lean: 4-byte registers only (Java: every register
                    // wider than 8 bits, shouldTrackRegister); smaller ones stay without value.
                    let r = r.or_else(|| {
                        (o.space == rs && o.size == w)
                            .then(|| (Val::S(1 << 40 | a << 8 | o.offset, 0), Mark::default()))
                    });
                    fold.regs.push((o.space, o.offset, o.size, r.map(|r| r.0), r.map(|r| r.1).unwrap_or_default()));
                }
            }
            if matches!(op.opc, 6 | 8) && op.ins[0].space != code {
                if let Some((Val::C(t), _)) = val(&op.ins[0], fold) {
                    computed = code_at(t);
                }
            }
            if matches!(op.opc, 7 | 8) {
                // EAX, ECX, EDX (offsets 0, 4, 8) and flags are the callee's: each becomes a new
                // symbol of this call, which aliases nothing stored before it. ESP (0x10) pops the
                // return address and the callee's purge (`RET n`), as Ghidra's
                // handleFunctionSideEffects does for __stdcall's unknown extrapop; where the purge
                // is unknown (no body, RETs that disagree, imports) ESP is a new symbol too.
                // a call through a slot with a known purge (an import, where the purges are Ghidra's)
                let through = || {
                    let v = &op.ins[0];
                    let c = ops.iter().rev().find(|c| c.opc == 1 && c.out.as_ref().is_some_and(|o| o == v));
                    let v = c.map_or(v, |c| &c.ins[0]);
                    Some(v.offset).filter(|s| v.space == code && self.purge.contains_key(s))
                };
                let callee = if op.opc == 7 { Some(op.ins[0].offset) } else { through().or(computed) };
                let esp = crate::sleigh::Varnode { space: rs, offset: sp, size: w };
                // a default prototype with a known extrapop: every call moves the stack pointer by its
                // stackshift (SymbolicPropogator.getDefaultStackDepthChange), past the pushed return
                let shift = self.stackshift.or_else(|| callee.and_then(|t| self.purge.get(&t).copied()).map(|n| w + n));
                let after = shift.zip(val(&esp, fold)).map(|(n, (v, _))| match v {
                    Val::C(x) => Val::C(mask(x.wrapping_add(u64::from(n)), w)),
                    Val::S(b, d) => Val::S(b, d.wrapping_add(n)),
                });
                let gone = |r: u64| self.killed.iter().chain([&sp]).any(|&k| (k..k + w as u64).contains(&r));
                fold.regs.retain(|f| f.0 != rs || f.1 < 0x200 && !gone(f.1));
                for r in self.killed.iter().copied().chain([sp]) {
                    let new = Val::S(1 << 40 | a << 8 | r, 0);
                    fold.regs.push((rs, r, w, Some(if r == sp { after.unwrap_or(new) } else { new }), Mark::default()));
                }
            }
            match op.opc {
                // REP-prefixed string ops branch to their own start or end: no flow change
                // (MIPS: a branch to itself is a jump, `b .`)
                4 | 5
                    if op.ins[0].space == code
                        && (op.ins[0].offset == a && !img.lang.self_branch_jumps || op.ins[0].offset == next) =>
                {
                    skips |= op.opc == 5;
                }
                4 | 5 | 7 if op.ins[0].space == code => {
                    // a flow past 32 bits that leaves the image: no target, counted in a warning
                    target = Some(op.ins[0].offset).filter(|&t| img.in_reach(t));
                    if target.is_none() {
                        self.wide_flows.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    }
                    flow = match op.opc {
                        4 => Flow::Jump,
                        5 => Flow::CondJump,
                        _ => Flow::Call,
                    };
                }
                6 | 8 => {
                    flow = if op.opc == 6 { Flow::JumpInd } else { Flow::CallInd };
                    // through a direct memory operand: `CALL dword ptr [slot]`
                    // (CALL copies the slot to a temporary first, since it pushes the return)
                    let mut v = &op.ins[0];
                    if let Some(c) = ops.iter().rev().find(|c| c.opc == 1 && c.out.as_ref().is_some_and(|o| o == v)) {
                        v = &c.ins[0];
                    }
                    slot = Some(v.offset).filter(|&s| img.in_reach(s) && v.space == code);
                }
                10 => flow = Flow::Return,
                _ => {}
            }
            // data references: direct memory operands (ram varnodes), not flow targets
            let skip = usize::from(matches!(op.opc, 4 | 5 | 7));
            // x87 constructors copy inst_start into FPUInstructionPointer: not a reference
            let fpu_ip = op.out.as_ref().is_some_and(|o| Some((o.space, o.offset)) == self.fpu_ip);
            for v in op.ins.iter().skip(skip).chain(op.out.as_ref()) {
                // a value past 32 bits that no block holds is no address of the image: no reference, as Java makes
                // none outside memory
                let imm = v.offset;
                if !img.in_reach(imm) {
                    continue;
                }
                // e.g. PUSH offset callback (not CALL's pushed return address)
                if v.space == 0
                    && (v.size == 4 || v.size == w)
                    && v.offset != next
                    && !fpu_ip
                    && self.is_code(img, imm)
                    && !code_imms.contains(&imm)
                {
                    code_imms.push(imm);
                }
                let is_ref = match v.space {
                    0 => (v.size == 4 || v.size == w) && img.block_of(imm).is_some_and(|s| !s.exec), // immediate pointing at data
                    s => s == code && img.block_of(imm).is_some(),
                };
                if is_ref && !refs.contains(&imm) {
                    refs.push(imm);
                }
                // a memory operand (not an immediate): READ or WRITE
                if is_ref && v.space != 0 && !rw.contains(&imm) {
                    rw.push(imm);
                }
            }
        }
        if let Some((_, t, _)) = fixup {
            (flow, target) = (Flow::Call, Some(t));
        }
        // a jump the instruction may skip is conditional (Java: a fallthrough and a jump)
        if img.lang.skip_jumps && skips && flow == Flow::Jump {
            flow = Flow::CondJump;
        }
        if img.lang.skip_returns {
            // a conditional instruction (`bxeq lr`, `popne {pc}`, one in an IT block) skips to
            // the next when its condition fails: a return or a computed jump it may skip falls
            // through as well.
            // lean: `Flow` has no conditional return, so it is a conditional jump with no
            // target. Upgrade: a fall-through flag on `Ins`
            if skips && matches!(flow, Flow::Return | Flow::JumpInd) {
                (flow, target) = (Flow::CondJump, None);
            }
        }
        if img.lang.context_by_address {
            // the Disassembler's flow context: the context goes with the flow (TMode from a
            // Thumb instruction to the next and to its target, where no `globalset` stored one)
            if !matches!(flow, Flow::Jump | Flow::JumpInd | Flow::Return) {
                sl.flow_context(a, next);
            }
            if let Some(t) = target {
                sl.flow_context(a, t);
            }
        }
        let computed = computed.filter(|_| slot.is_none());
        let inner = ops
            .iter()
            .any(|op| matches!(op.opc, 4 | 5) && (op.ins[0].space != code || op.ins[0].offset == a + len as u64));
        if ops.iter().any(|op| matches!(op.opc, 4 | 5) && op.ins[0].space == code && op.ins[0].offset == a) {
            fold.to_next = None;
        }
        let direct = rw.iter().take(8).enumerate().fold(0u8, |m, (k, t)| m | (named.contains(t) as u8) << k);
        Some(Ins {
            len: len as u8,
            flow,
            target,
            slot,
            computed,
            refs,
            rw,
            code_imms,
            nop: ops.is_empty(),
            inner,
            load: loaded,
            own_refs: false,
            walked: false,
            regs,
            direct,
        })
    }

    /// Ghidra's `disassemble(addr)` after analysis: recursive descent from `addrs` into bytes no
    /// code covers yet, without making functions. With `constants`, also the code Ghidra's
    /// analysis decodes beyond the function bodies, which reference checks see: code reached
    /// through code constants (`PUSH offset callback`, `MOV [g],offset fn`, SecuROM's
    /// `PUSH next; PUSH callee; RET`, values the local fold computes) where
    /// OperandReferenceAnalyzer would disassemble (no table of addresses there, nothing reads or
    /// writes the target, the instruction is no jump or call and does not compute with the
    /// value, `valid_subroutine` accepts it), and the entries of address tables of code
    /// (`address_tables`), repeated over what that reaches. An address table an instruction
    /// refers to becomes pointers (`table_slots`). Bodies stay as they are. Returns the
    /// instructions decoded by the descent from `addrs`.
    // ponytail: the references a check sees are all of the instructions decoded so far, where
    // Ghidra has those of the code it had disassembled when it asked (its analysis works in
    // small steps from the entry points); a faithful order needs its task queue ported
    pub fn disassemble(&mut self, img: &Image, sl: &Sleigh, addrs: &[u64], constants: bool) -> Vec<u64> {
        let mut owner = self.listing(img);
        let funcs = self.funcs.clone();
        let mut queue: Vec<u64> = addrs.iter().copied().filter(|&a| self.is_code(img, a)).collect();
        let mut p = sl.new_parse();
        let mut log: Vec<u64> = if constants { self.insns.keys().copied().collect() } else { Vec::new() };
        let known = log.len();
        self.descend(img, sl, &mut p, &mut owner, &mut queue, &mut log);
        let new = log[known..].to_vec();
        let mut checked = HashSet::new(); // targets asked once, as Ghidra's checkedTargets
        let mut asked = HashSet::new(); // the pointers whose targets were looked at

        // every reference destination so far, and those a memory operand reads or writes
        let mut refs = Refs::default();
        // the code no walk had: a store's edits (Constant Propagation runs in the queue)
        let walks = constants && self.conventions.is_some();
        if walks {
            let mut left = self.not_walked();
            let known = left.len();
            self.walk_new(img, sl, &mut p, &mut owner, &mut refs, &mut left, 0);
            log.extend(&left[known..]);
        } else if constants {
            self.propagate(img, sl);
        }
        // the RTTI analyzer comes before the operand references and the address tables; MSVC's
        if constants && img.format == Format::Pe && self.vf_slots.is_empty() {
            self.vf_tables(img, sl, &mut p, &owner);
        }
        refs.dests.extend(self.table_slots.values().chain(self.vf_slots.values()));
        while constants && !log.is_empty() {
            let mut queue = self.operand_targets(img, sl, &mut p, &mut owner, &mut refs, &mut checked, &log);
            log.clear();
            self.descend(img, sl, &mut p, &mut owner, &mut queue, &mut log);
            if log.is_empty() {
                // Pointers in referenced data first (the operand analyzer runs before
                // Create Address Tables), then address tables over what is still undefined;
                // code either reaches is checked for code constants again.
                let mut queue = self.pointer_targets(img, sl, &mut p, &owner, &refs, &refs.dests, &mut asked, false);
                if queue.is_empty() {
                    queue = self.address_tables(img, sl, &mut p, &mut owner, &mut refs);
                    queue.extend(self.pointer_targets(img, sl, &mut p, &owner, &refs, &refs.dests, &mut asked, false));
                }
                queue.retain(|&t| owner[(t - self.code_lo) as usize] == 0);
                self.descend(img, sl, &mut p, &mut owner, &mut queue, &mut log);
            }
            if walks {
                self.walk_new(img, sl, &mut p, &mut owner, &mut refs, &mut log, 0);
            }
        }
        // MIPS, inside `run` (its Reference task): the call targets in the new code are functions
        if !img.lang.const_analyzer {
            self.funcs = funcs;
        }
        new
    }

    /// What stands at each byte of the executable sections: 1 an instruction's start, 2 the rest
    /// of one, 4 a pointer of an address table.
    pub(super) fn listing(&self, img: &Image) -> Vec<u8> {
        let mut owner = vec![0u8; (self.code_hi - self.code_lo) as usize];
        for (&a, i) in &self.insns {
            let o = (a - self.code_lo) as usize;
            owner[o] = 1;
            owner[o + 1..o + i.len as usize].fill(2);
        }
        // the pointers of the address tables made before (`make_table`'s mark) stay data: Ghidra
        // disassembles a target only where the listing has undefined data
        // (OperandReferenceAnalyzer.java:544, `getUndefinedDataAt(targetAddr) == null`)
        let w = img.ptr_size() as usize;
        for &slot in self.table_slots.keys().filter(|&&s| self.is_code(img, s)) {
            let o = (slot - self.code_lo) as usize;
            owner[o..].iter_mut().take(w).filter(|b| **b == 0).for_each(|b| *b = 4);
        }
        owner
    }

    /// Recursive descent from every queued address. Call targets in .text become functions.
    pub(super) fn descend(
        &mut self,
        img: &Image,
        sl: &Sleigh,
        p: &mut crate::sleigh::Parse,
        owner: &mut [u8],
        queue: &mut Vec<u64>,
        log: &mut Vec<u64>,
    ) {
        let mut pending: HashMap<u64, Fold> = HashMap::new();
        // x86-64 and MIPS: the history of the first jump that reached a run, for
        // `pic_switch_table` and `mips_switch_table`
        let mut reached: HashMap<u64, Vec<u64>> = HashMap::new();
        while let Some(start) = queue.pop() {
            let mut a = start;
            let mut recent: Vec<u64> = Vec::new(); // straight-line history, for switch bounds
                                                   // the fold of the first jump that reached `start` (Ghidra: first flow wins)
            let mut fold = pending.remove(&start).unwrap_or_default();
            let before = reached.remove(&start).unwrap_or_default();
            // AArch64 and PowerPC: an instruction lies at a multiple of 4 (the language's instruction
            // alignment; Java's Disassembler refuses another address)
            // ARM: at a multiple of 2 (Thumb; lean: an ARM-mode start at 2 past a multiple of 4
            // is not refused)
            let aligned = |a: u64| a.is_multiple_of(img.lang.insn_align.into());
            while self.is_code(img, a) && aligned(a) && owner[(a - self.code_lo) as usize] == 0 {
                let Some(ins) = self.decode(img, sl, p, a, &mut fold) else { break };
                let o = (a - self.code_lo) as usize;
                if owner[o..o + ins.len as usize].iter().any(|&b| b != 0) {
                    break; // would overlap code already there
                }
                owner[o] = 1;
                owner[o + 1..o + ins.len as usize].fill(2);
                if let Some(t) = ins.target.filter(|&t| self.is_code(img, t)) {
                    if ins.flow == Flow::Call {
                        self.funcs.insert(t);
                    }
                    if ins.flow != Flow::Call && owner[(t - self.code_lo) as usize] == 0 {
                        pending.entry(t).or_insert_with(|| fold.clone());
                        if img.lang.switch_history {
                            reached.entry(t).or_insert_with(|| {
                                recent[recent.len().saturating_sub(8)..].iter().copied().chain([a]).collect()
                            });
                        }
                    }
                    queue.push(t);
                }
                // MIPS: a `jalr` whose register the fold knows calls a function there (Java: the
                // COMPUTED_CALL reference of the address analyzer, then Subroutine References)
                if let Some(t) =
                    ins.computed.filter(|&t| img.lang.const_analyzer && ins.flow == Flow::CallInd && t % 4 == 0)
                {
                    self.funcs.insert(t);
                    queue.push(t);
                }
                if ins.flow == Flow::JumpInd {
                    // the switch idiom of the language (`lang::Language::switch_table`)
                    let found = img.lang.switch_table.and_then(|hook| hook(self, img, a, &before, &recent));
                    if let Some(SwitchTable { table, cases, width }) = found {
                        // the context goes with the flow to the cases (ARM's TMode)
                        if img.lang.context_by_address {
                            cases.iter().for_each(|&c| sl.flow_context(a, c));
                        }
                        queue.extend(&cases);
                        // the table is data: keep the pattern search out of it
                        if self.is_code(img, table) {
                            let t = (table - self.code_lo) as usize;
                            let e = (t + width as usize * cases.len()).min(owner.len());
                            owner[t..e].iter_mut().filter(|b| **b == 0).for_each(|b| *b = 3);
                        }
                        self.tables.insert(a, cases);
                    }
                }
                let stop = !ins.falls_through()
                    || ins.flow == Flow::Call && ins.target.is_some_and(|t| self.noreturn.contains(&t))
                    // ELF: Java's flow goes on past `CALL [GOT slot]` of a non-returning import (the slot
                    // points into its EXTERNAL block; measured on libtcl, not traced)
                    || ins.flow == Flow::CallInd && img.format != Format::Elf && ins.slot.is_some_and(|s| self.noreturn.contains(&s));
                recent.push(a);
                let len = ins.len as u64;
                log.push(a);
                self.insns.insert(a, ins);
                if stop {
                    break;
                }
                a += len;
            }
        }
    }

    /// Replace the call fixups a direct call runs; returns the ones replaced.
    pub fn swap_call_fixups(&mut self, fixups: Fixups) -> Fixups {
        std::mem::replace(&mut self.fixups, fixups)
    }
}

#[cfg(test)]
mod tests {

    /// VarnodeContext's suspect constant: a 0 or -1 that a register holds reads as suspect,
    /// a temporary's does not; INT_ADD and INT_SUB carry the mark unless their values are
    /// equal, INT_AND has no value for a suspect second operand, and INT_MULT makes a plain
    /// constant, so `XOR EAX,EAX; MOV ECX,[EAX*4 + 4]` reads the known address 4 and
    /// `MOV ECX,[EAX + 4]` a suspect one.
    #[test]
    fn suspect_constants_as_varnode_context() {
        use super::{Mark, Val};
        let plain = Mark::default();
        let zero = plain.read(true, Val::C(0));
        assert!(zero.suspect && plain.read(true, Val::C(u64::MAX)).suspect);
        assert!(!plain.read(false, Val::C(0)).suspect && !plain.read(true, Val::C(4)).suspect);
        assert!(!plain.read(true, Val::S(0, 0)).suspect);
        assert!(zero.read(false, Val::C(8)).suspect); // a mark that was written stays
        for (opc, x, y, want) in [
            (19, (0, zero), (4, plain), Some(true)), // INT_ADD
            (19, (4, plain), (0, zero), Some(true)),
            (19, (0, zero), (0, zero), Some(false)),
            (20, (8, plain), (0, zero), Some(true)), // INT_SUB
            (20, (0, zero), (0, zero), Some(false)),
            (26, (0, zero), (4, plain), Some(false)), // INT_XOR
            (27, (0, zero), (7, plain), Some(true)),  // INT_AND
            (27, (7, plain), (0, zero), None),
            (27, (0, zero), (0, zero), Some(true)),
            (28, (7, plain), (0, zero), Some(true)), // INT_OR
            (28, (0, zero), (7, plain), Some(true)),
            (28, (4, zero), (7, plain), Some(false)),
            (29, (0, zero), (2, plain), Some(true)), // INT_LEFT
            (29, (1, plain), (0, zero), Some(false)),
            (32, (0, zero), (4, plain), Some(false)), // INT_MULT
        ] {
            assert_eq!(Mark::of(opc, x, y), want, "{opc} {x:?} {y:?}");
        }
    }
}
