//! Type inference (stage S6): `ActionStartTypes`, `ActionInferTypes` and
//! `ActionConstantPtr` (coreaction.cc), the local types and propagation rules of `typeop.cc`
//! they read, `Funcdata::spacebaseConstant`, and the global-scope lookups they need
//! (`Scope::queryContainer` over the console's `map function` and `map externalref` symbols).
//! Propagation order and conditions follow the C++ exactly.

use super::funcdata::Funcdata;
use super::op::{OpFlags, OpId};
use super::opcode::Opcode;
use super::rangeutil::{bit_transitions, calc_mask};
use super::types::{Kind, Meta, TypeId, GLOBAL_SCOPE, LOCAL_SCOPE};
use super::varnode::{Space, VarnodeId, VnFlags, CONST_SPACE};
use super::{err, Arch, Result};

/// ponytail: every x86 space has word size 1; read `AddrSpace::getWordSize` for other targets.
const WS: u32 = 1;

/// The varnode's data-type (`Varnode::getType`): every varnode starts as
/// `getBase(size, TYPE_UNKNOWN)`.
pub(crate) fn vn_type(fd: &mut Funcdata, vn: VarnodeId) -> TypeId {
    let v = fd.vn(vn);
    match v.ty {
        Some(t) => t,
        None => {
            let size = v.size;
            fd.types.base(size, Meta::Unknown)
        }
    }
}

/// `Varnode::getTypeReadFacing` / `getTypeDefFacing`: the varnode's data-type, unless it needs
/// resolution and is no pointer to something other than a union (`TypePointer::findResolve`: such a
/// pointer is its own resolution): `unionresolve.cc` is not ported, so that fails
/// loudly, naming `who`.
pub(crate) fn vn_type_facing(fd: &mut Funcdata, vn: VarnodeId, who: &str) -> Result<TypeId> {
    let t = vn_type(fd, vn);
    if !fd.types.resolves_to_self(t) {
        return err(format!(
            "{who}: a data-type needing resolution (getTypeReadFacing, unionresolve.cc) is not implemented in ghidra-rs yet"
        ));
    }
    Ok(t)
}

/// Port of `Varnode::updateType(ct, lock, override)`.
pub(crate) fn update_type(fd: &mut Funcdata, vn: VarnodeId, ct: TypeId, mut lock: bool, overrid: bool) -> bool {
    if fd.types.meta(ct) == Meta::Unknown {
        lock = false;
    }
    let locked = fd.vn(vn).has(VnFlags::TYPELOCK);
    if locked && !overrid {
        return false;
    }
    if vn_type(fd, vn) == ct && locked == lock {
        return false;
    }
    let v = fd.vn_mut(vn);
    v.flags.clear(VnFlags::TYPELOCK);
    if lock {
        v.flags.set(VnFlags::TYPELOCK);
    }
    v.ty = Some(ct);
    super::variable::h_type_dirty(fd, vn); // high->typeDirty() (varnode.cc:494)
    true
}

/// `vn->isTypeLock() && vn->getType()->getMetatype() != TYPE_PARTIALSTRUCT` (subflow.cc:103,
/// 114, 1757, 3248): a type lock that also fixes how the value may be split.
pub(crate) fn locked_whole(fd: &Funcdata, vn: VarnodeId) -> bool {
    let v = fd.vn(vn);
    v.has(VnFlags::TYPELOCK) && v.ty.is_none_or(|t| fd.types.meta(t) != Meta::PartialStruct)
}

/// The output and input metatypes of the `TypeOpBinary`, `TypeOpUnary` and `TypeOpFunc` ops
/// (their constructors in typeop.cc).
fn op_meta(opc: Opcode) -> Option<(Meta, Meta)> {
    use Meta::*;
    use Opcode as O;
    Some(match opc {
        O::IntEqual | O::IntNotequal | O::IntSless | O::IntSlessequal | O::IntScarry | O::IntSborrow => (Bool, Int),
        O::IntLess | O::IntLessequal | O::IntCarry => (Bool, Uint),
        O::IntZext | O::IntNegate | O::IntXor | O::IntAnd | O::IntOr | O::IntRight | O::IntDiv | O::IntRem => {
            (Uint, Uint)
        }
        O::IntSext
        | O::IntAdd
        | O::IntSub
        | O::Int2comp
        | O::IntLeft
        | O::IntSright
        | O::IntMult
        | O::IntSdiv
        | O::IntSrem => (Int, Int),
        O::BoolNegate | O::BoolXor | O::BoolAnd | O::BoolOr => (Bool, Bool),
        O::FloatEqual | O::FloatNotequal | O::FloatLess | O::FloatLessequal | O::FloatNan => (Bool, Float),
        O::FloatAdd
        | O::FloatDiv
        | O::FloatMult
        | O::FloatSub
        | O::FloatNeg
        | O::FloatAbs
        | O::FloatSqrt
        | O::FloatFloat2float
        | O::FloatCeil
        | O::FloatFloor
        | O::FloatRound => (Float, Float),
        O::FloatInt2float => (Float, Int),
        O::FloatTrunc => (Int, Float),
        O::Insert => (Unknown, Int),
        O::Zpull => (Uint, Int),
        O::Popcount | O::Lzcount => (Int, Unknown),
        _ => return None,
    })
}

/// A pointer of `size` bytes to `code` (`getTypePointer(size, getTypeCode(), ws)`).
fn code_ptr(fd: &mut Funcdata, size: u32) -> TypeId {
    let code = fd.types.code();
    fd.types.pointer(size, code, WS)
}

/// A pointer of `size` bytes to `xunknown1`: what a space-base register propagates as.
fn unknown_ptr(fd: &mut Funcdata, size: u32) -> TypeId {
    let u1 = fd.types.base(1, Meta::Unknown);
    fd.types.pointer(size, u1, WS)
}

/// Port of `TypeOp::getOutputLocal` and its overrides (`PcodeOp::outputTypeLocal`); a call
/// with a locked output gives its type.
pub(crate) fn output_local(fd: &mut Funcdata, op: OpId) -> Result<TypeId> {
    if let Some(t) = locked_output_type(fd, op) {
        return Ok(t);
    }
    let o = fd.op(op);
    let Some(out) = o.out else { return err("outputTypeLocal: op without output") };
    let size = fd.vn(out).size;
    let meta = match o.opc {
        Opcode::Ptrsub | Opcode::Ptradd => Meta::Int,
        opc => op_meta(opc).map_or(Meta::Unknown, |m| m.0),
    };
    Ok(fd.types.base(size, meta))
}

/// Port of `TypeOp::getInputLocal` and its overrides (`PcodeOp::inputTypeLocal`).
pub(crate) fn input_local(fd: &mut Funcdata, op: OpId, slot: usize) -> TypeId {
    if let Some(t) = locked_input_type(fd, op, slot) {
        return t;
    }
    let o = fd.op(op);
    let opc = o.opc;
    let size = fd.vn(o.ins[slot]).size;
    let in0 = fd.vn(o.ins[0]).size;
    match opc {
        Opcode::Cbranch if slot == 1 => fd.types.base(size, Meta::Bool),
        Opcode::Cbranch | Opcode::Callind if slot == 0 => code_ptr(fd, size),
        Opcode::Indirect if slot == 1 => code_ptr(fd, in0),
        Opcode::IntLeft | Opcode::IntRight | Opcode::IntSright if slot == 1 => fd.types.base_nochar(size, Meta::Int),
        Opcode::Ptrsub | Opcode::Ptradd => fd.types.base(size, Meta::Int),
        opc => fd.types.base(size, op_meta(opc).map_or(Meta::Unknown, |m| m.1)),
    }
}

/// Port of `Varnode::getLocalType`: the type and `blockup`, set when the defining op stops
/// propagation from below (`PcodeOp::stopsTypePropagation`, set by the stage R5 rules).
fn local_type(fd: &mut Funcdata, vn: VarnodeId) -> Result<(TypeId, bool)> {
    if fd.vn(vn).has(VnFlags::TYPELOCK) {
        return Ok((vn_type(fd, vn), false));
    }
    let mut ct = match fd.vn(vn).def {
        Some(def) => {
            let t = output_local(fd, def)?;
            if fd.op(def).flags.has(OpFlags::STOP_TYPE_PROPAGATION) {
                return Ok((t, true));
            }
            Some(t)
        }
        None => None,
    };
    let readers = fd.vn(vn).descend.to_vec();
    for op in readers {
        let slot = fd.slot_of(op, vn).unwrap_or(0);
        let newct = input_local(fd, op, slot);
        ct = match ct {
            Some(c) if fd.types.order(newct, c) >= 0 => Some(c),
            _ => Some(newct),
        };
    }
    ct.map_or_else(|| err("NULL local type"), |t| Ok((t, false)))
}

/// The temporary types and marks of one `ActionInferTypes` pass (`Varnode::temp`, `mark`).
struct Infer {
    temp: Vec<Option<TypeId>>,
    mark: Vec<bool>,
}

impl Infer {
    fn temp(&self, fd: &mut Funcdata, vn: VarnodeId) -> TypeId {
        match self.temp.get(vn.0 as usize).copied().flatten() {
            Some(t) => t,
            None => vn_type(fd, vn),
        }
    }
    fn set_temp(&mut self, vn: VarnodeId, t: TypeId) {
        let i = vn.0 as usize;
        if i >= self.temp.len() {
            self.temp.resize(i + 1, None);
            self.mark.resize(i + 1, false);
        }
        self.temp[i] = Some(t);
    }
}

/// Whether type inference skips `vn`: an annotation, or neither written nor read.
fn skipped(fd: &Funcdata, vn: VarnodeId) -> bool {
    let v = fd.vn(vn);
    v.is_annotation() || (!v.is_written() && v.descend.is_empty())
}

/// Port of `TypeOp::propagateToPointer` (a pointer to a piece of an array points at the
/// element, typeop.cc:195-197).
fn to_pointer(fd: &mut Funcdata, dt: TypeId, size: u32) -> TypeId {
    let dt = match fd.types.meta(dt) {
        Meta::Ptr => fd.types.base(fd.types.size(dt), Meta::Unknown),
        Meta::PartialStruct => fd.types.component_for_ptr(dt),
        _ => dt,
    };
    fd.types.pointer(size, dt, WS)
}

/// Port of `TypeOp::propagateFromPointer`.
fn from_pointer(fd: &mut Funcdata, dt: TypeId, size: u32) -> Result<Option<TypeId>> {
    let Some(to) = fd.types.ptr_to(dt) else { return Ok(None) };
    if fd.types.size(to) == size {
        return Ok(Some(to));
    }
    // with another size only (partial) enumerations are propagated
    if let Some(rel) = fd.types.pointer_rel(dt) {
        let piece = fd.types.exact_piece(rel.parent, i64::from(rel.offset), size)?;
        return Ok(piece.filter(|&t| fd.types.is_enum(t)));
    }
    if matches!(fd.types.get(to).kind, Kind::Enum(_)) {
        return err("type propagation to a partial enum: not implemented in ghidra-rs yet");
    }
    Ok(None)
}

/// Port of `Datatype::getSubType`, with `TypeSpacebase::getSubType` answered from the scopes.
pub(crate) fn sub_type(fd: &mut Funcdata, arch: &Arch, t: TypeId, off: i64) -> Result<Option<(TypeId, i64)>> {
    if let Kind::Spacebase { scope, .. } = fd.types.get(t).kind {
        let addr = off as u64 & calc_mask(arch.spec.stack_pointer.2);
        if scope == GLOBAL_SCOPE {
            if let Some(t) = global_target(fd, arch, addr)? {
                return Ok(Some((t.ty, (addr - t.addr) as i64)));
            }
        }
        if scope != GLOBAL_SCOPE {
            // the local scope's only symbols are the locked stack parameters of the function
            // (localrecovery maps none); its range is `ScopeLocal`'s (varmap.rs)
            if let Some((poff, ty)) = super::varmap::LocalMap::locked_param_at(fd, addr) {
                return Ok(Some((ty, (addr - poff) as i64)));
            }
            // the symbols of the local scope (`queryContainer` without a use point: the
            // address-tied ones)
            if let Some((sym, ei)) = fd.symtab.find_container(super::scope::LOCAL, Space::Stack, addr, 1, None)? {
                let s = fd.symtab.symbol(sym);
                let e = &s.entries[ei];
                let off = (addr - e.offset) as i64 + i64::from(e.piece.unwrap_or(0));
                let ty = match s.ty {
                    Some(t) => t,
                    None => fd.types.base(e.size, Meta::Unknown),
                };
                return Ok(Some((ty, off)));
            }
            if !fd.localmap.in_scope(addr, 1) {
                return Ok(None);
            }
        }
        return Ok(Some((fd.types.base(1, Meta::Unknown), 0)));
    }
    Ok(fd.types.sub_type(t, off))
}

/// `Datatype::Nearest`: an arrayed component near an offset.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Nearest {
    offset: i64,
    el_size: i64,
    distance: i64,
}

/// `TypeSpacebase::MAX_ARRAY_SLACK_FORWARD` and `MAX_ARRAY_SLACK_BACKWARD`.
const MAX_ARRAY_SLACK: (i64, i64) = (128, 8);

/// `TypeArray::nearestArrayedComponentForward` or `Backward`; no other ported type has an
/// arrayed component but a structure or union with one (`TypeStruct`, `TypeUnion`).
pub(crate) fn array_nearest(fd: &Funcdata, t: TypeId, off: i64, forward: bool) -> Result<Option<Nearest>> {
    match fd.types.get(t).kind {
        Kind::Array { elem, .. } => {
            let (size, el_size) = (i64::from(fd.types.size(t)), i64::from(fd.types.align_size(elem)));
            Ok(if forward {
                (off <= 0).then_some(Nearest { offset: off, el_size, distance: -off })
            } else {
                (off >= 0).then_some(Nearest { offset: off, el_size, distance: (off - size).max(0) })
            })
        }
        // the field holding the offset, or the last one before it, then its neighbors
        Kind::Fields(ref fields) if fd.types.meta(t) == Meta::Struct => {
            let first = fields.iter().rposition(|f| i64::from(f.1) <= off);
            let order: Vec<usize> = if forward {
                (first.unwrap_or(0)..fields.len()).collect()
            } else {
                first.map_or(Vec::new(), |f| (0..=f).rev().collect())
            };
            for i in order {
                let (_, foff, fty) = &fields[i];
                let diff = off - i64::from(*foff);
                let remain = match (Some(i) == first, forward) {
                    (true, _) => diff,
                    (false, true) => 0,
                    (false, false) => i64::from(fd.types.size(*fty)),
                };
                if let Some(near) = array_nearest(fd, *fty, remain, forward)? {
                    let gap = if forward { remain - diff } else { diff - remain };
                    return Ok(Some(Nearest { offset: diff, distance: gap + near.distance, ..near }));
                }
            }
            Ok(None)
        }
        Kind::Fields(ref fields) => {
            for (_, _, ty) in fields {
                let near = array_nearest(fd, *ty, off, forward)?;
                if near.is_some() {
                    return Ok(near);
                }
            }
            Ok(None)
        }
        _ => Ok(None),
    }
}

/// Port of `TypeSpacebase::nearestArrayedComponentForward` and `Backward` on the local scope:
/// the array symbol holding stack offset `off`, or the nearest one after it (before it) within
/// the slack.
fn spacebase_nearest(fd: &Funcdata, arch: &Arch, off: i64, forward: bool) -> Result<Option<Nearest>> {
    use super::scope::LOCAL;
    let addr = off as u64 & calc_mask(arch.spec.stack_pointer.2);
    // an entry's symbol type, its start and its offset into the symbol
    let entry = |(sym, ei): (super::scope::SymbolId, usize)| {
        let s = fd.symtab.symbol(sym);
        (s.ty, s.entries[ei].offset, s.entries[ei].piece.unwrap_or(0))
    };
    let mut max = if forward { MAX_ARRAY_SLACK.0 } else { MAX_ARRAY_SLACK.1 };
    match fd.symtab.find_container(LOCAL, Space::Stack, addr, 1, None)?.map(entry) {
        Some((ty, start, 0)) => {
            let struct_off = addr.wrapping_sub(start) as i64;
            let found = match ty {
                Some(t) => array_nearest(fd, t, struct_off, forward)?,
                None => None,
            };
            if let Some(r) = found {
                return Ok(Some(Nearest { offset: struct_off, ..r }));
            }
        }
        // the search goes farther back when no symbol is at the offset
        _ => max = MAX_ARRAY_SLACK.0,
    }
    let mut next = addr;
    loop {
        let Some((ty, start, 0)) = fd.symtab.find_symbol_near(LOCAL, Space::Stack, next, forward).map(entry) else {
            return Ok(None);
        };
        next = start;
        let struct_off = addr.wrapping_sub(next) as i64;
        let size = ty.map_or(0, |t| i64::from(fd.types.size(t)));
        let found = match ty {
            Some(t) => array_nearest(fd, t, if forward { 0 } else { size }, forward)?,
            None => None,
        };
        if let Some(r) = found {
            let distance = if forward { r.distance - struct_off } else { r.distance + struct_off - size };
            if distance > max {
                return Ok(None);
            }
            // farther than the whole data-type, the reference is treated as an array access
            if distance <= size || ty.is_some_and(|t| fd.types.meta(t) == Meta::Array) {
                return Ok(Some(Nearest { offset: struct_off, distance, ..r }));
            }
        }
        let gone = if forward { next.wrapping_sub(addr) } else { addr.wrapping_sub(next) };
        if gone >= max as u64 {
            return Ok(None);
        }
    }
}

/// Port of `Datatype::nearestArrayedComponent`: the offset of the array component of `t`
/// nearest to `off` (for the stack's space-base type: of the array symbol), preferring the
/// element size `hint`. The global scope holds no array symbol while the rules run.
pub(crate) fn nearest_arrayed_component(
    fd: &mut Funcdata,
    arch: &Arch,
    t: TypeId,
    off: i64,
    hint: u32,
) -> Result<Option<i64>> {
    let (before, after) = match fd.types.get(t).kind {
        Kind::Spacebase { scope: GLOBAL_SCOPE, .. } => (None, None),
        Kind::Spacebase { .. } => (spacebase_nearest(fd, arch, off, false)?, spacebase_nearest(fd, arch, off, true)?),
        _ => (array_nearest(fd, t, off, false)?, array_nearest(fd, t, off, true)?),
    };
    Ok(match (before, after) {
        (None, None) => None,
        (None, Some(a)) => Some(a.offset),
        (Some(b), None) => Some(b.offset),
        (Some(b), Some(a)) => {
            if hint != 1 && b.el_size != a.el_size {
                if b.el_size == i64::from(hint) {
                    return Ok(Some(b.offset));
                }
                if a.el_size == i64::from(hint) {
                    return Ok(Some(a.offset));
                }
            }
            match sub_type(fd, arch, t, off)? {
                Some((_, newoff)) if newoff == b.offset || newoff == a.offset => Some(newoff),
                _ => Some(if a.distance <= b.distance { a.offset } else { b.offset }),
            }
        }
    })
}

fn sign_extend(v: u64, bit: u32) -> i64 {
    let sh = 63 - bit;
    ((v << sh) as i64) >> sh
}

/// Port of `TypePointer::downChain` and `TypePointerRel::downChain`. Returns the new pointer and
/// the remaining offset; `parent` gets the last array or structure gone through and the offset
/// into it.
pub(crate) fn down_chain(
    fd: &mut Funcdata,
    arch: &Arch,
    ptr: TypeId,
    mut off: i64,
    allow_wrap: bool,
    parent: &mut Option<(TypeId, i64)>,
) -> Result<Option<(TypeId, i64)>> {
    let Some(to) = fd.types.ptr_to(ptr) else { return Ok(None) };
    let size = fd.types.size(ptr);
    let meta = fd.types.meta(to);
    if let Some(rel) = fd.types.pointer_rel(ptr) {
        let within = off >= 0 && off < i64::from(fd.types.size(to));
        if !(within && matches!(meta, Meta::Struct | Meta::Array)) {
            let rel_off = (off.wrapping_add(i64::from(rel.offset)) as u64 & calc_mask(size)) as i64;
            if rel_off < 0 || rel_off >= i64::from(fd.types.size(rel.parent)) {
                return Ok(None); // don't let the pointer shift beyond the container
            }
            let whole = fd.types.pointer(size, rel.parent, WS);
            if rel_off == 0 && rel.offset != 0 {
                return Ok(Some((whole, 0)));
            }
            return down_chain(fd, arch, whole, rel_off, allow_wrap, parent);
        }
    }
    let to_size = i64::from(fd.types.align_size(to));
    if (off < 0 || off >= to_size) && to_size != 0 {
        if !allow_wrap {
            return Ok(None);
        }
        off = sign_extend(off as u64, size * 8 - 1).rem_euclid(to_size);
        if off == 0 {
            return Ok(Some((ptr, 0)));
        }
    }
    if fd.types.is_enum(to) {
        let byte = fd.types.base(1, Meta::Uint);
        return Ok(Some((fd.types.pointer(size, byte, WS), 0)));
    }
    match meta {
        // a union needs resolution (`resolveInFlow`)
        Meta::Union => return err("type propagation into a union (downChain): not implemented in ghidra-rs yet"),
        Meta::Array | Meta::Struct => *parent = Some((ptr, off)),
        _ => (),
    }
    let Some((pt, newoff)) = sub_type(fd, arch, to, off)? else { return Ok(None) };
    let next =
        if meta == Meta::Array { fd.types.pointer(size, pt, WS) } else { fd.types.pointer_strip_array(size, pt, WS) };
    Ok(Some((next, newoff)))
}

/// Port of `TypeOpIntAdd::propagateAddPointer`: 0 a zero offset, 1 a constant offset, 2 not a
/// pointer add, 3 an unknown offset.
fn add_pointer(fd: &mut Funcdata, st: &Infer, op: OpId, slot: usize, sz: u32) -> (i32, u64) {
    let o = fd.op(op).clone();
    let constant = |fd: &Funcdata, v: VarnodeId| fd.vn(v).is_constant();
    match o.opc {
        Opcode::Ptradd => {
            if slot != 0 {
                return (2, 0);
            }
            let (c, mult) = (o.ins[1], fd.vn(o.ins[2]).offset);
            if constant(fd, c) {
                let off = fd.vn(c).offset.wrapping_mul(mult) & calc_mask(fd.vn(c).size);
                return (i32::from(off != 0), off);
            }
            if sz != 0 && !mult.is_multiple_of(u64::from(sz)) {
                return (2, 0);
            }
            (3, 0)
        }
        Opcode::Ptrsub => {
            if slot != 0 {
                return (2, 0);
            }
            let off = fd.vn(o.ins[1]).offset;
            (i32::from(off != 0), off)
        }
        Opcode::IntAdd => {
            let other = o.ins[1 - slot];
            if !constant(fd, other) {
                if let Some(def) = fd.vn(other).def {
                    let m = fd.op(def);
                    if m.opc == Opcode::IntMult {
                        let c = fd.vn(m.ins[1]);
                        if c.is_constant() {
                            let mult = c.offset;
                            if mult == calc_mask(c.size) || (sz != 0 && !mult.is_multiple_of(u64::from(sz))) {
                                return (2, 0);
                            }
                        }
                        return (3, 0);
                    }
                }
                return if sz == 1 { (3, 0) } else { (2, 0) };
            }
            let t = st.temp(fd, other);
            if fd.types.meta(t) == Meta::Ptr {
                return (2, 0);
            }
            let off = fd.vn(other).offset;
            (i32::from(off != 0), off)
        }
        _ => (2, 0),
    }
}

/// Port of `TypeOpIntAdd::propagateAddIn2Out`.
fn add_in2out(
    fd: &mut Funcdata,
    arch: &Arch,
    st: &Infer,
    alt: TypeId,
    op: OpId,
    inslot: usize,
) -> Result<Option<TypeId>> {
    let Some(to) = fd.types.ptr_to(alt) else { return Ok(None) };
    let align = fd.types.align_size(to);
    let (command, offset) = add_pointer(fd, st, op, inslot, align);
    if command == 2 {
        return Ok(None);
    }
    let mut pointer = Some(alt);
    let mut parent = None;
    if command != 3 {
        let mut type_off = (offset.wrapping_mul(u64::from(WS))) as i64;
        let allow_wrap = fd.op(op).opc != Opcode::Ptrsub;
        loop {
            match down_chain(fd, arch, pointer.unwrap_or(alt), type_off, allow_wrap, &mut parent)? {
                None => {
                    pointer = None;
                    break;
                }
                Some((p, o)) => {
                    pointer = Some(p);
                    type_off = o;
                }
            }
            if type_off == 0 {
                break;
            }
        }
    }
    // what is known of the innermost structure or array gone through is kept
    if let Some((whole, off)) = parent {
        let to = match pointer.and_then(|p| fd.types.ptr_to(p)) {
            Some(to) => to,
            None => fd.types.base(1, Meta::Unknown),
        };
        pointer = Some(fd.types.pointer_into(whole, to, off as i32));
    }
    let Some(mut p) = pointer else { return Ok((command == 0).then_some(alt)) };
    if fd.vn(fd.op(op).ins[inslot]).has(VnFlags::SPACEBASE) {
        if let Some(to) = fd.types.ptr_to(p) {
            if fd.types.meta(to) == Meta::Spacebase {
                p = unknown_ptr(fd, fd.types.size(p));
            }
        }
    }
    Ok(Some(p))
}

/// Port of `TypeOp::propagateType` and its overrides (the ops reachable with the rules off).
#[allow(clippy::too_many_arguments)]
fn propagate_type(
    fd: &mut Funcdata,
    arch: &Arch,
    st: &Infer,
    alt: TypeId,
    op: OpId,
    invn: VarnodeId,
    outvn: VarnodeId,
    inslot: i32,
    outslot: i32,
) -> Result<Option<TypeId>> {
    let opc = fd.op(op).opc;
    let in_sb = fd.vn(invn).has(VnFlags::SPACEBASE);
    let alt_meta = fd.types.meta(alt);
    let alt_size = fd.types.size(alt);
    // the common tail: a space-base register propagates as a pointer to unknown bytes
    let pass = |fd: &mut Funcdata| if in_sb { unknown_ptr(fd, alt_size) } else { alt };
    Ok(match opc {
        Opcode::Copy | Opcode::Multiequal => {
            if inslot != -1 && outslot != -1 {
                return Ok(None);
            }
            Some(pass(fd))
        }
        Opcode::Indirect => {
            if fd.op(op).flags.has(super::op::OpFlags::INDIRECT_CREATION) || inslot == 1 || outslot == 1 {
                return Ok(None);
            }
            if inslot != -1 && outslot != -1 {
                return Ok(None);
            }
            Some(pass(fd))
        }
        Opcode::Load | Opcode::Store => {
            if inslot == 0 || outslot == 0 || in_sb {
                return Ok(None);
            }
            let to_ptr = if opc == Opcode::Load { inslot == -1 } else { inslot == 2 };
            let size = fd.vn(outvn).size;
            if to_ptr {
                Some(to_pointer(fd, alt, size))
            } else {
                from_pointer(fd, alt, size)?
            }
        }
        Opcode::IntEqual | Opcode::IntNotequal | Opcode::IntLess | Opcode::IntLessequal => {
            if inslot == -1 || outslot == -1 {
                return Ok(None);
            }
            // the other side of a comparison with a pointer into the middle of a structure is
            // likely of another type (`TypeOpEqual::propagateAcrossCompare`)
            if let Some(rel) = fd.types.pointer_rel(alt).filter(|_| !in_sb && !fd.vn(outvn).is_constant()) {
                if fd.types.meta(rel.parent) == Meta::Struct && rel.offset >= 0 {
                    return Ok(Some(unknown_ptr(fd, alt_size)));
                }
            }
            Some(pass(fd))
        }
        Opcode::IntSless | Opcode::IntSlessequal => {
            if inslot == -1 || outslot == -1 || alt_meta != Meta::Int {
                return Ok(None);
            }
            Some(alt)
        }
        Opcode::IntAdd => {
            if alt_meta != Meta::Ptr {
                if alt_meta != Meta::Int && alt_meta != Meta::Uint {
                    return Ok(None);
                }
                if outslot != 1 || !fd.vn(fd.op(op).ins[1]).is_constant() {
                    return Ok(None);
                }
            } else if inslot != -1 && outslot != -1 {
                return Ok(None);
            }
            if fd.vn(outvn).is_constant() && alt_meta != Meta::Ptr {
                Some(alt)
            } else if inslot == -1 {
                None
            } else {
                add_in2out(fd, arch, st, alt, op, inslot as usize)?
            }
        }
        Opcode::Ptrsub => {
            if (inslot != -1 && outslot != -1) || alt_meta != Meta::Ptr || inslot == -1 {
                return Ok(None);
            }
            add_in2out(fd, arch, st, alt, op, inslot as usize)?
        }
        Opcode::IntXor | Opcode::IntAnd => {
            if alt_meta != Meta::Float || float_sign_manipulation(fd, op)?.is_none() {
                return Ok(None);
            }
            Some(pass(fd))
        }
        Opcode::Piece => {
            if inslot != -1 {
                return Ok(None);
            }
            // TypeOpPiece::computeByteOffsetForComposite: where the piece starts in the whole
            let (hi, lo) = (fd.vn(fd.op(op).ins[0]), fd.vn(fd.op(op).ins[1]));
            let off = match (fd.be(hi.space), outslot == 0) {
                (true, true) | (false, false) => 0,
                (true, false) => hi.size,
                (false, true) => lo.size,
            };
            narrow(fd, arch, alt, i64::from(off), fd.vn(outvn).size)?
        }
        Opcode::Subpiece => {
            if inslot != 0 || outslot != -1 {
                return Ok(None);
            }
            // TypeOpSubpiece::computeByteOffsetForComposite
            let (whole, lsb) = (fd.vn(fd.op(op).ins[0]), fd.vn(fd.op(op).ins[1]).offset as i64);
            let off = match fd.be(whole.space) {
                true => i64::from(whole.size) - i64::from(fd.vn(outvn).size) - lsb,
                false => lsb,
            };
            narrow(fd, arch, alt, off, fd.vn(outvn).size)?
        }
        // TypeOpPtradd::propagateType (stage R5)
        Opcode::Ptradd => {
            if inslot == 2 || outslot == 2 || (inslot != -1 && outslot != -1) || alt_meta != Meta::Ptr || inslot == -1 {
                return Ok(None);
            }
            add_in2out(fd, arch, st, alt, op, inslot as usize)?
        }
        _ => None,
    })
}

/// The loop of `TypeOpPiece/TypeOpSubpiece::propagateType`: descend into `alt` until a
/// sub-type of `size` bytes sits at offset 0.
fn narrow(fd: &mut Funcdata, arch: &Arch, alt: TypeId, mut off: i64, size: u32) -> Result<Option<TypeId>> {
    let mut t = alt;
    while off != 0 || fd.types.size(t) != size {
        let Some((n, o)) = sub_type(fd, arch, t, off)? else { return Ok(None) };
        t = n;
        off = o;
    }
    Ok(Some(t))
}

/// Port of `TypeOp::floatSignManipulation`: FLOAT_ABS for an INT_AND clearing the sign bit,
/// FLOAT_NEG for an INT_XOR flipping it.
pub(crate) fn float_sign_manipulation(fd: &Funcdata, op: OpId) -> Result<Option<Opcode>> {
    let opc = fd.op(op).opc;
    if !matches!(opc, Opcode::IntAnd | Opcode::IntXor) {
        return Ok(None);
    }
    let cvn = fd.input(op, 1)?;
    if !fd.vn(cvn).is_constant() {
        return Ok(None);
    }
    let mask = calc_mask(fd.vn(cvn).size);
    let (val, res) =
        if opc == Opcode::IntAnd { (mask >> 1, Opcode::FloatAbs) } else { (mask ^ (mask >> 1), Opcode::FloatNeg) };
    Ok((val == fd.vn(cvn).offset).then_some(res))
}

/// Port of `ActionInferTypes::propagateTypeEdge`.
fn propagate_edge(fd: &mut Funcdata, arch: &Arch, st: &mut Infer, op: OpId, inslot: i32, outslot: i32) -> Result<bool> {
    if inslot == outslot {
        return Ok(false);
    }
    let o = fd.op(op);
    let slot_vn = |s: i32| if s == -1 { o.out } else { o.ins.get(s as usize).copied() };
    let (Some(invn), Some(outvn)) = (slot_vn(inslot), slot_vn(outslot)) else { return Ok(false) };
    let alt = st.temp(fd, invn);
    let ov = fd.vn(outvn);
    if (outslot >= 0 && ov.is_annotation()) || ov.has(VnFlags::TYPELOCK) {
        return Ok(false);
    }
    if ov.has(VnFlags::STOP_UPPROPAGATION) && outslot >= 0 {
        return Ok(false);
    }
    if fd.types.meta(alt) == Meta::Bool && fd.nzmask(outvn) > 1 {
        return Ok(false);
    }
    let Some(newtype) = propagate_type(fd, arch, st, alt, op, invn, outvn, inslot, outslot)? else { return Ok(false) };
    let cur = st.temp(fd, outvn);
    if fd.types.order(newtype, cur) < 0 {
        st.set_temp(outvn, newtype);
        return Ok(!st.mark[outvn.0 as usize]);
    }
    Ok(false)
}

/// Port of `PropagationState`: the edges of one varnode still to try.
struct State {
    vn: VarnodeId,
    readers: Vec<OpId>,
    next: usize,
    op: Option<OpId>,
    inslot: i32,
    slot: i32,
}

impl State {
    fn new(fd: &Funcdata, vn: VarnodeId) -> State {
        let readers = fd.vn(vn).descend.to_vec();
        let mut s = State { vn, readers, next: 0, op: None, inslot: -1, slot: 0 };
        if !s.next_reader(fd) {
            s.op = fd.vn(vn).def;
            s.inslot = -1;
            s.slot = 0;
        }
        s
    }
    fn next_reader(&mut self, fd: &Funcdata) -> bool {
        let Some(&op) = self.readers.get(self.next) else { return false };
        self.next += 1;
        self.op = Some(op);
        self.slot = if fd.op(op).out.is_some() { -1 } else { 0 };
        self.inslot = fd.slot_of(op, self.vn).map_or(0, |s| s as i32);
        true
    }
    fn step(&mut self, fd: &Funcdata) {
        self.slot += 1;
        if let Some(op) = self.op {
            if (self.slot as usize) < fd.op(op).ins.len() {
                return;
            }
        }
        if self.next_reader(fd) {
            return;
        }
        self.op = if self.inslot == -1 { None } else { fd.vn(self.vn).def };
        self.inslot = -1;
        self.slot = 0;
    }
}

/// Port of `ActionInferTypes::propagateOneType`.
fn propagate_one(fd: &mut Funcdata, arch: &Arch, st: &mut Infer, vn: VarnodeId) -> Result<()> {
    let mut stack = vec![State::new(fd, vn)];
    st.mark[vn.0 as usize] = true;
    while let Some(top) = stack.last_mut() {
        let Some(op) = top.op else {
            st.mark[top.vn.0 as usize] = false;
            stack.pop();
            continue;
        };
        let (inslot, slot) = (top.inslot, top.slot);
        let next = if propagate_edge(fd, arch, st, op, inslot, slot)? {
            let o = fd.op(op);
            if slot == -1 {
                o.out
            } else {
                o.ins.get(slot as usize).copied()
            }
        } else {
            None
        };
        // step before pushing the next state
        if let Some(top) = stack.last_mut() {
            top.step(fd);
        }
        if let Some(n) = next {
            stack.push(State::new(fd, n));
            st.mark[n.0 as usize] = true;
        }
    }
    Ok(())
}

/// Port of `ActionInferTypes::canonicalReturnOp` and `propagateAcrossReturns` (nothing to do
/// when the function's output is locked).
fn propagate_across_returns(fd: &mut Funcdata, arch: &Arch, st: &mut Infer) -> Result<()> {
    if fd.proto.locked.is_some() {
        return Ok(());
    }
    let rets: Vec<OpId> = fd
        .ops_created_with(Opcode::Return)
        .into_iter()
        .filter(|&r| !fd.op(r).is_dead() && fd.op(r).halt.is_none() && fd.op(r).ins.len() > 1)
        .collect();
    let mut best: Option<(OpId, TypeId)> = None;
    for &r in &rets {
        let ct = st.temp(fd, fd.op(r).ins[1]);
        match best {
            Some((_, b)) if fd.types.order(ct, b) >= 0 => {}
            _ => best = Some((r, ct)),
        }
    }
    let Some((canon, ct)) = best else { return Ok(()) };
    let base_size = fd.vn(fd.op(canon).ins[1]).size;
    let is_bool = fd.types.meta(ct) == Meta::Bool;
    for r in rets {
        if r == canon {
            continue;
        }
        let vn = fd.op(r).ins[1];
        if fd.vn(vn).size != base_size || (is_bool && fd.nzmask(vn) > 1) || st.temp(fd, vn) == ct {
            continue;
        }
        st.set_temp(vn, ct);
        propagate_one(fd, arch, st, vn)?;
    }
    Ok(())
}

/// Port of `TypeFactory::getExactPiece` (type.cc:4607-4639): the piece of `ct` at `offset` of
/// exactly `size` bytes; a range inside an array, crossing its elements or part of one, is a
/// partial struct. Structures, unions and enums are not ported (`sub_type` fails on them).
/// (Superseded: "Partial structs ... are not ported".)
pub(crate) fn exact_piece(
    fd: &mut Funcdata,
    arch: &Arch,
    mut ct: TypeId,
    offset: u64,
    size: u32,
) -> Result<Option<TypeId>> {
    let mut cur = offset as i64;
    let mut last = None;
    loop {
        if i64::from(fd.types.size(ct)) < i64::from(size) + cur {
            break;
        }
        if fd.types.size(ct) == size {
            return Ok(Some(ct));
        }
        last = Some((ct, cur));
        match sub_type(fd, arch, ct, cur)? {
            Some((t, o)) => (ct, cur) = (t, o),
            None => break,
        }
    }
    match last.map(|(t, o)| (t, o, fd.types.meta(t))) {
        Some((t, o, Meta::Array | Meta::Struct | Meta::PartialStruct)) => {
            Ok(Some(fd.types.partial_struct(t, o as i32, size)))
        }
        Some((_, _, Meta::Union)) => err("a piece of a union (getExactPiece): not implemented in ghidra-rs yet"),
        _ => Ok(None),
    }
}

/// Port of `ActionInferTypes::propagateRef`: the type `vn` points to goes to the stack varnodes
/// at stack offset `off` it covers. Its skip of a varnode with a symbol entry adds nothing: the
/// only local symbols are the locked stack parameters, and a varnode exactly at one is
/// typelocked (`Funcdata::scoped_stack`) while a piece of one fails in heritage.
fn propagate_ref(fd: &mut Funcdata, arch: &Arch, st: &mut Infer, vn: VarnodeId, off: u64) -> Result<()> {
    let ct = st.temp(fd, vn);
    let Some(ct) = fd.types.ptr_to(ct) else { return Ok(()) };
    if matches!(fd.types.meta(ct), Meta::Spacebase | Meta::Unknown) {
        return Ok(());
    }
    let csize = fd.types.size(ct);
    let mask = super::heritage_guard::stack_mask(arch);
    let end = off.wrapping_add(u64::from(csize)) & mask;
    // endLoc(endaddr) is past the varnodes at the end address; a wrapped range runs to the
    // end of the space
    let to = if end < off || end == mask { None } else { Some(end + 1) };
    let (mut lastoff, mut lastsize, mut lastct) = (0, csize, Some(ct));
    for cur in fd.loc_range(Space::Stack, off, to) {
        let v = fd.vn(cur);
        if skipped(fd, cur) || v.has(VnFlags::TYPELOCK) {
            continue;
        }
        let (curoff, cursize) = (v.offset.wrapping_sub(off), v.size);
        if curoff.wrapping_add(u64::from(cursize)) > u64::from(csize) {
            continue;
        }
        if cursize != lastsize || curoff != lastoff {
            (lastoff, lastsize) = (curoff, cursize);
            lastct = exact_piece(fd, arch, ct, curoff, cursize)?;
        }
        let Some(t) = lastct else { continue };
        let curt = st.temp(fd, cur);
        if fd.types.order(t, curt) < 0 {
            st.set_temp(cur, t);
            propagate_one(fd, arch, st, cur)?;
        }
    }
    Ok(())
}

/// Port of `ActionInferTypes::propagateSpacebaseRef` for the input stack pointer
/// (`findSpacebaseInput` of the local scope's space): the types of the pointers made from it
/// go to the stack varnodes they point to.
fn propagate_spacebase_ref(fd: &mut Funcdata, arch: &Arch, st: &mut Infer) -> Result<()> {
    let (sp, spoff, size) = arch.spec.stack_pointer;
    let Some(spcvn) = fd.loc_at(Space::Sleigh(sp), spoff, size).into_iter().find(|&v| fd.vn(v).is_input()) else {
        return Ok(());
    };
    // the varnode's own type, not the temporary one
    let spctype = vn_type(fd, spcvn);
    if !fd.types.ptr_to(spctype).is_some_and(|t| fd.types.meta(t) == Meta::Spacebase) {
        return Ok(());
    }
    let mask = super::heritage_guard::stack_mask(arch);
    let readers = fd.vn(spcvn).descend.to_vec(); // snapshot: propagation edits fd
    for op in readers {
        let o = fd.op(op);
        let konst = |slot: usize| o.ins.get(slot).map(|&i| fd.vn(i)).filter(|v| v.is_constant()).map(|v| v.offset);
        let off = match o.opc {
            Opcode::Copy => Some(0),
            Opcode::IntAdd | Opcode::Ptrsub => konst(1),
            Opcode::Ptradd => konst(1).map(|c| c.wrapping_mul(konst(2).unwrap_or(0))),
            _ => None,
        };
        if let (Some(off), Some(out)) = (off, o.out) {
            // TypeSpacebase::getAddress: the constant wrapped into the stack space
            propagate_ref(fd, arch, st, out, off & mask)?;
        }
    }
    Ok(())
}

/// Port of `ActionStartTypes::apply`.
pub(crate) fn start_types(fd: &mut Funcdata, _: &Arch) -> Result<i32> {
    if fd.typerecovery_start {
        return Ok(0);
    }
    fd.typerecovery_start = true;
    Ok(1)
}

/// Port of `ActionInferTypes::apply` (no type recommendations: `localrecovery` maps none).
pub(crate) fn infer_types(fd: &mut Funcdata, arch: &Arch) -> Result<i32> {
    symbol_types(fd, arch);
    super::facts::symbol_types(fd, arch)?;
    if !fd.typerecovery_start {
        return Ok(0);
    }
    arch.no_segment_resolver("type recovery (ActionInferTypes)")?;
    if fd.infer_passes >= 7 {
        if fd.infer_passes == 7 {
            fd.warning_header("Type propagation algorithm not settling");
            fd.typerecovery_exceeded = true;
            fd.infer_passes += 1;
        }
        return Ok(0);
    }
    let n = fd.vns.len();
    let mut st = Infer { temp: vec![None; n], mark: vec![false; n] };
    let locs = fd.loc_all();
    // buildLocaltypes (no symbol entries before `localrecovery`)
    for &vn in &locs {
        if !skipped(fd, vn) {
            let (ct, blockup) = local_type(fd, vn)?;
            if blockup {
                fd.vn_set(vn, VnFlags::STOP_UPPROPAGATION);
            }
            st.set_temp(vn, ct);
        }
    }
    for &vn in &locs {
        if !skipped(fd, vn) {
            propagate_one(fd, arch, &mut st, vn)?;
        }
    }
    propagate_across_returns(fd, arch, &mut st)?;
    propagate_spacebase_ref(fd, arch, &mut st)?;
    // writeBack
    let mut change = false;
    for vn in locs {
        if skipped(fd, vn) {
            continue;
        }
        let ct = st.temp(fd, vn);
        if !fd.vn(vn).has(VnFlags::TYPELOCK) && vn_type(fd, vn) != ct {
            fd.vn_mut(vn).ty = Some(ct);
            change = true;
        }
    }
    if change {
        fd.infer_passes += 1;
    }
    Ok(0)
}

/// A symbol of the global scope (`MapEntry`): a function or an external reference.
/// `rules/ptrarith.rs` (`AddTree::calc_subtype`) relies on no other kind existing; adding data
/// symbols means porting `TypeSpacebase::nearestArrayedComponent*` there.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct Entry {
    pub(crate) addr: u64,
    pub(crate) externref: bool,
}

impl Entry {
    /// The symbol's type: `code` for a function (`FunctionSymbol::buildType`), a pointer to
    /// `code` for an external reference (`ExternRefSymbol::buildNameType`). Both are type-locked.
    fn symbol_type(&self, fd: &mut Funcdata, arch: &Arch) -> TypeId {
        if self.externref {
            code_ptr(fd, arch.externref_size())
        } else {
            fd.types.code()
        }
    }
}

/// Port of `Scope::queryContainer(addr, size)` on the global scope: the symbol holding the whole
/// range. A function covers its symbol's bytes from the entry (`consume`), an external reference
/// its pointer-sized slot.
pub(crate) fn query_global(arch: &Arch, addr: u64, size: u32) -> Option<Entry> {
    let holds = |f: &u64| arch.functions.get(f).is_some_and(|x| addr - f + u64::from(size) <= u64::from(x.consume));
    if let Some(f) = (0..8).filter_map(|d| addr.checked_sub(d)).find(holds) {
        return Some(Entry { addr: f, externref: false });
    }
    let slot = u64::from(arch.externref_size());
    let fits = |s: &u64| addr - s + u64::from(size) <= slot && arch.externrefs.contains_key(s);
    (0..slot).filter_map(|d| addr.checked_sub(d)).find(fits).map(|s| Entry { addr: s, externref: true })
}

/// The symbol of the global scope a constant may point at: where it starts, its data-type and
/// whether that locks the pointer made to it (`Funcdata::spacebaseConstant`: a type-locked
/// symbol whose type is not unknown).
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct Target {
    pub(crate) addr: u64,
    ty: TypeId,
    locked: bool,
    /// a string (an array of characters): a constant may point into the middle of it
    chars: bool,
}

/// `Scope::queryContainer(addr, 1)` on the global scope with the symbol's data-type: a function
/// or an external reference ([`query_global`]), or with the facts of stage S10 the data symbol
/// holding `addr`. A data symbol of a composite data-type fails: pointers into it need the
/// array and structure paths of `ActionConstantPtr::isPointer`, `RulePtrArith` and the printer.
fn global_target(fd: &mut Funcdata, arch: &Arch, addr: u64) -> Result<Option<Target>> {
    if let Some(e) = query_global(arch, addr, 1) {
        return Ok(Some(Target { addr: e.addr, ty: e.symbol_type(fd, arch), locked: true, chars: false }));
    }
    // a `<default_symbols>` symbol of the processor spec: an unknown data-type, not locked
    if let Some(s) = arch.default_symbol(arch.spec.stack_container, addr) {
        let (at, ty) = (s.addr, fd.types.base(s.size, Meta::Unknown));
        return Ok(Some(Target { addr: at, ty, locked: false, chars: false }));
    }
    let Some(facts) = &arch.facts else { return Ok(None) };
    let Some(d) = facts.data_symbol(&mut fd.types, addr)? else { return Ok(None) };
    let base = fd.types.strip_typedefs(d.ty);
    // an array is pointed at by its first element (`getTypePointerStripArray`), and a string
    // (an array of characters) anywhere inside (`ActionConstantPtr::isPointer`)
    let array = fd.types.meta(base) == Meta::Array;
    let chars = array && fd.types.first_field(base).is_some_and(|(_, elem)| fd.types.is_char_print(elem));
    if fd.types.meta(base) == Meta::Union {
        return err(format!("facts: a pointer into {}, a symbol of a union data-type, is not ported", d.name));
    }
    let locked = d.type_locked && fd.types.meta(d.ty) != Meta::Unknown;
    Ok(Some(Target { addr: d.addr, ty: d.ty, locked, chars }))
}

fn set_symcheck(fd: &mut Funcdata, vn: VarnodeId, complete: bool) {
    let f = &mut fd.vn_mut(vn).flags;
    f.clear(VnFlags::SYMCHECK_COMPLETE);
    f.clear(VnFlags::SYMCHECK_INCOMPLETE);
    f.set(if complete { VnFlags::SYMCHECK_COMPLETE } else { VnFlags::SYMCHECK_INCOMPLETE });
}

/// Port of `ActionConstantPtr::isPointer` (ram is the only space pointers are inferred in;
/// `infer_pointers` is on and no call input or function output is locked in the console).
fn is_pointer(fd: &mut Funcdata, arch: &Arch, vn: VarnodeId, op: OpId, slot: usize) -> Result<Option<Target>> {
    let Some(needexact) = pointer_candidate(fd, arch, vn, op, slot) else { return Ok(None) };
    let off = fd.vn(vn).offset;
    let Some(target) = global_target(fd, arch, off)? else { return Ok(None) };
    if needexact && !target.chars && target.addr != off {
        set_symcheck(fd, vn, false);
        return Ok(None);
    }
    Ok(Some(target))
}

/// The tests of `ActionConstantPtr::isPointer` before the symbol is looked up: none when the
/// constant is no pointer, else whether it must hit a symbol exactly.
fn pointer_candidate(fd: &mut Funcdata, arch: &Arch, vn: VarnodeId, op: OpId, slot: usize) -> Option<bool> {
    set_symcheck(fd, vn, true);
    let ty = vn_type(fd, vn);
    let (off, size) = (fd.vn(vn).offset, fd.vn(vn).size);
    // a constant already typed as a pointer need not hit a symbol exactly (isPointer)
    let mut needexact = fd.types.meta(ty) != Meta::Ptr;
    if fd.types.meta(ty) != Meta::Ptr {
        if fd.vn(vn).has(VnFlags::TYPELOCK) {
            return None;
        }
        let o = fd.op(op);
        match o.opc {
            Opcode::Call | Opcode::Callind if slot == 0 => return None,
            Opcode::Call | Opcode::Callind
                if locked_param_meta(fd, op, slot).is_some_and(|m| !matches!(m, Meta::Ptr | Meta::Unknown)) =>
            {
                return None
            }
            Opcode::Copy if copy_blocked(fd, op) => return None,
            Opcode::Call
            | Opcode::Callind
            | Opcode::Copy
            | Opcode::Piece
            | Opcode::IntEqual
            | Opcode::IntNotequal
            | Opcode::IntLess
            | Opcode::IntLessequal => {}
            Opcode::IntAdd => {
                let (out, other) = (o.out?, o.ins[1 - slot]);
                let out_t = vn_type(fd, out);
                if fd.types.meta(out_t) == Meta::Ptr {
                    let other_t = vn_type(fd, other);
                    if fd.types.meta(other_t) == Meta::Ptr {
                        return None;
                    }
                    needexact = false;
                }
            }
            Opcode::Store if slot == 2 => {}
            _ => return None,
        }
        // AddrSpace::calcScaleMask: a 0x1000 buffer at both ends of the space
        let highest = calc_mask(arch.spec.stack_pointer.2);
        if off < 0x1000 || off > highest - 0x1000 || bit_transitions(off, size) < 3 {
            return None;
        }
    }
    Some(needexact)
}

/// Port of `Funcdata::spacebaseConstant` (the constant has the size of a ram address).
fn spacebase_constant(
    fd: &mut Funcdata,
    arch: &Arch,
    op: OpId,
    slot: usize,
    entry: &Target,
    rampoint: u64,
) -> Result<()> {
    let ram = fd.ram.ok_or_else(|| super::LowlevelError("spacebaseConstant: no ram space".into()))?;
    let uniq = fd.uniq.ok_or_else(|| super::LowlevelError("spacebaseConstant: no unique space".into()))?;
    let sz = arch.spec.stack_pointer.2;
    let sb = fd.types.spacebase(Space::Sleigh(ram), GLOBAL_SCOPE);
    let sb_ptr = fd.types.pointer(sz, sb, WS);
    let extra = rampoint - entry.addr;
    let addr = fd.op(op).seq.addr;
    let is_copy = fd.op(op).opc == Opcode::Copy;
    let (mut add_op, mut extra_op) = (None, None);
    if is_copy {
        if extra != 0 {
            extra_op = Some(op);
        } else {
            add_op = Some(op);
        }
    }
    let base = fd.new_constant(sz, 0);
    update_type(fd, base, sb_ptr, true, true);
    fd.vn_set(base, VnFlags::SPACEBASE);
    let add_op = match add_op {
        Some(a) => {
            fd.op_set_opcode(a, Opcode::Ptrsub);
            a
        }
        None => {
            let a = fd.new_op(Opcode::Ptrsub, addr);
            fd.new_unique_out(sz, uniq, a);
            fd.op_insert_before(a, op)?;
            a
        }
    };
    let mut outvn = fd.op(add_op).out.ok_or_else(|| super::LowlevelError("PTRSUB without output".into()))?;
    let newconst = fd.new_constant(sz, rampoint - extra);
    set_symcheck(fd, newconst, true);
    fd.op_set_input(add_op, base, 0)?;
    fd.op_set_input(add_op, newconst, 1)?;
    let ptr_entry = fd.types.pointer_strip_array(sz, entry.ty, WS);
    update_type(fd, outvn, ptr_entry, entry.locked, false);
    if extra != 0 {
        let e = match extra_op {
            Some(e) => {
                fd.op_set_opcode(e, Opcode::IntAdd);
                e
            }
            None => {
                let e = fd.new_op(Opcode::IntAdd, addr);
                fd.new_unique_out(sz, uniq, e);
                fd.op_insert_before(e, op)?;
                e
            }
        };
        let c = fd.new_constant(sz, extra);
        set_symcheck(fd, c, true);
        fd.op_set_input(e, outvn, 0)?;
        fd.op_set_input(e, c, 1)?;
        outvn = fd.op(e).out.ok_or_else(|| super::LowlevelError("INT_ADD without output".into()))?;
    }
    if !is_copy {
        fd.op_set_input(op, outvn, slot)?;
    }
    Ok(())
}

/// Port of `ActionConstantPtr::apply` (at most 4 passes once type recovery starts).
pub(crate) fn constant_ptr(fd: &mut Funcdata, arch: &Arch) -> Result<i32> {
    if !fd.typerecovery_start || fd.constptr_passes >= 4 {
        return Ok(0);
    }
    fd.constptr_passes += 1;
    arch.no_segment_resolver("constant pointers (ActionConstantPtr)")?;
    let addr_size = arch.spec.stack_pointer.2;
    let mut count = 0;
    for vn in fd.loc_space(CONST_SPACE) {
        let v = fd.vn(vn);
        if v.is_dead() || v.offset == 0 || v.has(VnFlags::SYMCHECK_COMPLETE) {
            continue;
        }
        let incomplete = v.has(VnFlags::SYMCHECK_INCOMPLETE);
        if incomplete {
            let t = vn_type(fd, vn);
            if fd.types.meta(t) != Meta::Ptr {
                continue;
            }
        }
        let v = fd.vn(vn);
        if v.descend.is_empty() || v.has(VnFlags::SPACEBASE) || v.descend.to_vec().len() != 1 {
            continue;
        }
        let op = v.descend.to_vec()[0];
        // selectInferSpace: ram, for constants of its address size
        if v.size != addr_size {
            continue;
        }
        let Some(slot) = fd.slot_of(op, vn) else { continue };
        let opc = fd.op(op).opc;
        match opc {
            Opcode::IntAdd if fd.vn(fd.op(op).ins[1 - slot]).has(VnFlags::SPACEBASE) => continue,
            Opcode::Ptrsub | Opcode::Ptradd | Opcode::Segmentop => continue,
            _ => {}
        }
        let rampoint = fd.vn(vn).offset;
        if let Some(entry) = is_pointer(fd, arch, vn, op, slot)? {
            spacebase_constant(fd, arch, op, slot, &entry, rampoint)?;
            if opc == Opcode::IntAdd && slot == 1 {
                fd.op_mut(op).ins.swap(0, 1);
            }
            count += 1;
        }
    }
    Ok(count)
}

/// The stack pointer's type once `ActionSpacebase` marks it (`Funcdata::spacebase`): a
/// pointer to the local scope's space-base type, locked.
pub(crate) fn stack_pointer_type(fd: &mut Funcdata, size: u32) -> TypeId {
    let sb = fd.types.spacebase(Space::Stack, LOCAL_SCOPE);
    fd.types.pointer(size, sb, WS)
}

/// The type a global symbol forces on a new ram varnode exactly covering it
/// (`Funcdata::newVarnode` -> `Varnode::setSymbolProperties` -> `SymbolEntry::updateType`): both
/// symbol kinds are type-locked. `Funcdata::new_varnode` has no architecture to ask, so this
/// runs over the ram varnodes before each inference pass instead; nothing reads a varnode's
/// type before then.
pub(crate) fn symbol_types(fd: &mut Funcdata, arch: &Arch) {
    let Some(ram) = fd.ram else { return };
    let ptr_size = arch.spec.stack_pointer.2;
    for vn in fd.loc_space(Space::Sleigh(ram)) {
        let v = fd.vn(vn);
        if v.has(VnFlags::TYPELOCK) {
            continue;
        }
        let (off, size) = (v.offset, v.size);
        let ty = if size == ptr_size && arch.externrefs.contains_key(&off) {
            code_ptr(fd, size)
        } else if size == 1 && arch.functions.contains_key(&off) {
            fd.types.code()
        } else {
            continue;
        };
        update_type(fd, vn, ty, true, true);
    }
}

/// `TypeOpCall`/`TypeOpCallind::getOutputLocal` with a locked output (stage S6).
fn locked_output_type(fd: &Funcdata, op: OpId) -> Option<TypeId> {
    if !matches!(fd.op(op).opc, Opcode::Call | Opcode::Callind) {
        return None;
    }
    let l = fd.call(fd.call_of(op)?).proto.locked.as_ref()?;
    (fd.types.meta(l.output.ty) != Meta::Void).then_some(l.output.ty)
}

/// The locked-prototype cases of `TypeOpCall`/`TypeOpCallind`/`TypeOpReturn::getInputLocal`:
/// a call's locked parameter type, the function's output type on a RETURN.
fn locked_input_type(fd: &Funcdata, op: OpId, slot: usize) -> Option<TypeId> {
    let o = fd.op(op);
    let size = fd.vn(*o.ins.get(slot)?).size;
    let t = match o.opc {
        Opcode::Call | Opcode::Callind if slot > 0 => {
            let t = fd.call(fd.call_of(op)?).proto.locked.as_ref()?.inputs.get(slot - 1)?.ty;
            if o.opc == Opcode::Call && fd.types.size(t) > size {
                return None;
            }
            t
        }
        Opcode::Return if slot == 1 => {
            // `fp->getOutputType()`, locked or not (typeop.cc:915-921: the lock test is
            // commented out there): an unlocked output has the type ActionOutputPrototype gave it
            let t = match &fd.proto.locked {
                Some(l) => l.output.ty,
                None => fd.proto.out_param?.2,
            };
            if fd.types.size(t) != size {
                return None;
            }
            t
        }
        _ => return None,
    };
    (fd.types.meta(t) != Meta::Void).then_some(t)
}

/// `ActionConstantPtr::isPointer` on a call: the metatype of the locked parameter in the slot
/// (`fc->isInputLocked() && fc->numParams() > slot-1`).
fn locked_param_meta(fd: &Funcdata, op: OpId, slot: usize) -> Option<Meta> {
    let l = fd.call(fd.call_of(op)?).proto.locked.as_ref()?;
    let p = l.inputs.get(slot.checked_sub(1)?)?;
    Some(fd.types.meta(p.ty))
}

/// `ActionConstantPtr::checkCopy` false: the COPY feeds only a RETURN of a locked output that
/// cannot be a pointer.
fn copy_blocked(fd: &Funcdata, op: OpId) -> bool {
    let Some(out) = fd.op(op).out else { return false };
    let readers = fd.vn(out).descend.to_vec();
    let [ret] = readers[..] else { return false };
    if fd.op(ret).opc != Opcode::Return {
        return false;
    }
    fd.proto.locked.as_ref().is_some_and(|l| !matches!(fd.types.meta(l.output.ty), Meta::Ptr | Meta::Unknown))
}
