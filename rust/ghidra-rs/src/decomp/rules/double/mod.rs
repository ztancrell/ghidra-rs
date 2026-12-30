//! Port of double.cc (stage R5 slice 3): double-precision recovery. A value too wide for one
//! register is computed as two pieces (`precislo` / `precishi`, [`VnFlags::PRECIS_LO`],
//! [`VnFlags::PRECIS_HI`]); the rules recognise the piecewise operations and rebuild them on
//! a whole varnode ([`split::SplitVarnode`], the forms in [`forms`] and [`less`]).
//!
//! The rules: `RuleDoubleIn` ([`double_in`]), `RuleDoubleOut` ([`double_out`]),
//! `RuleDoubleLoad` ([`double_load`]), `RuleDoubleStore` ([`double_store`]). `RuleDoubleIn::reset`
//! sets `Funcdata::doublePrecisRecovery` ([`Funcdata::double_precis_on`]) from
//! `ActionTree::perform`. `ActionParamDouble`, which reads that flag, is
//! [`param_double`]. In a big-endian space the discarded-bytes form of `RuleDoubleLoad` stops
//! loudly.

mod forms;
mod less;
mod split;

use forms::*;
use less::*;
use split::*;

use super::*;
use crate::decomp::funcdata::CallId;

/// `SplitVarnode::applyRuleIn`: try every form on the readers of the high, then the low piece.
fn apply_rule_in(inv: &SplitVarnode, fd: &mut Funcdata, arch: &Arch) -> Result<i32> {
    for (vn, workishi) in [(inv.hi, true), (inv.lo, false)] {
        let Some(vn) = vn else { continue };
        for workop in readers(fd, vn) {
            if fd.op(workop).is_dead() {
                continue; // not reachable in the C++: a form changes nothing unless it succeeds
            }
            if try_forms(inv, workop, workishi, fd, arch)? {
                return Ok(1);
            }
        }
    }
    Ok(0)
}

/// The `switch` of `applyRuleIn` on one reader.
fn try_forms(inv: &SplitVarnode, op: OpId, hi: bool, fd: &mut Funcdata, arch: &Arch) -> Result<bool> {
    Ok(match code(fd, op) {
        IntAdd => AddForm::apply_rule(inv, op, hi, fd)? || SubForm::apply_rule(inv, op, hi, fd)?,
        IntAnd => Equal3Form::apply_rule(inv, op, hi, fd)? || LogicalForm::apply_rule(inv, op, hi, fd)?,
        IntOr | IntXor => LogicalForm::apply_rule(inv, op, hi, fd)?,
        IntEqual | IntNotequal => {
            LessThreeWay::apply_rule(inv, op, hi, fd)?
                || Equal1Form::apply_rule(inv, op, hi, fd)?
                || Equal2Form::apply_rule(inv, op, hi, fd)?
        }
        IntLess | IntLessequal => {
            LessThreeWay::apply_rule(inv, op, hi, fd)? || LessConstForm::apply_rule(inv, op, hi, fd)?
        }
        IntSless | IntSlessequal => LessConstForm::apply_rule(inv, op, hi, fd)?,
        IntLeft => ShiftForm::apply_rule(inv, op, hi, fd, true)?,
        IntRight | IntSright => ShiftForm::apply_rule(inv, op, hi, fd, false)?,
        IntMult => MultForm::apply_rule(inv, op, hi, fd)?,
        Multiequal => PhiForm::apply_rule(inv, op, hi, fd)?,
        Indirect => IndirectForm::apply_rule(inv, op, hi, fd, arch)?,
        Copy => {
            let forced = fd.op(op).out.is_some_and(|o| fd.vn(o).flags.has(VnFlags::ADDRFORCE));
            forced && CopyForceForm::apply_rule(inv, op, hi, fd, arch)?
        }
        _ => false,
    })
}

/// `TypeOp::isArithmeticOp`.
fn is_arithmetic_op(opc: Opcode) -> bool {
    matches!(
        opc,
        IntAdd
            | IntSub
            | IntCarry
            | IntScarry
            | IntSborrow
            | Int2comp
            | IntMult
            | IntDiv
            | IntSdiv
            | IntRem
            | IntSrem
            | Ptradd
            | Ptrsub
    )
}

/// `TypeOp::isFloatingPointOp`.
pub(crate) fn is_floating_point_op(opc: Opcode) -> bool {
    matches!(
        opc,
        FloatEqual
            | FloatNotequal
            | FloatLess
            | FloatLessequal
            | FloatNan
            | FloatAdd
            | FloatDiv
            | FloatMult
            | FloatSub
            | FloatNeg
            | FloatAbs
            | FloatSqrt
            | FloatInt2float
            | FloatFloat2float
            | FloatTrunc
            | FloatCeil
            | FloatFloor
            | FloatRound
    )
}

/// The `isTypeLock() && !getType()->isPrimitiveWhole()` test of the `attemptMarking`s: a
/// locked aggregate refuses.
fn locked_non_primitive(fd: &Funcdata, whole: VarnodeId) -> Result<bool> {
    let v = fd.vn(whole);
    match v.ty {
        Some(ty) if v.flags.has(VnFlags::TYPELOCK) => {
            bitfields_unported(fd, ty)?;
            Ok(!fd.types.is_primitive_whole(ty))
        }
        _ => Ok(false),
    }
}

/// Stops for a type-locked structure that holds bitfields. It is not primitive whole, so the
/// double-precision code would leave it alone. But the rules that make bitfield reads and writes
/// of its shifts and masks do nothing here (`bitfield_transform`), and the C would differ from
/// Ghidra's without a word.
// lean: stops every function with such a locked value, even where no bitfield is touched.
// Upgrade: the `RuleBitField` rules and their transforms (bitfield.cc)
fn bitfields_unported(fd: &Funcdata, ty: super::super::types::TypeId) -> Result<()> {
    if fd.types.holds_bitfields(ty) {
        return err(
            "double precision: a type-locked structure that holds bitfields (the RuleBitField rules, bitfield.cc) is not implemented in ghidra-rs yet",
        );
    }
    Ok(())
}

/// `RuleDoubleIn::attemptMarking`: `vn`, the high SUBPIECE of an arithmetic result, and its
/// low sibling are marked as pieces.
fn double_in_marking(fd: &mut Funcdata, vn: VarnodeId, subpiece_op: OpId) -> Result<i32> {
    let whole = inp(fd, subpiece_op, 0)?;
    if locked_non_primitive(fd, whole)? {
        return Ok(0);
    }
    let offset = int4(fd, inp(fd, subpiece_op, 1)?);
    if offset != i64::from(sz(fd, vn)) || offset * 2 != i64::from(sz(fd, whole)) {
        return Ok(0); // not exactly half
    }
    if fd.vn(whole).is_input() {
        if !fd.vn(whole).flags.has(VnFlags::TYPELOCK) {
            return Ok(0);
        }
    } else {
        let Some(d) = def(fd, whole) else { return Ok(0) };
        if !is_arithmetic_op(code(fd, d)) && !is_floating_point_op(code(fd, d)) {
            return Ok(0);
        }
    }
    let mut vn_lo = None;
    for op in readers(fd, whole) {
        if code(fd, op) != Subpiece || off(fd, inp(fd, op, 1)?) != 0 {
            continue;
        }
        let o = out(fd, op)?;
        if sz(fd, o) == sz(fd, vn) {
            vn_lo = Some(o);
            break;
        }
    }
    let Some(vn_lo) = vn_lo else { return Ok(0) };
    fd.vn_set(vn_lo, VnFlags::PRECIS_LO);
    fd.vn_set(vn, VnFlags::PRECIS_HI);
    Ok(1)
}

/// Port of `RuleDoubleIn` (SUBPIECE): mark the pieces of a whole, then rebuild the operations
/// reading them.
pub(in super::super) fn double_in(fd: &mut Funcdata, op: OpId, arch: &Arch) -> Result<i32> {
    let outvn = out(fd, op)?;
    if !fd.vn(outvn).is_precis_lo() {
        if fd.vn(outvn).is_precis_hi() {
            return Ok(0);
        }
        return double_in_marking(fd, outvn, op);
    }
    if fd.blocks.unreachable {
        return Ok(0);
    }
    for inv in whole_list(fd, inp(fd, op, 0)?)? {
        let res = apply_rule_in(&inv, fd, arch)?;
        if res != 0 {
            return Ok(res);
        }
    }
    Ok(0)
}

/// `RuleDoubleOut::attemptMarking`.
fn double_out_marking(fd: &mut Funcdata, arch: &Arch, vnhi: VarnodeId, vnlo: VarnodeId, piece_op: OpId) -> Result<i32> {
    let whole = out(fd, piece_op)?;
    if locked_non_primitive(fd, whole)? || sz(fd, vnhi) != sz(fd, vnlo) || !same_symbol(fd, arch, vnhi, vnlo) {
        return Ok(0);
    }
    let is_whole =
        fd.vn(whole).descend.iter().any(|&r| is_arithmetic_op(code(fd, r)) || is_floating_point_op(code(fd, r)));
    if !is_whole {
        return Ok(0);
    }
    fd.vn_set(vnhi, VnFlags::PRECIS_HI);
    fd.vn_set(vnlo, VnFlags::PRECIS_LO);
    Ok(1)
}

/// Port of `RuleDoubleOut` (PIECE): two global inputs concatenated into an arithmetic whole
/// become one input.
pub(in super::super) fn double_out(fd: &mut Funcdata, op: OpId, arch: &Arch) -> Result<i32> {
    let (vnhi, vnlo) = (inp(fd, op, 0)?, inp(fd, op, 1)?);
    let (h, l) = (fd.vn(vnhi), fd.vn(vnlo));
    if !h.is_input() || !l.is_input() || !h.flags.has(VnFlags::PERSIST) || !l.flags.has(VnFlags::PERSIST) {
        return Ok(0);
    }
    if !h.is_precis_hi() || !l.is_precis_lo() {
        return double_out_marking(fd, arch, vnhi, vnlo, op);
    }
    if fd.blocks.unreachable || is_addr_tied_contiguous(fd, arch, vnlo, vnhi).is_none() {
        return Ok(0);
    }
    fd.combine_input_varnodes(vnhi, vnlo, arch)?;
    Ok(1)
}

/// `RuleDoubleLoad::noWriteConflict`: the later of two LOADs or STOREs in one block when nothing
/// between them may write `spc` (the INDIRECTs they cause go to `indirects`).
fn no_write_conflict(
    fd: &Funcdata,
    mut op1: OpId,
    mut op2: OpId,
    spc: u32,
    mut indirects: Option<&mut Vec<OpId>>,
) -> Result<Option<OpId>> {
    let bb = parent(fd, op1);
    if bb.is_none() || bb != parent(fd, op2) {
        return Ok(None);
    }
    if order(fd, op2) < order(fd, op1) {
        std::mem::swap(&mut op1, &mut op2);
    }
    let mut startop = op1;
    if code(fd, op1) == Store {
        while let Some(prev) = fd.previous_op(startop).filter(|&p| code(fd, p) == Indirect) {
            startop = prev;
        }
    }
    let ops = &fd.blocks.block(bb.ok_or_else(|| LowlevelError("no block".into()))?).ops;
    let start = ops.iter().position(|&o| o == startop).ok_or_else(|| LowlevelError("op not in its block".into()))?;
    let space = Space::Sleigh(spc);
    for &curop in ops[start..].iter().take_while(|&&o| o != op2) {
        if curop == op1 {
            continue;
        }
        match code(fd, curop) {
            Store => {
                if space_from_const(fd, curop)? == spc {
                    return Ok(None); // a STORE to the same space
                }
            }
            Indirect => {
                let affector = fd.iop_target(inp(fd, curop, 1)?);
                if affector == Some(op1) || affector == Some(op2) {
                    if let Some(list) = indirects.as_deref_mut() {
                        list.push(curop);
                    }
                } else if fd.vn(out(fd, curop)?).space == space {
                    return Ok(None);
                }
            }
            Call | Callind | Callother | Return | Branch | Cbranch | Branchind => return Ok(None),
            _ => {
                if fd.op(curop).out.is_some_and(|o| fd.vn(o).space == space) {
                    return Ok(None);
                }
            }
        }
    }
    Ok(Some(op2))
}

/// Port of `RuleDoubleLoad` (PIECE): two adjacent LOADs concatenated become one LOAD.
pub(in super::super) fn double_load(fd: &mut Funcdata, op: OpId, _: &Arch) -> Result<i32> {
    let (piece0, piece1) = (inp(fd, op, 0)?, inp(fd, op, 1)?);
    let (Some(mut load0), Some(load1)) = (def(fd, piece0), def(fd, piece1)) else { return Ok(0) };
    if code(fd, load1) != Load {
        return Ok(0);
    }
    if code(fd, load0) == Subpiece {
        if off(fd, inp(fd, load0, 1)?) != 0 {
            return Ok(0);
        }
        // the offset of the piece only matters in a big-endian space (below)
        let Some(d) = def(fd, inp(fd, load0, 0)?) else { return Ok(0) };
        if fd.big_endian && code(fd, d) == Load && sz(fd, inp(fd, load0, 0)?) != sz(fd, piece0) {
            // double.cc:3466-3475: the pointer of the new LOAD moves past the discarded bytes
            return err("RuleDoubleLoad: a LOAD whose most significant bytes are discarded is not ported for a big-endian space");
        }
        load0 = d;
    }
    if code(fd, load0) != Load {
        return Ok(0);
    }
    let Some((loadlo, loadhi, spc)) = test_contiguous_pointers(fd, load0, load1)? else { return Ok(0) };
    let size = sz(fd, piece0) + sz(fd, piece1);
    let Some(latest) = no_write_conflict(fd, loadlo, loadhi, spc, None)? else { return Ok(0) };
    let newload = fd.new_op(Load, op_addr(fd, latest));
    let vnout = uniq_out(fd, size, newload)?;
    let spcvn = fd.new_varnode_space(spc);
    fd.op_set_input(newload, spcvn, 0)?;
    let addrvn = inp(fd, loadlo, 1)?;
    fd.op_set_input(newload, addrvn, 1)?;
    fd.op_insert_after(newload, latest)?;
    fd.op_remove_input(op, 1);
    fd.op_set_opcode(op, Copy);
    fd.op_set_input(op, vnout, 0)?;
    Ok(1)
}

/// `RuleDoubleStore::testIndirectUse`: the INDIRECTs caused by the two STOREs are read only
/// outside the range between them, or once by an INDIRECT of the later STORE.
fn test_indirect_use(fd: &Funcdata, mut op1: OpId, mut op2: OpId, indirects: &[OpId]) -> Result<bool> {
    if order(fd, op2) < order(fd, op1) {
        std::mem::swap(&mut op1, &mut op2);
    }
    for &ind in indirects {
        let (mut usecount, mut usebyop2) = (0, 0);
        for op in readers(fd, out(fd, ind)?) {
            usecount += 1;
            if parent(fd, op) != parent(fd, op1) || order(fd, op) < order(fd, op1) || order(fd, op) > order(fd, op2) {
                continue;
            }
            if code(fd, op) == Indirect && fd.iop_target(inp(fd, op, 1)?) == Some(op2) {
                usebyop2 += 1;
                continue;
            }
            return Ok(false);
        }
        if (usebyop2 > 0 && usecount != usebyop2) || usebyop2 > 1 {
            return Ok(false);
        }
    }
    Ok(true)
}

/// `RuleDoubleStore::reassignIndirects`: the INDIRECTs of the two STOREs move before the new one.
fn reassign_indirects(fd: &mut Funcdata, new_store: OpId, indirects: &[OpId]) -> Result<()> {
    let marked: HashSet<OpId> = indirects.iter().copied().collect(); // setMark
    for &op in indirects {
        let Some(earlyop) = def(fd, inp(fd, op, 0)?) else { continue };
        if marked.contains(&earlyop) {
            let v = inp(fd, earlyop, 0)?;
            fd.op_set_input(op, v, 0)?;
            fd.op_destroy(earlyop);
        }
    }
    for &op in indirects {
        if fd.op(op).is_dead() {
            continue;
        }
        fd.op_uninsert(op);
        fd.op_insert_before(op, new_store)?;
        let iop = fd.new_varnode_iop(new_store);
        fd.op_set_input(op, iop, 1)?;
    }
    Ok(())
}

/// The other STORE, the INDIRECTs between the two, the later STORE and the space.
type StorePair = (OpId, Vec<OpId>, OpId, u32);

/// The STORE of the high piece pairing with `op` (the STORE of the low piece `vnlo` of
/// `whole`): (the other STORE, least, most, space).
fn find_store_pair(
    fd: &Funcdata,
    op: OpId,
    vnlo: VarnodeId,
    sub_lo: OpId,
    whole: VarnodeId,
) -> Result<Option<StorePair>> {
    for sub_hi in readers(fd, whole) {
        if code(fd, sub_hi) != Subpiece || sub_hi == sub_lo {
            continue;
        }
        let offset = int4(fd, inp(fd, sub_hi, 1)?);
        let Some(vnhi) = fd.op(sub_hi).out else { continue };
        if offset != i64::from(sz(fd, vnlo)) || !fd.vn(vnhi).is_precis_hi() {
            continue;
        }
        if i64::from(sz(fd, vnhi)) != i64::from(sz(fd, whole)) - offset {
            continue;
        }
        for store2 in readers(fd, vnhi) {
            if code(fd, store2) != Store || inp(fd, store2, 2)? != vnhi {
                continue;
            }
            let Some((storelo, storehi, spc)) = test_contiguous_pointers(fd, store2, op)? else { continue };
            let mut indirects = Vec::new();
            let Some(latest) = no_write_conflict(fd, storelo, storehi, spc, Some(&mut indirects))? else { continue };
            if !test_indirect_use(fd, storelo, storehi, &indirects)? {
                continue;
            }
            return Ok(Some((store2, indirects, latest, spc)));
        }
    }
    Ok(None)
}

/// Port of `RuleDoubleStore` (STORE): STOREs of both pieces to adjacent memory become one STORE
/// of the whole.
pub(in super::super) fn double_store(fd: &mut Funcdata, op: OpId, _: &Arch) -> Result<i32> {
    let vnlo = inp(fd, op, 2)?;
    if !fd.vn(vnlo).is_precis_lo() {
        return Ok(0);
    }
    let Some(sub_lo) = def_with(fd, vnlo, Subpiece) else { return Ok(0) };
    if off(fd, inp(fd, sub_lo, 1)?) != 0 {
        return Ok(0);
    }
    let whole = inp(fd, sub_lo, 0)?;
    if is_free(fd, whole) {
        return Ok(0);
    }
    let Some((store2, indirects, latest, spc)) = find_store_pair(fd, op, vnlo, sub_lo, whole)? else { return Ok(0) };
    // storelo is the STORE at the lower address: that of the low piece, or of the high piece in a
    // big-endian space
    let storelo = if fd.big_endian { store2 } else { op };
    let newstore = fd.new_op(Store, op_addr(fd, latest));
    let spcvn = fd.new_varnode_space(spc);
    fd.op_set_input(newstore, spcvn, 0)?;
    let mut addrvn = inp(fd, storelo, 1)?;
    if is_const(fd, addrvn) {
        addrvn = fd.new_constant(sz(fd, addrvn), off(fd, addrvn));
    }
    fd.op_set_input(newstore, addrvn, 1)?;
    fd.op_set_input(newstore, whole, 2)?;
    fd.op_insert_after(newstore, latest)?;
    fd.op_destroy(op);
    fd.op_destroy(store2);
    reassign_indirects(fd, newstore, &indirects)?;
    Ok(1)
}

/// The adjacent call inputs `j`, `j+1` that are the high and low (or low and high) pieces of
/// one whole (the matching of `ActionParamDouble` for an unlocked call): the whole, and whether
/// input `j` is the high piece.
fn param_pair(fd: &Funcdata, op: OpId, j: usize) -> Result<Option<(VarnodeId, bool)>> {
    let (vn1, vn2) = (inp(fd, op, j)?, inp(fd, op, j + 1)?);
    let mut whole = SplitVarnode::default();
    let isslothi = if whole.in_hand_hi(fd, vn1)? {
        if whole.lo != Some(vn2) {
            return Ok(None);
        }
        true
    } else if whole.in_hand_lo(fd, vn1)? {
        if whole.hi != Some(vn2) {
            return Ok(None);
        }
        false
    } else {
        return Ok(None);
    };
    let whole = whole.whole.ok_or_else(|| LowlevelError("ActionParamDouble: a split pair without a whole".into()))?;
    Ok(Some((whole, isslothi)))
}

/// Port of `FuncCallSpecs::checkInputJoin`, for a call whose input recovery is over: whether
/// inputs `slot1` (`vn1`, the high piece when `ishislot`) and `slot1 + 1` (`vn2`) fill their
/// trials exactly and the model takes the two trials as one parameter (`checkJoin`).
fn check_input_join(
    fd: &Funcdata,
    arch: &Arch,
    c: CallId,
    slot1: usize,
    ishislot: bool,
    vn1: VarnodeId,
    vn2: VarnodeId,
) -> Result<bool> {
    let call = fd.call(c);
    // the trials stay once recovery ends (kept_input); none, as for a call never recovered: no join
    let Some(active) = call.kept_input.as_ref() else { return Ok(false) };
    if slot1 >= active.trials.len() {
        return Ok(false);
    }
    let (t1, t2) = (active.trial_for_input_varnode(slot1)?, active.trial_for_input_varnode(slot1 + 1)?);
    if t1.size != sz(fd, vn1) || t2.size != sz(fd, vn2) {
        return Ok(false);
    }
    let (hi, lo) = if ishislot { (t1, t2) } else { (t2, t1) };
    let m = call.proto.model.ok_or_else(|| LowlevelError("checkInputJoin: a call with trials and no model".into()))?;
    let mask = crate::decomp::heritage::space_mask(arch, lo.space);
    Ok(arch.spec.models.get(m).input.check_join((hi.space, hi.off, hi.size), (lo.space, lo.off, lo.size), mask))
}

/// Port of `FuncCallSpecs::doInputJoin`: the trials of inputs `slot1` and `slot1 + 1` become one,
/// at the join of their storage (`constructJoinAddress`, most significant first).
fn do_input_join(fd: &mut Funcdata, arch: &Arch, c: CallId, slot1: usize, ishislot: bool) -> Result<()> {
    let call = fd.call(c);
    if call.proto.locked.is_some() {
        return err("Trying to join parameters on locked function prototype");
    }
    let active = call.kept_input.as_ref().ok_or_else(|| LowlevelError("doInputJoin: a call without trials".into()))?;
    let (t1, t2) = (active.trial_for_input_varnode(slot1)?, active.trial_for_input_varnode(slot1 + 1)?);
    let (hi, lo) = if ishislot { (t1, t2) } else { (t2, t1) };
    let size = t1.size + t2.size;
    // lean: the join records of ghidra-rs hold register pieces only. Two contiguous stack trials
    // merge into one range at the low one (`JoinRecord::mergeSequence`, which asks no register
    // name of a spacebase range); any other trial off the registers stops loudly.
    // Upgrade: join records of any space.
    let (space, off) = match (hi.space, lo.space) {
        (Space::Sleigh(hs), Space::Sleigh(ls)) => {
            fd.join_address(arch, vec![(hs, hi.off, hi.size), (ls, lo.off, lo.size)])?
        }
        (Space::Stack, Space::Stack) => {
            // the trial at the lower address: the high one in a big-endian space
            let (first, second) = if arch.sleigh.big_endian { (&hi, &lo) } else { (&lo, &hi) };
            let mask = crate::decomp::heritage::space_mask(arch, Space::Stack);
            if first.off.wrapping_add(u64::from(first.size)) & mask != second.off {
                return err(
                    "doInputJoin: joining parameter trials outside the registers not implemented in ghidra-rs yet",
                );
            }
            (Space::Stack, first.off)
        }
        _ => {
            return err("doInputJoin: joining parameter trials outside the registers not implemented in ghidra-rs yet");
        }
    };
    match fd.call_mut(c).kept_input.as_mut() {
        Some(active) => active.join_trial(slot1, space, off, size),
        None => err("doInputJoin: a call without trials"),
    }
}

/// Port of `ActionParamDouble::apply` (group `protorecovery`).
///
/// - A call with active trials: a stack trial whose varnode is a PIECE is split in two when
///   both halves fit parameter entries (`checkInputSplit`, `ParamActive::splitTrial`), and the
///   call reads the two pieces. Superseded: "Not ported: it errors".
/// - A call with neither trials nor a locked prototype, double precision on: two adjacent inputs
///   that are the pieces of one whole become the whole when the model takes their two trials as
///   one parameter (`checkInputJoin`, `ParamListStandard::checkJoin`), and the trials join
///   (`doInputJoin`). Superseded (MIPS-4): "Not ported: that errors".
/// - The function's own prototype locked, double precision on: the half-size SUBPIECEs of a
///   primitive parameter of at least the default size are marked `precislo` / `precishi`, when
///   the parameter is read through such halves only.
pub(crate) fn param_double(fd: &mut Funcdata, arch: &Arch) -> Result<i32> {
    let mut count = 0;
    for c in fd.qlst.clone() {
        let call = fd.call(c);
        let op = call.op;
        if call.active_input.is_some() {
            let mut j = 0;
            // the trial list grows as trials split; a split trial is looked at again (nested PIECEs)
            while let Some(t) = fd.call(c).active_input.as_ref().and_then(|a| a.trials.get(j)).cloned() {
                j += 1;
                if t.has(crate::decomp::fspec::ParamTrial::CHECKED)
                    || t.has(crate::decomp::fspec::ParamTrial::UNREF)
                    || t.space != Space::Stack
                {
                    continue;
                }
                let vn = inp(fd, op, t.slot)?;
                let Some(concat) = fd.vn(vn).def.filter(|&d| code(fd, d) == Opcode::Piece) else { continue };
                let Some(m) = fd.call(c).proto.model else { continue };
                let (mostvn, leastvn) = (inp(fd, concat, 0)?, inp(fd, concat, 1)?);
                // the piece at the trial's address comes first: the least significant one, or
                // the most significant one in a big-endian space (coreaction.cc:1753-1763)
                let be = arch.big_endian(Space::Stack);
                let (firstvn, secondvn) = if be { (mostvn, leastvn) } else { (leastvn, mostvn) };
                let splitsize = fd.vn(firstvn).size;
                // checkInputSplit (ParamListStandard::checkSplit): both halves fit an entry
                let input = &arch.spec.models.get(m).input;
                if splitsize >= t.size
                    || input.find_entry(Space::Stack, t.off, splitsize).is_none()
                    || input
                        .find_entry(Space::Stack, t.off.wrapping_add(u64::from(splitsize)), t.size - splitsize)
                        .is_none()
                {
                    continue;
                }
                if let Some(active) = fd.call_mut(c).active_input.as_mut() {
                    active.split_trial(j - 1, splitsize)?;
                }
                fd.op_insert_input(op, firstvn, t.slot)?;
                fd.op_set_input(op, secondvn, t.slot + 1)?;
                count += 1;
                j -= 1;
            }
        } else if call.proto.locked.is_none() && fd.double_precis_on {
            // the inputs shrink as pairs join
            let mut j = 1;
            while j + 1 < fd.op(op).ins.len() {
                if let Some((whole, isslothi)) = param_pair(fd, op, j)? {
                    let (vn1, vn2) = (inp(fd, op, j)?, inp(fd, op, j + 1)?);
                    if check_input_join(fd, arch, c, j, isslothi, vn1, vn2)? {
                        fd.op_set_input(op, whole, j)?;
                        fd.op_remove_input(op, j + 1);
                        do_input_join(fd, arch, c, j, isslothi)?;
                        count += 1;
                    }
                }
                j += 1;
            }
        }
    }
    Ok(count + param_double_locked(fd, arch.pointer_size())?)
}

/// The last part of `ActionParamDouble::apply` (coreaction.cc:1808): the parameters of the
/// function's own locked prototype, with double precision on. `min_double_size` is the default
/// size.
fn param_double_locked(fd: &mut Funcdata, min_double_size: u32) -> Result<i32> {
    let mut count = 0;
    let Some(locked) = fd.proto.locked.clone().filter(|_| fd.double_precis_on) else { return Ok(count) };
    for p in &locked.inputs {
        bitfields_unported(fd, p.ty)?;
        if !fd.types.is_primitive_whole(p.ty) {
            continue;
        }
        let Some(st) = &p.storage else { continue };
        // findVarnodeInput(tp->getSize(), param->getAddress())
        let (space, poff, _) = crate::decomp::locked::location(fd, st)?;
        let Some(vn) = fd.loc_at(space, poff, fd.types.size(p.ty)).into_iter().find(|&v| fd.vn(v).is_input()) else {
            continue;
        };
        if sz(fd, vn) < min_double_size {
            continue;
        }
        let half = u64::from(sz(fd, vn) / 2);
        let (mut lovec, mut hivec) = (Vec::new(), Vec::new());
        let mut other_use = false;
        for &subop in fd.vn(vn).descend.iter() {
            if code(fd, subop) != Opcode::Subpiece {
                continue;
            }
            let outvn = out(fd, subop)?;
            if u64::from(sz(fd, outvn)) != half {
                continue;
            }
            match off(fd, inp(fd, subop, 1)?) {
                0 => lovec.push(outvn),
                o if o == half => hivec.push(outvn),
                _ => {
                    other_use = true;
                    break;
                }
            }
        }
        if other_use || lovec.is_empty() || hivec.is_empty() {
            continue;
        }
        for (vec, flag) in [(lovec, VnFlags::PRECIS_LO), (hivec, VnFlags::PRECIS_HI)] {
            for piece in vec {
                if !fd.vn(piece).has(flag) {
                    fd.vn_set(piece, flag);
                    count += 1;
                }
            }
        }
    }
    Ok(count)
}

#[cfg(test)]
mod tests;
