//! The stack part of the local scope (varmap.cc) the stack heritage pass needs: which stack
//! offsets the local scope owns (`ScopeLocal` and its range tree), `ScopeLocal::markNotMapped`,
//! and `ActionRestrictLocal`.
//!
//! The symbols `ScopeLocal::restructureVarnode` builds (MapState, RangeHint, the alias checker:
//! `mapstate.rs`) are the entries [`LocalSym`] here, range and flags, each with its symbol of
//! the local scope (`Funcdata::symtab`) for the data-type and the name. The locked parameters
//! of the function's own prototype are not symbols of the scope: they are read from the
//! prototype. (Superseded: "Local symbols (database.cc) are not ported", "stays unported in
//! the `decompile` root", "bare entries".)

use super::fspec::{EffectKind, Storage};
use super::funcdata::Funcdata;
use super::opcode::Opcode;
use super::scope::SymbolId;
use super::varnode::{Space, VarnodeId, VnFlags};
use super::{Arch, Result};
use std::collections::HashSet;

/// The stack ranges of `ScopeLocal`: sorted, disjoint, inclusive offset pairs, and the
/// parameter extent `markNotMapped` records (`minParamOffset`, `maxParamOffset`).
#[derive(Debug, Clone)]
pub(crate) struct LocalMap {
    ranges: Vec<(u64, u64)>,
    /// the model's local ranges (`FuncProto::getLocalRange`)
    locals: Vec<(u64, u64)>,
    /// the stack space's highest offset (`AddrSpace::getHighest`)
    highest: u64,
    min_param: u64,
    max_param: u64,
    /// the last offset of the model's parameter range (`paramrange.getLastRange()->getLast()`,
    /// the default range `[0, highest >> 2]` when the input list has no stack entry)
    param_last: u64,
    /// the model's parameter ranges (`FuncProto::getParamRange`), as given to [`LocalMap::new`]
    params: Vec<(u64, u64)>,
    /// the symbols `ScopeLocal::restructureVarnode` made ([`super::mapstate`]); a removed one
    /// keeps its index
    syms: Vec<LocalSym>,
    /// `openParamRefs`: the last `restructureVarnode` saw an open reference into the parameters
    pub(crate) open_param_refs: bool,
    /// their entries (`maptable` of the stack space), keyed by the index in `syms`
    entries: super::rangemap::RangeMap<usize>,
}

/// A symbol of the local scope made by `ScopeLocal::restructureVarnode`: an unnamed, unlocked
/// stack variable with one entry, `[off, last]`. Its flags are `mapped` and `addrtied`, and
/// `nolocalalias` once `markUnaliased` sets it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct LocalSym {
    pub(crate) off: u64,
    pub(crate) last: u64,
    pub(crate) noalias: bool,
    /// its symbol of the local scope (`Funcdata::symtab`): the data-type and the name
    pub(crate) id: SymbolId,
    /// category `fake_input` (`fakeInputSymbols`)
    pub(crate) fake_input: bool,
    /// type-locked (a locked stack parameter or a locked local, locked.rs): no pass of
    /// `restructureVarnode` clears it
    pub(crate) locked: bool,
    /// category `function_parameter`
    pub(crate) param: bool,
    live: bool,
}

impl LocalMap {
    /// Port of `ScopeLocal::resetLocalWindow` for a stack that grows down: the model's local
    /// range (`local`, its `<localrange>`; without one `ProtoModel::defaultLocalRange`, the
    /// upper half of the space, as for x86) and its parameter range, the stack `<pentry>` ranges of its input list
    /// (`ParamListStandard::getRangeList`; `params`, inclusive). `highest` is the stack space's
    /// highest offset (its offset mask, [`super::heritage_guard::stack_mask`]).
    pub(crate) fn new(highest: u64, params: &[(u64, u64)], local: Option<&[(u64, u64)]>) -> LocalMap {
        let mut m = LocalMap::empty();
        m.highest = highest;
        for &(a, b) in local.unwrap_or(&[(highest - (highest >> 1).min(0x7fff_ffff), highest)]) {
            m.insert(a, b);
        }
        m.locals = m.ranges.clone();
        for &(a, b) in params {
            m.insert(a, b);
        }
        // the last of the merged parameter ranges ends at the largest end
        m.params = params.to_vec();
        m.param_last = params.iter().map(|&(_, b)| b).max().unwrap_or((highest >> 2).min(0x7fff_ffff));
        m
    }

    /// A scope owning nothing, before `Funcdata::start_processing` knows the architecture.
    pub(crate) fn empty() -> LocalMap {
        LocalMap {
            ranges: Vec::new(),
            locals: Vec::new(),
            highest: u64::MAX,
            min_param: u64::MAX,
            max_param: 0,
            param_last: 0,
            params: Vec::new(),
            syms: Vec::new(),
            open_param_refs: false,
            entries: Default::default(),
        }
    }

    /// Port of `RangeList::insertRange`: overlapping ranges merge (touching ones do not).
    fn insert(&mut self, mut first: u64, mut last: u64) {
        let mut out = Vec::with_capacity(self.ranges.len() + 1);
        for &(a, b) in &self.ranges {
            if b < first || last < a {
                out.push((a, b));
            } else {
                first = first.min(a);
                last = last.max(b);
            }
        }
        out.push((first, last));
        out.sort_unstable();
        self.ranges = out;
    }

    /// The model's parameter ranges.
    pub(crate) fn params(&self) -> &[(u64, u64)] {
        &self.params
    }

    /// The entry of the unnamed stack variable `id` over `[off, off + size)`
    /// (`Funcdata::add_local_sym` makes the two).
    pub(crate) fn add_sym(&mut self, off: u64, size: u64, fake_input: bool, id: SymbolId) {
        let last = off.saturating_add(size.max(1) - 1);
        self.syms.push(LocalSym { off, last, noalias: false, id, fake_input, locked: false, param: false, live: true });
        self.entries.insert(self.syms.len() - 1, off, last, super::rangemap::SUB_FIRST);
    }

    /// The entry of the type-locked symbol `id` over `[off, off + size)`: a locked stack
    /// parameter (`param`) or a locked local. One entry per symbol.
    pub(crate) fn add_locked_sym(&mut self, off: u64, size: u64, param: bool, id: SymbolId) {
        if self.syms.iter().any(|s| s.live && s.id == id) {
            return;
        }
        let last = off.saturating_add(size.max(1) - 1);
        self.syms.push(LocalSym { off, last, noalias: false, id, fake_input: false, locked: true, param, live: true });
        self.entries.insert(self.syms.len() - 1, off, last, super::rangemap::SUB_FIRST);
    }

    /// `clearUnlockedCategory(-1)` (`fake_input` false) or `clearCategory(Symbol::fake_input)`:
    /// the symbols removed, for `Funcdata::clear_local_syms`.
    // ponytail: removed symbols stay in `syms` (one set per pass of the action); compact the
    // list if a partial function with very many passes gets slow
    pub(crate) fn clear_syms(&mut self, fake_input: bool) -> Vec<SymbolId> {
        let mut gone = Vec::new();
        for i in 0..self.syms.len() {
            let s = self.syms[i];
            if s.live && !s.locked && s.fake_input == fake_input {
                self.entries.erase(i, s.off, s.last);
                self.syms[i].live = false;
                gone.push(s.id);
            }
        }
        gone
    }

    /// The symbols in the order of the entry list (`rangemap->begin_list()`), by index.
    pub(crate) fn sym_list(&self) -> &[usize] {
        self.entries.records()
    }

    pub(crate) fn sym(&self, i: usize) -> &LocalSym {
        &self.syms[i]
    }

    /// `Scope::setAttribute(symbol, Varnode::nolocalalias)`.
    pub(crate) fn set_noalias(&mut self, i: usize) {
        self.syms[i].noalias = true;
    }

    /// Port of `ScopeInternal::findOverlap`: a symbol with an entry overlapping
    /// `[off, off + size)`.
    pub(crate) fn find_overlap(&self, off: u64, size: u64) -> Option<&LocalSym> {
        self.entries.find_overlap(off, off.saturating_add(size.max(1) - 1)).map(|i| &self.syms[i])
    }

    /// The symbol loop of `ScopeLocal::markNotMapped` over `[off, last]`: each symbol under the
    /// range is removed (`removeSymbol`), until a type-locked or a `fake_input` one stops it.
    /// That one is returned: the range then stays mapped. The symbols removed go to `gone`.
    /// (Superseded: "none is typelocked".)
    fn unmap_syms(&mut self, off: u64, last: u64, gone: &mut Vec<SymbolId>) -> Option<LocalSym> {
        while let Some(i) = self.entries.find_overlap(off, last) {
            let s = self.syms[i];
            if s.locked || s.fake_input {
                return Some(s);
            }
            self.entries.erase(i, s.off, s.last);
            self.syms[i].live = false;
            gone.push(s.id);
        }
        None
    }

    /// Port of `ScopeInternal::findContainer`: the smallest symbol holding all of
    /// `[off, off + size)` (the symbols are address-tied, so in use everywhere).
    pub(crate) fn find_container(&self, off: u64, size: u32) -> Option<&LocalSym> {
        let last = off.saturating_add(u64::from(size.max(1)) - 1);
        self.syms.iter().filter(|s| s.live && s.off <= off && last <= s.last).min_by_key(|s| s.last - s.off)
    }

    /// Whether a symbol holds all of `[off, off + size)`.
    pub(crate) fn has_container(&self, off: u64, size: u32) -> bool {
        self.find_container(off, size).is_some()
    }

    /// Port of `RangeList::longestFit` on the scope's ranges: the bytes from `off` on that
    /// chained ranges hold, counted until `maxsize` is reached.
    pub(crate) fn longest_fit(&self, off: u64, maxsize: u64) -> u64 {
        let at = self.ranges.partition_point(|&(first, _)| first <= off);
        let Some(mut i) = at.checked_sub(1) else { return 0 };
        let (mut offset, mut res) = (off, 0u64);
        if self.ranges[i].1 < offset {
            return 0;
        }
        while let Some(&(first, last)) = self.ranges.get(i) {
            if first > offset {
                break;
            }
            res += last + 1 - offset;
            offset = last + 1;
            if res >= maxsize {
                break;
            }
            i += 1;
        }
        res
    }

    /// Port of `ScopeLocal::isUnmappedUnaliased` for a stack offset.
    pub(crate) fn is_unmapped_unaliased(&self, off: u64) -> bool {
        self.max_param < self.min_param || off < self.min_param || off > self.max_param
    }

    /// The ranges the scope owns, in order (`Scope::printBounds`).
    pub(crate) fn ranges(&self) -> &[(u64, u64)] {
        &self.ranges
    }

    /// The stack space's highest offset.
    pub(crate) fn highest(&self) -> u64 {
        self.highest
    }

    /// `minParamOffset` and `maxParamOffset`: the extent of the stack parameters of calls
    /// (`markNotMapped`).
    pub(crate) fn min_param(&self) -> u64 {
        self.min_param
    }
    pub(crate) fn max_param(&self) -> u64 {
        self.max_param
    }

    /// `ProtoModel::getLocalRange().inRange(addr, 1)`.
    pub(crate) fn in_local_range(&self, off: u64) -> bool {
        self.locals.iter().any(|&(a, b)| a <= off && off <= b)
    }

    /// The type-locked symbol of the local scope holding stack offset `addr`
    /// (`Scope::queryContainer`), a locked parameter or a locked local: its offset and type.
    pub(crate) fn locked_param_at(fd: &Funcdata, addr: u64) -> Option<(u64, super::types::TypeId)> {
        let param = fd.proto.locked.as_ref().and_then(|l| {
            l.inputs.iter().find_map(|p| match p.storage {
                Some(Storage::Stack { offset, size }) if offset <= addr && addr < offset + u64::from(size) => {
                    Some((offset, p.ty))
                }
                _ => None,
            })
        });
        param.or_else(|| {
            let holds =
                |l: &&super::locked::LockedLocal| l.offset <= addr && addr - l.offset < u64::from(fd.types.size(l.ty));
            fd.locked_locals.iter().find(holds).map(|l| (l.offset, l.ty))
        })
    }

    /// Port of `RangeList::inRange` on the scope's ranges: whether one range holds
    /// `[off, off + size)` (`Scope::inScope`, the test `queryProperties` makes for an address
    /// without a symbol).
    pub(crate) fn in_scope(&self, off: u64, size: u32) -> bool {
        let at = self.ranges.partition_point(|&(first, _)| first <= off);
        let Some(&(_, last)) = at.checked_sub(1).and_then(|i| self.ranges.get(i)) else { return false };
        u128::from(off) + u128::from(size.max(1)) - 1 <= u128::from(last)
    }

    /// `[first, first + sz)` clipped to the top of the space (`markNotMapped`'s `last`).
    fn clipped_last(&self, first: u64, sz: u32) -> u64 {
        match first.checked_add(u64::from(sz.max(1)) - 1) {
            Some(l) if l <= self.highest => l,
            _ => self.highest,
        }
    }

    /// The first part of `ScopeLocal::markNotMapped`, before any symbol is looked at: a
    /// parameter range widens the parameter extent.
    fn widen_params(&mut self, first: u64, sz: u32) {
        let last = self.clipped_last(first, sz);
        self.min_param = self.min_param.min(first);
        self.max_param = self.max_param.max(last);
    }

    #[cfg(test)]
    /// The range part of `ScopeLocal::markNotMapped` (`removeRange`): `[first, first + sz)`,
    /// clipped to the top of the space, leaves the scope.
    fn remove(&mut self, first: u64, sz: u32, parameter: bool) {
        if parameter {
            self.widen_params(first, sz);
        }
        self.remove_range(first, sz);
    }

    fn remove_range(&mut self, first: u64, sz: u32) {
        let last = self.clipped_last(first, sz);
        let mut out = Vec::with_capacity(self.ranges.len() + 1);
        for &(a, b) in &self.ranges {
            if b < first || a > last {
                out.push((a, b));
                continue;
            }
            if a < first {
                out.push((a, first - 1));
            }
            if b > last {
                out.push((last + 1, b));
            }
        }
        self.ranges = out;
    }
}

/// Port of `ScopeLocal::markNotMapped`: the stack range is no longer mapped by the local
/// scope. A parameter range widens the parameter extent first. The symbols under the range go
/// in the order `findOverlap` gives them (`LocalMap::unmap_syms`): a symbol of
/// `restructureVarnode` is removed; a type-locked one (a locked stack parameter or local) keeps
/// the range, with a warning unless both are parameters; a `fake_input` one keeps the range.
/// A local symbol under it that is no entry of `LocalMap` fails loudly, and so does a range
/// that wraps the space while there are entries. (Superseded: "a locked parameter under it
/// while such symbols exist" failed; the locked parameters are entries now.)
pub(crate) fn mark_not_mapped(fd: &mut Funcdata, space: Space, first: u64, sz: u32, parameter: bool) -> Result<()> {
    if space != Space::Stack {
        return Ok(());
    }
    if parameter {
        fd.localmap.widen_params(first, sz);
    }
    let other = fd
        .symtab
        .overlapping(super::scope::LOCAL, Space::Stack, first, sz)
        .into_iter()
        .any(|s| !fd.localmap.syms.iter().any(|l| l.live && l.id == s));
    if other {
        return super::err(
            "markNotMapped over a local symbol that is not an entry of the stack map: not implemented in ghidra-rs yet",
        );
    }
    // findOverlap(addr, sz) takes the range as given, not clipped
    let sym_last = first.checked_add(u64::from(sz.max(1)) - 1);
    if !fd.localmap.entries.records().is_empty() && sym_last.is_none() {
        return super::err(
            "markNotMapped with symbols under a range wrapping the stack space: not implemented in ghidra-rs yet",
        );
    }
    let mut gone = Vec::new();
    let kept = sym_last.and_then(|l| fd.localmap.unmap_syms(first, l, &mut gone));
    for id in gone {
        fd.symtab.remove_symbol(id);
    }
    if let Some(s) = kept {
        // a parameter range over a locked parameter is likely a shared-return call sharing the
        // parameter location: no warning; inputs in the stack space are not unmapped
        if s.locked && !(parameter && s.param) {
            let name = fd.symtab.symbol(s.id).name.clone();
            fd.warning_header(format!("Variable defined which should be unmapped: {name}"));
        }
        return Ok(());
    }
    fd.localmap.remove_range(first, sz);
    Ok(())
}

/// Port of `ActionRestrictLocal::apply`: the stack parameters of calls with a locked prototype
/// and the stack slots saved registers are copied to are not local variables.
pub(crate) fn restrict_local(fd: &mut Funcdata, arch: &Arch) -> Result<i32> {
    for i in 0..fd.qlst.len() {
        let call = fd.call(fd.qlst[i]);
        let (Some(locked), Some(base)) = (&call.proto.locked, call.stack_offset) else { continue };
        let mut marks = Vec::new();
        for p in &locked.inputs {
            match p.storage {
                Some(Storage::Stack { offset, size }) => marks.push((base.wrapping_add(offset), size)),
                // a join's stack pieces would be un-mapped, its register pieces are left alone;
                // ghidra-rs joins hold SLEIGH-space (register) pieces only
                Some(Storage::Join(_)) => {}
                _ => {}
            }
        }
        let mask = fd.localmap.highest;
        for (off, size) in marks {
            mark_not_mapped(fd, Space::Stack, off & mask, size, true)?;
        }
    }
    let Some(model) = fd.proto.model.map(|m| arch.spec.models.get(m)) else { return Ok(0) };
    for e in &model.effects {
        if e.kind == EffectKind::KilledByCall {
            continue;
        }
        let (space, off, size) = match e.storage {
            Storage::Space { space, offset, size } => (Space::Sleigh(space), offset, size),
            Storage::Stack { offset, size } => (Space::Stack, offset, size),
            Storage::Join(_) | Storage::FloatExt { .. } => continue,
        };
        let Some(vn) = fd.loc_at(space, off, size).into_iter().find(|&v| fd.vn(v).is_input()) else { continue };
        if !fd.vn(vn).has(VnFlags::UNAFFECTED) {
            continue;
        }
        let saves: Vec<_> = fd
            .vn(vn)
            .descend
            .iter()
            .filter(|&&op| fd.op(op).opc == Opcode::Copy)
            .filter_map(|&op| fd.op(op).out)
            .filter(|&out| fd.vn(out).space == Space::Stack) // isUnaffectedStorage
            .map(|out| (fd.vn(out).offset, fd.vn(out).size))
            .collect();
        for (off, size) in saves {
            mark_not_mapped(fd, Space::Stack, off, size, false)?;
        }
    }
    Ok(0)
}

/// Port of `AliasChecker` for the stack space as `ActionActiveParam` uses it (`gather` deferred,
/// then `hasLocalAlias`): a stack offset at or above the lowest local offset some pointer into
/// the stack reaches may be aliased. The stack grows down on every ghidra-rs target
/// (`direction == 1`).
#[derive(Debug, Default)]
pub(crate) struct AliasChecker {
    /// `aliasBoundary`, once calculated (`gatherInternal` runs at the first query)
    boundary: Option<u64>,
}

impl AliasChecker {
    /// Port of `AliasChecker::hasLocalAlias`.
    pub(crate) fn has_local_alias(&mut self, fd: &Funcdata, arch: &Arch, vn: VarnodeId) -> bool {
        let boundary = *self.boundary.get_or_insert_with(|| alias_boundary(fd, arch));
        let v = fd.vn(vn);
        v.space == Space::Stack && v.offset >= boundary
    }
}

/// Port of `AliasChecker::gatherInternal` (with `deriveBoundaries`): the lowest offset, at or
/// above the end of the parameter range, of a sum based on the input stack pointer.
fn alias_boundary(fd: &Funcdata, arch: &Arch) -> u64 {
    let (sp, off, size) = arch.spec.stack_pointer;
    let base = fd.loc_at(Space::Sleigh(sp), off, size).into_iter().find(|&v| fd.vn(v).is_input());
    // localExtreme is ~0 for a stack growing down; a model always has both ranges (the defaults:
    // ProtoModel::decode refuses <localrange> and <paramrange>), and without one
    // deriveBoundaries keeps localBoundary at 0x1000000
    let local_boundary = if fd.proto.model.is_some() { fd.localmap.param_last } else { 0x100_0000 };
    base.map_or(u64::MAX, |base| boundary_from(fd, base, local_boundary))
}

/// The loop of `gatherInternal`: sums of `base` at or above `local_boundary` (below it they
/// reference parameters) start the aliased region.
fn boundary_from(fd: &Funcdata, base: VarnodeId, local_boundary: u64) -> u64 {
    let mut boundary = u64::MAX;
    for (b, _) in gather_additive_base(fd, base) {
        // addressToByte with a word size of 1
        let offset = gather_offset(fd, b);
        if offset >= local_boundary && offset < boundary {
            boundary = offset;
        }
    }
    boundary
}

/// Port of `AliasChecker::gatherAdditiveBase`: the varnodes of the sums `start` is in that are
/// used other than in a further sum (`AddBase::base`), each with whether a non-constant term
/// was added on the way (`AddBase::index`). As in the C++, the index found at one reader stays
/// set for the readers after it.
pub(crate) fn gather_additive_base(fd: &Funcdata, start: VarnodeId) -> Vec<(VarnodeId, bool)> {
    let mut queue = vec![(start, false)];
    let mut marked: HashSet<VarnodeId> = HashSet::from([start]);
    let mut out = Vec::new();
    let mut i = 0;
    while i < queue.len() {
        let (vn, mut index) = queue[i];
        i += 1;
        let mut nonadduse = false;
        for &op in fd.vn(vn).descend.iter() {
            let o = fd.op(op);
            let follow = match o.opc {
                Opcode::Copy => {
                    nonadduse = true;
                    true
                }
                Opcode::IntSub if o.ins[1] == vn => {
                    nonadduse = true;
                    false
                }
                Opcode::IntSub | Opcode::IntAdd | Opcode::Ptradd => {
                    // the other term (for INT_SUB the pointer is input 0)
                    let other = if o.ins[1] == vn { o.ins[0] } else { o.ins[1] };
                    index |= !fd.vn(other).is_constant();
                    true
                }
                Opcode::Ptrsub | Opcode::Segmentop => true,
                _ => {
                    nonadduse = true;
                    false
                }
            };
            if let Some(sub) = o.out.filter(|_| follow) {
                if marked.insert(sub) {
                    queue.push((sub, index));
                }
            }
        }
        if nonadduse {
            out.push((vn, index));
        }
    }
    out
}

/// Port of `AliasChecker::gatherOffset`: the constant part of the sum `vn` is the result of
/// (64-bit wrapping arithmetic, as the C++ `uintb`).
pub(crate) fn gather_offset(fd: &Funcdata, vn: VarnodeId) -> u64 {
    let v = fd.vn(vn);
    if v.is_constant() {
        return v.offset;
    }
    let Some(def) = v.def else { return 0 };
    let d = fd.op(def);
    let res = match d.opc {
        Opcode::Copy => gather_offset(fd, d.ins[0]),
        Opcode::Ptrsub | Opcode::IntAdd => gather_offset(fd, d.ins[0]).wrapping_add(gather_offset(fd, d.ins[1])),
        Opcode::IntSub => gather_offset(fd, d.ins[0]).wrapping_sub(gather_offset(fd, d.ins[1])),
        Opcode::Ptradd => {
            let (index, mult) = (fd.vn(d.ins[1]), fd.vn(d.ins[2]));
            let base = gather_offset(fd, d.ins[0]);
            if index.is_constant() {
                base.wrapping_add(index.offset.wrapping_mul(mult.offset))
            } else if mult.offset == 1 {
                base.wrapping_add(gather_offset(fd, d.ins[1]))
            } else {
                base
            }
        }
        Opcode::Segmentop => gather_offset(fd, d.ins[2]),
        _ => 0,
    };
    res & super::rangeutil::calc_mask(v.size)
}

#[cfg(test)]
mod tests {
    use super::LocalMap;

    /// `AliasChecker::gatherInternal`: from ESP, `ESP + 8` passed to a call references a
    /// parameter (below the parameter range's end, 503); `ESP + -0x20` copied and then
    /// `ESP + -0x20 + 4` stored through start the aliased region at the lowest local offset
    /// reached, -0x20.
    #[test]
    fn stack_pointers_into_locals_start_the_alias_region() {
        use super::super::funcdata::Funcdata;
        use super::super::opcode::Opcode;
        use super::super::varnode::{Space, VarnodeId};
        let mut fd = Funcdata::new(0x1000);
        let b = fd.blocks.new_block(0x1000);
        let esp = fd.new_varnode(4, Space::Sleigh(3), 0x10);
        fd.vn_set(esp, super::VnFlags::INPUT);
        let op = |fd: &mut Funcdata, opc: Opcode, ins: &[VarnodeId]| {
            let o = fd.new_op(opc, 0x1000);
            let out = fd.new_varnode_out(4, Space::Sleigh(1), u64::from(o.0) * 4, o);
            for (i, &v) in ins.iter().enumerate() {
                fd.op_set_input(o, v, i).unwrap();
            }
            fd.op_insert_end(o, b);
            out
        };
        // a constant has one use
        let c = |fd: &mut Funcdata, v: u64| fd.new_constant(4, v);
        let k = c(&mut fd, 8);
        let param = op(&mut fd, Opcode::IntAdd, &[esp, k]);
        let k = c(&mut fd, 0x2000);
        op(&mut fd, Opcode::Call, &[k, param]);
        let k = c(&mut fd, 0xffff_ffe0);
        let local = op(&mut fd, Opcode::IntAdd, &[esp, k]);
        let copy = op(&mut fd, Opcode::Copy, &[local]);
        let k = c(&mut fd, 4);
        let field = op(&mut fd, Opcode::IntAdd, &[copy, k]);
        let (k, v) = (c(&mut fd, 1), c(&mut fd, 0));
        op(&mut fd, Opcode::Store, &[k, field, v]);
        assert_eq!(super::boundary_from(&fd, esp, 503), 0xffff_ffe0);
        // with nothing but the parameter reference, nothing is aliased
        assert_eq!(super::boundary_from(&fd, param, 503), u64::MAX);
    }

    #[test]
    fn default_window_is_params_and_locals() {
        // x86win: one stack <pentry> at offset 4, 500 bytes
        let m = LocalMap::new(0xffff_ffff, &[(4, 503)], None);
        assert_eq!(m.ranges, vec![(4, 503), (0x8000_0000, 0xffff_ffff)]);
        assert!(m.in_scope(4, 4) && m.in_scope(500, 4));
        assert!(!m.in_scope(0, 4) && !m.in_scope(502, 4) && !m.in_scope(0x1000, 4));
        assert!(m.in_scope(0xffff_fffc, 4) && !m.in_scope(0xffff_fffe, 4));
        // touching ranges stay apart, so no varnode spans two of them; overlapping ones merge
        let m = LocalMap::new(0xffff_ffff, &[(0x7fff_fff0, 0x7fff_ffff), (4, 7), (8, 11), (6, 9)], None);
        assert_eq!(m.ranges, vec![(4, 11), (0x7fff_fff0, 0x7fff_ffff), (0x8000_0000, 0xffff_ffff)]);
        assert!(!m.in_scope(0x7fff_fffc, 8));
        // allegrex.cspec: a <localrange> of two ranges, the stack <pentry> at offset 0
        let m = LocalMap::new(0xffff_ffff, &[(0, 499)], Some(&[(0xfff0_bdc0, 0xffff_ffff), (0, 15)]));
        assert_eq!(m.ranges, vec![(0, 499), (0xfff0_bdc0, 0xffff_ffff)]);
        assert!(m.in_local_range(15) && !m.in_local_range(16) && !m.in_local_range(0xfff0_bdbf));
        let m = LocalMap::new(0xffff_ffff, &[(4, 7), (8, 11)], None);
        assert!(m.in_scope(4, 4) && !m.in_scope(4, 8));
    }

    #[test]
    fn removing_splits_and_records_the_parameter_extent() {
        let mut m = LocalMap::new(0xffff_ffff, &[(0, 511)], None);
        m.remove(8, 4, true);
        assert_eq!(m.ranges[..2], [(0, 7), (12, 511)]);
        assert!(!m.in_scope(8, 1) && m.in_scope(4, 4) && !m.in_scope(4, 8));
        assert_eq!((m.min_param, m.max_param), (8, 11));
        // clipped at the top of the space
        m.remove(0xffff_fff0, 0x40, false);
        assert_eq!(m.ranges.last(), Some(&(0x8000_0000, 0xffff_ffef)));
        // a range covering a whole piece removes it
        m.remove(0, 8, false);
        assert_eq!(m.ranges[0], (12, 511));
    }

    /// `markNotMapped` removes the symbols under a range until it meets a fake input.
    #[test]
    fn unmapping_removes_symbols_up_to_a_fake_input() {
        use super::super::scope::SymbolId;
        let mut m = LocalMap::empty();
        m.add_sym(0x10, 4, false, SymbolId(7));
        m.add_sym(0x20, 4, true, SymbolId(8));
        assert!(m.find_container(0x12, 2).is_some() && m.find_container(0x12, 4).is_none());
        let mut gone = Vec::new();
        assert!(m.unmap_syms(0x8, 0x13, &mut gone).is_none());
        assert!(!m.has_container(0x10, 4));
        assert!(m.unmap_syms(0x1c, 0x23, &mut gone).is_some());
        assert!(m.has_container(0x20, 4));
        assert_eq!(gone, [SymbolId(7)]);
    }
}
