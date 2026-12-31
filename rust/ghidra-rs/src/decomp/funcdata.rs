//! Port of `Funcdata` (funcdata.cc, funcdata_op.cc, funcdata_varnode.cc): one function's ops,
//! varnodes, basic blocks and calls, with the creation and editing primitives the actions use.
//! Every edit of an op's inputs or output goes through these primitives, which keep the
//! varnodes' reader lists (`descend`) and the location-sorted set (`VarnodeBank::loc_tree`).

use super::block::{BlockGraph, BlockId};
use super::fspec::{CallSpec, EffectKind, FuncProto, ParamActive};
use super::heritage::Heritage;
use super::op::{OpFlags, OpId, PcodeOp, SeqNum};
use super::opcode::Opcode;
use super::transform::LanedRegister;
use super::varnode::{LocKey, Space, Varnode, VarnodeId, VnFlags, CONST_SPACE};
use super::{err, flow, raw_addr, stdsort, Arch, LowlevelError, Result};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

/// Size of the annotation varnodes that hold an op or call reference: the C++ stores a pointer
/// (`sizeof(void *)` on the 64-bit reference build).
const POINTER_SIZE: u32 = 8;

/// `Translate::ANALYSIS`: where the decompiler's own unique varnodes start.
const UNIQUE_ANALYSIS: u64 = 0x1000_0000;

/// Index of a call in [`Funcdata::calls`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CallId(pub(crate) u32);

/// Port of `JumpTable` as a function keeps it (its methods are in jumptable.rs): the indirect
/// jump, its targets in table order (`addresstable`), and what `switchOver`, `recoverLabels`
/// and `foldInGuards` (action `switchnorm`) keep.
#[derive(Debug, Clone)]
pub(crate) struct JumpTable {
    pub(crate) op: OpId,
    pub(crate) targets: Vec<u64>,
    /// `label`: the case label of each table entry, once `switchnorm` has run
    pub(crate) labels: Vec<u64>,
    /// `block2addr`: (out-edge position of the switch block, table index), sorted by `switchOver`
    pub(crate) block2addr: Vec<(usize, usize)>,
    /// `defaultBlock`: the out-edge position of the default case, if there is one
    pub(crate) default_block: Option<usize>,
    /// `lastBlock`: the out-edge position of the last table entry
    pub(crate) last_block: usize,
    /// `defaultIsFolded`: the default is the target of a folded guard
    pub(crate) default_is_folded: bool,
    /// `switchVarConsume`: the bits of the switch variable the table reads
    pub(crate) switch_var_consume: u64,
    /// the values of the model the addresses were recovered with on the partial function
    /// (`origmodel`), until the labels are built
    pub(crate) orig: Option<super::jumptable::ValueRange>,
    /// `jmodel` on this function, after `matchModel`
    pub(crate) model: Option<super::jumptable::Model>,
}

/// One function being decompiled. Jump-table recovery clones it as the partial function
/// (`Funcdata::truncatedFlow`).
#[derive(Clone)]
pub struct Funcdata {
    pub(crate) entry: u64,
    pub(crate) ops: Vec<PcodeOp>,
    pub(crate) vns: Vec<Varnode>,
    /// the live varnodes in location order (`VarnodeBank::loc_tree`), once heritage needs it
    loc: BTreeSet<LocKey>,
    /// whether `loc` is built and kept: nothing reads it before the first heritage pass, so it
    /// is built there in one go ([`Funcdata::build_loc`])
    loc_on: bool,
    /// the input varnodes by address and size (the inputs of `VarnodeBank::def_tree`)
    inputs: BTreeSet<(u32, u64, u32, VarnodeId)>,
    /// the live ops by sequence number (`PcodeOpBank::optree`)
    seqs: BTreeMap<(u64, u32), OpId>,
    /// the ops in creation order, before they go into blocks (`PcodeOpBank::deadlist`)
    pub(crate) dead: Vec<OpId>,
    /// the next `SeqNum::time` (`PcodeOpBank::uniqid`)
    next_time: u32,
    /// the next per-opcode list position (`PcodeOp::list_key`)
    next_list_key: u32,
    pub(crate) blocks: BlockGraph,
    /// every call made so far; [`Funcdata::qlst`] lists the live ones
    pub(crate) calls: Vec<CallSpec>,
    /// the live calls, sorted by `sortCallSpecs` once blocks exist (`Funcdata::qlst`)
    pub(crate) qlst: Vec<CallId>,
    pub(crate) jumptables: Vec<JumpTable>,
    /// the structured block hierarchy (`sblocks`, stage S8)
    pub(crate) structure: super::structure::Structure,
    /// the function's own prototype (`Funcdata::funcp`)
    pub(crate) proto: FuncProto,
    /// the return-value trials (`Funcdata::activeoutput`), from `ActionPrototypeTypes` on
    pub(crate) active_output: Option<ParamActive>,
    /// the SSA builder's state across passes (`Funcdata::heritage`)
    pub(crate) heritage: Heritage,
    /// the stack ranges of the local scope (`ScopeLocal`, varmap.rs)
    pub(crate) localmap: super::varmap::LocalMap,
    /// the type-locked stack locals the function starts with (`map address`, the store's
    /// `local` records); kept over a restart, as the C++ scope keeps its locked symbols
    pub(crate) locked_locals: Vec<super::locked::LockedLocal>,
    /// the next free offset of the unique space (`VarnodeBank::uniqid`)
    next_unique: u64,
    /// header warnings (`Funcdata::warningHeader`), for `print C`
    pub(crate) warnings: Vec<String>,
    /// the instructions with a `callreturn` flow override (`Override::pcodeover`, set by the
    /// console's `override flow`): flow.rs makes the branch there a call followed by a return
    pub(crate) call_returns: BTreeSet<u64>,
    /// `Varnode::mapentry`: the symbol and entry a varnode is linked to (`setSymbolEntry`,
    /// from `ActionNameVars` on)
    pub(crate) mapentry: BTreeMap<VarnodeId, (super::scope::SymbolId, usize)>,
    /// `Varnode::setSymbolReference`: what the offset of a space-base PTRSUB refers to
    /// (`linkSymbolReference`, from `ActionNameVars` on)
    pub(crate) symref: BTreeMap<VarnodeId, super::namevars::SymRef>,
    /// warnings at an address (`Funcdata::warning`), for `print C`
    pub(crate) comments: Vec<(u64, String)>,
    /// the listing's comments of the function (the facts of stage S10), until `print C` asks
    /// for the comments ([`Funcdata::fill_comment_cache`])
    pub(crate) listing_comments: Vec<super::facts::ListingComment>,
    /// the ram varnodes a data symbol of the facts holds (`Varnode::mapentry` of a symbol with
    /// `Symbol::isIsolated`): their highs take no part in speculative merging
    pub(crate) isolated: std::collections::HashSet<VarnodeId>,
    /// the names the facts recommend for the function's variables
    /// (`ScopeLocal::nameRecommend`), applied by `ActionNameVars`
    pub(crate) name_recs: Vec<super::facts::NameRec>,
    /// the space the global scope owns (ram): its varnodes are `persist` and `addrtied`
    /// (`setVarnodeProperties` through `Scope::queryProperties`)
    pub(crate) ram: Option<u32>,
    /// the ranges the global scope owns (`CompilerSpec::global`)
    global: Vec<(u32, u64, u64)>,
    /// the unique space (`IPTR_INTERNAL`)
    pub(crate) uniq: Option<u32>,
    /// the join records (pieces, most significant first) of `Space::Join` varnodes
    pub(crate) joins: Vec<super::fspec::JoinRecord>,
    /// the `<incidentalcopy>` ranges (`Arch::incidental`)
    incidental: Vec<(u32, u64, u32)>,
    /// the laned register records (`Arch::laned`)
    laned: Vec<LanedRegister>,
    /// the storage of laned sizes seen since `ActionLaneDivide` last ran, in `VarnodeData`
    /// order (`Funcdata::lanedMap`)
    pub(crate) lane_access: BTreeMap<(u32, u64, Reverse<u32>), (Space, LanedRegister)>,
    /// `ActionStackPtrFlow::analysis_finished` (the action is made per function)
    pub(crate) stackptrflow_done: bool,
    /// each varnode's non-zero mask (`Varnode::nzm`) once `ActionNonzeroMask` has run: the
    /// main loop (`jumptable::calc_nz_mask`) and jump-table recovery on its partial
    /// function (`jumptable::calc_nz_mask`). Superseded: "only jump-table recovery runs it"
    pub(crate) nzm: Vec<u64>,
    /// jump-table recovery's partial function: each varnode's value where it folds to a
    /// constant (`jumptable::calc_folded`)
    pub(crate) folded: Vec<Option<u64>>,
    /// the data-types (`Architecture::types`; one factory per function here)
    pub(crate) types: super::types::TypeFactory,
    /// `typerecovery_start` (`ActionStartTypes`)
    pub(crate) typerecovery_start: bool,
    /// `ActionInferTypes::localcount`
    pub(crate) infer_passes: u32,
    /// `ActionConstantPtr::localcount`
    pub(crate) constptr_passes: u32,
    /// `ActionSegmentize::localcount`: the action ran
    pub(crate) segmentize_done: bool,
    /// `ActionRestructureVarnode::numpass`: its runs so far ([`super::mapstate`])
    pub(crate) restructure_passes: u32,
    /// `typerecovery_exceeded`: inference gave up after 7 passes
    pub(crate) typerecovery_exceeded: bool,
    /// the high variables (stage S7, `variable.rs`)
    pub(crate) highs: super::variable::Highs,
    /// the next [`PcodeOp::alive_key`]
    next_alive: u32,
    /// `typerecovery_on` (`ActionStartTypes::reset`): the running action has group `typerecovery`
    pub(crate) typerecovery_on: bool,
    /// `jumptablerecovery_on`: this is the partial function of jump-table recovery
    /// (`Funcdata::stageJumpTable`)
    pub(crate) jumptablerecovery_on: bool,
    /// the scopes and symbols (`Architecture::symboltab`, one per function here): the global
    /// scope and the local scope (`localmap`), see `scope.rs`
    pub(crate) symtab: super::scope::Database,
    /// `doublePrecisRecovery` (`Funcdata::isDoublePrecisOn`): set by `RuleDoubleIn::reset` when
    /// the running action has group `doubleprecis` ([`super::actiontree::ActionTree::perform`])
    pub(crate) double_precis_on: bool,
    /// when the decompile gives up, for a caller that sets it (Java's decompiler timeout)
    pub(crate) deadline: Option<std::time::Instant>,
    /// `Override::deindirect`: the target of each indirect call `ActionDeindirect` made direct,
    /// by the call's address; the flow applies it after a restart (`Override::applyIndirect`)
    pub(crate) deindirect: BTreeMap<u64, u64>,
    /// `restart_pending`: an action asked the `universal` group to decompile again from scratch
    pub(crate) restart_pending: bool,
    /// the byte order of the language: big endian in every space but the constant one
    /// (`Arch::big_endian`). Set with `uniq`, when the function's flow is followed
    pub(crate) big_endian: bool,
}

impl Funcdata {
    /// `AddrSpace::isBigEndian` of `space`, for the code that has no `Arch` at hand
    /// ([`Arch::big_endian`]).
    pub(crate) fn be(&self, space: Space) -> bool {
        self.big_endian && space != CONST_SPACE
    }

    /// A function starting at `entry`, before any analysis.
    pub fn new(entry: u64) -> Funcdata {
        Funcdata {
            entry,
            big_endian: false,
            ops: Vec::new(),
            vns: Vec::new(),
            loc: BTreeSet::new(),
            loc_on: false,
            inputs: BTreeSet::new(),
            seqs: BTreeMap::new(),
            dead: Vec::new(),
            next_time: 0,
            next_list_key: 0,
            blocks: BlockGraph::default(),
            calls: Vec::new(),
            qlst: Vec::new(),
            jumptables: Vec::new(),
            structure: Default::default(),
            proto: FuncProto::default(),
            active_output: None,
            heritage: Heritage::default(),
            localmap: super::varmap::LocalMap::empty(),
            locked_locals: Vec::new(),
            next_unique: UNIQUE_ANALYSIS,
            warnings: Vec::new(),
            call_returns: BTreeSet::new(),
            listing_comments: Vec::new(),
            isolated: std::collections::HashSet::new(),
            name_recs: Vec::new(),
            mapentry: BTreeMap::new(),
            symref: BTreeMap::new(),
            comments: Vec::new(),
            ram: None,
            global: Vec::new(),
            uniq: None,
            incidental: Vec::new(),
            joins: Vec::new(),
            laned: Vec::new(),
            lane_access: BTreeMap::new(),
            stackptrflow_done: false,
            nzm: Vec::new(),
            folded: Vec::new(),
            types: super::types::TypeFactory::new(),
            typerecovery_start: false,
            infer_passes: 0,
            constptr_passes: 0,
            segmentize_done: false,
            restructure_passes: 0,
            typerecovery_exceeded: false,
            highs: super::variable::Highs::default(),
            next_alive: 0,
            typerecovery_on: false,
            jumptablerecovery_on: false,
            symtab: super::scope::Database::for_function(),
            double_precis_on: false,
            deadline: None,
            deindirect: BTreeMap::new(),
            restart_pending: false,
        }
    }

    /// Port of `Architecture::clearAnalysis` (`Funcdata::clear` and the warning comments) for a
    /// restart: what the analysis made goes; the data-types, the facts' names and comments and
    /// the overrides stay, and the prototype keeps what the pass set but its unlocked output
    /// (`clearUnlockedOutput`; its unlocked inputs are local symbols, cleared with the scope).
    pub(crate) fn clear_analysis(&mut self) {
        let mut fresh = Funcdata::new(self.entry);
        std::mem::swap(&mut fresh.types, &mut self.types);
        fresh.proto = std::mem::take(&mut self.proto);
        fresh.proto.clear_unlocked_output(&mut fresh.types);
        fresh.name_recs = std::mem::take(&mut self.name_recs);
        fresh.locked_locals = std::mem::take(&mut self.locked_locals);
        fresh.listing_comments = std::mem::take(&mut self.listing_comments);
        fresh.deindirect = std::mem::take(&mut self.deindirect);
        // the join records are global (AddrSpaceManager) and survive a restart
        fresh.joins = std::mem::take(&mut self.joins);
        // Funcdata::clear clears the local scope only: the global scope (ScopeGhidra's cache)
        // keeps its symbols, with the types ActionNameVars gave the size-locked ones
        fresh.symtab = std::mem::take(&mut self.symtab);
        fresh.symtab.clear_local();
        fresh.deadline = self.deadline;
        *self = fresh;
    }

    /// Fails once the deadline is over.
    pub(crate) fn in_time(&self) -> super::Result<()> {
        match self.deadline {
            Some(end) if std::time::Instant::now() >= end => super::err("the decompile took too long"),
            _ => Ok(()),
        }
    }

    pub(crate) fn op(&self, id: OpId) -> &PcodeOp {
        &self.ops[id.0 as usize]
    }
    pub(crate) fn op_mut(&mut self, id: OpId) -> &mut PcodeOp {
        &mut self.ops[id.0 as usize]
    }
    pub(crate) fn vn(&self, id: VarnodeId) -> &Varnode {
        &self.vns[id.0 as usize]
    }
    pub(crate) fn vn_mut(&mut self, id: VarnodeId) -> &mut Varnode {
        &mut self.vns[id.0 as usize]
    }
    pub(crate) fn call(&self, id: CallId) -> &CallSpec {
        &self.calls[id.0 as usize]
    }
    pub(crate) fn call_mut(&mut self, id: CallId) -> &mut CallSpec {
        &mut self.calls[id.0 as usize]
    }

    /// Set varnode flags (`Varnode::setFlags`).
    pub(crate) fn vn_set(&mut self, id: VarnodeId, f: VnFlags) {
        self.vn_mut(id).flags.set(f);
    }
    /// Clear varnode flags (`Varnode::clearFlags`).
    pub(crate) fn vn_clear(&mut self, id: VarnodeId, f: VnFlags) {
        self.vn_mut(id).flags.clear(f);
    }

    /// Puts `id` into the location set, once it is kept.
    fn loc_add(&mut self, id: VarnodeId) {
        if self.loc_on {
            self.loc.insert(self.loc_key(id));
        }
    }

    /// Takes `id` out of the location set (before its key changes).
    fn loc_del(&mut self, id: VarnodeId) {
        if self.loc_on {
            self.loc.remove(&self.loc_key(id));
        }
    }

    /// Builds the location set from the live varnodes and keeps it from then on. The set holds
    /// the same keys as one kept from the start, since a key depends only on the varnode.
    pub(crate) fn build_loc(&mut self) {
        if self.loc_on {
            return;
        }
        self.loc = (0..self.vns.len() as u32)
            .map(VarnodeId)
            .filter(|&v| !self.vn(v).is_dead())
            .map(|v| self.loc_key(v))
            .collect();
        self.loc_on = true;
    }

    /// The varnode's key in the location set.
    fn loc_key(&self, id: VarnodeId) -> LocKey {
        let v = self.vn(id);
        LocKey::of(v, id, v.def.map(|d| self.op(d).seq))
    }

    /// The live varnodes from address `(space, start)` up to `(space, end)` (exclusive), or to
    /// the end of the space, in location order (`beginLoc`/`endLoc`).
    pub(crate) fn loc_range(&self, space: Space, start: u64, end: Option<u64>) -> Vec<VarnodeId> {
        let s = space.index();
        let from = LocKey::start(s, start);
        let to = match end {
            Some(e) => LocKey::start(s, e),
            None => LocKey::start(s + 1, 0),
        };
        if to <= from {
            return Vec::new();
        }
        self.loc.range(from..to).map(|k| k.id).collect()
    }

    /// Port of `Funcdata::newOp`: a new op at `addr` with the next creation time, appended to
    /// the dead list.
    pub(crate) fn new_op(&mut self, opc: Opcode, addr: u64) -> OpId {
        let id = OpId(self.ops.len() as u32);
        let seq = SeqNum { addr, time: self.next_time };
        self.next_time += 1;
        self.ops.push(PcodeOp {
            opc,
            seq,
            out: None,
            ins: Vec::new(),
            parent: None,
            order: 0,
            flags: OpFlags::default(),
            halt: None,
            list_key: self.next_list_key,
            alive_key: 0,
        });
        self.next_list_key += 1;
        self.seqs.insert((addr, seq.time), id);
        self.dead.push(id);
        id
    }

    /// Port of `Funcdata::newVarnode` (also `newConstant`, `newCodeRef`): a free varnode.
    pub(crate) fn new_varnode(&mut self, size: u32, space: Space, offset: u64) -> VarnodeId {
        let id = VarnodeId(self.vns.len() as u32);
        let v = self.scoped(Varnode::new(space, offset, size));
        self.vns.push(v);
        self.loc_add(id);
        self.check_for_laned_register(space, offset, size);
        id
    }

    /// Port of `Funcdata::checkForLanedRegister`: storage of a laned register's size is recorded
    /// for `ActionLaneDivide`. The C++ checks in `newVarnode`, `newVarnodeOut`, `newUnique` and
    /// `newUniqueOut`, not for constants or annotations.
    fn check_for_laned_register(&mut self, space: Space, offset: u64, size: u32) {
        if space == CONST_SPACE || matches!(space, Space::Iop | Space::Fspec) {
            return;
        }
        if let Some(&reg) = self.laned.iter().find(|r| r.whole_size == size) {
            self.lane_access.insert((space.index(), offset, Reverse(size)), (space, reg));
        }
    }

    /// `Scope::inScope` of the global scope: one of its ranges (the compiler spec's `<global>`:
    /// ram, and on x86 the MXCSR register) holds the whole storage.
    pub(crate) fn in_global_scope(&self, space: Space, off: u64, size: u32) -> bool {
        let Space::Sleigh(s) = space else { return false };
        let last = off.wrapping_add(u64::from(size.max(1)) - 1);
        self.global.iter().any(|&(gs, first, glast)| gs == s && first <= off && off <= last && last <= glast)
    }

    /// The scope's properties of a new varnode (`Scope::queryProperties`): the global scope
    /// owns its ranges, so varnodes there are `persist` and `addrtied`; the local scope (the
    /// stack) holds no symbols the console could give.
    fn scoped(&mut self, mut v: Varnode) -> Varnode {
        if self.in_global_scope(v.space, v.offset, v.size) {
            v.flags.set(VnFlags::PERSIST);
            v.flags.set(VnFlags::ADDRTIED);
        }
        if v.space == Space::Stack {
            self.scoped_stack(&mut v);
        }
        if let Space::Sleigh(s) = v.space {
            if self.incidental.iter().any(|&(is, io, iz)| is == s && io <= v.offset && v.offset < io + u64::from(iz)) {
                v.flags.set(VnFlags::INCIDENTAL_COPY);
            }
        }
        v
    }

    /// `SymbolEntry::getSizedType` of the locked stack parameter or local of a structure or array
    /// type that holds the range: the component of that size, or a piece of the structure.
    fn locked_piece(&mut self, off: u64, size: u32) -> Option<super::types::TypeId> {
        let params = self.proto.locked.iter().flat_map(|l| &l.inputs).filter_map(|p| match p.storage {
            Some(super::fspec::Storage::Stack { offset, .. }) => Some((offset, p.ty)),
            _ => None,
        });
        let mut all = params.chain(self.locked_locals.iter().map(|l| (l.offset, l.ty)));
        let (at, ty) = all.find(|&(at, ty)| {
            let end = at + u64::from(self.types.size(ty));
            at <= off && off + u64::from(size) <= end && self.types.is_piece_structured(ty)
        })?;
        // `heritage::check_locked_param_pieces` fails for a piece without a data-type here
        self.types.exact_piece(ty, (off - at) as i64, size).ok().flatten()
    }

    /// `Scope::queryProperties` for a stack varnode: the local scope makes it `addrtied` in its
    /// ranges, and a locked parameter of the function (its one kind of symbol) types it
    /// (`setSymbolProperties` with `SymbolEntry::updateType`; a piece of one that is no structure or array fails in heritage,
    /// `check_locked_param_pieces`).
    fn scoped_stack(&mut self, v: &mut Varnode) {
        // A symbol of `restructureVarnode` holding the varnode gives its flags
        // (`setSymbolProperties`: `SymbolEntry::getAllFlags`, whatever `updateType` returns):
        // `mapped`, `addrtied`, and `nolocalalias` once `markUnaliased` set it. So the next
        // `syncVarnodesWithSymbols` finds nothing to change on it, and marks no INDIRECT.
        match self.localmap.find_container(v.offset, v.size) {
            Some(s) => {
                v.flags.set(VnFlags::ADDRTIED.with(VnFlags::MAPPED));
                if s.noalias {
                    v.flags.set(VnFlags::NOLOCALALIAS);
                }
            }
            None if self.localmap.in_scope(v.offset, v.size) => v.flags.set(VnFlags::ADDRTIED.with(VnFlags::MAPPED)),
            None => {}
        }
        // a type-locked local exactly at the varnode types it, as a locked parameter below
        let local = self.locked_locals.iter().find(|l| l.offset == v.offset && self.types.size(l.ty) == v.size);
        if let Some(l) = local {
            v.flags.set(VnFlags::ADDRTIED.with(VnFlags::MAPPED));
            v.ty = Some(l.ty);
            if self.types.meta(l.ty) != super::types::Meta::Unknown {
                v.flags.set(VnFlags::TYPELOCK);
            }
        }
        if let Some(ty) = self.locked_piece(v.offset, v.size) {
            v.flags.set(VnFlags::ADDRTIED.with(VnFlags::MAPPED));
            v.ty = Some(ty);
            // SymbolEntry::updateType, Varnode::updateType: an unknown type is not locked
            if self.types.meta(ty) != super::types::Meta::Unknown {
                v.flags.set(VnFlags::TYPELOCK);
            }
            return;
        }
        let Some(l) = &self.proto.locked else { return };
        let hit = l.inputs.iter().find(|p| {
            matches!(p.storage, Some(super::fspec::Storage::Stack { offset, size }) if offset == v.offset && size == v.size)
        });
        if let Some(p) = hit {
            v.flags.set(VnFlags::ADDRTIED.with(VnFlags::MAPPED));
            v.ty = Some(p.ty);
            if self.types.meta(p.ty) != super::types::Meta::Unknown {
                v.flags.set(VnFlags::TYPELOCK);
            }
        }
    }

    pub(crate) fn new_constant(&mut self, size: u32, value: u64) -> VarnodeId {
        self.new_varnode(size, CONST_SPACE, value)
    }

    /// Port of `Funcdata::newVarnodeOut`: a varnode written by `op`.
    pub(crate) fn new_varnode_out(&mut self, size: u32, space: Space, offset: u64, op: OpId) -> VarnodeId {
        let id = VarnodeId(self.vns.len() as u32);
        let mut v = self.scoped(Varnode::new(space, offset, size));
        v.def = Some(op);
        self.vns.push(v);
        self.loc_add(id);
        self.check_for_laned_register(space, offset, size);
        self.op_mut(op).out = Some(id);
        id
    }

    /// Port of `Funcdata::newVarnodeIop`: an annotation naming `op`.
    pub(crate) fn new_varnode_iop(&mut self, op: OpId) -> VarnodeId {
        self.new_varnode(POINTER_SIZE, Space::Iop, u64::from(op.0))
    }

    /// Port of `Funcdata::newVarnodeCallSpecs`: an annotation naming a call.
    pub(crate) fn new_varnode_callspecs(&mut self, call: CallId) -> VarnodeId {
        self.new_varnode(POINTER_SIZE, Space::Fspec, u64::from(call.0))
    }

    /// The next free offset of the unique space for `size` bytes (`VarnodeBank::createUnique`).
    fn next_unique_offset(&mut self, size: u32) -> u64 {
        let offset = self.next_unique;
        self.next_unique += u64::from(size);
        offset
    }

    /// Port of `Funcdata::newUniqueOut`: a new unique-space varnode of `size` bytes written by
    /// `op`. `uniq` is the unique space.
    pub(crate) fn new_unique_out(&mut self, size: u32, uniq: u32, op: OpId) -> VarnodeId {
        let offset = self.next_unique_offset(size);
        self.new_varnode_out(size, Space::Sleigh(uniq), offset, op)
    }

    /// Port of `Funcdata::newUnique`: a new free unique-space varnode.
    pub(crate) fn new_unique(&mut self, size: u32, uniq: u32) -> VarnodeId {
        let offset = self.next_unique_offset(size);
        self.new_varnode(size, Space::Sleigh(uniq), offset)
    }

    /// Port of `Funcdata::newVarnodeSpace`: the constant naming a space (LOAD/STORE input 0).
    pub(crate) fn new_varnode_space(&mut self, space: u32) -> VarnodeId {
        self.new_constant(POINTER_SIZE, u64::from(space))
    }

    /// Port of `PcodeEmitFd::dump`: new ops at `addr` for the p-code `ops` (an instruction's
    /// translation or an injected snippet), appended to the dead list.
    pub(crate) fn emit_pcode(&mut self, addr: u64, ops: &[crate::sleigh::PcodeOp]) -> Result<()> {
        for p in ops {
            let opc = Opcode::from_u8(p.opc).ok_or_else(|| LowlevelError(format!("bad opcode {}", p.opc)))?;
            let op = self.new_op(opc, addr);
            if let Some(o) = p.out {
                self.new_varnode_out(o.size, Space::Sleigh(o.space), o.offset, op);
            }
            let mut ins: Vec<_> =
                p.ins.iter().map(|v| self.new_varnode(v.size, Space::Sleigh(v.space), v.offset)).collect();
            // PcodeOp::isCodeRef: input 0 is a code reference (`newCodeRef`: one byte, annotation)
            if matches!(opc, Opcode::Branch | Opcode::Cbranch | Opcode::Call) {
                if let Some(&target) = ins.first() {
                    if !self.vn(target).is_constant() {
                        self.vn_mut(target).size = 1;
                        self.vn_set(target, VnFlags::CODEREF);
                        self.vn_clear(target, VnFlags::PERSIST);
                        self.vn_clear(target, VnFlags::ADDRTIED);
                        ins[0] = target;
                    }
                }
            }
            self.op_set_all_input(op, &ins)?;
        }
        Ok(())
    }

    /// Port of `Varnode::addDescend`: a free varnode has at most one reader.
    fn add_descend(&mut self, vn: VarnodeId, op: OpId) -> Result<()> {
        let v = self.vn(vn);
        if v.is_free() && !v.is_constant() && !v.descend.is_empty() {
            return err("Free varnode has multiple descendants");
        }
        self.vn_mut(vn).descend.push(op);
        Ok(())
    }

    /// Port of `Varnode::eraseDescend`: drop the first occurrence of `op`.
    fn erase_descend(&mut self, vn: VarnodeId, op: OpId) {
        let d = &mut self.vn_mut(vn).descend;
        if let Some(p) = d.iter().position(|&o| o == op) {
            d.remove(p);
        }
    }

    /// `opSetInput`'s constant rule: a constant that already has a reader is copied, with its
    /// symbol properties (`copySymbol`), unless it is a space base.
    fn unshared_constant(&mut self, vn: VarnodeId) -> VarnodeId {
        let v = self.vn(vn);
        if v.is_constant() && !v.descend.is_empty() && !v.has(VnFlags::SPACEBASE) {
            let (size, offset) = (v.size, v.offset);
            let c = self.new_constant(size, offset);
            self.copy_symbol(c, vn);
            return c;
        }
        vn
    }

    /// Port of `Varnode::copySymbol` as far as varnodes carry it here: the data-type and the type
    /// lock (symbol entries and the name lock are not modelled yet).
    /// An untyped source has the unknown type of its own size (`ty: None` means that), which the
    /// copy keeps: a 1-byte constant's `xunknown1` stays on a wider clone, as in the C++
    /// (`RuleAndCompare`; stage S7 found it, the high-variable check prints types).
    pub(crate) fn copy_symbol(&mut self, to: VarnodeId, from: VarnodeId) {
        let ty = super::infertypes::vn_type(self, from);
        let lock = self.vn(from).has(VnFlags::TYPELOCK);
        self.vn_mut(to).ty = Some(ty);
        if lock {
            self.vn_set(to, VnFlags::TYPELOCK);
        } else {
            self.vn_clear(to, VnFlags::TYPELOCK);
        }
    }

    /// Port of `Funcdata::opSetInput`: `vn` becomes input `slot` of `op`; `slot` may be one past
    /// the last input, which appends it (the C++ op has its slots allocated by `newOp`).
    pub(crate) fn op_set_input(&mut self, op: OpId, vn: VarnodeId, slot: usize) -> Result<()> {
        let old = self.op(op).ins.get(slot).copied();
        if old == Some(vn) {
            return Ok(());
        }
        let vn = self.unshared_constant(vn);
        if let Some(o) = old {
            self.erase_descend(o, op);
        }
        self.add_descend(vn, op)?;
        let ins = &mut self.op_mut(op).ins;
        if slot < ins.len() {
            ins[slot] = vn;
        } else if slot == ins.len() {
            ins.push(vn);
        } else {
            return err(format!("opSetInput: slot {slot} past the inputs"));
        }
        Ok(())
    }

    /// Port of `Funcdata::opSetAllInput`.
    pub(crate) fn op_set_all_input(&mut self, op: OpId, vns: &[VarnodeId]) -> Result<()> {
        for vn in std::mem::take(&mut self.op_mut(op).ins) {
            self.erase_descend(vn, op);
        }
        for (slot, &vn) in vns.iter().enumerate() {
            self.op_set_input(op, vn, slot)?;
        }
        Ok(())
    }

    /// Port of `Funcdata::opInsertInput`: a new input at `slot`.
    pub(crate) fn op_insert_input(&mut self, op: OpId, vn: VarnodeId, slot: usize) -> Result<()> {
        let vn = self.unshared_constant(vn);
        self.add_descend(vn, op)?;
        self.op_mut(op).ins.insert(slot, vn);
        Ok(())
    }

    /// Port of `Funcdata::opRemoveInput`.
    pub(crate) fn op_remove_input(&mut self, op: OpId, slot: usize) {
        let vn = self.op_mut(op).ins.remove(slot);
        self.erase_descend(vn, op);
    }

    /// Port of `VarnodeBank::setDef`: a free varnode becomes written by `op`.
    fn set_def(&mut self, vn: VarnodeId, op: OpId) -> Result<()> {
        // Varnode::setDef
        if self.vn(vn).is_constant() {
            return err(format!("Assignment to constant at r{}", raw_addr(self.op(op).seq.addr)));
        }
        if !self.vn(vn).is_free() {
            return err(format!("Defining varnode which is not free at {}", raw_addr(self.op(op).seq.addr)));
        }
        self.loc_del(vn);
        self.vn_mut(vn).def = Some(op);
        self.loc_add(vn);
        Ok(())
    }

    /// Port of `Funcdata::opSetOutput`.
    pub(crate) fn op_set_output(&mut self, op: OpId, vn: VarnodeId) -> Result<()> {
        if self.op(op).out == Some(vn) {
            return Ok(());
        }
        if self.op(op).out.is_some() {
            self.op_unset_output(op);
        }
        if let Some(def) = self.vn(vn).def {
            self.op_unset_output(def);
        }
        self.set_def(vn, op)?;
        self.op_mut(op).out = Some(vn);
        Ok(())
    }

    /// Port of `Funcdata::opUnsetOutput` (`VarnodeBank::makeFree`).
    pub(crate) fn op_unset_output(&mut self, op: OpId) {
        let Some(vn) = self.op_mut(op).out.take() else { return };
        self.loc_del(vn);
        let v = self.vn_mut(vn);
        v.def = None;
        v.flags.clear(VnFlags::INDIRECT_CREATION);
        self.loc_add(vn);
    }

    /// Port of `Funcdata::deleteVarnode` (`VarnodeBank::destroy`).
    pub(crate) fn delete_varnode(&mut self, vn: VarnodeId) {
        // Varnode::~Varnode: out of its high variable, and its symbol link goes with it
        super::variable::high_remove(self, vn);
        self.mapentry.remove(&vn);
        self.symref.remove(&vn);
        self.loc_del(vn);
        let v = self.vn(vn);
        if v.is_input() {
            self.inputs.remove(&(v.space.index(), v.offset, v.size, vn));
        }
        self.vn_set(vn, VnFlags::DEAD);
    }

    /// Port of `Funcdata::setInputVarnode`: `vn` becomes an input of the function, or the input
    /// already there is returned. Inputs the prototype leaves unaffected are marked so.
    pub(crate) fn set_input_varnode(&mut self, vn: VarnodeId, arch: &Arch) -> Result<VarnodeId> {
        let v = self.vn(vn);
        if v.is_input() {
            return Ok(vn);
        }
        let (s, off, size) = (v.space.index(), v.offset, v.size);
        // the last input before the end of vn (VarnodeBank::beginDef(input, addr + size), back one)
        if let Some(&(ps, poff, psize, prev)) =
            self.inputs.range(..(s, off + u64::from(size), 0, VarnodeId(0))).next_back()
        {
            let overlaps =
                ps == s && (off.wrapping_sub(poff) < u64::from(psize) || poff.wrapping_sub(off) < u64::from(size));
            if overlaps {
                if psize == size && poff == off {
                    return Ok(prev);
                }
                return err("Overlapping input varnodes");
            }
        }
        if !self.vn(vn).is_free() || self.vn(vn).is_constant() {
            return err("Making input out of varnode which is not free");
        }
        self.loc_del(vn);
        self.vn_set(vn, VnFlags::INPUT);
        self.loc_add(vn);
        self.inputs.insert((s, off, size, vn));
        let v = self.vn(vn);
        match self.proto.has_effect(arch, v.space, v.offset, v.size) {
            Some(EffectKind::Unaffected) => self.vn_set(vn, VnFlags::UNAFFECTED),
            Some(EffectKind::ReturnAddress) => {
                self.vn_set(vn, VnFlags::UNAFFECTED);
                self.vn_set(vn, VnFlags::RETURN_ADDRESS);
            }
            _ => {}
        }
        Ok(vn)
    }

    /// Port of `Funcdata::totalReplace`: every reader of `vn` reads `newvn` instead.
    pub(crate) fn total_replace(&mut self, vn: VarnodeId, newvn: VarnodeId) -> Result<()> {
        let readers = self.vn(vn).descend.to_vec();
        for op in readers {
            let slot = self
                .op(op)
                .ins
                .iter()
                .position(|&v| v == vn)
                .ok_or_else(|| LowlevelError("totalReplace: reader without the varnode".into()))?;
            self.op_set_input(op, newvn, slot)?;
        }
        Ok(())
    }

    /// Port of `Funcdata::newIndirect`: an INDIRECT at `indeffect`'s address naming it (its
    /// output and first input are the caller's).
    pub(crate) fn new_indirect(&mut self, indeffect: OpId) -> Result<OpId> {
        let op = self.new_op(Opcode::Indirect, self.op(indeffect).seq.addr);
        let iop = self.new_varnode_iop(indeffect);
        // input 1 first, as the C++ sets it before input 0
        self.op_mut(op).ins.push(iop);
        self.add_descend(iop, op)?;
        Ok(op)
    }

    /// Sets input 0 of an INDIRECT made by [`Funcdata::new_indirect`].
    pub(crate) fn set_indirect_input(&mut self, op: OpId, vn: VarnodeId) -> Result<()> {
        let vn = self.unshared_constant(vn);
        self.add_descend(vn, op)?;
        self.op_mut(op).ins.insert(0, vn);
        Ok(())
    }

    /// Port of `Funcdata::newIndirectOp`: `vn = vn [] indeffect`, before `indeffect`.
    pub(crate) fn new_indirect_op(
        &mut self,
        indeffect: OpId,
        space: Space,
        off: u64,
        size: u32,
        extra: OpFlags,
    ) -> Result<OpId> {
        let newin = self.new_varnode(size, space, off);
        let op = self.new_indirect(indeffect)?;
        self.op_mut(op).flags.set(extra);
        self.new_varnode_out(size, space, off, op);
        self.set_indirect_input(op, newin)?;
        self.op_insert_before(op, indeffect)?;
        Ok(op)
    }

    /// Port of `Funcdata::newIndirectCreation`: `vn = [create] indeffect`, before `indeffect`.
    pub(crate) fn new_indirect_creation(
        &mut self,
        indeffect: OpId,
        space: Space,
        off: u64,
        size: u32,
        possibleout: bool,
    ) -> Result<OpId> {
        let newin = self.new_constant(size, 0);
        let op = self.new_indirect(indeffect)?;
        self.op_mut(op).flags.set(OpFlags::INDIRECT_CREATION);
        let newout = self.new_varnode_out(size, space, off, op);
        if !possibleout {
            self.vn_set(newin, VnFlags::INDIRECT_CREATION);
        }
        self.vn_set(newout, VnFlags::INDIRECT_CREATION);
        self.set_indirect_input(op, newin)?;
        self.op_insert_before(op, indeffect)?;
        Ok(op)
    }

    /// Port of `Funcdata::opStackLoad`: a LOAD of `size` bytes at stack offset `off`, computed
    /// from the stack pointer `sp` (space, offset, size) just before `op`; `ram` is the space the
    /// stack lives in and `seg` its segment op, if it has one (`Arch::stack_segment`); `stackref`
    /// is a stack pointer to reuse (`buildParam`), none to read the register afresh. Returns the
    /// loaded value.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn op_stack_load(
        &mut self,
        sp: (u32, u64, u32),
        (ram, seg): (u32, Option<(u32, u32)>),
        uniq: u32,
        off: u64,
        size: u32,
        op: OpId,
        stackref: Option<VarnodeId>,
    ) -> Result<VarnodeId> {
        let mut addout = self.create_stack_ref(sp, uniq, off, op, stackref)?;
        if let Some((base_size, addr_size)) = seg {
            // createStackRef: the stack's space is segmented, so the full address is
            // `SEGMENTOP(space, 0, SP + off)`, right after the ADD
            let addop = self.vn(addout).def.ok_or_else(|| LowlevelError("stack reference without its op".into()))?;
            let segop = self.new_op(Opcode::Segmentop, self.op(op).seq.addr);
            let segout = self.new_unique_out(addr_size, uniq, segop);
            let spc = self.new_varnode_space(ram);
            let base = self.new_constant(base_size, 0);
            self.op_set_all_input(segop, &[spc, base, addout])?;
            self.op_insert_after(segop, addop)?;
            addout = segout;
        }
        let addop = self.vn(addout).def.ok_or_else(|| LowlevelError("stack reference without its op".into()))?;
        let addr = self.op(op).seq.addr;
        let loadop = self.new_op(Opcode::Load, addr);
        let spc = self.new_varnode_space(ram);
        self.op_set_all_input(loadop, &[spc, addout])?;
        let res = self.new_unique_out(size, uniq, loadop);
        // the LOAD comes after the stack-building op
        self.op_insert_after(loadop, addop)?;
        Ok(res)
    }

    /// Port of `Funcdata::createStackRef` (inserted before `op`; `stackref` reuses a stack pointer):
    /// `u = SP + off`. The `SEGMENTOP` around it in a segmented space is made by the caller,
    /// `op_stack_load`.
    fn create_stack_ref(
        &mut self,
        sp: (u32, u64, u32),
        uniq: u32,
        off: u64,
        op: OpId,
        stackref: Option<VarnodeId>,
    ) -> Result<VarnodeId> {
        let (space, spoff, size) = sp;
        let stackptr = match stackref {
            Some(r) => r,
            None => self.new_varnode(size, Space::Sleigh(space), spoff),
        };
        let addop = self.new_op(Opcode::IntAdd, self.op(op).seq.addr);
        let addout = self.new_unique_out(size, uniq, addop);
        let c = self.new_constant(size, off);
        self.op_set_all_input(addop, &[stackptr, c])?;
        self.op_insert_before(addop, op)?;
        Ok(addout)
    }

    /// Port of `Funcdata::opInsertAfter`: put `op` just after `prev` (after the store or call an
    /// INDIRECT `prev` stands for), past any MULTIEQUAL there.
    pub(crate) fn op_insert_after(&mut self, op: OpId, mut prev: OpId) -> Result<()> {
        if self.op(prev).opc == Opcode::Indirect {
            if let Some(&iop) = self.op(prev).ins.get(1) {
                let v = self.vn(iop);
                // the op the INDIRECT names, while it is alive (in a block)
                let target = OpId(v.offset as u32);
                if v.space == Space::Iop && self.op(target).parent.is_some() {
                    prev = target;
                }
            }
        }
        let Some(bl) = self.op(prev).parent else { return err("opInsertAfter: op outside any block") };
        let ops = &self.blocks.block(bl).ops;
        let Some(pos) = ops.iter().position(|&o| o == prev) else {
            return err("opInsertAfter: op missing from its block");
        };
        let mut at = pos + 1;
        if self.op(op).opc != Opcode::Multiequal {
            while ops.get(at).is_some_and(|&o| self.op(o).opc == Opcode::Multiequal) {
                at += 1;
            }
        }
        self.op_insert(op, bl, at);
        Ok(())
    }

    pub(crate) fn find_op(&self, seq: SeqNum) -> Option<OpId> {
        self.seqs.get(&(seq.addr, seq.time)).copied()
    }

    /// `beginOpMain(addr)` and the op before it (`CommentSorter::findPosition`): the first op at
    /// or after `addr` and the last op before it in sequence order. INDIRECTs are left out: the
    /// C++ keeps the ones `newIndirect` makes in `alttree`, not `optree`, and no op becomes one.
    pub(crate) fn main_ops_around(&self, addr: u64) -> (Option<OpId>, Option<OpId>) {
        let main = |id: &OpId| self.op(*id).opc != Opcode::Indirect;
        let next = self.seqs.range((addr, 0)..).map(|(_, &id)| id).find(main);
        let prev = self.seqs.range(..(addr, 0)).rev().map(|(_, &id)| id).find(main);
        (next, prev)
    }

    /// Port of `PcodeOpBank::findLastOp`: the live op at `addr` created last.
    pub(crate) fn find_last_op(&self, addr: u64) -> Option<OpId> {
        self.seqs.range((addr, 0)..=(addr, u32::MAX)).next_back().map(|(_, &id)| id)
    }

    /// Port of `Funcdata::opDestroyRaw` for ops still in the dead list (the caller removes it
    /// from the list): the op and its varnodes are gone.
    pub(crate) fn op_destroy_raw(&mut self, op: OpId) {
        let seq = self.op(op).seq;
        self.seqs.remove(&(seq.addr, seq.time));
        let o = self.op_mut(op);
        let vns: Vec<VarnodeId> = std::mem::take(&mut o.ins).into_iter().chain(o.out.take()).collect();
        for vn in vns {
            self.vn_mut(vn).descend.clear();
            self.delete_varnode(vn);
        }
    }

    /// Whether `op` still exists (not destroyed by [`Funcdata::op_destroy_raw`]).
    fn op_exists(&self, op: OpId) -> bool {
        let seq = self.op(op).seq;
        self.seqs.get(&(seq.addr, seq.time)) == Some(&op)
    }

    /// Port of `Funcdata::opDeadInsertAfter`: move `op` to just after `prev` in the dead list.
    pub(crate) fn op_dead_insert_after(&mut self, op: OpId, prev: OpId) {
        self.dead.retain(|&o| o != op);
        let at = self.dead.iter().position(|&o| o == prev).map_or(self.dead.len(), |p| p + 1);
        self.dead.insert(at, op);
    }

    /// Port of `Funcdata::opInsertBefore`: put `op` into the block of `follow`, before it and
    /// before any INDIRECTs right in front of it (unless `op` is an INDIRECT itself).
    pub(crate) fn op_insert_before(&mut self, op: OpId, follow: OpId) -> Result<()> {
        let Some(bl) = self.op(follow).parent else { return err("opInsertBefore: op outside any block") };
        let ops = &self.blocks.block(bl).ops;
        let Some(mut at) = ops.iter().position(|&o| o == follow) else {
            return err("opInsertBefore: op missing from its block");
        };
        if self.op(op).opc != Opcode::Indirect {
            while at > 0 && self.op(ops[at - 1]).opc == Opcode::Indirect {
                at -= 1;
            }
        }
        self.op_insert(op, bl, at);
        Ok(())
    }

    /// Input `slot` of `op`, or an error when the p-code gave it fewer inputs.
    pub(crate) fn input(&self, op: OpId, slot: usize) -> Result<VarnodeId> {
        let o = self.op(op);
        o.ins.get(slot).copied().ok_or_else(|| {
            LowlevelError(format!("{:?} at 0x{:08x}:{:x} has no input {slot}", o.opc, o.seq.addr, o.seq.time))
        })
    }

    /// Port of `Funcdata::opInsertBegin`: put `op` at the start of `bl`, after any MULTIEQUAL
    /// (unless `op` is one itself).
    pub(crate) fn op_insert_begin(&mut self, op: OpId, bl: BlockId) {
        let at = if self.op(op).opc == Opcode::Multiequal {
            0
        } else {
            self.blocks.block(bl).ops.iter().take_while(|&&o| self.op(o).opc == Opcode::Multiequal).count()
        };
        self.op_insert(op, bl, at);
    }

    /// Port of `BlockBasic::insert`: put `op` at position `at` of `bl` and give it an order key
    /// between its neighbours' (`SeqNum::order`, 32 bits as `uintm`). The key is not always the
    /// position: halving the gap can repeat the previous key, and `sortCallSpecs` sorts by it.
    pub(crate) fn op_insert(&mut self, op: OpId, bl: BlockId, at: usize) {
        // PcodeOpBank::markAlive: the op leaves the dead list (an op an action made is its last)
        if let Some(p) = self.dead.iter().rposition(|&o| o == op) {
            self.dead.remove(p);
        }
        self.blocks.block_mut(bl).ops.insert(at, op);
        self.op_mut(op).parent = Some(bl);
        self.op_mut(op).alive_key = self.next_alive;
        self.next_alive += 1;
        let ops = &self.blocks.block(bl).ops;
        let before = if at == 0 { 2 } else { self.op(ops[at - 1]).order };
        let after = match ops.get(at + 1) {
            Some(&next) => self.op(next).order,
            None => before.saturating_add(0x100_0000),
        };
        if after.wrapping_sub(before) <= 1 {
            self.set_order(bl);
        } else {
            self.op_mut(op).order = after / 2 + before / 2;
        }
    }

    /// The ops with opcode `opc` in the order the C++ keeps its per-opcode lists (`returnlist`,
    /// `storelist`, `loadlist`, `useroplist`: an op goes to the end when made and on every
    /// `opSetOpcode`, see [`PcodeOp::list_key`]), dead ones included.
    pub(crate) fn ops_created_with(&self, opc: Opcode) -> Vec<OpId> {
        let mut ops: Vec<OpId> =
            (0..self.ops.len() as u32).map(OpId).filter(|&o| self.op(o).opc == opc && self.op_exists(o)).collect();
        ops.sort_by_key(|&o| self.op(o).list_key);
        ops
    }

    /// Port of `Funcdata::startProcessing`: follow flow, build blocks, order them and the calls.
    /// A partial function for jump-table recovery has its blocks already (`followFlow` returns
    /// at once for `blocks_generated`).
    pub(crate) fn start_processing(&mut self, arch: &Arch) -> Result<()> {
        self.ram = Some(arch.spec.stack_container);
        self.global = arch.spec.global.clone();
        self.uniq = Some(arch.sleigh.uniq_space());
        self.big_endian = arch.sleigh.big_endian;
        self.incidental = arch.incidental.clone();
        self.laned = arch.laned.clone();
        let models = &arch.spec.models;
        let model = models.get(self.proto.model.unwrap_or(models.default));
        let params: Vec<(u64, u64)> = model
            .input
            .entries
            .iter()
            .filter_map(|e| match e.storage {
                // ParamEntry::getSize: a stack entry's size is its maxsize
                super::fspec::Storage::Stack { offset, .. } => {
                    Some((offset, offset + u64::try_from(e.size.max(1)).unwrap_or(1) - 1))
                }
                _ => None,
            })
            .collect();
        self.localmap =
            super::varmap::LocalMap::new(super::heritage_guard::stack_mask(arch), &params, model.localrange.as_deref());
        super::locked::local_symbols(self)?;
        if self.blocks.list.is_empty() {
            flow::follow_flow(self, arch)?;
        }
        // lean: the space of a `<spacebase>` register (MIPS `gp`; `SpacebaseSpace`, its heritage
        // and `RuleLoadVarnode` on it) is not ported, so code that reads or writes the register
        // is refused. Upgrade: a second spacebase space beside the stack's
        for &(space, off, size) in &arch.spec.spacebases {
            if !self.loc_at(Space::Sleigh(space), off, size).is_empty() {
                return err("a function using the register of a <spacebase> (gp) is not implemented in ghidra-rs yet");
            }
        }
        self.blocks.structure_loops()?;
        self.sort_call_specs();
        Ok(())
    }

    /// Port of `Funcdata::sortCallSpecs` (`compareCallspecs`): by block index, then by the op's
    /// order key. The keys tie in long blocks, so this is libstdc++'s unstable sort.
    fn sort_call_specs(&mut self) {
        let mut q = std::mem::take(&mut self.qlst);
        let key = |c: &CallId| {
            let op = self.op(self.call(*c).op);
            (op.parent.map(|b| self.blocks.block(b).index), op.order)
        };
        stdsort::sort(&mut q, |a, b| key(a) < key(b));
        self.qlst = q;
    }

    /// Port of `BlockBasic::setOrder`: renumber the block's order keys evenly.
    pub(crate) fn set_order(&mut self, bl: BlockId) {
        let ops = &self.blocks.block(bl).ops;
        let step = u32::MAX / ops.len() as u32 - 1;
        for (i, o) in self.blocks.block(bl).ops.iter().enumerate() {
            self.ops[o.0 as usize].order = step.wrapping_mul(i as u32 + 1);
        }
    }

    /// Port of `Funcdata::opSetOpcode`: the op also moves to the end of its per-opcode list
    /// (`PcodeOpBank::changeOpcode`, see [`Funcdata::ops_created_with`]).
    pub(crate) fn op_set_opcode(&mut self, op: OpId, opc: Opcode) {
        let key = self.next_list_key;
        self.next_list_key += 1;
        let o = self.op_mut(op);
        o.opc = opc;
        o.list_key = key;
    }

    /// Port of `Funcdata::opUninsert`: take `op` out of its block; it becomes dead.
    pub(crate) fn op_uninsert(&mut self, op: OpId) {
        if let Some(bl) = self.op_mut(op).parent.take() {
            self.blocks.block_mut(bl).ops.retain(|&o| o != op);
            self.dead.push(op);
        }
    }

    /// Port of `Funcdata::opUnsetInput` for every input.
    pub(crate) fn op_clear_inputs(&mut self, op: OpId) {
        for vn in std::mem::take(&mut self.op_mut(op).ins) {
            self.erase_descend(vn, op);
        }
    }

    /// Port of `Funcdata::opDestroy`: the output varnode is destroyed (its readers keep a stale
    /// reference, the C++ null input, and are expected to go too), the inputs unlinked, and the
    /// op made dead; [`Funcdata::clear_dead_ops`] frees it.
    pub(crate) fn op_destroy(&mut self, op: OpId) {
        if let Some(out) = self.op_mut(op).out.take() {
            self.loc_del(out);
            let v = self.vn_mut(out);
            v.def = None;
            v.descend.clear();
            self.delete_varnode(out);
        }
        self.op_clear_inputs(op);
        self.op_uninsert(op);
    }

    /// Port of `Funcdata::clearDeadOps`: the dead ops made by edits are freed.
    pub(crate) fn clear_dead_ops(&mut self) {
        for op in std::mem::take(&mut self.dead) {
            if self.op(op).parent.is_none() && self.op_exists(op) {
                self.op_clear_inputs(op);
                if let Some(out) = self.op_mut(op).out.take() {
                    self.loc_del(out);
                    self.vn_mut(out).def = None;
                    self.delete_varnode(out);
                }
                let seq = self.op(op).seq;
                self.seqs.remove(&(seq.addr, seq.time));
            }
        }
    }

    /// Port of `Funcdata::clearDeadVarnodes`: a varnode nothing reads goes, an input becoming
    /// free first.
    pub(crate) fn clear_dead_varnodes(&mut self) {
        let all: Vec<VarnodeId> = self.loc.iter().map(|k| k.id).collect();
        for vn in all {
            if !self.vn(vn).descend.is_empty() {
                continue;
            }
            if self.vn(vn).is_input() && !self.vn(vn).has(VnFlags::LOCKED_INPUT) {
                let v = self.vn(vn);
                let key = (v.space.index(), v.offset, v.size, vn);
                self.loc_del(vn);
                self.inputs.remove(&key);
                self.vn_clear(vn, VnFlags::INPUT);
                self.loc_add(vn);
            }
            if self.vn(vn).is_free() {
                self.delete_varnode(vn);
            }
        }
    }

    /// The live varnodes of one space in location order (`beginLoc(spc)`).
    pub(crate) fn loc_space(&self, space: Space) -> Vec<VarnodeId> {
        self.loc_range(space, 0, None)
    }

    /// Every live varnode in location order (`beginLoc()`).
    pub(crate) fn loc_all(&self) -> Vec<VarnodeId> {
        self.loc.iter().map(|k| k.id).collect()
    }

    /// The varnodes at exactly `(space, off)` of `size` bytes, inputs first, then by the
    /// writing op's sequence number, free ones last (`beginLoc(size, addr)`).
    pub(crate) fn loc_at(&self, space: Space, off: u64, size: u32) -> Vec<VarnodeId> {
        let s = space.index();
        self.loc
            .range(LocKey::start(s, off)..LocKey::start(s, off.wrapping_add(1)))
            .filter(|k| k.size == size)
            .map(|k| k.id)
            .collect()
    }

    /// The input varnodes in `beginDef(Varnode::input)` order (address, then size).
    pub(crate) fn input_list(&self) -> Vec<VarnodeId> {
        self.inputs.iter().map(|k| k.3).collect()
    }

    /// Port of `VarnodeBank::hasInputIntersection`: the first input at or after the address, or
    /// the one before it, overlaps the range.
    pub(crate) fn has_input_intersection(&self, space: Space, off: u64, size: u32) -> bool {
        let key = (space.index(), off, 0, VarnodeId(0));
        let hit = |k: Option<&(u32, u64, u32, VarnodeId)>| {
            k.is_some_and(|&(s, o, z, _)| s == key.0 && o < off + u64::from(size) && off < o + u64::from(z))
        };
        hit(self.inputs.range(key..).next()) || hit(self.inputs.range(..key).next_back())
    }

    /// Port of `Funcdata::findCoveredInput`: the input containing the range.
    pub(crate) fn find_covered_input(&self, space: Space, off: u64, size: u32) -> Option<VarnodeId> {
        let s = space.index();
        let &(ps, poff, psize, id) = self.inputs.range(..=(s, off, u32::MAX, VarnodeId(u32::MAX))).next_back()?;
        (ps == s && poff <= off && off + u64::from(size) <= poff + u64::from(psize)).then_some(id)
    }

    /// The slot of `vn` among `op`'s inputs (`PcodeOp::getSlot`).
    pub(crate) fn slot_of(&self, op: OpId, vn: VarnodeId) -> Option<usize> {
        self.op(op).ins.iter().position(|&v| v == vn)
    }

    /// The op an iop annotation names (`PcodeOp::getOpFromConst`).
    pub(crate) fn iop_target(&self, vn: VarnodeId) -> Option<OpId> {
        let v = self.vn(vn);
        (v.space == Space::Iop).then_some(OpId(v.offset as u32))
    }

    /// The call whose op is `op` (`Funcdata::getCallSpecs(op)`).
    pub(crate) fn call_of(&self, op: OpId) -> Option<CallId> {
        self.qlst.iter().copied().find(|&c| self.call(c).op == op)
    }

    /// The op before `op` in its block (`PcodeOp::previousOp`).
    pub(crate) fn previous_op(&self, op: OpId) -> Option<OpId> {
        let bl = self.op(op).parent?;
        let ops = &self.blocks.block(bl).ops;
        let at = ops.iter().position(|&o| o == op)?;
        at.checked_sub(1).map(|i| ops[i])
    }

    /// Port of `AddrSpaceManager::findAddJoin` for register pieces (most significant first):
    /// the join record's offset.
    pub(crate) fn join_pieces(&mut self, pieces: Vec<(u32, u64, u32)>) -> Result<u64> {
        self.find_add_join(pieces, 0)
    }

    /// Port of `AddrSpaceManager::findAddJoin` (translate.cc:684-713): the offset of the record
    /// of `pieces` whose whole has the size `logicalsize` (0: the sum of the pieces), made when
    /// missing. One piece with a logical size is a float extension.
    pub(crate) fn find_add_join(&mut self, pieces: Vec<(u32, u64, u32)>, logicalsize: u32) -> Result<u64> {
        if pieces.is_empty() {
            return err("Cannot create a join without pieces");
        }
        if pieces.len() == 1 && logicalsize == 0 && Space::Sleigh(pieces[0].0) != CONST_SPACE {
            return err("Cannot create a single piece join without a logical size");
        }
        let unified = if logicalsize != 0 {
            if pieces.len() != 1 {
                return err("Cannot specify logical size for multiple piece join");
            }
            logicalsize
        } else {
            pieces.iter().map(|p| p.2).sum()
        };
        if unified == 0 {
            return err("Cannot create a zero size join");
        }
        let rec = super::fspec::JoinRecord { pieces, unified };
        let at = match self.joins.iter().position(|j| *j == rec) {
            Some(i) => i,
            None => {
                self.joins.push(rec);
                self.joins.len() - 1
            }
        };
        Ok(at as u64)
    }

    /// Port of `AddrSpaceManager::renormalizeJoinAddress` with
    /// `JoinRecord::getEquivalentAddress` (translate.cc:145-175, 908-953): what
    /// the `size` bytes at `off` of the join record `rec` are: the record itself (`None`), or
    /// the pieces they cover, most significant first, cut to the range.
    fn join_range(&self, rec: u64, off: i64, size: u32) -> Result<Option<Vec<(u32, u64, u32)>>> {
        let record = usize::try_from(rec).ok().and_then(|i| self.joins.get(i));
        let record = record.ok_or_else(|| LowlevelError("Join address not covered by a JoinRecord".into()))?;
        if off == 0 && size == record.unified {
            return Ok(None);
        }
        if record.is_float_extension() {
            return err("renormalizeJoinAddress: a part of a float extension is not ported");
        }
        let pieces = &record.pieces;
        // the piece holding a byte, counted from the least significant (the last), and the
        // bytes before it in that piece
        // (in a big-endian join the bytes run from the most significant piece, the first)
        let be = self.big_endian;
        let equivalent = |mut small: i64| {
            if small < 0 {
                return None;
            }
            let order: Vec<usize> = if be { (0..pieces.len()).collect() } else { (0..pieces.len()).rev().collect() };
            for pos in order {
                let piece_size = i64::from(pieces[pos].2);
                if small < piece_size {
                    return Some((pos, small));
                }
                small -= piece_size;
            }
            None
        };
        let (Some((pos1, trunc1)), Some((pos2, trunc2))) = (equivalent(off), equivalent(off + i64::from(size) - 1))
        else {
            return err("Join address range not covered");
        };
        let mut new = if be { pieces[pos1..=pos2].to_vec() } else { pieces[pos2..=pos1].to_vec() };
        if new.iter().any(|p| Space::Sleigh(p.0) == CONST_SPACE) {
            return err("renormalizeJoinAddress: a join with a constant piece is not ported");
        }
        // the least significant piece starts at the first byte, the most significant ends at
        // the last
        let cut_high = i64::from(pieces[pos2].2) - trunc2 - 1;
        // (the last and the first piece of the range; the first and the last when big endian,
        // translate.cc:929-950)
        let (start, end) = if be { (0, new.len() - 1) } else { (new.len() - 1, 0) };
        new[start].1 = new[start].1.wrapping_add(trunc1 as u64);
        new[start].2 -= trunc1 as u32;
        new[end].2 -= cut_high as u32;
        Ok(Some(new))
    }

    /// `Address::renormalize` of `off` bytes into the join record `rec`, for `size` bytes: the
    /// record, the piece holding the range, or the join record of the pieces it covers, which
    /// is made when missing (`findAddJoin`).
    pub(crate) fn renormalize_join(&mut self, rec: u64, off: i64, size: u32) -> Result<(Space, u64)> {
        Ok(match self.join_range(rec, off, size)? {
            None => (Space::Join, rec),
            Some(p) if p.len() == 1 => (Space::Sleigh(p[0].0), p[0].1),
            Some(p) => (Space::Join, self.join_pieces(p)?),
        })
    }

    /// [`Funcdata::renormalize_join`] without making a record: `None` when the range covers
    /// several pieces no record joins (no varnode is stored there).
    pub(crate) fn find_join_range(&self, rec: u64, off: i64, size: u32) -> Result<Option<(Space, u64)>> {
        Ok(match self.join_range(rec, off, size)? {
            None => Some((Space::Join, rec)),
            Some(p) if p.len() == 1 => Some((Space::Sleigh(p[0].0), p[0].1)),
            Some(p) => self.joins.iter().position(|j| j.pieces == p).map(|i| (Space::Join, i as u64)),
        })
    }

    /// Port of `AddrSpaceManager::joinPieces` (translate.cc:783-792) for register pieces (most
    /// significant first): the address of the whole, the one piece left when contiguous pieces
    /// merge into a register, else a join record.
    pub(crate) fn join_address(&mut self, arch: &Arch, mut pieces: Vec<(u32, u64, u32)>) -> Result<(Space, u64)> {
        merge_sequence(arch, &mut pieces);
        match pieces[..] {
            [(space, off, _)] => Ok((Space::Sleigh(space), off)),
            _ => Ok((Space::Join, self.join_pieces(pieces)?)),
        }
    }

    /// The first op (alive or dead, not freed) whose sequence number sorts after `seq`, or the
    /// first of all (`PcodeOpTree` iteration from `beginOpMain`).
    pub(crate) fn op_after(&self, seq: Option<SeqNum>) -> Option<OpId> {
        use std::ops::Bound::{Excluded, Unbounded};
        let lo = seq.map_or(Unbounded, |s| Excluded((s.addr, s.time)));
        self.seqs.range((lo, Unbounded)).next().map(|(_, &id)| id)
    }

    /// Port of `Funcdata::opDeadAndGone`: a dead op is freed at once.
    pub(crate) fn op_dead_and_gone(&mut self, op: OpId) {
        if let Some(p) = self.dead.iter().position(|&o| o == op) {
            self.dead.remove(p);
        }
        self.op_clear_inputs(op);
        if let Some(out) = self.op_mut(op).out.take() {
            self.loc_del(out);
            self.vn_mut(out).def = None;
            self.delete_varnode(out);
        }
        let seq = self.op(op).seq;
        self.seqs.remove(&(seq.addr, seq.time));
    }

    /// `Varnode::getNZMask`: the mask `ActionNonzeroMask` computed last, else (before it runs,
    /// or for a varnode made since) [`Varnode::nzmask`].
    pub(crate) fn nzmask(&self, vn: VarnodeId) -> u64 {
        self.nzm.get(vn.0 as usize).copied().unwrap_or_else(|| self.vn(vn).nzmask())
    }

    /// The ops with a sequence number at `addr` (`beginOp(addr)` to `endOp(addr)`), by time.
    pub(crate) fn ops_at(&self, addr: u64) -> Vec<OpId> {
        self.seqs.range((addr, 0)..=(addr, u32::MAX)).map(|(_, &id)| id).collect()
    }

    /// `WARNING: `, or `WARNING (jumptable): ` in jump-table recovery's partial function.
    fn warning_prefix(&self) -> &'static str {
        if self.jumptablerecovery_on {
            "WARNING (jumptable): "
        } else {
            "WARNING: "
        }
    }

    /// Port of `Funcdata::warning`: a warning comment at an address (`Comment::warning`, kept
    /// for `print C`, with its prefix), not stored twice (`addCommentNoDuplicate`).
    pub(crate) fn warning(&mut self, msg: &str, addr: u64) {
        let msg = format!("{}{msg}", self.warning_prefix());
        self.add_comment(addr, msg);
    }

    /// `addCommentNoDuplicate` of a warning at an address: a header warning (at the entry) with
    /// the same text counts as the same comment, as the C++ database holds both.
    pub(crate) fn add_comment(&mut self, addr: u64, msg: String) {
        let header = addr == self.entry && self.warnings.contains(&msg);
        if !header && !self.comments.iter().any(|(a, m)| *a == addr && *m == msg) {
            self.comments.push((addr, msg));
        }
    }

    /// Port of `Funcdata::warningHeader`: the header comment with its prefix, not stored twice.
    pub(crate) fn warning_header(&mut self, msg: impl Into<String>) {
        let msg = format!("{}{}", self.warning_prefix(), msg.into());
        self.add_header(msg);
    }

    /// `addCommentNoDuplicate` of a header warning (its prefix included): not stored when the
    /// entry already has a header or body warning with the same text.
    pub(crate) fn add_header(&mut self, msg: String) {
        if !self.warnings.contains(&msg) && !self.comments.iter().any(|(a, m)| *a == self.entry && *m == msg) {
            self.warnings.push(msg);
        }
    }

    /// Port of `CommentDatabaseGhidra::fillCache`: the first time the comments are asked for
    /// (by `print C`), the listing's join them, after the warnings made so far. Of the types
    /// the printer shows by default, a `header` comment at the entry is a header comment and
    /// a `user2` comment is one at its address; the other types are not printed.
    pub(crate) fn fill_comment_cache(&mut self) {
        for c in std::mem::take(&mut self.listing_comments) {
            match c.kind.as_str() {
                "header" if c.addr == self.entry => self.warnings.push(c.text),
                "user2" => self.comments.push((c.addr, c.text)),
                _ => {}
            }
        }
    }
}

/// Port of `JoinRecord::mergeSequence` (translate.cc:199-232) for register pieces, most
/// significant first: neighbours that are contiguous (`VarnodeData::isContiguous`)
/// merge into one piece. When a merge ends as no register (`getExactRegisterName`), the
/// sequence stays as it was.
fn merge_sequence(arch: &Arch, seq: &mut Vec<(u32, u64, u32)>) {
    let contiguous = |hi: &(u32, u64, u32), lo: &(u32, u64, u32)| {
        let mask = super::heritage::space_mask(arch, Space::Sleigh(lo.0));
        let adjacent = match arch.sleigh.big_endian {
            true => hi.1.wrapping_add(u64::from(hi.2)) & mask == lo.1,
            false => lo.1.wrapping_add(u64::from(lo.2)) & mask == hi.1,
        };
        hi.0 != 0 && hi.0 == lo.0 && adjacent
    };
    if !seq.windows(2).any(|w| contiguous(&w[0], &w[1])) {
        return;
    }
    let mut res: Vec<(u32, u64, u32)> = seq[..1].to_vec();
    let mut informal = false;
    for lo in &seq[1..] {
        match res.last_mut() {
            Some(hi) if contiguous(hi, lo) => {
                // the whole starts at its lower piece: the most significant one when big endian
                if !arch.sleigh.big_endian {
                    hi.1 = lo.1;
                }
                hi.2 += lo.2;
                informal = !arch.exact_register(hi.0, hi.1, hi.2);
            }
            _ if informal => break,
            _ => res.push(*lo),
        }
    }
    if !informal {
        *seq = res;
    }
}

/// The `Funcdata` and `PcodeOp` methods the rule pools use (stage R1).
impl Funcdata {
    fn out_of(&self, op: OpId) -> Result<VarnodeId> {
        self.op(op).out.ok_or_else(|| LowlevelError(format!("op at 0x{:08x} has no output", self.op(op).seq.addr)))
    }

    /// Port of `Funcdata::opSwapInput`: inputs `a` and `b` of `op` trade places (the readers
    /// lists do not change).
    pub(crate) fn op_swap_input(&mut self, op: OpId, a: usize, b: usize) {
        self.op_mut(op).ins.swap(a, b);
    }

    /// Port of `PcodeOp::getCseHash`: output size, opcode and inputs, 0 when the op is not
    /// hashable. A non-constant input hashes its `VarnodeId`, which is its index in the varnode
    /// arena and so the C++ `create_index` (both count every varnode made, in order).
    pub(crate) fn cse_hash(&self, op: OpId) -> u32 {
        let o = self.op(op);
        let Some(outvn) = o.out else { return 0 };
        if !o.opc.is_unary_or_binary() || o.opc == Opcode::Copy {
            return 0;
        }
        let mut hash = (self.vn(outvn).size << 8) | u32::from(o.opc as u8);
        for &vn in &o.ins {
            hash = hash.rotate_left(8);
            let v = self.vn(vn);
            hash ^= if v.is_constant() { v.offset as u32 } else { vn.0 };
        }
        hash
    }

    /// Port of `PcodeOp::isCseMatch`.
    pub(crate) fn is_cse_match(&self, a: OpId, b: OpId) -> bool {
        let (oa, ob) = (self.op(a), self.op(b));
        if !oa.opc.is_unary_or_binary() || !ob.opc.is_unary_or_binary() {
            return false;
        }
        let (Some(xa), Some(xb)) = (oa.out, ob.out) else { return false };
        if self.vn(xa).size != self.vn(xb).size
            || oa.opc != ob.opc
            || oa.opc == Opcode::Copy
            || oa.ins.len() != ob.ins.len()
        {
            return false;
        }
        oa.ins.iter().zip(&ob.ins).all(|(&v1, &v2)| {
            let (x, y) = (self.vn(v1), self.vn(v2));
            v1 == v2 || (x.is_constant() && y.is_constant() && x.offset == y.offset)
        })
    }

    /// Port of `FlowBlock::findCommonBlock`: the nearest block dominating both.
    pub(crate) fn find_common_block(&self, b1: BlockId, b2: BlockId) -> Option<BlockId> {
        let mut up = std::collections::HashSet::new();
        let mut b = Some(b1);
        while let Some(x) = b {
            up.insert(x);
            b = self.blocks.block(x).idom;
        }
        let mut b = Some(b2);
        while let Some(x) = b {
            if up.contains(&x) {
                return Some(x);
            }
            b = self.blocks.block(x).idom;
        }
        None
    }

    /// Port of `Funcdata::opInsertEnd`: at the end of `bl`, before a final branch or return.
    pub(crate) fn op_insert_end(&mut self, op: OpId, bl: BlockId) {
        let ops = &self.blocks.block(bl).ops;
        let mut at = ops.len();
        if let Some(&last) = ops.last() {
            let o = self.op(last);
            if o.is_branch() || o.opc == Opcode::Return {
                at -= 1;
            }
        }
        self.op_insert(op, bl, at);
    }

    /// Port of `Funcdata::cseElimination`: one op computes what both did.
    fn cse_elimination(&mut self, op1: OpId, op2: OpId) -> Result<OpId> {
        let (Some(b1), Some(b2)) = (self.op(op1).parent, self.op(op2).parent) else {
            return err("cseElimination: op outside any block");
        };
        let replace = if b1 == b2 {
            if self.op(op1).order < self.op(op2).order {
                op1
            } else {
                op2
            }
        } else {
            let common = self.find_common_block(b1, b2).ok_or_else(|| LowlevelError("cse: no common block".into()))?;
            if common == b1 {
                op1
            } else if common == b2 {
                op2
            } else {
                let rep = self.new_op(self.op(op1).opc, self.blocks.block(common).stop);
                let o1 = self.out_of(op1)?;
                let (size, space, offset) = (self.vn(o1).size, self.vn(o1).space, self.vn(o1).offset);
                self.new_varnode_out(size, space, offset, rep);
                for (i, vn) in self.op(op1).ins.clone().into_iter().enumerate() {
                    let v = self.vn(vn);
                    let v = if v.is_constant() { self.new_constant(v.size, v.offset) } else { vn };
                    self.op_set_input(rep, v, i)?;
                }
                self.op_insert_end(rep, common);
                rep
            }
        };
        let rout = self.out_of(replace)?;
        for o in [op1, op2] {
            if replace != o {
                let ov = self.out_of(o)?;
                self.total_replace(ov, rout)?;
                self.op_destroy(o);
            }
        }
        Ok(replace)
    }

    /// `Funcdata::isHeritaged`.
    fn is_heritaged(&self, vn: VarnodeId) -> bool {
        let v = self.vn(vn);
        self.heritage.heritaged(v.space, v.offset)
    }

    /// Port of `Funcdata::cseEliminateList`: the pairs with equal hashes that match are merged;
    /// whether any was.
    pub(crate) fn cse_eliminate_list(&mut self, mut list: Vec<(u32, OpId)>) -> Result<bool> {
        list.sort_by_key(|e| e.0);
        let mut any = false;
        for w in 1..list.len() {
            let ((h1, op1), (h2, op2)) = (list[w - 1], list[w]);
            if h1 != h2 || self.op(op1).is_dead() || self.op(op2).is_dead() || !self.is_cse_match(op1, op2) {
                continue;
            }
            let ok = |o: OpId| self.op(o).out.is_none_or(|v| self.is_heritaged(v));
            if ok(op1) && ok(op2) {
                self.cse_elimination(op1, op2)?;
                any = true;
            }
        }
        Ok(any)
    }

    /// Port of `Funcdata::distributeIntMultAdd`.
    pub(crate) fn distribute_int_mult_add(&mut self, op: OpId) -> Result<bool> {
        let addop =
            self.vn(self.input(op, 0)?).def.ok_or_else(|| LowlevelError("distributeIntMultAdd: no add".into()))?;
        let (v0, v1) = (self.input(addop, 0)?, self.input(addop, 1)?);
        for v in [v0, v1] {
            if self.vn(v).is_free() && !self.vn(v).is_constant() {
                return Ok(false);
            }
        }
        let coeff = self.vn(self.input(op, 1)?).offset;
        let sz = self.vn(self.out_of(op)?).size;
        let addr = self.op(op).seq.addr;
        let uniq = self.uniq.ok_or_else(|| LowlevelError("no unique space".into()))?;
        let mut newvn = [v0, v1];
        for (i, v) in [v0, v1].into_iter().enumerate() {
            newvn[i] = if self.vn(v).is_constant() {
                let val = coeff.wrapping_mul(self.vn(v).offset) & crate::decomp::rangeutil::calc_mask(sz);
                self.new_constant(sz, val)
            } else {
                let m = self.new_op(Opcode::IntMult, addr);
                let o = self.new_unique_out(sz, uniq, m);
                self.op_set_input(m, v, 0)?;
                let c = self.new_constant(sz, coeff);
                self.op_set_input(m, c, 1)?;
                self.op_insert_before(m, op)?;
                o
            };
        }
        self.op_set_input(op, newvn[0], 0)?;
        self.op_set_input(op, newvn[1], 1)?;
        self.op_set_opcode(op, Opcode::IntAdd);
        Ok(true)
    }

    /// Port of `Funcdata::combineInputVarnodes` (stage R5 slice 3,
    /// `RuleDoubleOut`): the contiguous inputs `vn_hi`, `vn_lo` become one input. The PIECEs of
    /// exactly them become COPYs of it; other readers read SUBPIECEs of it made at the start.
    pub(crate) fn combine_input_varnodes(&mut self, vn_hi: VarnodeId, vn_lo: VarnodeId, arch: &Arch) -> Result<()> {
        let (hi, lo) = (self.vn(vn_hi).clone(), self.vn(vn_lo).clone());
        if !hi.is_input() || !lo.is_input() {
            return err("Varnodes being combined are not inputs");
        }
        // in address order: the low piece first, or the high one in a big-endian space
        let (first, second) = if arch.big_endian(lo.space) { (&hi, &lo) } else { (&lo, &hi) };
        if hi.space != lo.space || first.offset.wrapping_add(u64::from(first.size)) != second.offset {
            return err("Input varnodes being combined are not contiguous");
        }
        let is_pair = |f: &Funcdata, op: OpId| {
            let o = f.op(op);
            o.opc == Opcode::Piece && o.ins.first() == Some(&vn_hi) && o.ins.get(1) == Some(&vn_lo)
        };
        let piece_list: Vec<OpId> = hi.descend.iter().copied().filter(|&op| is_pair(self, op)).collect();
        let other_hi = hi.descend.iter().any(|&op| !is_pair(self, op));
        let other_lo = lo.descend.iter().any(|&op| !is_pair(self, op));
        for &op in &piece_list {
            self.op_remove_input(op, 1);
            self.op_clear_inputs(op);
        }
        let sub_hi = if other_hi { Some(self.combine_split(vn_hi, u64::from(lo.size))?) } else { None };
        let sub_lo = if other_lo { Some(self.combine_split(vn_lo, 0)?) } else { None };
        self.delete_varnode(vn_hi);
        self.delete_varnode(vn_lo);
        let in_vn = self.new_varnode(hi.size + lo.size, lo.space, first.offset);
        let in_vn = self.set_input_varnode(in_vn, arch)?;
        for &op in &piece_list {
            self.op_set_input(op, in_vn, 0)?;
            self.op_set_opcode(op, Opcode::Copy);
        }
        for sub in [sub_hi, sub_lo].into_iter().flatten() {
            self.op_insert_input(sub, in_vn, 0)?;
        }
        Ok(())
    }

    /// The SUBPIECE of `combineInputVarnodes` replacing the other reads of `vn` (input 0 set
    /// later): `vn`'s storage, written at the start of the first block.
    fn combine_split(&mut self, vn: VarnodeId, offset: u64) -> Result<OpId> {
        let bb = *self.blocks.list.first().ok_or_else(|| LowlevelError("no blocks".into()))?;
        let sub = self.new_op(Opcode::Subpiece, self.blocks.block(bb).start);
        let c = self.new_constant(4, offset);
        self.op_insert_input(sub, c, 0)?; // slot 1 once input 0 is inserted before it
        let (size, space, off) = (self.vn(vn).size, self.vn(vn).space, self.vn(vn).offset);
        let newvn = self.new_varnode_out(size, space, off, sub);
        self.op_insert_begin(sub, bb);
        self.total_replace(vn, newvn)?;
        Ok(sub)
    }

    /// Port of `Funcdata::totalReplaceConstant`: every read of `vn` reads the constant `val`; a
    /// marker reads one COPY of it made after `vn`'s definition (or at the function's start).
    pub(crate) fn total_replace_constant(&mut self, vn: VarnodeId, val: u64) -> Result<()> {
        let size = self.vn(vn).size;
        let uniq = self.uniq.ok_or_else(|| LowlevelError("no unique space".into()))?;
        let mut copy_out: Option<VarnodeId> = None;
        let readers = self.vn(vn).descend.to_vec();
        for op in readers {
            let slot = self.slot_of(op, vn).ok_or_else(|| LowlevelError("totalReplaceConstant: reader".into()))?;
            let newrep = if self.op(op).is_marker() {
                if let Some(c) = copy_out {
                    c
                } else {
                    let first = *self.blocks.list.first().ok_or_else(|| LowlevelError("no blocks".into()))?;
                    let def = self.vn(vn).def;
                    let addr = match def {
                        Some(d) => self.op(d).seq.addr,
                        None => self.blocks.block(first).start,
                    };
                    let copyop = self.new_op(Opcode::Copy, addr);
                    let out = self.new_unique_out(size, uniq, copyop);
                    let k = self.new_constant(size, val);
                    self.op_set_input(copyop, k, 0)?;
                    match def {
                        Some(d) => self.op_insert_after(copyop, d)?,
                        None => self.op_insert_begin(copyop, first),
                    }
                    copy_out = Some(out);
                    out
                }
            } else {
                self.new_constant(size, val)
            };
            self.op_set_input(op, newrep, slot)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// renormalizeJoinAddress on a join of two 8-byte registers (most significant first): the
    /// whole is the record, a half is its register, a range across both is the record of the
    /// cut pieces.
    #[test]
    fn join_ranges() {
        let mut fd = Funcdata::new(0);
        let rec = fd.join_pieces(vec![(4, 0x10, 8), (4, 0, 8)]).unwrap();
        assert_eq!(fd.renormalize_join(rec, 0, 16).unwrap(), (Space::Join, rec));
        assert_eq!(fd.renormalize_join(rec, 0, 8).unwrap(), (Space::Sleigh(4), 0));
        assert_eq!(fd.renormalize_join(rec, 8, 8).unwrap(), (Space::Sleigh(4), 0x10));
        assert_eq!(fd.renormalize_join(rec, 12, 4).unwrap(), (Space::Sleigh(4), 0x14));
        assert_eq!(fd.find_join_range(rec, 4, 8).unwrap(), None);
        let mid = fd.renormalize_join(rec, 4, 8).unwrap();
        assert_eq!(fd.joins[mid.1 as usize].pieces, vec![(4, 0x10, 4), (4, 4, 4)]);
        assert_eq!(fd.find_join_range(rec, 4, 8).unwrap(), Some(mid));
        assert!(fd.renormalize_join(rec, 12, 8).is_err());
    }

    /// findAddJoin: one piece with a logical size is a float extension, a record of its own per
    /// logical size; one piece without a logical size and several pieces with one are refused.
    #[test]
    fn float_extension_records() {
        let mut fd = Funcdata::new(0);
        let double = fd.find_add_join(vec![(4, 0x1100, 10)], 8).unwrap();
        let float = fd.find_add_join(vec![(4, 0x1100, 10)], 4).unwrap();
        assert_ne!(double, float);
        assert_eq!(fd.find_add_join(vec![(4, 0x1100, 10)], 8).unwrap(), double);
        assert!(fd.joins[double as usize].is_float_extension());
        assert_eq!(fd.joins[double as usize].unified, 8);
        assert_eq!(fd.renormalize_join(double, 0, 8).unwrap(), (Space::Join, double));
        assert!(fd.renormalize_join(double, 0, 4).is_err());
        assert!(fd.find_add_join(vec![(4, 0x1100, 10)], 0).is_err());
        assert!(fd.find_add_join(vec![(4, 8, 4), (4, 0, 4)], 8).is_err());
        let pair = fd.join_pieces(vec![(4, 8, 4), (4, 0, 4)]).unwrap();
        assert!(!fd.joins[pair as usize].is_float_extension());
    }

    /// createReplaceVarnode: the replacement has the data-type, and once highs are on the place of the
    /// original in its high variable.
    #[test]
    fn a_replacement_has_the_type() {
        let mut fd = Funcdata::new(0);
        let i4 = fd.types.base(4, super::super::types::Meta::Int);
        let old = fd.new_varnode(4, Space::Sleigh(4), 0x10);
        fd.vn_mut(old).ty = Some(i4);
        let new = super::super::variable::create_replace_varnode(&mut fd, old, false);
        assert_eq!((fd.vn(new).ty, fd.vn(new).offset), (Some(i4), 0x10));
        super::super::variable::set_high_level(&mut fd);
        let high = super::super::variable::assign_high(&mut fd, old);
        let new = super::super::variable::create_replace_varnode(&mut fd, old, true);
        assert_eq!((fd.vn(new).ty, fd.highs.of(new)), (Some(i4), high));
        assert_ne!(fd.highs.of(old), high);
    }
}
