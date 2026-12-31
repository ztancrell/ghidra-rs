//! Locked prototypes (stage S6): what `parse line extern` gives a function
//! (`FuncProto::setPieces`: input, output and model locked), parameter storage assigned by the
//! model (`ParamListStandard::assignMap`: the `<rule>`s of `ModelRule::assignAddress`, then
//! `assignAddressFallback` and `ParamEntry::getAddrBySlot`; the hidden return pointer), and the locked paths of the
//! actions that read a prototype: `ActionPrototypeTypes`, `ActionFuncLink` (`funcLinkInput`,
//! `funcLinkOutput`) and `FuncProto::characterizeAs*`/`possible*Param`.

use super::fspec::{
    AssignAction, Containment, FuncProto, ModelId, ModelRule, ParamActive, ParamEntry, ParamList, ProtoModel, Storage,
    TypeClass,
};
use super::funcdata::{CallId, Funcdata};
use super::infertypes::update_type;
use super::opcode::Opcode;
use super::types::{Meta, TypeFactory, TypeId};
use super::varnode::{Space, VarnodeId, VnFlags};
use super::{err, Arch, LowlevelError, Result};

/// A parameter or return value of a locked prototype (`ProtoParameter`).
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Param {
    pub(crate) name: String,
    /// none for a `void` output (`hasStorage`)
    pub(crate) storage: Option<Storage>,
    pub(crate) ty: TypeId,
    /// the parameter symbol's name lock (`ParameterPieces::namelock`; a record's `namelock`)
    pub(crate) name_locked: bool,
    /// `isHiddenReturn`: the pointer to where the return value goes
    pub(crate) hidden_ret: bool,
}

/// The locked part of a prototype: every parameter and the model are locked (`setInputLock`,
/// `setModelLock`); no inputs is `voidinputlock`. The output is locked too (`setOutputLock`) but for
/// what Java saves of a function that returns nothing (`output_locked`).
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Locked {
    pub(crate) inputs: Vec<Param>,
    pub(crate) output: Param,
    pub(crate) dotdotdot: bool,
    /// `ParameterBasic::isSizeTypeLocked` of the output: locked with an unknown data-type
    /// (`setTypeLock`), so `ActionOutputPrototype` may retype it (`overrideSizeLockType`) and a
    /// restart resets it (`resetSizeLockType`)
    pub(crate) output_size_locked: bool,
    /// `isOutputLocked`. Without it `output` is a `void` nothing reads, and the return value is recovered.
    /// Decompiler Parameter ID leaves it out of a function that returns nothing (`COMMIT_NO_VOID`)
    pub(crate) output_locked: bool,
}

/// A type-locked local variable on the stack: what `IfcMapaddress` makes in the scope of the
/// current function (`addSymbol`, then name- and type-locked), and what Ghidra commits for a
/// retyped local. The store's `local` record.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct LockedLocal {
    pub(crate) offset: u64,
    pub(crate) ty: TypeId,
    pub(crate) name: String,
}

/// The symbols of `fd.locked_locals` in the local scope, valid everywhere, and their entries
/// in the stack map. The scope keeps them over a restart in the C++; here `clear_analysis`
/// clears the scope and the function start makes them again.
pub(crate) fn local_symbols(fd: &mut Funcdata) -> Result<()> {
    use super::scope::{SymbolEntry, LOCAL};
    for l in fd.locked_locals.clone() {
        let size = fd.types.size(l.ty);
        let sym = match fd.symtab.find_first_by_name(LOCAL, &l.name) {
            Some(sym) => sym,
            None => {
                let uselimit = Default::default();
                let entry =
                    SymbolEntry { space: Space::Stack, offset: l.offset, size, uselimit, conflict: false, piece: None };
                let sym = fd.symtab.add_symbol(LOCAL, &l.name, Some(l.ty), None, Some(entry))?;
                fd.symtab.lock_symbol(&fd.types, sym, true, true);
                sym
            }
        };
        fd.localmap.add_locked_sym(l.offset, u64::from(size), false, sym);
    }
    Ok(())
}

/// The locked local of the function that `vn` maps to (a stack varnode exactly at it), as its
/// index in `fd.locked_locals`.
pub(crate) fn local_symbol(fd: &Funcdata, vn: VarnodeId) -> Option<usize> {
    let v = fd.vn(vn);
    if v.space != Space::Stack {
        return None;
    }
    fd.locked_locals.iter().position(|l| l.offset == v.offset && fd.types.size(l.ty) == v.size)
}

fn type_class(types: &TypeFactory, ty: TypeId) -> TypeClass {
    match types.meta(ty) {
        Meta::Float => TypeClass::Float,
        Meta::Ptr => TypeClass::Ptr,
        _ => TypeClass::General,
    }
}

/// Port of `ParamEntry::getAddrBySlot` (little-endian, left-justified, no reverse stack).
fn addr_by_slot(list: &ParamList, i: usize, slot: &mut i32, sz: i32, talign: i32) -> Option<Storage> {
    let e = &list.entries[i];
    if sz < e.minsize {
        return None;
    }
    if e.align == 0 {
        if *slot != 0 || sz > e.size {
            return None;
        }
        return Some(match &e.storage {
            Storage::Space { space, offset, .. } => Storage::Space { space: *space, offset: *offset, size: sz as u32 },
            Storage::Stack { offset, .. } => Storage::Stack { offset: *offset, size: sz as u32 },
            Storage::Join(p) => Storage::Join(p.clone()),
            Storage::FloatExt { .. } => return None,
        });
    }
    if talign > e.align {
        let tmp = (*slot * e.align) % talign;
        if tmp != 0 {
            *slot += (talign - tmp) / e.align;
        }
    }
    let used = (sz + e.align - 1) / e.align;
    if *slot + used > e.size / e.align {
        return None;
    }
    let off = u64::from((*slot * e.align) as u32);
    *slot += used;
    Some(match &e.storage {
        Storage::Space { space, offset, .. } => Storage::Space { space: *space, offset: offset + off, size: sz as u32 },
        Storage::Stack { offset, .. } => Storage::Stack { offset: offset + off, size: sz as u32 },
        Storage::Join(_) | Storage::FloatExt { .. } => return None,
    })
}

/// Port of `ParamListStandard::assignAddressFallback` (fspec.cc:731-756; `matchExact` false):
/// `status` has the slots used of each group, -1 for a group taken up; an exclusive entry (one
/// without alignment) takes up all of its groups.
fn assign_fallback(
    list: &ParamList,
    types: &TypeFactory,
    class: TypeClass,
    ty: TypeId,
    status: &mut [i32],
) -> Result<Option<Storage>> {
    let (sz, talign) = (types.align_size(ty) as i32, types.alignment(ty).map_err(LowlevelError)? as i32);
    for (i, e) in list.entries.iter().enumerate() {
        let grp = list.group(i);
        if status[grp] < 0 || (class != e.class && e.class != TypeClass::General) {
            continue;
        }
        let Some(st) = addr_by_slot(list, i, &mut status[grp], sz, talign) else { continue };
        if e.align == 0 {
            e.groups.iter().for_each(|&g| status[g] = -1);
        }
        return Ok(Some(st));
    }
    Ok(None)
}

/// What the error of a model that has no place for a data-type starts with (`ParamUnassignedError`):
/// the model fails there, not this port.
pub(crate) const UNASSIGNED: &str = "Cannot assign ";

/// A return value or parameter with its storage (`ParameterPieces`).
struct Piece {
    /// none for a `void` output
    storage: Option<Storage>,
    ty: TypeId,
    /// `ParameterPieces::hiddenretparm`
    hidden_ret: bool,
}

/// What `assignAddress` answers (`AssignAction`'s response codes, modelrules.hh).
enum Response {
    /// `success`: the storage and the data-type in it (a pointer, for one passed by reference)
    Success(Storage, TypeId),
    Fail,
    /// `hiddenret_specialreg`; with `void`, `hiddenret_specialreg_void`
    HiddenRet {
        void: bool,
    },
}

/// The storage a model gives a prototype (`ProtoModel::assignParameterStorage`).
struct Assigner<'a> {
    model: &'a ProtoModel,
    types: &'a mut TypeFactory,
    /// the address size of the stack pointer's space (`getSpacebase`)
    ptr_size: u32,
}

impl Assigner<'_> {
    /// The filter of a rule: `SizeRestrictedFilter::filter`, `MetaTypeFilter::filter` and the
    /// first test of `HomogeneousAggregate::filter` (modelrules.cc:331-352, 398-403, 471-476).
    fn rule_takes(&self, r: &ModelRule, ty: TypeId) -> Result<bool> {
        let (meta, size) = (self.types.meta(ty), self.types.size(ty));
        let takes = match r.meta.as_deref() {
            None => true,
            Some("float") => meta == Meta::Float,
            Some("struct") => meta == Meta::Struct,
            Some("union") => meta == Meta::Union,
            Some(_) if !matches!(meta, Meta::Array | Meta::Struct) => false,
            Some(n) => return self.unported(&format!("the filter {n}")), // PrimitiveExtractor
        };
        Ok(takes && if r.sizes.is_empty() { (r.minsize..=r.maxsize).contains(&size) } else { r.sizes.contains(&size) })
    }

    fn unported<T>(&self, what: &str) -> Result<T> {
        err(format!(
            "prototype model {}: storage assigned by <rule> (ModelRule::assignAddress): {what} is not ported",
            self.model.name
        ))
    }

    /// Port of `ParamListStandard::assignAddress` (fspec.cc:768-787): the first rule that does not
    /// fail decides (`ModelRule::assignAddress`, modelrules.cc:1795-1818), else the fallback.
    fn assign_address(&mut self, list: &ParamList, ty: TypeId, status: &mut [i32]) -> Result<Response> {
        for r in &list.rules {
            if !self.rule_takes(r, ty)? {
                continue;
            }
            if let Some(part) = &r.unported {
                return self.unported(part);
            }
            match r.action {
                AssignAction::HiddenReturn { voidlock } => return Ok(Response::HiddenRet { void: voidlock }),
                AssignAction::ConvertToPointer => {
                    // ConvertToPointer::assignAddress (modelrules.cc:821-835), on a copy of the
                    // status that counts only when the rule succeeds
                    let (pointer, mut used) = (self.pointer(ty), status.to_vec());
                    match self.assign_address(list, pointer, &mut used)? {
                        Response::Fail => {}
                        found => {
                            status.copy_from_slice(&used);
                            return Ok(found);
                        }
                    }
                }
                _ => return self.unported("the action"), // has an `unported` part
            }
        }
        let st = assign_fallback(list, self.types, type_class(self.types, ty), ty, status)?;
        Ok(st.map_or(Response::Fail, |st| Response::Success(st, ty)))
    }

    fn pointer(&mut self, ty: TypeId) -> TypeId {
        self.types.pointer(self.ptr_size, ty, 1)
    }

    /// Port of `ParamListStandardOut::assignMap` (fspec.cc:1561-1603): the output, and for a value
    /// without storage of its own the hidden parameter: its data-type and whether it takes the
    /// storage of the class `hiddenret`.
    fn output(&mut self, ty: TypeId) -> Result<(Piece, Option<(TypeId, bool)>)> {
        let piece = |storage, ty| Piece { storage, ty, hidden_ret: false };
        if self.types.meta(ty) == Meta::Void {
            return Ok((piece(None, ty), None));
        }
        let list = &self.model.output;
        let mut status = vec![0; list.num_groups()];
        let (special, void) = match self.assign_address(list, ty, &mut status)? {
            Response::Success(st, ty) => return Ok((piece(Some(st), ty), None)),
            Response::Fail => (false, false), // hiddenret_ptrparam
            Response::HiddenRet { void } => (true, void),
        };
        let pointer = self.pointer(ty);
        let out = if void {
            piece(None, self.types.base(0, Meta::Void))
        } else {
            match self.assign_address(list, pointer, &mut status)? {
                Response::Success(st, ty) => piece(Some(st), ty),
                _ => return err(format!("{UNASSIGNED}return value as a pointer")),
            }
        };
        Ok((out, Some((pointer, special))))
    }

    /// Port of `ProtoModel::assignParameterStorage` (fspec.cc:2416-2443) with the
    /// `HiddenReturnAction` every model has (modelrules.cc:1861-1903): the output, then the inputs,
    /// the hidden return pointer the first of them, or the second after `this`.
    fn parameter_storage(&mut self, output: TypeId, inputs: &[TypeId]) -> Result<(Piece, Vec<Piece>)> {
        let model = self.model;
        let (out, hidden) = self.output(output)?;
        let list = &model.input;
        let mut status = vec![0; list.num_groups()];
        let mut pieces = Vec::new();
        for (ty, hidden) in hidden.iter().map(|&(t, h)| (t, Some(h))).chain(inputs.iter().map(|&t| (t, None))) {
            let found = if hidden == Some(true) {
                assign_fallback(list, self.types, TypeClass::HiddenRet, ty, &mut status)?.map(|st| (st, ty))
            } else {
                match self.assign_address(list, ty, &mut status)? {
                    Response::Success(st, ty) => Some((st, ty)),
                    Response::Fail | Response::HiddenRet { .. } => None,
                }
            };
            let Some((st, ty)) = found else {
                return err(format!("{UNASSIGNED}parameter address for {}", self.types.print_raw(ty)));
            };
            pieces.push(Piece { storage: Some(st), ty, hidden_ret: hidden.is_some() });
        }
        // HiddenReturnAction::applyAfter: `swapMarkup` leaves the storage where it is
        if let [first, second, ..] = &mut pieces[..] {
            if first.hidden_ret && list.this_before_ret && model.has_this() {
                std::mem::swap(&mut first.storage, &mut second.storage);
                std::mem::swap(first, second);
                for p in [first, second] {
                    let size = self.types.align_size(p.ty);
                    if let Some(Storage::Space { size: s, .. } | Storage::Stack { size: s, .. }) = &mut p.storage {
                        *s = size;
                    }
                }
            }
        }
        Ok((out, pieces))
    }
}

/// Port of `FuncProto::setPieces` for a `parse line extern` declaration (`updateAllTypes`,
/// fspec.cc:4125-4160): storage from the model, everything locked. A parameter without storage is
/// an error here, where the C++ goes on with `error_inputparam`.
pub(crate) fn lock_prototype(
    arch: &mut Arch,
    model: Option<&str>,
    output: (String, TypeId),
    inputs: Vec<(String, TypeId)>,
    dotdotdot: bool,
) -> Result<FuncProto> {
    let ptr_size = arch.spec.stack_pointer.2;
    let Arch { spec, types, .. } = arch;
    let models = &spec.models;
    let id: ModelId = match model {
        Some(n) => models.find(n)?,
        None => models.default,
    };
    let model = models.get(id);
    // lean: `ParamEntry::getAddrBySlot` right-justifies in a big-endian list, `addr_by_slot` does
    // not. Upgrade: port it with a big-endian target whose rules are ported
    if model.input.big_endian && !(model.input.rules.is_empty() && model.output.rules.is_empty()) {
        return err(format!(
            "prototype model {}: storage assigned by <rule> (ModelRule::assignAddress) on a big-endian target is not ported",
            model.name
        ));
    }
    let mut proto = FuncProto::default();
    proto.set_model(models, id);
    proto.unread = inputs.iter().chain([&output]).find_map(|p| types.alignment(p.1).err());
    if proto.unread.is_some() {
        return Ok(proto);
    }
    let (names, tys): (Vec<_>, Vec<_>) = inputs.into_iter().unzip();
    let (out, pieces) = Assigner { model, types, ptr_size }.parameter_storage(output.1, &tys)?;
    let mut names = names.into_iter();
    let inputs = pieces
        .into_iter()
        .map(|Piece { storage, ty, hidden_ret }| {
            let name = if hidden_ret { "rethidden".into() } else { names.next().unwrap_or_default() };
            Param { name, storage, ty, name_locked: false, hidden_ret }
        })
        .collect();
    proto.model_locked = true;
    proto.locked = Some(Box::new(Locked {
        inputs,
        output_size_locked: types.meta(out.ty) == Meta::Unknown,
        output_locked: true,
        output: Param { name: output.0, storage: out.storage, ty: out.ty, name_locked: false, hidden_ret: false },
        dotdotdot,
    }));
    Ok(proto)
}

/// The varnode location of a storage: a SLEIGH space or the stack, or a join made in `fd`.
pub(crate) fn location(fd: &mut Funcdata, st: &Storage) -> Result<(Space, u64, u32)> {
    Ok(match st {
        Storage::Space { space, offset, size } => (Space::Sleigh(*space), *offset, *size),
        Storage::Stack { offset, size } => (Space::Stack, *offset, *size),
        Storage::Join(p) => {
            let size = p.iter().map(|x| x.2).sum();
            (Space::Join, fd.join_pieces(p.clone())?, size)
        }
        // the varnode has the logical size (`JoinRecord::getUnified`)
        Storage::FloatExt { piece, logical } => (Space::Join, fd.find_add_join(vec![*piece], *logical)?, *logical),
    })
}

/// Port of `Address::justifiedContain(sz, addr, size, false)` (little-endian) and
/// `containedBy`, between a storage and a varnode range.
pub(crate) fn containment(st: &Storage, space: Space, off: u64, size: u32) -> Containment {
    let (s, base, sz) = match st {
        Storage::Space { space, offset, size } => (Space::Sleigh(*space), *offset, *size),
        Storage::Stack { offset, size } => (Space::Stack, *offset, *size),
        Storage::Join(_) | Storage::FloatExt { .. } => return Containment::None,
    };
    if s != space {
        return Containment::None;
    }
    if off >= base && off - base + u64::from(size) <= u64::from(sz) {
        return if off == base { Containment::ContainsJustified } else { Containment::ContainsUnjustified };
    }
    if base >= off && base - off + u64::from(sz) <= u64::from(size) {
        return Containment::ContainedBy;
    }
    Containment::None
}

impl Locked {
    /// Port of `FuncProto::characterizeAsOutput` for a locked output.
    pub(crate) fn characterize_output(&self, space: Space, off: u64, size: u32) -> Containment {
        self.output.storage.as_ref().map_or(Containment::None, |st| containment(st, space, off, size))
    }

    /// Port of `FuncProto::characterizeAsInputParam` for locked inputs; `None` when the model
    /// decides (varargs).
    pub(crate) fn characterize_input(&self, space: Space, off: u64, size: u32) -> Option<Containment> {
        if self.dotdotdot {
            return None;
        }
        let (mut contains, mut contained) = (false, false);
        for p in &self.inputs {
            match p.storage.as_ref().map(|st| containment(st, space, off, size)) {
                Some(Containment::ContainsJustified) => return Some(Containment::ContainsJustified),
                Some(Containment::ContainsUnjustified) => contains = true,
                Some(Containment::ContainedBy) => contained = true,
                _ => {}
            }
        }
        Some(if contains {
            Containment::ContainsUnjustified
        } else if contained {
            Containment::ContainedBy
        } else {
            Containment::None
        })
    }

    /// Port of `FuncProto::possibleInputParam` for locked inputs (`None`: ask the model).
    pub(crate) fn possible_input(&self, space: Space, off: u64, size: u32) -> Option<bool> {
        (!self.dotdotdot).then(|| {
            self.inputs.iter().any(|p| {
                p.storage.as_ref().is_some_and(|st| containment(st, space, off, size) == Containment::ContainsJustified)
            })
        })
    }
}

/// The locked part of `fd`'s own prototype at `ActionPrototypeTypes`: return values in the
/// output storage on every RETURN (typed, locked) and the parameters as inputs. Returns whether
/// the output is locked (no return value is recovered then).
pub(crate) fn prototype_types(fd: &mut Funcdata, arch: &Arch) -> Result<bool> {
    let Some(locked) = fd.proto.locked.clone() else { return Ok(false) };
    if let Some(st) = &locked.output.storage {
        let rets = fd.ops_created_with(Opcode::Return);
        for op in rets {
            if fd.op(op).is_dead() || fd.op(op).halt.is_some() {
                continue;
            }
            let (space, off, size) = location(fd, st)?;
            let vn = fd.new_varnode(size, space, off);
            let slot = fd.op(op).ins.len();
            fd.op_insert_input(op, vn, slot)?;
            update_type(fd, vn, locked.output.ty, true, true);
        }
    }
    for p in &locked.inputs {
        let Some(st) = &p.storage else { continue };
        let (space, off, size) = location(fd, st)?;
        let vn = fd.new_varnode(size, space, off);
        let vn = fd.set_input_varnode(vn, arch)?;
        fd.vn_set(vn, VnFlags::LOCKED_INPUT);
        // the parameter symbol of the local scope types it (setSymbolProperties)
        update_type(fd, vn, p.ty, true, true);
    }
    param_symbols(fd, arch, &locked)?;
    Ok(locked.output_locked)
}

/// `ProtoStoreSymbol::setInput` (fspec.cc:3143-3179) for the locked parameters: each is a
/// category-0 symbol of the local scope, type-locked (name-locked as its record says), valid
/// everywhere where the scope owns its storage (`discoverScope`), else at the restricted use
/// point just before the entry; then `FuncProto::updateThisPointer` (fspec.cc:3567-3579). The
/// scope keeps them over a restart in the C++ (they are locked); here `clear_analysis` clears
/// the scope, so they are made again when there are none.
fn param_symbols(fd: &mut Funcdata, arch: &Arch, locked: &Locked) -> Result<()> {
    use super::scope::{SymbolEntry, UseLimit, LOCAL};
    if !fd.symtab.category(LOCAL, 0).is_empty() {
        return Ok(());
    }
    for (i, p) in locked.inputs.iter().enumerate() {
        let Some(st) = &p.storage else { continue };
        let (space, offset, size) = location(fd, st)?;
        let uselimit = if space == Space::Stack && fd.localmap.in_scope(offset, size) {
            UseLimit::default()
        } else {
            let code = Space::Sleigh(arch.sleigh.code_space());
            let at = fd.entry.wrapping_sub(1);
            UseLimit(vec![(code, at, at)])
        };
        let entry = SymbolEntry { space, offset, size, uselimit, conflict: false, piece: None };
        let sym = fd.symtab.add_symbol(LOCAL, &p.name, Some(p.ty), None, Some(entry))?;
        fd.symtab.set_category(sym, 0, i as u32);
        fd.symtab.lock_symbol(&fd.types, sym, true, p.name_locked);
        if space == Space::Stack {
            // an entry of the stack map (`maptable`), whatever its use point
            fd.localmap.add_locked_sym(offset, u64::from(size), true, sym);
        }
    }
    if arch.spec.models.get(fd.proto.model.unwrap_or(arch.spec.models.default)).has_this() {
        // `this` comes after a hidden return pointer that is the first parameter
        let this = usize::from(locked.inputs.first().is_some_and(|p| p.hidden_ret));
        if let Some(&sym) = fd.symtab.category(LOCAL, 0).get(this) {
            fd.symtab.set_this_pointer(sym);
        }
    }
    Ok(())
}

/// The locked parameter of the function that `vn` maps to (`Varnode::getSymbolEntry` in the
/// local scope, whose only symbols are the locked parameters), as its index. A stack parameter's
/// entry is address-tied, so every varnode exactly at it maps to it; a register parameter's
/// holds at the entry only, so its input varnode does (`SymbolEntry::inUse`). A `join`
/// parameter is not looked for.
pub(crate) fn param_symbol(fd: &Funcdata, vn: VarnodeId) -> Option<usize> {
    let v = fd.vn(vn);
    fd.proto.locked.as_ref()?.inputs.iter().position(|p| match p.storage {
        Some(Storage::Stack { offset, size }) => v.space == Space::Stack && v.offset == offset && v.size == size,
        Some(Storage::Space { space, offset, size }) => {
            v.has(VnFlags::LOCKED_INPUT) && v.space == Space::Sleigh(space) && v.offset == offset && v.size == size
        }
        _ => false,
    })
}

/// Port of `funcLinkInput`/`funcLinkOutput` for a call with a locked prototype. Returns false
/// for an unlocked one (the caller runs the unlocked path).
pub(crate) fn func_link(fd: &mut Funcdata, arch: &Arch, c: CallId) -> Result<bool> {
    let Some(locked) = fd.call(c).proto.locked.clone() else { return Ok(false) };
    let varargs = locked.dotdotdot;
    let op = fd.call(c).op;
    let model = fd.call(c).proto.model;
    let mut spacebase = model.is_some_and(|m| arch.spec.models.get(m).input.has_stack());
    // a varargs call marks no stack parameter as the placeholder: it gets its own
    let mut setplaceholder = varargs;
    let spec = &arch.spec;
    let uniq = arch.sleigh.uniq_space();
    // the trials activeinput holds for a locked call: one per parameter with storage, marked
    // active (checkCallDoubleUse reads them); the recovery is on (initActiveInput) only for
    // varargs, whose fixed arguments keep their position
    let delay = model.map_or(0, |m| arch.spec.models.get(m).input.max_delay());
    let mut trials = ParamActive::subcall(if varargs { delay } else { 0 });
    for (i, p) in locked.inputs.iter().enumerate() {
        if let Some(st) = &p.storage {
            let (space, off, size) = location(fd, st)?;
            trials.register_trial(space, off, size);
            if let Some(t) = trials.trials.last_mut() {
                t.mark_active();
                if varargs {
                    t.fixed_position = i as i32;
                }
            }
        }
        let slot = fd.op(op).ins.len();
        let vn: VarnodeId = match &p.storage {
            None => {
                let size = fd.types.size(p.ty);
                fd.new_constant(size, 0)
            }
            Some(Storage::Stack { offset, size }) => {
                let v = fd.op_stack_load(spec.stack_pointer, arch.stack_segment(), uniq, *offset, *size, op, None)?;
                if !setplaceholder {
                    // funcLinkInput: the first stack parameter is marked, not made the
                    // placeholder slot
                    setplaceholder = true;
                    fd.vn_set(v, VnFlags::SPACEBASE_PLACEHOLDER);
                    spacebase = false;
                }
                v
            }
            Some(Storage::Join(_)) => {
                return err("a locked join parameter of a call: not implemented in ghidra-rs yet")
            }
            Some(st) => {
                let (space, off, size) = location(fd, st)?;
                fd.new_varnode(size, space, off)
            }
        };
        fd.op_insert_input(op, vn, slot)?;
    }
    if varargs {
        fd.call_mut(c).active_input = Some(trials);
    } else {
        fd.call_mut(c).kept_input = Some(trials);
    }
    if spacebase {
        super::action::create_placeholder(fd, arch, c)?;
    }
    // funcLinkOutput (SLEIGH CALLs have no output to remove)
    if let Some(st) = &locked.output.storage {
        if matches!(st, Storage::Stack { .. }) {
            return err("a locked stack return value: not implemented in ghidra-rs yet");
        }
        // a storage the model assigned (`ParamEntry::getAddrBySlot`) makes no float extension
        // (`smallsize_floatext`, `constructFloatExtensionAddress`) yet; one of the facts is a
        // join the heritage extends (`Heritage::processJoins`)
        let model = arch.spec.models.get(model.unwrap_or(arch.spec.models.default));
        let extends = |e: &ParamEntry| match (&e.storage, st) {
            (Storage::Space { space: a, offset: x, .. }, Storage::Space { space: b, offset: y, size }) => {
                e.float_ext && (a, x) == (b, y) && e.size as u32 != *size
            }
            _ => false,
        };
        if type_class(&fd.types, locked.output.ty) == TypeClass::Float && model.output.entries.iter().any(extends) {
            return err("a locked float return value needing an extension: not implemented in ghidra-rs yet");
        }
        if fd.types.meta(locked.output.ty) == Meta::Bool {
            fd.op_mut(op).flags.set(super::op::OpFlags::CALCULATED_BOOL);
        }
        let (space, off, size) = location(fd, st)?;
        fd.new_varnode_out(size, space, off, op);
    }
    if !locked.output_locked {
        // funcLinkOutput of an unlocked output: initActiveOutput
        let delay = model.map_or(0, |m| arch.spec.models.get(m).output.max_delay());
        fd.call_mut(c).active_output = Some(ParamActive::subcall(delay));
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    const DECLS: &str =
        "struct s3 { char a; char b; char c; }; struct s8 { int4 a; int4 b; }; struct s12 { int4 a; int4 b; int4 c; };";

    /// The storage and data-type of the output and the inputs `decl` gets under the real
    /// x86-64-win.cspec, as `<register>:<size> <type>`; a stack parameter as `stack<offset>`.
    fn pieces(decl: &str) -> (String, Vec<String>) {
        let path = crate::lang::x86::X86_64_WIN.sla_path();
        let cspec = std::fs::read_to_string(path.with_file_name("x86-64-win.cspec")).unwrap();
        let sleigh = crate::sleigh::Sleigh::load(&path).unwrap();
        let mut arch = Arch::new(sleigh, crate::analysis::Image::default(), &cspec).unwrap();
        for d in DECLS.split_inclusive("};") {
            crate::decomp::parse_line(&mut arch, d.trim(), &|_| None).unwrap();
        }
        let l = crate::decomp::parse_proto(&mut arch, decl).unwrap().locked.unwrap();
        let (_, regs) = crate::decomp::cspec::tests::windows_spec();
        let show = |p: &Param| match p.storage {
            None => "none".to_string(),
            Some(Storage::Stack { offset, size }) => format!("stack{offset}:{size}"),
            Some(Storage::Space { space, offset, size }) => {
                let names = ["RAX", "RCX", "RDX", "R8", "R9", "XMM0_Qa", "XMM1_Qa", "XMM2_Qa", "XMM3_Qa"];
                let name = names.iter().find(|&&n| (regs[n].0, regs[n].1) == (space, offset)).unwrap();
                format!("{name}:{size} {}", arch.types.print_raw(p.ty)).trim_end().to_string()
            }
            _ => panic!("{p:?}"),
        };
        (show(&l.output), l.inputs.iter().map(show).collect())
    }

    /// The parameters `(int, double, int, double)` lie in RCX, XMM1, R8 and XMM3, one position each;
    /// a fifth goes to the stack, above the return address and the 32 bytes of the four.
    #[test]
    fn a_locked_parameter_takes_up_its_position() {
        let (out, ins) = pieces("int4 f(int4 a, float8 b, int4 c, float8 d, int4 e)");
        assert_eq!(out, "RAX:4 int4");
        assert_eq!(ins, ["RCX:4 int4", "XMM1_Qa:8 float8", "R8:4 int4", "XMM3_Qa:8 float8", "stack40:4"]);
        assert_eq!(pieces("float4 f(float4 a)"), ("XMM0_Qa:4 float4".into(), vec!["XMM0_Qa:4 float4".into()]));
    }

    /// `pointermax="8"` and the rule for 3, 5, 6 and 7 bytes: such a struct goes as a pointer.
    #[test]
    fn a_struct_goes_by_value_or_as_a_pointer() {
        let (_, ins) = pieces("void f(s12 a, s8 b, s3 c)");
        assert_eq!(ins, ["RCX:8 s12 *", "RDX:8 s8", "R8:8 s3 *"]);
    }

    /// A struct that RAX cannot return goes through a hidden first parameter; with `this`, the
    /// pointer is the second (`thisbeforeretpointer`).
    #[test]
    fn a_hidden_return_moves_the_parameters() {
        assert_eq!(pieces("s8 f(int4 a)"), ("RAX:8 s8".into(), vec!["RCX:4 int4".into()]));
        for s in ["s12", "s3"] {
            let (out, ins) = pieces(&format!("{s} f(int4 a, float8 b)"));
            assert_eq!(out, format!("RAX:8 {s} *"));
            assert_eq!(ins, [format!("RCX:8 {s} *"), "RDX:4 int4".into(), "XMM2_Qa:8 float8".into()]);
        }
        let (out, ins) = pieces("__thiscall s12 f(s8 *a, int4 b)");
        assert_eq!(out, "RAX:8 s12 *");
        assert_eq!(ins, ["RCX:8 s8 *", "RDX:8 s12 *", "R8:4 int4"]);
    }
}
