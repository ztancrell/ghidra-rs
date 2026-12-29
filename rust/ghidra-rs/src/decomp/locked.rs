//! Locked prototypes (stage S6): what `parse line extern` gives a function
//! (`FuncProto::setPieces`: input, output and model locked), parameter storage assigned by the
//! model (`ParamListStandard::assignMap`, the fallback assignment of `assignAddressFallback` and
//! `ParamEntry::getAddrBySlot`; x86's specs have no `<modelrule>`), and the locked paths of the
//! actions that read a prototype: `ActionPrototypeTypes`, `ActionFuncLink` (`funcLinkInput`,
//! `funcLinkOutput`) and `FuncProto::characterizeAs*`/`possible*Param`.

use super::fspec::{Containment, FuncProto, ModelId, ParamActive, ParamList, Storage, TypeClass};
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
}

/// The locked part of a prototype: every parameter, the output and the model are locked
/// (`setInputLock`, `setOutputLock`, `setModelLock`); no inputs is `voidinputlock`.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Locked {
    pub(crate) inputs: Vec<Param>,
    pub(crate) output: Param,
    pub(crate) dotdotdot: bool,
    /// `ParameterBasic::isSizeTypeLocked` of the output: locked with an unknown data-type
    /// (`setTypeLock`), so `ActionOutputPrototype` may retype it (`overrideSizeLockType`) and a
    /// restart resets it (`resetSizeLockType`)
    pub(crate) output_size_locked: bool,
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
fn assign(list: &ParamList, types: &TypeFactory, ty: TypeId, status: &mut [i32]) -> Result<Option<Storage>> {
    let class = type_class(types, ty);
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

/// Port of `FuncProto::setPieces` for a `parse line extern` declaration: storage from the
/// model (`assignParameterStorage`), everything locked.
pub(crate) fn lock_prototype(
    arch: &Arch,
    model: Option<&str>,
    output: (String, TypeId),
    inputs: Vec<(String, TypeId)>,
    dotdotdot: bool,
) -> Result<FuncProto> {
    let models = &arch.spec.models;
    let id: ModelId = match model {
        Some(n) => models.find(n)?,
        None => models.default,
    };
    let m = models.get(id);
    // ParamListStandard::assignAddress tries the model rules first (fspec.cc:778-782)
    if !m.input.rules.is_empty() || !m.output.rules.is_empty() {
        return err(format!(
            "prototype model {}: storage assigned by <rule> (ModelRule::assignAddress) is not ported",
            m.name
        ));
    }
    let types = &arch.types;
    let mut proto = FuncProto::default();
    proto.set_model(models, id);
    proto.unread = inputs.iter().chain([&output]).find_map(|p| types.alignment(p.1).err());
    if proto.unread.is_some() {
        return Ok(proto);
    }
    let out_storage = if types.meta(output.1) == Meta::Void {
        None
    } else {
        let mut status = vec![0; m.output.num_groups()];
        let st = assign(&m.output, types, output.1, &mut status)?;
        Some(st.ok_or_else(|| {
            LowlevelError("a return value passed through a hidden pointer: not implemented in ghidra-rs yet".into())
        })?)
    };
    let mut status = vec![0; m.input.num_groups()];
    let mut params = Vec::new();
    for (name, ty) in inputs {
        let st = assign(&m.input, types, ty, &mut status)?
            .ok_or_else(|| LowlevelError(format!("Cannot assign parameter address for {}", types.print_raw(ty))))?;
        params.push(Param { name, storage: Some(st), ty, name_locked: false });
    }
    proto.model_locked = true;
    proto.locked = Some(Box::new(Locked {
        inputs: params,
        output_size_locked: types.meta(output.1) == Meta::Unknown,
        output: Param { name: output.0, storage: out_storage, ty: output.1, name_locked: false },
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
    Ok(true)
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
    if arch.spec.models.get(fd.proto.model.unwrap_or(arch.spec.models.default)).name == "__thiscall" {
        if let Some(&first) = fd.symtab.category(LOCAL, 0).first() {
            fd.symtab.set_this_pointer(first);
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
        if matches!(st, Storage::Space { .. })
            && type_class(&fd.types, locked.output.ty) == TypeClass::Float
            && fd.types.size(locked.output.ty) != 10
        {
            return err("a locked float return value needing an extension: not implemented in ghidra-rs yet");
        }
        if fd.types.meta(locked.output.ty) == Meta::Bool {
            fd.op_mut(op).flags.set(super::op::OpFlags::CALCULATED_BOOL);
        }
        let (space, off, size) = location(fd, st)?;
        fd.new_varnode_out(size, space, off, op);
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A model with `<group>`s and no `<rule>` (x86-64-win.cspec's, its rules dropped): the
    /// parameters `(int, double, int, double)` lie in RCX, XMM1, R8 and XMM3, one position each.
    #[test]
    fn a_locked_parameter_takes_up_its_position() {
        let (_, regs) = crate::decomp::cspec::tests::windows_spec();
        let path = crate::lang::x86::X86_64_WIN.sla_path();
        let cspec = std::fs::read_to_string(path.with_file_name("x86-64-win.cspec")).unwrap();
        let sleigh = crate::sleigh::Sleigh::load(&path).unwrap();
        let mut arch = Arch::new(sleigh, crate::analysis::Image::default(), &cspec).unwrap();
        let default = arch.spec.models.default;
        let model = &mut arch.spec.models.list[default.0 as usize];
        model.input.rules.clear();
        model.output.rules.clear();
        let (int, double) = (arch.types.base(4, Meta::Int), arch.types.base(8, Meta::Float));
        let inputs = [int, double, int, double].map(|t| (String::new(), t)).to_vec();
        let proto = lock_prototype(&arch, None, (String::new(), int), inputs, false).unwrap();
        let got: Vec<_> = proto.locked.unwrap().inputs.into_iter().map(|p| p.storage.unwrap()).collect();
        let want = [("RCX", 4), ("XMM1_Qa", 8), ("R8", 4), ("XMM3_Qa", 8)].map(|(n, size)| Storage::Space {
            space: regs[n].0,
            offset: regs[n].1,
            size,
        });
        assert_eq!(got, want);
    }
}
