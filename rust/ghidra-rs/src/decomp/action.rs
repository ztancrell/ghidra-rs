//! The actions of `ActionDatabase::universalAction` (coreaction.cc) ported so far, in the tree
//! the `decompile` root action has them in (its groups leave out `normalizesetup` and
//! `funclinkoutonly`), run by the framework of [`super::actiontree`].
//!
//! Stage S2 ends at `paramdouble`, the first action of the main loop after `heritage`: it and
//! everything after it fail loudly, so a run stops at a `break start` up to `paramdouble`.

pub use super::actiontree::{ActionTree, Outcome};
use super::fspec::{ExtraPop, ParamActive};
use super::funcdata::CallId;
use super::op::{OpFlags, OpId};
use super::opcode::Opcode;
use super::printc::raw_offset;
use super::varnode::{Space, VarnodeId, VnFlags};
use super::{err, heritage, Arch, Funcdata, Result};

/// `universalAction` as the `decompile` root has it, with the groups in `disabled` switched
/// off (`option currentaction decompile <group> off`): the root `universal` (restart group,
/// once per function), its first actions, the repeating groups `fullloop`, `mainloop` and
/// `stackstall`, and the root's actions after `fullloop` to `stop` (ported through `mapglobals`, `namevars`, `setcasts` and
/// `finalstructure`, the tail; superseded: "`prototypewarnings` is not"). `oppool1` holds the
/// ported rules (`rules::OPPOOL1`) less those `togglerule` switched off (`rule:<name>` in
/// `disabled`); the actions named `action:<name>` there (`DECOMP_SKIP_ACTIONS`) are left out. An
/// action that is not ported fails when it runs with its group on, and so does a pool while a
/// rule that is not ported is on (`rules::pool::select`).
pub fn universal(disabled: &std::collections::HashSet<String>) -> ActionTree {
    tree(false, disabled)
}

/// The tree of [`universal`] for the `decompile` root, or (`jumptable`) for the `jumptable` root
/// that simplifies the partial function of jump-table recovery.
fn tree(jumptable: bool, disabled: &std::collections::HashSet<String>) -> ActionTree {
    use super::coreaction as c;
    let mut t = ActionTree::default();
    // the groups of the `decompile` root (ActionDatabase::buildDefaultGroups)
    const DECOMPILE: &[&str] = &[
        "base",
        "protorecovery",
        "protorecovery_a",
        "deindirect",
        "localrecovery",
        "deadcode",
        "typerecovery",
        "stackptrflow",
        "blockrecovery",
        "stackvars",
        "deadcontrolflow",
        "switchnorm",
        "cleanup",
        "splitcopy",
        "splitpointer",
        "merge",
        "dynamic",
        "casts",
        "analysis",
        "fixateglobals",
        "fixateproto",
        "constsequence",
        "bitfields",
        "segment",
        "returnsplit",
        "nodejoin",
        "doubleload",
        "doubleprecis",
        "unreachable",
        "subvar",
        "floatprecision",
        "conditionalexe",
    ];
    // the groups of the `jumptable` root
    const JUMPTABLE: &[&str] = &[
        "base",
        "noproto",
        "localrecovery",
        "deadcode",
        "stackptrflow",
        "stackvars",
        "analysis",
        "segment",
        "subvar",
        "normalizebranches",
        "conditionalexe",
    ];
    let groups = if jumptable { JUMPTABLE } else { DECOMPILE };
    let on = |g: &str| groups.contains(&g) && !disabled.contains(g);
    t.double_precis = on("doubleprecis");
    let rule_on = |rl: &super::rules::Rule| on(rl.group) && !disabled.contains(&format!("rule:{}", rl.name));
    let leaves = |t: &mut ActionTree, list: &[(&'static str, &str, super::actiontree::ApplyFn)]| -> Vec<_> {
        list.iter()
            .filter(|&&(name, g, f)| {
                // the jumptable root runs without its unported actions (`PARTIAL_SKIP`); once one
                // is ported it runs there too
                let unported = std::ptr::fn_addr_eq(f, not_ported as super::actiontree::ApplyFn);
                on(g)
                    && !disabled.contains(&format!("action:{name}"))
                    && !(jumptable && unported && PARTIAL_SKIP.contains(&name))
            })
            .map(|&(name, _, f)| t.leaf(name, f))
            .collect()
    };
    // the rules of the groups that are on, less those `togglerule` switched off ("rule:<name>")
    let pool1 = super::rules::select(super::rules::OPPOOL1, rule_on, !jumptable);
    let pool1 = t.pool("oppool1", pool1);
    let mut root = leaves(
        &mut t,
        &[
            ("start", "base", start as super::actiontree::ApplyFn),
            ("constbase", "base", constbase),
            ("normalizesetup", "normalanalysis", not_ported),
            ("defaultparams", "base", default_params),
            ("extrapopsetup", "base", extrapop_setup),
            ("prototypetypes", "protorecovery", prototype_types),
            ("funclink", "protorecovery", funclink),
            ("funclinkoutonly", "noproto", not_ported),
        ],
    );
    let mut stackstall = leaves(
        &mut t,
        &[
            // ActionLaneDivide (R3, `lanedivide.rs`). Superseded: until R3 it was the one action
            // not ported that did nothing instead of failing (group `base` cannot be switched off)
            ("lanedivide", "base", super::lanedivide::lane_divide),
            ("multicse", "analysis", c::multi_cse),
            ("shadowvar", "analysis", c::shadow_var),
            ("deindirect", "deindirect", c::deindirect),
            ("stackptrflow", "stackptrflow", c::stack_ptr_flow),
        ],
    );
    stackstall.insert(0, pool1);
    let stackstall = t.group("stackstall", stackstall, true);
    let mut mainloop = leaves(
        &mut t,
        &[
            ("unreachable", "base", unreachable),
            ("varnodeprops", "base", varnode_props),
            ("heritage", "base", heritage_pass),
            ("paramdouble", "protorecovery", super::rules::param_double),
            ("segmentize", "base", c::segmentize),
            ("internalstorage", "base", c::nothing),
            ("forcegoto", "blockrecovery", c::nothing),
            ("directwrite", "protorecovery_a", c::direct_write),
            ("directwrite", "protorecovery_b", not_ported),
            ("activeparam", "protorecovery", c::active_param),
            ("returnrecovery", "protorecovery", c::return_recovery),
            ("restrictlocal", "localrecovery", super::varmap::restrict_local),
            ("deadcode", "deadcode", c::dead_code),
            ("dynamicmapping", "dynamic", c::nothing),
            ("spacebase", "base", c::spacebase),
            // nonzeromask before infertypes, as the C++ orders them (coreaction.cc: ActionSpacebase
            // "must come before infertypes and nonzeromask"): propagateAcrossReturns reads the masks
            ("nonzeromask", "analysis", super::rules::nonzero_mask),
            ("infertypes", "typerecovery", super::infertypes::infer_types),
            ("restructure_varnode", "localrecovery", super::mapstate::restructure_varnode),
        ],
    );
    mainloop.push(stackstall);
    mainloop.extend(leaves(
        &mut t,
        &[
            ("redundbranch", "deadcontrolflow", c::redund_branch),
            ("blockstructure", "blockrecovery", super::structure::block_structure),
            ("constantptr", "typerecovery", super::infertypes::constant_ptr),
        ],
    ));
    // oppool2 (stage R5): the `typerecovery` pointer rules and the `stackvars` rules.
    // The `stackvars` rules are on in the jump-table partial function too, as in the C++
    // (superseded: "runs without the `stackvars` rules"; see [`jumptable_partial`]).
    let pool2 = super::rules::select(super::rules::OPPOOL2, rule_on, !jumptable);
    mainloop.push(t.pool("oppool2", pool2));
    mainloop.extend(leaves(
        &mut t,
        &[
            ("determinedbranch", "unreachable", c::determined_branch),
            ("unreachable", "unreachable", c::unreachable),
            ("nodejoin", "nodejoin", c::node_join),
            ("conditionalexe", "conditionalexe", super::condexe::conditional_exe),
            ("condconst", "analysis", super::condconst::conditional_const),
        ],
    ));
    let mainloop = t.group("mainloop", mainloop, true);
    let mut fullloop = vec![mainloop];
    for &(name, g, f) in &[
        ("likelytrash", "protorecovery", c::likely_trash as super::actiontree::ApplyFn),
        ("directwrite", "protorecovery_a", c::direct_write),
        ("directwrite", "protorecovery_b", not_ported),
        ("deadcode", "deadcode", c::dead_code),
        ("donothing", "deadcontrolflow", c::do_nothing),
        ("switchnorm", "switchnorm", super::jumptable::switch_norm),
        ("returnsplit", "returnsplit", super::returnsplit::return_split),
        ("unjustifiedparams", "protorecovery", c::unjustified_params),
        ("starttypes", "typerecovery", super::infertypes::start_types),
        ("activereturn", "protorecovery", c::active_return),
    ] {
        // `DECOMP_SKIP_ACTIONS` (`action:<name>`) applies here too, as `leaves` does
        if on(g) && !disabled.contains(&format!("action:{name}")) {
            // ActionDoNothing is rule_repeatapply
            fullloop.push(if name == "donothing" { t.leaf_repeat(name, f) } else { t.leaf(name, f) });
        }
    }
    root.push(t.group("fullloop", fullloop, true));
    root.extend(leaves(
        &mut t,
        &[
            ("mapped_local_sync", "localrecovery", super::mapstate::mapped_local_sync),
            // ActionStartCleanUp only records the varnode create index (`clean_up_index`), which
            // nothing ported reads
            ("startcleanup", "cleanup", c::nothing),
        ],
    ));
    let cleanup = super::rules::select(super::rules::CLEANUP, rule_on, !jumptable);
    root.push(t.pool("cleanup", cleanup));
    root.extend(leaves(
        &mut t,
        &[
            ("prefercomplement", "blockrecovery", super::blocktransform::prefer_complement),
            ("structuretransform", "blockrecovery", super::blocktransform::structure_transform),
            ("normalizebranches", "normalizebranches", not_ported),
            // stage S7 (`merge.rs`)
            ("assignhigh", "merge", super::merge::assign_high_action),
            ("mergerequired", "merge", super::merge::merge_required),
            ("markexplicit", "merge", super::merge::mark_explicit),
            ("markimplied", "merge", super::merge::mark_implied_action),
            ("mergemultientry", "merge", super::merge::merge_multi_entry),
            ("mergecopy", "merge", super::merge::merge_copy),
            ("dominantcopy", "merge", super::merge::dominant_copy),
            // ActionDynamicSymbols, as ActionDynamicMapping above: dynamic symbols come only from
            // console commands ghidra-rs does not have (`map hash`, `map equate`, `map unionfacet`)
            ("dynamicsymbols", "dynamic", c::nothing),
            ("markindirectonly", "merge", super::merge::mark_indirect_only),
            ("mergeadjacent", "merge", super::merge::merge_adjacent_action),
            ("mergetype", "merge", super::merge::merge_type),
            ("hideshadow", "merge", super::merge::hide_shadow),
            ("copymarker", "merge", super::merge::copy_marker),
            ("latedonothing", "blockrecovery", c::late_do_nothing),
            // the second instances: the same ActionBlockStructure (nothing to do once structured),
            // then the two transforms without op modifications
            ("blockstructure", "blockrecovery", super::structure::block_structure),
            ("prefercomplement", "blockrecovery", super::blocktransform::prefer_complement_no_mods),
            ("structuretransform", "blockrecovery", super::blocktransform::structure_transform_no_mods),
            ("outputprototype", "localrecovery", c::output_prototype),
            ("inputprototype", "fixateproto", c::input_prototype),
            ("mapglobals", "fixateglobals", c::map_globals),
            // ActionDynamicSymbols, as ActionDynamicMapping above: dynamic symbols come only from
            // console commands ghidra-rs does not have (`map hash`, `map equate`, `map unionfacet`)
            ("dynamicsymbols", "dynamic", c::nothing),
            ("namevars", "merge", super::namevars::name_vars),
            ("setcasts", "casts", super::cast::set_casts),
            ("finalstructure", "blockrecovery", super::finalstructure::final_structure),
            // ActionPrototypeWarnings has nothing to warn of: a dead-code delay override is made
            // only by the restart heritage.rs fails on, a parameter without storage fails in
            // locked.rs (`hasInputErrors`), no return value is assigned an error, and no model
            // is unknown (made only when a prototype is decoded from XML)
            ("prototypewarnings", "protorecovery", c::nothing),
            ("stop", "base", c::nothing),
        ],
    ));
    t.restart_group("universal", root);
    t
}

/// An action not ported yet: it fails when it runs (with its group on); `ActionTree::apply`
/// reports it by the name of the action it stands for.
pub(crate) fn not_ported(_: &mut Funcdata, _: &Arch) -> Result<i32> {
    err("action not implemented in ghidra-rs yet (milestone 3)")
}

/// The actions of the `jumptable` root's groups the partial function is simplified without while
/// they are not ported (an entry is skipped only as long as its leaf is `not_ported`; any other
/// unported action reached in the partial fails the table and is reported, `flow.rs`). One
/// of them can change which tables are recovered: `normalizebranches` (flips the CBRANCHs the
/// guards are read from). Superseded: "Three of them"; `restructure_varnode` (the partial runs
/// its port, `mapstate.rs`), `multicse`, `shadowvar`, `condconst` and `mapped_local_sync` were
/// entries until they were ported, and run in the partial.
const PARTIAL_SKIP: &[&str] = &[
    "funclinkoutonly",
    "normalizebranches",
    // stage S7: the last `localrecovery` action, after merging (not in the `jumptable` groups);
    // it only sets the output prototype's types, which no recovered address reads
    "outputprototype",
];

/// The `jumptable` root action (`buildDefaultGroups`: groups `base`, `noproto`, `analysis`, ...)
/// run on the partial function of jump-table recovery (`Funcdata::stageJumpTable`): the tree of
/// [`universal`] with the `jumptable` groups, every ported rule on (`togglerule` and `option
/// currentaction` reach only the `decompile` root), less the actions of [`PARTIAL_SKIP`].
/// `stack` false leaves out the `stackvars` rules (`RuleLoadVarnode`, `RuleStoreVarnode`), for
/// the partial function flow.rs falls back to when the stack heritage reaches a path not
/// ported; `jumptable::fold_constants` then folds the read-only loads. Superseded: "the rules
/// of later stages (R3 to R5, with `RuleLoadVarnode`) are missing from it".
/// `alias` false leaves out `ActionRestructureVarnode` and `RuleAliasUpdate`, for the partial
/// function flow.rs falls back to when they reach a path not ported (`mapstate.rs`). Every
/// action `DECOMP_SKIP_ACTIONS` names (console.rs) is left out too: the reference patch skips
/// an action by name in every root, so its partial function runs without it.
pub(crate) fn jumptable_partial(fd: &mut Funcdata, arch: &Arch, stack: bool, alias: bool) -> Result<()> {
    let mut off: std::collections::HashSet<String> = std::collections::HashSet::new();
    if !stack {
        off.extend(["rule:loadvarnode", "rule:storevarnode"].map(String::from));
    }
    if !alias {
        off.extend(["action:restructure_varnode", "rule:aliasupdate"].map(String::from));
    }
    if let Ok(skip) = std::env::var("DECOMP_SKIP_ACTIONS") {
        off.extend(skip.split(',').filter(|s| !s.is_empty()).map(|s| format!("action:{s}")));
    }
    match tree(true, &off).perform(fd, arch)? {
        super::actiontree::Outcome::Complete => Ok(()),
        super::actiontree::Outcome::Break(at) => err(format!("the jumptable action stopped at {at}")),
    }
}

/// `ActionStart`: `Funcdata::startProcessing`.
fn start(fd: &mut Funcdata, arch: &Arch) -> Result<i32> {
    fd.start_processing(arch)?;
    Ok(0)
}

/// `ActionHeritage`: one heritage pass. It counts no change.
fn heritage_pass(fd: &mut Funcdata, arch: &Arch) -> Result<i32> {
    heritage::heritage(fd, arch)?;
    Ok(0)
}

/// Port of `ActionConstbase::apply`: a COPY of each tracked register's value (x86: `DF = 0`) at
/// the start of the entry block. (The x86 models declare no `uponentry` injection.)
fn constbase(fd: &mut Funcdata, arch: &Arch) -> Result<i32> {
    let Some(&bb) = fd.blocks.list.first() else { return Ok(0) };
    let start = fd.blocks.block(bb).start;
    for &(space, off, size, val) in &arch.tracked {
        let op = fd.new_op(Opcode::Copy, start);
        fd.new_varnode_out(size, Space::Sleigh(space), off, op);
        let c = fd.new_constant(size, val);
        fd.op_set_all_input(op, &[c])?;
        fd.op_insert_begin(op, bb);
    }
    Ok(0)
}

/// Port of `ActionDefaultParams::apply`: each call without a model takes the callee's
/// prototype, evaluated with the `evalfp_called` model (else the default) unless its model is
/// locked; a call to an unknown function gets that model. (`insertPcode` injects only the
/// models' `uponreturn` p-code, which the x86 specs do not declare.)
fn default_params(fd: &mut Funcdata, arch: &Arch) -> Result<i32> {
    let models = &arch.spec.models;
    let evalfp = models.eval_called.unwrap_or(models.default);
    for i in 0..fd.qlst.len() {
        let c = fd.qlst[i];
        if fd.call(c).proto.model.is_some() {
            continue;
        }
        let callee = match fd.call(c).callee() {
            Some(e) => arch.callee_proto(&mut fd.types, e)?,
            None => None,
        };
        let proto = &mut fd.call_mut(c).proto;
        match callee {
            Some(f) => {
                proto.copy(&f);
                if !proto.model_locked && !proto.has_matching_model(evalfp) {
                    proto.set_model(models, evalfp);
                }
            }
            // FuncCallSpecs::setInternal (the void output type is not kept yet)
            None => proto.set_model(models, evalfp),
        }
    }
    Ok(0)
}

/// Port of `ActionExtraPopSetup::apply`: after a call whose stack effect is known,
/// `SP = SP + extrapop`; before one whose effect is unknown (the `__stdcall` default),
/// `SP = SP [] <call>`.
fn extrapop_setup(fd: &mut Funcdata, arch: &Arch) -> Result<i32> {
    let (space, off, size) = arch.spec.stack_pointer;
    let sp = Space::Sleigh(space);
    for i in 0..fd.qlst.len() {
        let c = fd.qlst[i];
        let call = fd.call(c).op;
        let addr = fd.op(call).seq.addr;
        match fd.call(c).proto.extrapop {
            ExtraPop::Known(0) => {}
            ExtraPop::Known(pop) => {
                let op = fd.new_op(Opcode::IntAdd, addr);
                fd.new_varnode_out(size, sp, off, op);
                let base = fd.new_varnode(size, sp, off);
                let amount = fd.new_constant(size, i64::from(pop) as u64);
                fd.op_set_all_input(op, &[base, amount])?;
                fd.op_insert_after(op, call)?;
            }
            ExtraPop::Unknown => {
                // newIndirect makes the iop varnode first, then the output and the base
                let op = fd.new_indirect(call)?;
                fd.new_varnode_out(size, sp, off, op);
                let base = fd.new_varnode(size, sp, off);
                fd.set_indirect_input(op, base)?;
                fd.op_insert_before(op, call)?;
            }
        }
    }
    Ok(0)
}

/// Port of `ActionPrototypeTypes::apply` for an unlocked prototype (the console locks none):
/// the function takes the `evalfp_current` model (else the default), and the indirect return
/// address leaves the RETURN ops (`return(#0x0)`), and return-value trials begin
/// (`initActiveOutput`; heritage registers them). x86-32's code space is not truncated,
/// and a merged model has no `this` pointer to prepare.
fn prototype_types(fd: &mut Funcdata, arch: &Arch) -> Result<i32> {
    let models = &arch.spec.models;
    let evalfp = models.eval_current.unwrap_or(models.default);
    if !fd.proto.model_locked && !fd.proto.has_matching_model(evalfp) {
        fd.proto.set_model(models, evalfp);
    }
    // the C++ walks the per-opcode RETURN list (creation order), which decides the constants'
    // create indices (high-variable ids, stage S7)
    for op in fd.ops_created_with(Opcode::Return) {
        if fd.op(op).is_dead() {
            continue;
        }
        let Some(&in0) = fd.op(op).ins.first() else { continue };
        if !fd.vn(in0).is_constant() {
            let size = fd.vn(in0).size;
            let c = fd.new_constant(size, 0);
            fd.op_set_input(op, c, 0)?;
        }
    }
    // the locked output and inputs (stage S6), else initActiveOutput
    if !super::locked::prototype_types(fd, arch)? {
        let delay = arch.spec.models.get(evalfp).output.max_delay();
        fd.active_output = Some(ParamActive::new(delay));
    }
    Ok(0)
}

/// Port of `ActionFuncLink::apply` for unlocked call prototypes: a call whose model passes
/// parameters on the stack gets the stack-pointer placeholder as its last input
/// (`funcLinkInput`, `FuncCallSpecs::createPlaceholder`); parameter and return trials begin
/// for every call (`initActiveInput`, `initActiveOutput`; heritage registers them). CALL ops from
/// SLEIGH never have an output for `funcLinkOutput` to remove.
fn funclink(fd: &mut Funcdata, arch: &Arch) -> Result<i32> {
    for i in 0..fd.qlst.len() {
        let c = fd.qlst[i];
        let model = fd.call(c).proto.model;
        let delays = model.map(|m| arch.spec.models.get(m)).map(|m| (m.input.max_delay(), m.output.max_delay()));
        let (din, dout) = delays.unwrap_or((0, 0));
        if super::locked::func_link(fd, arch, c)? {
            continue;
        }
        let call = fd.call_mut(c);
        call.active_input = Some(ParamActive::subcall(din));
        call.active_output = Some(ParamActive::subcall(dout));
        let Some(model) = model else { continue };
        if arch.spec.models.get(model).input.has_stack() {
            create_placeholder(fd, arch, c)?;
        }
    }
    Ok(0)
}

/// Port of `FuncCallSpecs::createPlaceholder`: a 1-byte LOAD at stack offset 0, appended to
/// the call's inputs; heritage later reads the stack offset at the call from it.
pub(crate) fn create_placeholder(fd: &mut Funcdata, arch: &Arch, c: CallId) -> Result<()> {
    let op = fd.call(c).op;
    let slot = fd.op(op).ins.len();
    let spec = &arch.spec;
    let uniq = arch.sleigh.uniq_space();
    let loadval = fd.op_stack_load(spec.stack_pointer, arch.stack_segment(), uniq, 0, 1, op, None)?;
    fd.op_insert_input(op, loadval, slot)?;
    fd.call_mut(c).stack_placeholder_slot = Some(slot);
    fd.vn_set(loadval, VnFlags::SPACEBASE_PLACEHOLDER);
    if let Some(a) = &mut fd.call_mut(c).active_input {
        a.set_placeholder_slot();
    }
    Ok(())
}

/// `ActionUnreachable` (`Funcdata::removeUnreachableBlocks`, cached check).
fn unreachable(fd: &mut Funcdata, arch: &Arch) -> Result<i32> {
    super::coreaction::unreachable(fd, arch)
}

/// The written branch of `Funcdata::fillinReadOnly`: the op `def` writes the read-only varnode
/// `vn`. A marker is only flagged; another op warns "Read-only address (...) is written" at
/// its address the first time it is seen, unless the varnode is address-forced and unread.
fn readonly_written(fd: &mut Funcdata, arch: &Arch, vn: VarnodeId, def: OpId) {
    let warned = fd.op(def).flags.has(OpFlags::WARNING);
    fd.op_mut(def).flags.set(OpFlags::WARNING);
    let (v, o) = (fd.vn(vn), fd.op(def));
    if warned || matches!(o.opc, Opcode::Indirect | Opcode::Multiequal) {
        return;
    }
    if !v.has(VnFlags::ADDRFORCE) || !v.descend.is_empty() {
        let (Space::Sleigh(s), addr) = (v.space, o.seq.addr) else { return };
        let sp = &arch.sleigh.spaces[s as usize];
        let msg = format!("Read-only address ({},{}) is written", sp.name, raw_offset(sp.size, v.offset));
        fd.warning(&msg, addr);
    }
}

/// Port of `ActionVarnodeProps::apply`: with `option readonly on`, each free read of read-only
/// memory becomes the constant the image holds there and each write of it warns
/// (`Funcdata::fillinReadOnly`). The rest of the action needs later passes (auto-live holds) or
/// masks that are all ones before heritage; volatile memory (x86 declares none) stops it.
///
/// The C++ walks the varnodes in location order (`beginLoc`: address, size, then creation for
/// free ones) and makes one constant per read; before heritage each free varnode has one
/// reader, so the reads are visited in that order and the constants made in it.
fn varnode_props(fd: &mut Funcdata, arch: &Arch) -> Result<i32> {
    // Funcdata::replaceVolatile: a varnode starting in a `<volatile>` range of the processor
    // spec (AARCH64.pspec: the system registers) that is written, or read by an op, becomes
    // the CALLOTHER of the volatile write or read user op, which keeps the access alive.
    // lean: not ported; an op with such a varnode stops the decompile loudly. Upgrade: the port
    for op in fd.blocks.ops().filter(|_| !arch.volatile.is_empty()) {
        let o = fd.op(op);
        for &vn in o.ins.iter().chain(o.out.iter()) {
            let v = fd.vn(vn);
            let Space::Sleigh(s) = v.space else { continue };
            let inside = |&(vs, first, last): &(u32, u64, u64)| vs == s && (first..=last).contains(&v.offset);
            if !v.is_annotation() && arch.volatile.iter().any(inside) {
                let name = arch.register_name(s, v.offset, v.size).map_or("?", |r| r.0);
                return err(format!("volatile memory ({name}): Funcdata::replaceVolatile is not ported"));
            }
        }
    }
    let mut changes = varnode_props_late(fd, arch)?;
    if !arch.readonly_propagate {
        return Ok(changes);
    }
    let ram = Space::Sleigh(arch.sleigh.code_space());
    let mut reads = Vec::new();
    for op in fd.blocks.ops() {
        for (slot, &vn) in fd.op(op).ins.iter().enumerate() {
            let v = fd.vn(vn);
            // a written read-only varnode only gets a warning
            if v.space == ram && v.def.is_none() && !v.is_annotation() && arch.is_readonly(v.offset, v.size) {
                reads.push((v.offset, v.size, vn.0, op, slot));
            }
        }
    }
    reads.sort_unstable_by_key(|r| (r.0, r.1, r.2));
    for (offset, size, _, op, slot) in reads {
        // larger than a uintb, or not loaded: the C++ leaves it (and clears its read-only flag)
        let mut bytes = [0u8; 8];
        let Some(buf) = bytes.get_mut(..size as usize) else { continue };
        if arch.fill_bytes(offset, buf).is_none() {
            continue;
        }
        // the bytes in the order of the space (funcdata_varnode.cc:697-710)
        let value = match arch.sleigh.big_endian {
            true => buf.iter().fold(0u64, |acc, &b| acc << 8 | u64::from(b)),
            false => buf.iter().rev().fold(0u64, |acc, &b| acc << 8 | u64::from(b)),
        };
        match fd.op(op).opc {
            // only the first input of an INDIRECT, which then becomes a COPY
            Opcode::Indirect => {
                let out = fd.op(op).out.map(|o| (fd.vn(o).space, fd.vn(o).offset));
                if slot != 0 || out == Some((ram, offset)) {
                    continue;
                }
                fd.op_remove_input(op, 1);
                fd.op_set_opcode(op, Opcode::Copy);
            }
            Opcode::Multiequal => continue,
            _ => {}
        }
        let c = fd.new_constant(size, value);
        fd.op_set_input(op, c, slot)?;
        changes += 1;
    }
    Ok(changes)
}

/// Port of `ActionVarnodeProps::handleExtendedZero`: the ops reading `vn`, a `zext(#0)` wider
/// than 8 bytes, become COPYs (of the other input, or of the zero).
fn handle_extended_zero(fd: &mut Funcdata, vn: VarnodeId) -> i32 {
    use Opcode::*;
    let mut changes = 0;
    let mut i = 0;
    while let Some(&subop) = fd.vn(vn).descend.get(i) {
        i += 1;
        let slot = fd.slot_of(subop, vn);
        let remove = match fd.op(subop).opc {
            IntAdd | IntOr | IntXor => slot,
            Int2comp => {
                fd.op_set_opcode(subop, Copy);
                changes += 1;
                continue;
            }
            IntLeft | IntRight | IntSright | IntDiv | IntSdiv | IntRem | IntSrem => {
                (fd.op(subop).ins.first() == Some(&vn)).then_some(1)
            }
            IntMult | IntAnd => slot.map(|s| 1 - s),
            _ => None,
        };
        let Some(r) = remove else { continue };
        fd.op_remove_input(subop, r);
        fd.op_set_opcode(subop, Copy);
        i = 0; // the descendants changed: from the first again
        changes += 1;
    }
    changes
}

/// The parts of `ActionVarnodeProps::apply` that act after dead code ran: an auto-live hold
/// (`lastChanceLoad`) is released unless its LOAD reads a constant address, and every read of a
/// varnode whose non-zero mask and consume mask share no bit is replaced by zero
/// (`totalReplaceConstant`; before `nonzeromask` first runs every mask is all ones, so only an
/// unconsumed varnode qualifies).
fn varnode_props_late(fd: &mut Funcdata, arch: &Arch) -> Result<i32> {
    let mut changes = 0;
    let pass = fd.heritage.pass();
    let ram = Space::Sleigh(arch.sleigh.code_space());
    for vn in fd.loc_all() {
        let v = fd.vn(vn);
        if v.is_annotation() || v.is_dead() {
            continue;
        }
        if v.has(VnFlags::AUTOLIVE_HOLD) {
            if pass > 0 {
                if let Some(d) = v.def.filter(|&d| fd.op(d).opc == Opcode::Load) {
                    let mut ptr = fd.op(d).ins[1];
                    if fd.vn(ptr).is_constant() {
                        continue;
                    }
                    if let Some(c) = fd.vn(ptr).def.filter(|&c| fd.op(c).opc == Opcode::Copy) {
                        ptr = fd.op(c).ins[0];
                        if fd.vn(ptr).is_constant() {
                            continue;
                        }
                    }
                }
                fd.vn_clear(vn, VnFlags::AUTOLIVE_HOLD);
                changes += 1;
            }
            continue;
        }
        // a written read-only varnode only gets a warning
        if let Some(d) = v.def.filter(|_| arch.readonly_propagate && v.space == ram) {
            if arch.is_readonly(v.offset, v.size) {
                readonly_written(fd, arch, vn, d);
                continue;
            }
        }
        // no bit that may be non-zero is consumed: every read becomes 0
        if fd.nzmask(vn) & v.consume == 0 && !v.is_constant() {
            if let Some(d) = v.def {
                let o = fd.op(d);
                if v.size > 8 {
                    // handleExtendedZero acts on a ZEXT of 0 only
                    let zext0 =
                        o.opc == Opcode::IntZext && fd.vn(o.ins[0]).is_constant() && fd.vn(o.ins[0]).offset == 0;
                    if zext0 {
                        changes += handle_extended_zero(fd, vn);
                    }
                    continue;
                }
                // a COPY of 0 is left to constant propagation
                if o.opc == Opcode::Copy && fd.vn(o.ins[0]).is_constant() && fd.vn(o.ins[0]).offset == 0 {
                    continue;
                }
            }
            if !fd.vn(vn).descend.is_empty() {
                fd.total_replace_constant(vn, 0)?;
                changes += 1;
            }
        }
    }
    Ok(changes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::{Image, Section};
    use crate::sleigh::Sleigh;

    /// mercs2's `__onexit` (0x9ee37a), rebuilt from its bytes, at `break start heritage` with
    /// the console's `fixup apply SEH_prolog4 __SEH_prolog4` and
    /// `fixup apply EH_epilog3 __SEH_epilog4`, its import slots mapped as external references in
    /// read-only `.rdata` and `option readonly on`, against decomp_dbg's output for the same
    /// script on the whole binary. Covers call fixups (their temporaries and op order), the
    /// read-only lookup skipping external-reference slots, and placeholders on direct and
    /// indirect calls.
    fn arch(img: Image) -> Arch {
        let path = Sleigh::sla_path("x86");
        assert!(path.exists(), "{} is missing: run rust/build-sla.sh first", path.display());
        let cspec = std::fs::read_to_string(path.with_file_name("x86win.cspec")).unwrap();
        Arch::new(Sleigh::load(&path).unwrap(), img, &cspec).unwrap()
    }

    fn section(name: &str, exec: bool, addr: u32, data: Vec<u8>) -> Section {
        Section { name: name.into(), exec, readonly: true, zero_tail: 0, addr: addr.into(), data }
    }

    fn raw_at_heritage(arch: &Arch, entry: u64) -> String {
        let mut fd = Funcdata::new(entry);
        let mut t = universal(&Default::default());
        t.set_break_start("heritage").unwrap();
        let brk = t.perform(&mut fd, arch).unwrap();
        assert_eq!(brk, Outcome::Break("universal:fullloop:mainloop:heritage start".into()));
        crate::decomp::print_raw(&fd, arch).unwrap()
    }

    /// 16-bit real mode (`x86:LE:16:Real Mode:default`: `x86.sla` with `x86-16-real.pspec`, whose
    /// `<segmentop>` gives the user op `segment` its meaning, and `x86-16.cspec`):
    /// `PUSH BP; MOV BP,SP; MOV BX,[BP+4]; MOV AX,[BX]; ADD AX,[0x1234]; POP BP; RET` at
    /// `break start segmentize` and at the next `break start internalstorage`, against decomp_dbg
    /// on the same bytes as a `load test file`: `ActionSegmentize` turns each
    /// `segment(base, inner)` CALLOTHER into `segmentop(ram, base, inner)`.
    #[test]
    fn segmentize_x86_16_real_mode() {
        let text = vec![0x55, 0x8b, 0xec, 0x8b, 0x5e, 0x04, 0x8b, 0x07, 0x03, 0x06, 0x34, 0x12, 0x5d, 0xc3];
        let arch = arch16(text);
        let mut fd = Funcdata::new(0x1000);
        let mut t = universal(&Default::default());
        t.set_break_start("segmentize").unwrap();
        let brk = t.perform(&mut fd, &arch).unwrap();
        assert_eq!(brk, Outcome::Break("universal:fullloop:mainloop:segmentize start".into()));
        let raw = crate::decomp::print_raw(&fd, &arch).unwrap();
        assert_eq!(raw, include_str!("../../tests/data/raw-segmentize-x86-16-before.txt"));
        t.set_break_start("internalstorage").unwrap();
        let brk = t.perform(&mut fd, &arch).unwrap();
        assert_eq!(brk, Outcome::Break("universal:fullloop:mainloop:internalstorage start".into()));
        let raw = crate::decomp::print_raw(&fd, &arch).unwrap();
        assert_eq!(raw, include_str!("../../tests/data/raw-segmentize-x86-16-after.txt"));
        // further on (the actions the checks skip on both engines off) the decompile fails
        // loudly: the stack rules need the 2-byte stack space
        let skip = ["multicse", "shadowvar", "condconst", "restructure_varnode", "mapped_local_sync"];
        let mut fd = Funcdata::new(0x1000);
        let mut t = universal(&skip.iter().map(|s| format!("action:{s}")).collect());
        let e = t.perform(&mut fd, &arch).unwrap_err();
        assert!(e.0.contains("a stack space of 2 bytes inside the 4-byte space ram"), "{e}");
    }

    /// The 16-bit real mode architecture with `text` at 0x1000.
    fn arch16(text: Vec<u8>) -> Arch {
        let path = Sleigh::sla_path("x86");
        assert!(path.exists(), "{} is missing: run rust/build-sla.sh first", path.display());
        let cspec = std::fs::read_to_string(path.with_file_name("x86-16.cspec")).unwrap();
        let sleigh = Sleigh::load_with_pspec(&path, Some(&path.with_file_name("x86-16-real.pspec"))).unwrap();
        let img = Image { sections: vec![section(".text", true, 0x1000, text)], ..Image::default() };
        Arch::new(sleigh, img, &cspec).unwrap()
    }

    /// `MOV AX,0x40; MOV ES,AX; MOV AX,ES:[0x6c]; RET` in 16-bit real mode at
    /// `break start deindirect` (the five actions of `skip` off on both
    /// engines), against decomp_dbg: `RuleSegment` runs the `<segmentop>` script on the constant
    /// base and offset, and the LOAD reads `#0x46c`.
    #[test]
    fn rule_segment_folds_constants_x86_16() {
        let arch = arch16(vec![0xb8, 0x40, 0x00, 0x8e, 0xc0, 0x26, 0xa1, 0x6c, 0x00, 0xc3]);
        let mut fd = Funcdata::new(0x1000);
        let skip = ["multicse", "shadowvar", "condconst", "restructure_varnode", "mapped_local_sync"];
        let mut t = universal(&skip.iter().map(|s| format!("action:{s}")).collect());
        t.set_break_start("deindirect").unwrap();
        let brk = t.perform(&mut fd, &arch).unwrap();
        assert_eq!(brk, Outcome::Break("universal:fullloop:mainloop:stackstall:deindirect start".into()));
        let raw = crate::decomp::print_raw(&fd, &arch).unwrap();
        assert_eq!(raw, include_str!("../../tests/data/raw-rulesegment-x86-16.txt"));
    }

    /// `MOVSD XMM0, qword ptr [0x4020fc]; MOVSS XMM1, dword ptr [0x4020fe]; RET` with read-only
    /// bytes `00 00 00 00 11 22 33 44` at 0x4020f8 and nothing after: with `option readonly on`
    /// the reads become constants, zero-filled past the end (`LoadImage::loadFill`), against
    /// decomp_dbg on the same image as a `load test file`; without the option they stay varnodes.
    #[test]
    fn readonly_reads_become_constants() {
        let text =
            vec![0xf2, 0x0f, 0x10, 0x05, 0xfc, 0x20, 0x40, 0x00, 0xf3, 0x0f, 0x10, 0x0d, 0xfe, 0x20, 0x40, 0x00, 0xc3];
        let rdata = vec![0, 0, 0, 0, 0x11, 0x22, 0x33, 0x44];
        let img = Image {
            sections: vec![section(".text", true, 0x401000, text), section(".rdata", false, 0x4020f8, rdata)],
            ..Image::default()
        };
        let mut arch = arch(img);
        assert!(raw_at_heritage(&arch, 0x401000).contains("XMM1_Da(0x00401008:2) = r0x004020fe(free)\n"));
        arch.readonly_propagate = true;
        let raw = raw_at_heritage(&arch, 0x401000);
        assert_eq!(raw, include_str!("../../tests/data/raw-heritage-readonly-tail.txt"));
    }

    /// `SUB ESP,8; CALL f; MOV EAX,[slot]; MOV [ESP+4],EAX; CALL f; MOV EAX,[ESP+4]; CALL EAX;
    /// ADD ESP,8; RET`: the pointer read from an import slot after a call and kept on the stack
    /// over another one. The call through it is a call of the import (`ActionDeindirect` takes a
    /// slot that an INDIRECT writes), against decomp_dbg on functions of ws2_32.dll.
    #[test]
    fn a_call_through_a_kept_import_pointer_is_direct() {
        let text = vec![
            0x83, 0xec, 0x08, 0xe8, 0xf8, 0x0f, 0x00, 0x00, 0xa1, 0x00, 0x30, 0x40, 0x00, 0x89, 0x44, 0x24, 0x04, 0xe8,
            0xea, 0x0f, 0x00, 0x00, 0x8b, 0x44, 0x24, 0x04, 0xff, 0xd0, 0x83, 0xc4, 0x08, 0xc3,
        ];
        let img = Image {
            sections: vec![section(".text", true, 0x401000, text), section(".rdata", false, 0x403000, vec![0; 4])],
            ..Image::default()
        };
        let mut arch = arch(img);
        arch.add_externref(0x403000, 0x403000);
        arch.add_function(0x403000, "import".into());
        arch.add_function(0x402000, "f".into());
        let mut fd = Funcdata::new(0x401000);
        universal(&Default::default()).perform(&mut fd, &arch).unwrap();
        let c = crate::decomp::printc::print_c(&mut fd, &arch, "caller").unwrap();
        assert!(c.contains("import()") && !c.contains("(*"), "{c}");
    }

    #[test]
    fn print_raw_at_heritage_with_callfixups() {
        let text = vec![
            0x6a, 0x14, 0x68, 0xd8, 0x22, 0xbf, 0x00, 0xe8, 0xa2, 0x09, 0x00, 0x00, 0xff, 0x35, 0x18, 0x80, 0x9f, 0x01,
            0x8b, 0x35, 0x10, 0x52, 0xb0, 0x00, 0xff, 0xd6, 0x59, 0x89, 0x45, 0xe4, 0x83, 0xf8, 0xff, 0x75, 0x0c, 0xff,
            0x75, 0x08, 0xff, 0x15, 0x14, 0x52, 0xb0, 0x00, 0x59, 0xeb, 0x67, 0x6a, 0x08, 0xe8, 0x72, 0x09, 0x00, 0x00,
            0x59, 0x83, 0x65, 0xfc, 0x00, 0xff, 0x35, 0x18, 0x80, 0x9f, 0x01, 0xff, 0xd6, 0x89, 0x45, 0xe4, 0xff, 0x35,
            0x14, 0x80, 0x9f, 0x01, 0xff, 0xd6, 0x59, 0x59, 0x89, 0x45, 0xe0, 0x8d, 0x45, 0xe0, 0x50, 0x8d, 0x45, 0xe4,
            0x50, 0xff, 0x75, 0x08, 0x8b, 0x35, 0x1c, 0x52, 0xb0, 0x00, 0xff, 0xd6, 0x59, 0x50, 0xe8, 0x35, 0x09, 0x00,
            0x00, 0x89, 0x45, 0xdc, 0xff, 0x75, 0xe4, 0xff, 0xd6, 0xa3, 0x18, 0x80, 0x9f, 0x01, 0xff, 0x75, 0xe0, 0xff,
            0xd6, 0x83, 0xc4, 0x14, 0xa3, 0x14, 0x80, 0x9f, 0x01, 0xc7, 0x45, 0xfc, 0xfe, 0xff, 0xff, 0xff, 0xe8, 0x09,
            0x00, 0x00, 0x00, 0x8b, 0x45, 0xdc, 0xe8, 0x58, 0x09, 0x00, 0x00, 0xc3,
        ];
        let img = Image {
            sections: vec![section(".text", true, 0x9ee37a, text), section(".rdata", false, 0xb05210, vec![0; 16])],
            ..Image::default()
        };
        let mut arch = arch(img);
        arch.readonly_propagate = true;
        for slot in [0xb05210, 0xb05214, 0xb0521c] {
            arch.add_externref(slot, slot);
        }
        arch.add_function(0x9eed28, "__SEH_prolog4".into());
        arch.add_function(0x9eed6d, "__SEH_epilog4".into());
        arch.apply_fixup("SEH_prolog4", 0x9eed28).unwrap();
        arch.apply_fixup("EH_epilog3", 0x9eed6d).unwrap();
        assert_eq!(raw_at_heritage(&arch, 0x9ee37a), include_str!("../../tests/data/raw-heritage-onexit.txt"));
    }
}
