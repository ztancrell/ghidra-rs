//! Reading the compiler specification (`.cspec`): port of the spec part of `architecture.cc`
//! (`Architecture::parseCompilerConfig` and the elements it decodes) for what the decompiler
//! uses so far: the stack pointer, the return address, the prototype models with
//! `<resolveprototype>` and the evaluation models, the `<callfixup>` snippets and `<segmentop>`
//! (`userop.rs`).
//!
//! Of `<data_organization>` the size-alignment map is read (struct layout, stage S6); `<global>`
//! (the global scope's ranges) is skipped; any other element is an error, so a spec using
//! something not ported fails at load instead of decompiling wrong.
//! Superseded: until S6 `<data_organization>` was skipped.

/// Port of `TypeFactory::decodeAlignmentMap`: entries by size, the gaps copying the nearest
/// smaller explicit size.
fn decode_alignment_map(el: &Element) -> Result<Vec<u32>> {
    let mut map: Vec<Option<u32>> = Vec::new();
    for e in el.kids.iter().filter(|e| e.name == "entry") {
        let num = |n: &str| -> Result<u32> {
            let v = e.req(n)?;
            v.parse().map_err(|_| LowlevelError(format!("<size_alignment_map>: bad {n} {v}")))
        };
        let (sz, val) = (num("size")? as usize, num("alignment")?);
        if val == 0 || sz > 64 {
            return err(format!("<size_alignment_map>: bad entry size {sz} alignment {val}"));
        }
        if map.len() <= sz {
            map.resize(sz + 1, None);
        }
        map[sz] = Some(val);
    }
    if map.is_empty() {
        return err("Alignment map empty");
    }
    map[0] = Some(1);
    let mut cur = 1;
    Ok(map
        .into_iter()
        .map(|a| {
            cur = a.unwrap_or(cur);
            cur
        })
        .collect())
}

use super::fspec::{ModelId, Models, ProtoModel, Storage};
use super::inject::InjectLibrary;
use super::{err, LowlevelError, Result};
use crate::sleigh::Sleigh;
use crate::xml::{self, Element};
use std::collections::HashMap;

/// The compiler spec, as the architecture keeps it.
#[derive(Debug)]
pub(crate) struct CompilerSpec {
    /// `<stackpointer register=..>`: space, offset, size
    pub(crate) stack_pointer: (u32, u64, u32),
    /// `<stackpointer space=..>`: the space the stack lives in (the stack space's container)
    pub(crate) stack_container: u32,
    /// `<returnaddress>` (`Architecture::defaultReturnAddr`); `None` when the spec has none
    pub(crate) return_address: Option<Storage>,
    /// `<global>`: the ranges the global scope owns (space, first, last); a varnode inside one
    /// is `persist` and `addrtied`
    pub(crate) global: Vec<(u32, u64, u64)>,
    pub(crate) models: Models,
    pub(crate) injects: InjectLibrary,
    /// `<data_organization><size_alignment_map>`: the alignment of a primitive of each size
    /// (`TypeFactory::decodeAlignmentMap`), if the spec gives one
    pub(crate) align_map: Option<Vec<u32>>,
    /// `<funcptr align=..>` as `Architecture::funcptr_align`: how many low bits of a function
    /// pointer are encoding, not address (`decodeFuncPtrAlign`); 0 without the element
    pub(crate) funcptr_align: u32,
    /// `<spacebase>`: the registers that are the base of a space of their own, beside the stack
    /// pointer (`Architecture::decodeSpacebase`; MIPS `gp`): space, offset, size
    pub(crate) spacebases: Vec<(u32, u64, u32)>,
    /// the storage of each `<prefersplit>` record (space, offset, size), which
    /// PreferSplitManager splits in half (`Architecture::splitrecords`)
    pub(crate) prefer_split: Vec<(u32, u64, u32)>,
}

/// The `.sla`'s register and space names, for resolving the spec's `<register name=..>`.
pub(crate) struct SleighNames<'a> {
    sleigh: &'a Sleigh,
    regs: HashMap<&'a str, (u32, u64, u32)>,
}

impl<'a> SleighNames<'a> {
    pub(crate) fn new(sleigh: &'a Sleigh) -> SleighNames<'a> {
        let regs = sleigh.varnode_syms().into_iter().map(|(n, s, o, z)| (n, (s, o, z))).collect();
        SleighNames { sleigh, regs }
    }
}

impl SleighNames<'_> {
    /// The `bigendian` attribute of the `.sla`: the byte order of every space but the constant one.
    pub(crate) fn big_endian(&self) -> bool {
        self.sleigh.big_endian
    }

    /// The bytes of an address of the default code space.
    pub(crate) fn addr_size(&self) -> u32 {
        self.sleigh.spaces.get(self.sleigh.code_space() as usize).map_or(4, |s| s.size)
    }

    /// The register `name`: space, offset, size.
    pub(crate) fn register(&self, name: &str) -> Result<(u32, u64, u32)> {
        self.regs.get(name).copied().ok_or_else(|| LowlevelError(format!("Unknown register name: {name}")))
    }

    /// The SLEIGH space `name`.
    pub(crate) fn space(&self, name: &str) -> Result<u32> {
        let i = self.sleigh.spaces.iter().position(|s| s.name == name);
        i.map(|i| i as u32).ok_or_else(|| LowlevelError(format!("Unknown space name: {name}")))
    }

    /// An offset read from the spec, wrapped to the address size of `space` (`AddrSpace::wrapOffset`
    /// for a negative offset such as a stack slot below the stack pointer). `None`: the code
    /// space, whose size the `stack` space shares.
    pub(crate) fn wrap(&self, space: Option<u32>, offset: i64) -> u64 {
        let s = space.unwrap_or_else(|| self.sleigh.code_space());
        let bytes = self.sleigh.spaces.get(s as usize).map_or(8, |sp| sp.size);
        let mask = if bytes >= 8 { u64::MAX } else { (1u64 << (8 * bytes)) - 1 };
        offset as u64 & mask
    }

    /// The unique space, for snippet temporaries.
    pub(crate) fn uniq_space(&self) -> u32 {
        self.sleigh.uniq_space()
    }

    /// The default space of `*` in a snippet.
    pub(crate) fn code_space(&self) -> u32 {
        self.sleigh.code_space()
    }
}

impl CompilerSpec {
    /// Read the `.cspec` text for the language `sleigh` decodes (`names`: its registers and spaces).
    pub(crate) fn parse(
        text: &str,
        sleigh: &Sleigh,
        names: &SleighNames,
        userops: &mut super::userop::UserOps,
    ) -> Result<CompilerSpec> {
        let root = xml::parse(text)?;
        if root.name != "compiler_spec" {
            return err(format!("expected <compiler_spec>, found <{}>", root.name));
        }
        let retaddr = match root.kid("returnaddress").map(|r| &r.kids[..]) {
            Some([v]) => Some(Storage::decode(v, names)?),
            Some(_) => return err("<returnaddress> needs exactly one storage element"),
            None => None,
        };
        let mut stack_pointer = None;
        let mut list = Vec::new();
        let mut default = None;
        let (mut eval_current, mut eval_called) = (None, None);
        let mut injects = InjectLibrary::new(sleigh);
        let mut align_map = None;
        let mut global = Vec::new();
        let mut unported = Vec::new();
        let mut funcptr_align = 0;
        let mut spacebases = Vec::new();
        let mut prefer_split = Vec::new();
        let mut spacebase_names = Vec::new();
        for el in &root.kids {
            match el.name.as_str() {
                "stackpointer" => {
                    // parameter storage is ported for a stack growing down, left justified
                    if el.attr("growth").is_some_and(|g| g != "negative") || el.flag("reversejustify") {
                        return err("<stackpointer>: growth=\"positive\" and reversejustify are not supported");
                    }
                    stack_pointer = Some((names.register(el.req("register")?)?, names.space(el.req("space")?)?));
                }
                "default_proto" => {
                    let [proto] = &el.kids[..] else { return err("<default_proto> needs one <prototype>") };
                    default = Some(ModelId(list.len() as u32));
                    list.push(ProtoModel::decode(proto, names, retaddr.as_ref())?);
                }
                // a model using what is not ported (x86-64-gcc.cspec's MSABI: <group>, pointermax)
                // fails when it is chosen, not when the spec is read
                "prototype" => match ProtoModel::decode(el, names, retaddr.as_ref()) {
                    Ok(m) => list.push(m),
                    Err(e) if e.is_unported() => unported.push((el.req("name")?.to_string(), e.0)),
                    Err(e) => return Err(e),
                },
                "resolveprototype" => {
                    let merged = resolve_prototype(el, &list)?;
                    list.push(merged);
                }
                "eval_current_prototype" => eval_current = Some(el.req("name")?.to_string()),
                "eval_called_prototype" => eval_called = Some(el.req("name")?.to_string()),
                "callfixup" => {
                    let body = el.kid("pcode").and_then(|p| p.kid("body")).ok_or_else(|| {
                        LowlevelError(format!("callfixup {}: missing <pcode><body>", el.attr("name").unwrap_or("?")))
                    })?;
                    // InjectPayload::isIncidentalCopy marks the fixup's COPYs (markIncidentalCopy),
                    // which the parameter analysis reads; no ghidra-rs op carries that mark
                    if el.kid("pcode").and_then(|p| p.attr("incidentalcopy")) == Some("true") {
                        return Err(LowlevelError(
                            "a call fixup with incidentalcopy (PcodeOp::incidental_copy): not implemented in ghidra-rs yet"
                                .into(),
                        ));
                    }
                    injects.add_callfixup(names, el.req("name")?, &body.text)?;
                }
                // read with the prototypes, or later (see the module comment)
                "data_organization" => {
                    if let Some(m) = el.kid("size_alignment_map") {
                        align_map = Some(decode_alignment_map(m)?);
                    }
                }
                // Architecture::decodeGlobal, addToGlobalScope: the ranges the global scope owns
                "global" => {
                    for r in &el.kids {
                        global.push(match r.name.as_str() {
                            "register" => {
                                let (space, off, size) = names.register(r.req("name")?)?;
                                (space, off, off.wrapping_sub(1).wrapping_add(u64::from(size)))
                            }
                            // the space of a `<spacebase>`: no varnode is ever in it here
                            // (`Arch::no_extra_spacebase`)
                            "range" if spacebase_names.contains(&r.req("space")?) => continue,
                            "range" => {
                                let space = names.space(r.req("space")?)?;
                                let size = sleigh.spaces[space as usize].size;
                                let highest = if size >= 8 { u64::MAX } else { (1u64 << (8 * size)) - 1 };
                                let first = if r.attr("first").is_some() { r.int("first")? as u64 } else { 0 };
                                let last = if r.attr("last").is_some() { r.int("last")? as u64 } else { highest };
                                if first > highest || last > highest || last < first {
                                    return err("Illegal range tag");
                                }
                                (space, first, last)
                            }
                            _ => return err("Expecting <range> or <register> element"),
                        });
                    }
                }
                "returnaddress" => {}
                // decodeFuncPtrAlign: the position of the alignment's lowest set bit
                "funcptr" => {
                    let align = el.int("align")?;
                    funcptr_align = if align == 0 { 0 } else { align.trailing_zeros() };
                }
                "spacebase" => {
                    spacebase_names.push(el.req("name")?);
                    names.space(el.req("space")?)?;
                    spacebases.push(names.register(el.req("register")?)?);
                }
                // a `<callotherfixup>` with `<pcode dynamic="true">` has no p-code in the spec:
                // Java's inject library supplies it. The console decompiler has none (it stops
                // with "Missing dynamic inject" at the user op's first use), so the spec the
                // reference runs with has these elements removed (tools/mips-decomp.sh) and the
                // user op stays a CALLOTHER; skipping them here is the same spec
                "callotherfixup" if el.kid("pcode").is_some_and(|p| p.attr("dynamic") == Some("true")) => {}
                // Architecture::decodePreferSplit: the storage of each record; the split offset
                // is half its size. What is done with them: `heritage::prefer_split_guard`
                "prefersplit" => {
                    if el.req("style")? != "inhalf" {
                        return err(format!("Unknown prefersplit style: {}", el.req("style")?));
                    }
                    for r in &el.kids {
                        if r.name != "register" {
                            return err(format!("<prefersplit>: <{}> is not supported", r.name));
                        }
                        prefer_split.push(names.register(r.req("name")?)?);
                    }
                }
                // a `<callotherfixup>` with its p-code in the spec (ARM.cspec's `setISAMode`):
                // `UserOpManage::decodeCallOtherFixup`; flow injects it where it meets the op
                "callotherfixup" => {
                    let missing = |what: &str| LowlevelError(format!("<callotherfixup>: missing <{what}>"));
                    let pcode = el.kid("pcode").ok_or_else(|| missing("pcode"))?;
                    let body = pcode.kid("body").ok_or_else(|| missing("body"))?;
                    if pcode.kid("output").is_some() {
                        return err("<callotherfixup>: an <output> is not supported");
                    }
                    let target = el.req("targetop")?;
                    let index = sleigh
                        .userop_index(target)
                        .ok_or_else(|| LowlevelError(format!("Unknown userop name in <callotherfixup>: {target}")))?;
                    let incidental = pcode.attr("incidentalcopy") == Some("true");
                    injects.add_callotherfixup(names, target, index, &body.text, incidental)?;
                }
                // `UserOpManage::decodeSegmentOp`
                "segmentop" => userops.decode(el, sleigh, names)?,
                n => return err(format!("<compiler_spec>: <{n}> is not supported")),
            }
        }
        let default = default.ok_or_else(|| LowlevelError("No default prototype specified".into()))?;
        let mut models = Models { list, default, eval_current: None, eval_called: None, unported, unknown: Vec::new() };
        models.eval_current = eval_current.map(|n| models.find(&n)).transpose()?;
        models.eval_called = eval_called.map(|n| models.find(&n)).transpose()?;
        let (stack_pointer, stack_container) =
            stack_pointer.ok_or_else(|| LowlevelError("No stack pointer specified".into()))?;
        Ok(CompilerSpec {
            stack_pointer,
            stack_container,
            return_address: retaddr,
            models,
            injects,
            align_map,
            global,
            funcptr_align,
            spacebases,
            prefer_split,
        })
    }
}

/// Port of `Architecture::decodeProto` for `<resolveprototype>` (`ProtoModelMerged::decode`).
fn resolve_prototype(el: &Element, list: &[ProtoModel]) -> Result<ProtoModel> {
    let ids = el
        .kids_named("model")
        .map(|m| {
            let name = m.req("name")?;
            list.iter()
                .position(|p| p.name == name)
                .map(|i| super::fspec::ModelId(i as u32))
                .ok_or_else(|| LowlevelError(format!("Missing prototype model: {name}")))
        })
        .collect::<Result<Vec<_>>>()?;
    let members: Vec<&ProtoModel> = ids.iter().map(|id| &list[id.0 as usize]).collect();
    ProtoModel::merged(el.req("name")?, &members, ids)
}
