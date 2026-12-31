//! The parameters and the return value the decompiler finds in a function, as Java's Decompiler
//! Parameter ID saves them (`HighFunctionDBUtil.commitParamsToDatabase`, `commitReturnToDatabase`)
//! and `HighFunction` writes them back for the next decompile. The analyzer itself is
//! `analysis/param_id.rs`.

use super::fspec::Storage;
use super::scope::{SymbolEntry, LOCAL};
use super::types::{Kind, Meta, TypeFactory, TypeId};
use super::varnode::Space;
use super::{action, err, Arch, Funcdata, LowlevelError, Result};
use crate::factsout::esc;
use std::collections::{HashMap, HashSet};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::time::{Duration, Instant};

/// `OPTION_DEFAULT_DECOMPILER_TIMEOUT_SECS` (DecompilerFunctionAnalyzer.java:59), for one function.
// lean: looked at between the actions and the ops of a rule pool, so one long action (heritage, merge)
// ends late. Upgrade: `Funcdata::in_time` in the loops of those too
const TIME_LIMIT: Duration = Duration::from_secs(60);

/// The model whose first parameter Ghidra makes itself.
const THISCALL: &str = "__thiscall";

/// A parameter as its record gives it.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct FoundParam {
    pub(crate) name: String,
    /// the XML of its data-type
    pub(crate) ty: String,
    /// the name of its space: `register` or `stack`
    pub(crate) space: String,
    pub(crate) offset: u64,
    pub(crate) size: u32,
    /// the `this` Ghidra makes for the model (`AutoParameterType.THIS`)
    pub(crate) this: bool,
}

/// A prototype the decompiler found.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Found {
    pub(crate) model: String,
    pub(crate) params: Vec<FoundParam>,
    /// the XML of the storage and the data-type of the return value; none for `void`
    pub(crate) ret: Option<String>,
    /// the storage is not what the model gives the data-types (`CUSTOM_STORAGE`)
    pub(crate) custom: bool,
}

/// Decompiles the functions of a program with facts for their prototypes.
pub(crate) struct ParamFinder {
    arch: Arch,
    ids: HashMap<TypeId, u64>,
    /// for one function
    pub(crate) limit: Duration,
}

impl ParamFinder {
    /// `arch` with the facts `text`.
    pub(crate) fn new(mut arch: Arch, text: String) -> Result<ParamFinder> {
        arch.load_facts(text)?;
        let ids = arch.facts.as_ref().map(|f| f.type_ids()).unwrap_or_default();
        Ok(ParamFinder { arch, ids, limit: TIME_LIMIT })
    }

    /// The `func` record of the function at `entry`; none when the facts do not derive it.
    pub(crate) fn record(&self, entry: u64) -> Option<&str> {
        let facts = self.arch.facts.as_ref()?;
        facts.derived(entry, "function").ok()?;
        facts.function_xml(entry)
    }

    /// Replaces the record of the function at `entry`: its callers decompiled from here on see it.
    pub(crate) fn set_record(&mut self, entry: u64, xml: &str) {
        if let Some(facts) = &mut self.arch.facts {
            facts.replace_function(entry, xml);
        }
    }

    /// Decompiles the function at `entry` as the analyzer does and reads its prototype.
    ///
    /// `hasInconsistentResults`, which in Java's source drops a function that reads a register that is no
    /// parameter (`in_RAX`), is left out: Java 12.3 saved all 24 such functions of two programs
    /// (`MxGame2021.exe`, `steam_api64.dll`); it looks at the variables of the syntax tree, which the command does not ask for.
    pub(crate) fn find(&mut self, entry: u64) -> Result<Found> {
        self.guarded(|finder| finder.decompile(entry))
    }

    /// Runs `f`; a panic in it is an error of that one function.
    pub(crate) fn guarded(&mut self, f: impl FnOnce(&mut Self) -> Result<Found>) -> Result<Found> {
        // `read` lends these out; `start_function` sets the rest of what a decompile changes
        let types = self.arch.types.clone();
        catch_unwind(AssertUnwindSafe(|| f(self))).unwrap_or_else(|_| {
            self.arch.types = types;
            err("the decompiler panicked")
        })
    }

    fn decompile(&mut self, entry: u64) -> Result<Found> {
        let mut fd = Funcdata::new(entry);
        fd.deadline = Some(Instant::now() + self.limit);
        fd.types = self.arch.types.clone();
        if let Some(p) = self.arch.function_proto(entry)? {
            fd.proto = p;
        }
        self.arch.start_function(&mut fd)?;
        // DecompilerParameterIdCmd: setEliminateUnreachable(false)
        let mut actions = action::universal(&HashSet::from(["unreachable".to_string()]));
        actions.perform(&mut fd, &self.arch)?;
        self.read(fd)
    }

    fn read(&mut self, mut fd: Funcdata) -> Result<Found> {
        let model = self.model_name(&fd);
        let ptr = self.arch.pointer_size();
        let (mut params, mut inputs, mut places) = (Vec::new(), Vec::new(), Vec::new());
        for sym in fd.symtab.category(LOCAL, 0) {
            let s = fd.symtab.symbol(sym);
            let ty = s.ty.ok_or_else(|| LowlevelError(format!("parameter {} has no data-type", s.name)))?;
            let ty = bare(&fd.types, ty);
            let [SymbolEntry { space, offset, size, piece: None, .. }] = s.entries[..] else {
                return err(format!("parameter {} in several places is not ported", s.name));
            };
            params.push(FoundParam {
                name: s.name.clone(),
                ty: self.type_xml(&fd.types, ty)?,
                space: self.space_name(space)?,
                offset,
                size,
                this: false,
            });
            inputs.push((s.name.clone(), ty));
            places.push(storage(space, offset, size)?);
        }
        let ret = match fd.proto.out_param {
            Some((_, _, ty)) if fd.types.meta(ty) == Meta::Void => None,
            Some((space, offset, ty)) => Some((space, offset, bare(&fd.types, ty))),
            None => None,
        };
        let ret_xml = ret.map(|(space, offset, ty)| {
            let (space, size) = (self.space_name(space)?, fd.types.size(ty));
            let ty = self.type_xml(&fd.types, ty)?;
            Ok::<_, LowlevelError>(format!("<addr space=\"{space}\" offset=\"0x{offset:x}\" size=\"{size}\"/>{ty}"))
        });
        let ret_xml = ret_xml.transpose()?;
        let ret_place = ret.map(|(s, o, ty)| storage(s, o, fd.types.size(ty))).transpose()?;
        // FunctionVariables.updateFunction (DYNAMIC_STORAGE_ALL_PARAMS): Ghidra makes the `this` of a
        // `__thiscall` itself, and takes the first parameter for it when that has a default name and the
        // size of a pointer
        let this = model == THISCALL && params.first().is_some_and(|p| default_name(&p.name) && p.size == ptr);
        let same = if model == THISCALL && !this {
            // Java keeps the first parameter and puts its own `this` before it: one more than found
            false
        } else {
            // the storage the model gives these data-types (DYNAMIC_STORAGE_ALL_PARAMS)
            std::mem::swap(&mut self.arch.types, &mut fd.types);
            let void = self.arch.types.base(0, Meta::Void);
            if this {
                // Ghidra's `this` is a pointer, whatever data-type was found in its place
                inputs[0].1 = self.arch.types.pointer(ptr, void, 1);
            }
            let output = (String::new(), ret.map_or(void, |r| r.2));
            let given = super::locked::lock_prototype(&mut self.arch, Some(&model), output, inputs, false);
            std::mem::swap(&mut self.arch.types, &mut fd.types);
            match given {
                Ok(given) => {
                    let Some(given) = given.locked else {
                        return err(given.unread.unwrap_or_else(|| "no storage for the parameters".into()));
                    };
                    given.output.storage == ret_place
                        && given.inputs.iter().map(|p| p.storage.as_ref()).eq(places.iter().map(Some))
                }
                // the model has no place for one of them: Java leaves it without storage
                // (`ParamListStandard.assignMap`), which is not the storage found. Any other error is of a
                // path that is not ported, and stays one
                Err(e) if e.0.starts_with(super::locked::UNASSIGNED) => false,
                Err(e) => return Err(e),
            }
        };
        // with custom storage (`updateFunction` again, CUSTOM_STORAGE) every parameter stays as found
        if let ([first, rest @ ..], true) = (&mut params[..], same && this) {
            // Function.updateFunction: `this` is Ghidra's own parameter, a `void *` in the global namespace
            first.name = "this".into();
            first.ty = format!("<type name=\"\" metatype=\"ptr\" size=\"{ptr}\"><void/></type>");
            first.this = true;
            // a default name is that of the place among the parameters after `this` (`getDefaultParamName`)
            for (k, p) in rest.iter_mut().enumerate().filter(|(_, p)| default_name(&p.name)) {
                p.name = format!("param_{}", k + 1);
            }
        }
        Ok(Found { model, params, ret: ret_xml, custom: !same })
    }

    /// The model the prototype is saved with (`getPrototypeModelForCommit`): the default one for a merged
    /// one and for one the compiler spec lacks, which `Facts::load` made as a copy of it. An alias of the
    /// spec (`<modelalias>`) is a model of the spec.
    fn model_name(&self, fd: &Funcdata) -> String {
        let models = &self.arch.spec.models;
        let found = fd.proto.model.filter(|m| !models.unknown.contains(m) && !models.get(*m).name.contains('/'));
        models.get(found.unwrap_or(models.default)).name.clone()
    }

    fn space_name(&self, space: Space) -> Result<String> {
        let name = match space {
            Space::Stack => Some("stack".to_string()),
            Space::Sleigh(i) if i != self.arch.sleigh.uniq_space() => {
                self.arch.sleigh.spaces.get(i as usize).map(|s| s.name.clone())
            }
            _ => None,
        };
        name.ok_or_else(|| LowlevelError("a parameter or return value in several pieces is not ported".into()))
    }

    /// `PcodeDataTypeManager.encodeTypeRef`: whole numbers, `char` and `bool` with their
    /// attributes, pointers and arrays with what they hold, any other data-type by its id.
    fn type_xml(&self, types: &TypeFactory, t: TypeId) -> Result<String> {
        let d = types.get(t);
        if d.meta == Meta::Void {
            return Ok("<void/>".into());
        }
        // a pointer to code of no prototype comes back as `undefined *` (`DataType.DEFAULT`)
        if d.meta == Meta::Code && types.name(t).is_none_or(|n| n == "code") {
            return Ok("<typeref name=\"undefined\" id=\"0xc000000000000000\"/>".into());
        }
        let name = types.print_raw(t);
        let metatype = match d.meta {
            Meta::Int => "int",
            Meta::Uint => "uint",
            Meta::Bool => "bool",
            _ => "",
        };
        let wide = name.starts_with("wchar");
        // `encodeTypeRef`: a whole number or a `bool` is written in full, any other data-type by its record
        let full = !(metatype.is_empty() || wide || !matches!(d.kind, Kind::Base) || types.typedef_of(t).is_some());
        // one written in full needs no `type` record: a built-in that only a `func` or `data` record names
        // (`uchar` of an archive's prototype) is read with that record, after `ids` was made
        let id = self.ids.get(&t).copied().or_else(|| full.then(|| types.record_id(t)).flatten());
        let Some(id) = id else {
            let size = d.size;
            return match d.kind {
                Kind::Pointer { to, wordsize: 1, rel: None } => {
                    let to = self.type_xml(types, to)?;
                    Ok(format!("<type name=\"\" metatype=\"ptr\" size=\"{size}\">{to}</type>"))
                }
                Kind::Array { elem, count } => {
                    let elem = self.type_xml(types, elem)?;
                    Ok(format!(
                        "<type name=\"\" metatype=\"array\" size=\"{size}\" arraysize=\"{count}\">{elem}</type>"
                    ))
                }
                _ => err(format!("the data-type {name} of a parameter is not one of the facts")),
            };
        };
        if !full {
            return Ok(format!("<typeref name=\"{}\" id=\"0x{id:x}\"/>", esc(&name)));
        }
        let (char, size) = (crate::dwarf::pcode::char_attr(&name, d.size as i32), d.size);
        Ok(format!("<type name=\"{}\" id=\"0x{id:x}\" metatype=\"{metatype}\" size=\"{size}\"{char}/>", esc(&name)))
    }
}

/// `SymbolUtilities.isDefaultParameterName`: no name, or `param_` and a number.
fn default_name(name: &str) -> bool {
    name.is_empty() || name.strip_prefix("param_").is_some_and(|n| n.parse::<i32>().is_ok())
}

/// The storage of a varnode, to compare with what a model assigns.
fn storage(space: Space, offset: u64, size: u32) -> Result<Storage> {
    match space {
        Space::Stack => Ok(Storage::Stack { offset, size }),
        Space::Sleigh(space) => Ok(Storage::Space { space, offset, size }),
        _ => err("a parameter or return value in several pieces is not ported"),
    }
}

/// A data-type as the database takes it: without what a propagation attached to it.
fn bare(types: &TypeFactory, ty: TypeId) -> TypeId {
    types.stripped(ty).unwrap_or(ty)
}
