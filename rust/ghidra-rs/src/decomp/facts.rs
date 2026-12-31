//! Stage S10: the facts of a Ghidra program (`load facts <file>`), which stand in for the
//! Java side of Ghidra's decompiler. The file is written by `tools/ghidra/ExportFacts.java`:
//! each record is an answer `DecompileCallback` gives the C++ decompiler, as the XML it sends
//! (`getMappedSymbols`, `getExternalRef`, `getDataType`, `getComments`, `getTrackedRegisters`,
//! `getCodeLabel`), recorded once for the whole program. This module ports the readers of that
//! XML (`ScopeGhidra`, `Scope::addMapSym`, `Symbol::decode`, `Funcdata::decode`,
//! `FuncProto::decode`, `TypeFactory::decodeType`) as far as the rest of the port can honour
//! them; a record it cannot honour is an error when a decompile reads it, never at load.
//!
//! The file is indexed by address at load; a record's XML is parsed when it is asked for.
//!
//! `analyze --facts` (`factsout.rs`) writes the same file from ghidra-rs's own analysis. What it
//! does not derive it names in `underived <address> <what>` records, and a decompile that reads
//! one fails (`Facts::derived`). `underived <address> data <last address>` is a whole range of data: a
//! read of any address in it fails (`Facts::data_symbol`).

use super::fspec::{ExtraPop, FuncProto, ModelId, Storage};
use super::funcdata::Funcdata;
use super::infertypes::update_type;
use super::locked::{Locked, Param};
use super::scope::{SymbolEntry, UseLimit, GLOBAL};
use super::types::{CoreType, Meta, TypeFactory, TypeId};
use super::varnode::{Space, VnFlags};
use super::{err, Arch, LowlevelError, Result};
use crate::xml::{self, Element};
use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::ops::Range;

/// `DecompileCallback.MAX_FUNCTION_OFFCUT`: how far past a function's entry a query still
/// gives the function's symbol.
const MAX_FUNCTION_OFFCUT: u64 = 8;

/// What a `data` record holds, read off its first element without parsing it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DataKind {
    /// `<symbol>`: a data symbol with a data-type
    Symbol,
    /// `<labelsym>`: a label without data
    Label,
    /// `<externrefsymbol>`: a pointer to an external location
    ExternRef,
}

/// One `data` record: its text and the attributes the properties need.
#[derive(Debug, Clone)]
struct DataRec {
    xml: Range<usize>,
    len: u64,
    kind: DataKind,
    readonly: bool,
    volatile: bool,
}

/// A data symbol of the global scope (`Symbol` with one `MapEntry`).
#[derive(Debug, Clone)]
pub(crate) struct DataSym {
    pub(crate) addr: u64,
    pub(crate) size: u32,
    pub(crate) name: String,
    pub(crate) ty: TypeId,
    /// `typelock`, or `merge="false"` (`Symbol::isIsolated`, which locks the type too; Java
    /// sends both for every data symbol)
    pub(crate) type_locked: bool,
}

/// A symbol of a function's local scope that is name-locked and not type-locked: what
/// `ScopeLocal::collectNameRecs` turns into a name recommendation (`NameRecommend`).
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct NameRec {
    pub(crate) storage: Storage,
    pub(crate) name: String,
}

/// A function as its `func` (or `extref`) record gives it.
#[derive(Debug, Clone)]
pub(crate) struct FuncFact {
    pub(crate) proto: FuncProto,
    /// the name recommendations of the function's own decompile
    pub(crate) name_recs: Vec<NameRec>,
}

/// A comment of the listing (`Comment`): its type (`header`, `user2`, ...), address and text.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct ListingComment {
    pub(crate) kind: String,
    pub(crate) addr: u64,
    pub(crate) text: String,
}

/// The indexed facts file.
pub(crate) struct Facts {
    text: String,
    /// memory blocks: first, last, writable
    blocks: Vec<(u64, u64, bool)>,
    /// addresses of non-writable blocks with a write reference
    wrefs: HashSet<u64>,
    /// function body ranges: first -> (last, entry)
    bodies: BTreeMap<u64, (u64, u64)>,
    funcs: HashMap<u64, Range<usize>>,
    extrefs: HashMap<u64, Range<usize>>,
    data: BTreeMap<u64, DataRec>,
    /// `getCodeLabel`: the name, and the entry of the one function whose decompile gets that
    /// name (a label of a function's namespace is prefixed anywhere else)
    labels: HashMap<u64, (Range<usize>, Option<u64>)>,
    /// functions with a stack-depth-change override at one of their call sites
    /// (`DecompileCallback.getExtraPopOverride`)
    depths: HashSet<u64>,
    /// defined string data: first -> (length, the characters `getStringData` reads when a raw
    /// read to the terminator gives the same)
    strings: BTreeMap<u64, (u64, Option<u64>)>,
    /// undefined bytes of the blocks that are not writable: first -> (last, name prefix)
    undef: BTreeMap<u64, (u64, Range<usize>)>,
    comments: HashMap<u64, Range<usize>>,
    /// tracked registers from an entry on (the export writes them when they change)
    tracked: BTreeMap<u64, Range<usize>>,
    /// instructions with an override: address -> kinds
    overrides: HashMap<u64, Vec<Range<usize>>>,
    /// the data-types of the `type` records and the core types, by Ghidra's id; an error is
    /// kept for the decompile that reads the type
    types: TypeIds,

    /// namespaces by id (`getNamespacePath`): the names from the outermost in, each with `::`
    ns: HashMap<u64, String>,
    /// the names of a namespace by its `ns` text (`a::b::`), the outermost first; `Err`: two
    /// namespaces have that text
    ns_paths: HashMap<String, std::result::Result<Vec<String>, ()>>,
    /// the names used in a namespace that is not the global one (its `ns` text, the name): its
    /// namespaces, functions and data symbols (`DecompileCallback.isNameUsed`)
    ns_names: HashSet<(String, String)>,
    /// what the writer of the facts did not derive (`analyze --facts`, factsout.rs), by
    /// address: `function`, `locals`, `comments`, `label`. A decompile that reads one fails
    underived: HashMap<u64, Vec<Range<usize>>>,
    /// the data it did not derive: the first address of each range and its last
    underived_data: BTreeMap<u64, u64>,
}

fn hex(s: &str) -> Result<u64> {
    u64::from_str_radix(s.trim_start_matches("0x"), 16).map_err(|e| LowlevelError(format!("facts: {s}: {e}")))
}

fn underived_data(first: u64) -> String {
    format!("facts: the data at {first:#x} are not derived by ghidra-rs (analyze --facts)")
}

fn facts_err(msg: String) -> LowlevelError {
    LowlevelError(format!("facts: {msg}"))
}

fn parse(text: &str) -> Result<Element> {
    xml::parse(text).map_err(facts_err)
}

fn meta_of(name: &str) -> Option<Meta> {
    Some(match name {
        "void" => Meta::Void,
        "unknown" => Meta::Unknown,
        "int" => Meta::Int,
        "uint" => Meta::Uint,
        "bool" => Meta::Bool,
        "code" => Meta::Code,
        "float" => Meta::Float,
        _ => return None,
    })
}

/// Decoder of the type elements, over the `type` records still to read.
struct TypeDecoder<'a> {
    records: HashMap<u64, &'a str>,
    /// the data-types read so far, by id (borrowed from the loaded facts after the load)
    done: Cow<'a, TypeIds>,
    /// the records being read, each in the one before
    depth: usize,
    /// the declared structures and unions whose fields are still to read
    later: Vec<(u64, TypeId)>,
}

/// How many records are read in one another. The structures past it wait in `TypeDecoder::later`: a chain
/// of linked classes can be as long as a program has classes.
const DEEP: usize = 64;

/// Data-types by Ghidra's id; an error is kept for the decompile that reads the type.
type TypeIds = HashMap<u64, std::result::Result<TypeId, String>>;

impl TypeDecoder<'_> {
    /// Port of `TypeFactory::decodeType`: a `<typeref>`, `<void>`, `<def>` or `<type>`. The structures too
    /// deep in others have their fields read here, one after the other.
    fn decode(&mut self, types: &mut TypeFactory, el: &Element) -> std::result::Result<TypeId, String> {
        let t = self.decode_in(types, el);
        while self.depth == 0 {
            let Some((id, t)) = self.later.pop() else { break };
            self.depth = 1;
            match xml::parse(self.records.get(&id).copied().unwrap_or_default()) {
                Ok(rec) => self.fields(types, &rec, t),
                Err(e) => types.mark_unread(t, &e),
            }
            self.depth = 0;
        }
        t
    }

    fn decode_in(&mut self, types: &mut TypeFactory, el: &Element) -> std::result::Result<TypeId, String> {
        if let Some(id) = el.attr("id") {
            let id = u64::from_str_radix(id.trim_start_matches("0x"), 16).map_err(|e| e.to_string())?;
            if let Some(t) = self.done.get(&id) {
                return t.clone();
            }
            let t = if el.name == "typeref" {
                let rec = self.records.get(&id).copied().ok_or_else(|| format!("no data-type with id {id:#x}"))?;
                // `size`: of a function definition, which has none of its own
                if el.attr("size").is_some() && !rec.contains(" metatype=\"code\"") {
                    return Err("a variable-length data-type is not ported".into());
                }
                self.depth += 1;
                let t = xml::parse(rec).and_then(|r| self.decode_new(types, &r, Some(id)));
                self.depth -= 1;
                t
            } else {
                self.decode_new(types, el, Some(id))
            };
            self.done.to_mut().entry(id).or_insert(t.clone());
            return t;
        }
        self.decode_new(types, el, None)
    }

    /// The fields of a declared structure or union. When they can't be read the type is without them, and
    /// a function whose C needs one fails (`TypeFactory::missed`); those that only name the type do not.
    fn fields(&mut self, types: &mut TypeFactory, el: &Element, t: TypeId) {
        match self.read_fields(types, el, t) {
            Ok(fields) => types.set_fields(t, fields),
            Err(e) => types.mark_unread(t, &e),
        }
    }

    #[allow(clippy::type_complexity)]
    fn read_fields(
        &mut self,
        types: &mut TypeFactory,
        el: &Element,
        t: TypeId,
    ) -> std::result::Result<Vec<(String, u32, TypeId)>, String> {
        let what = || format!("{} {}", el.attr("metatype").unwrap_or(""), el.attr("name").unwrap_or(""));
        let mut fields = Vec::new();
        for f in &el.kids {
            // lean: bitfields are left out, and an access that prints as an unnamed field of
            // such a structure fails (`PrintC::op_ptrsub`). Upgrade: TypeStruct's bitfields and
            // the rules that make INSERT and ZPULL of them (docs/ports/pdb.md)
            if f.name == "bitfield" {
                types.mark_bitfields(t);
                continue;
            }
            if f.name != "field" || f.attr_names().any(|a| !matches!(a, "name" | "offset" | "id")) {
                return Err(format!("{}: a <{}> of this form is not ported", what(), f.name));
            }
            let [k] = f.kids.as_slice() else { return Err(format!("{}: bad field", what())) };
            fields.push((f.req("name")?.to_string(), f.int("offset")? as u32, self.decode(types, k)?));
        }
        Ok(fields)
    }

    /// Port of `TypeFactory::decodeTypeNoRef`. `id` is the id the result is kept under; an
    /// aggregate is registered before its fields are read, so they can point back at it.
    fn decode_new(
        &mut self,
        types: &mut TypeFactory,
        el: &Element,
        id: Option<u64>,
    ) -> std::result::Result<TypeId, String> {
        let name = el.attr("name").unwrap_or("");
        let size = || el.int("size").map(|v| v as u32);
        let one = |d: &mut Self, types: &mut TypeFactory| match el.kids.as_slice() {
            [k] => d.decode(types, k),
            _ => Err(format!("<{}> {name}: expected one data-type", el.name)),
        };
        match (el.name.as_str(), el.attr("metatype")) {
            ("void", _) => Ok(types.base(0, Meta::Void)),
            ("def", _) => {
                if el.attr("format").is_some() {
                    return Err(format!("typedef {name}: a display format is not ported"));
                }
                let of = one(self, types)?;
                Ok(types.typedef(of, name, id))
            }
            ("type", Some("ptr")) => {
                if el.attr("space").is_some() {
                    return Err("a pointer with an address space is not ported".into());
                }
                let wordsize = el.attr("wordsize").map_or(Ok(1), |_| el.int("wordsize").map(|v| v as u32))?;
                let to = one(self, types)?;
                let p = types.pointer(size()?, to, wordsize);
                Ok(if name.is_empty() { p } else { types.typedef(p, name, id) })
            }
            ("type", Some("array")) => {
                let elem = one(self, types)?;
                let t = types.array_of(elem, el.int("arraysize")? as u32)?;
                if types.size(t) != size()? {
                    return Err("an array whose size is not its elements' is not ported".into());
                }
                Ok(t)
            }
            ("type", Some(m @ ("struct" | "union"))) => {
                let t = types.declare_aggregate(name, m == "union", size()?, id);
                if let Some(id) = id {
                    self.done.to_mut().insert(id, Ok(t));
                }
                match id {
                    Some(id) if self.depth > DEEP => self.later.push((id, t)),
                    _ => self.fields(types, el, t),
                }
                Ok(t)
            }
            ("type", Some(m @ ("enum_uint" | "enum_int"))) => {
                let vals = el.kids.iter().map(|v| Ok((v.req("name")?.to_string(), v.int("value")? as u64)));
                let vals = vals.collect::<std::result::Result<Vec<_>, String>>()?;
                Ok(types.enumeration_sized(name, size()?, m == "enum_int", vals, id))
            }
            ("type", Some("code")) => {
                let t = types.named_base(name, 1, Meta::Code, id);
                if el.kid("prototype").is_some() {
                    types.mark_prototype(t);
                }
                Ok(t)
            }
            ("type", Some(m)) => {
                let meta = meta_of(m).ok_or_else(|| format!("a data-type of metatype {m} is not ported"))?;
                if el.flag("char") && meta == Meta::Uint && size()? == 1 {
                    return Ok(types.unsigned_char(name, id));
                }
                if el.flag("char") || el.flag("utf") {
                    return Err(format!("the character data-type {name} outside the core types is not ported"));
                }
                Ok(types.named_base(name, size()?, meta, id))
            }
            _ => Err(format!("<{}>: not a data-type", el.name)),
        }
    }
}

/// The storage of an `<addr>` (Java writes offsets unsigned): none for an empty one.
fn storage(arch: &Arch, el: &Element) -> std::result::Result<Option<Storage>, String> {
    let Some(space) = el.attr("space") else { return Ok(None) };
    let space_index = |name: &str| {
        arch.sleigh
            .spaces
            .iter()
            .position(|s| s.name == name)
            .map(|i| i as u32)
            .ok_or_else(|| format!("Unknown space name: {name}"))
    };
    if space == "join" {
        // a single piece with a smaller logical size is a float extension
        // (`JoinRecord::isFloatExtension`: a `double` in ST0), whose varnode has the logical
        // size and which `Heritage::processJoins` turns into FLOAT2FLOAT ops; a join of the
        // piece's own size would be another storage
        let logical = el.attr("logicalsize").map_or(Ok(0), |_| el.int("logicalsize"))? as u32;
        // JoinRecord: `piece<n>="space:offset:size"`, the most significant first (AddressXML.encode)
        let mut pieces = Vec::new();
        for p in (1..).map_while(|i| el.attr(&format!("piece{i}"))) {
            let bad = || format!("bad join piece {p}");
            let mut it = p.split(':');
            let (Some(sp), Some(off), Some(sz), None) = (it.next(), it.next(), it.next(), it.next()) else {
                return Err(bad());
            };
            let off = u64::from_str_radix(off.trim_start_matches("0x"), 16).map_err(|_| bad())?;
            pieces.push((space_index(sp)?, off, sz.parse::<u32>().map_err(|_| bad())?));
        }
        // AddrSpaceManager::findAddJoin
        return match (pieces.len(), logical) {
            (0, _) => Err("join address without pieces".into()),
            (1, 0) => Err("Cannot create a single piece join without a logical size".into()),
            (1, _) => Ok(Some(Storage::FloatExt { piece: pieces[0], logical })),
            (_, 0) => Ok(Some(Storage::Join(pieces))),
            _ => Err("Cannot specify logical size for multiple piece join".into()),
        };
    }
    let (offset, size) = (el.int("offset")? as u64, el.attr("size").map_or(Ok(0), |_| el.int("size"))? as u32);
    Ok(Some(match space {
        "stack" => Storage::Stack { offset, size },
        name => Storage::Space { space: space_index(name)?, offset, size },
    }))
}

impl Facts {
    /// The `<mapsym>` of a record (`<doc id><mapsym>...`) and what `PrintC::pushSymbolScope`
    /// prints before the symbol's name in a function of the global namespace: the names of
    /// its namespaces (`Symbol::getResolutionDepth`: every scope down from the first the
    /// function is not in), empty for a global symbol.
    // ponytail: a local variable named like the outermost namespace would add one more scope
    // (`isNameUsed`); not looked for
    fn mapsym<'a>(&self, doc: &'a Element) -> Result<(&'a Element, &str)> {
        if doc.name != "doc" {
            return err(format!("facts: <{}> where a symbol was expected", doc.name));
        }
        let id = doc.int("id").map_err(facts_err)? as u64;
        let prefix = match id {
            0 => "",
            _ => self.ns.get(&id).ok_or_else(|| facts_err(format!("no namespace with id {id:#x}")))?,
        };
        Ok((doc.kid("mapsym").ok_or_else(|| facts_err("<doc> without <mapsym>".into()))?, prefix))
    }

    /// The names of the namespace with the `ns` text `prefix` (`a::b::`), none for the global one.
    fn ns_path(&self, prefix: &str) -> Result<&[String]> {
        if prefix.is_empty() {
            return Ok(&[]);
        }
        match self.ns_paths.get(prefix) {
            Some(Ok(p)) => Ok(p),
            Some(Err(())) => err(format!("facts: two namespaces are written {prefix}: not ported")),
            None => err(format!("facts: no namespace is written {prefix}")),
        }
    }

    /// A symbol's name (its namespaces glued before it, `ns::name`) as a function in the
    /// namespace `own` (its `ns` text) prints it: `Symbol::getResolutionDepth` (database.cc)
    /// from the function's local scope, whose parents are its namespaces. Every scope of the
    /// symbol from the first the function is not in (`Scope::findDistinguishingScope`) is
    /// printed, none when the symbol's scope holds the function. With `hidden`: whether the
    /// first printed name, the symbol's own when none is, is used in a namespace between the
    /// function and the scope shared with the symbol (`isNameUsed`, which asks
    /// `DecompileCallback.isNameUsed`): one more scope would be printed.
    pub(crate) fn scoped_name(&self, own: &str, name: &str) -> Result<(String, bool)> {
        let (prefix, base) = super::printlanguage::scope_cut(name).map_or(("", name), |i| name.split_at(i + 2));
        let (up, sp) = (self.ns_path(own)?, self.ns_path(prefix)?);
        let shared = up.iter().zip(sp).take_while(|(a, b)| a == b).count();
        let first = sp.get(shared).map_or(base, |s| s.as_str());
        let mut scope: String = up[..shared].iter().map(|n| format!("{n}::")).collect();
        let mut hidden = false;
        for n in &up[shared..] {
            scope.push_str(n);
            scope.push_str("::");
            hidden |= self.ns_names.contains(&(scope.clone(), first.to_string()));
        }
        let shown: String = sp[shared..].iter().map(|n| format!("{n}::")).collect();
        Ok((format!("{shown}{base}"), hidden))
    }

    /// Index the records of `text` and decode its core types into `arch` (in place of the
    /// console's) and its `type` records after them.
    pub(crate) fn load(arch: &mut Arch, text: String) -> Result<Facts> {
        let mut lines = text.lines();
        if lines.next() != Some("ghidra-rs-facts 2") {
            return err("facts: not a facts file of version 2 (write it again: tools/ghidra-facts.sh)");
        }
        let at = |s: &str| {
            let start = s.as_ptr() as usize - text.as_ptr() as usize;
            start..start + s.len()
        };
        // `Architecture::createUnknownModel`: a copy of the default model for `unknown` and for
        // each other model name of the facts the cspec lacks (x86-64-gcc.cspec has no
        // `__thiscall`, which the DWARF import sets); made here, before the first use, as the
        // C++ makes it at its first use (FuncProto::decode). The C++ prints such a name in the
        // declaration, `unknown` excepted (setPrintInDecl).
        let models = &mut arch.spec.models;
        let mut names = vec!["unknown".to_string()];
        for (i, _) in text.match_indices(" model=\"") {
            let rest = &text[i + 8..];
            let n = &rest[..rest.find('"').unwrap_or(0)];
            if !n.is_empty() && n != "default" && !names.iter().any(|x| x == n) {
                names.push(n.to_string());
            }
        }
        for n in names {
            let known = models.list.iter().any(|m| m.name == n) || models.unported.iter().any(|u| u.0 == n);
            if n == "unknown" || !known {
                let mut m = models.get(models.default).clone();
                m.name = n;
                models.unknown.push(ModelId(models.list.len() as u32));
                models.list.push(m);
            }
        }
        let mut f = Facts {
            text: String::new(),
            blocks: Vec::new(),
            wrefs: HashSet::new(),
            bodies: BTreeMap::new(),
            funcs: HashMap::new(),
            extrefs: HashMap::new(),
            data: BTreeMap::new(),
            labels: HashMap::new(),
            depths: HashSet::new(),
            strings: BTreeMap::new(),
            undef: BTreeMap::new(),
            comments: HashMap::new(),
            tracked: BTreeMap::new(),
            overrides: HashMap::new(),
            types: HashMap::new(),
            ns: HashMap::new(),
            ns_paths: HashMap::new(),
            ns_names: HashSet::new(),
            underived: HashMap::new(),
            underived_data: BTreeMap::new(),
        };
        // functions in a namespace: entry and namespace id, named once the `ns` records are read
        let mut scoped = Vec::new();
        // data symbols in a namespace: namespace id and name
        let mut scoped_data: Vec<(u64, String)> = Vec::new();
        let scope_id = |x: &str| attr_of(x, "<doc", "id").map_or(Ok(0), |id| hex(&id));
        let mut dec =
            TypeDecoder { records: HashMap::new(), done: Cow::Owned(HashMap::new()), depth: 0, later: Vec::new() };
        let bad = |line: &str| facts_err(format!("bad record: {}", line.chars().take(60).collect::<String>()));
        for line in lines {
            let mut it = line.splitn(4, '\t');
            let (kind, a, b, c) = (it.next().unwrap_or(""), it.next(), it.next(), it.next());
            match (kind, a, b, c) {
                ("coretypes", Some(x), None, None) => {
                    let root = parse(x)?;
                    let mut core = Vec::new();
                    for t in &root.kids {
                        let meta = t.req("metatype").map_err(facts_err)?;
                        // TypeChar and TypeUnicode of another metatype (Java's `uchar` is a uint)
                        // have their own sub-metatypes: not ported
                        if (t.flag("char") || t.flag("utf")) && meta != "int" {
                            return err(format!("facts: a core character data-type of metatype {meta} is not ported"));
                        }
                        core.push(CoreType {
                            name: t.req("name").map_err(facts_err)?,
                            size: t.int("size").map_err(facts_err)? as u32,
                            meta: meta_of(meta).ok_or_else(|| facts_err(format!("core metatype {meta}")))?,
                            ascii: t.flag("char"),
                            utf: t.flag("utf"),
                            id: hex(t.req("id").map_err(facts_err)?)?,
                        });
                    }
                    dec.done =
                        Cow::Owned(arch.types.set_core(&mut core).into_iter().map(|(id, t)| (id, Ok(t))).collect());
                }
                ("block", Some(first), Some(last), Some(flags)) => {
                    if flags.contains('v') {
                        return err("facts: a volatile memory block is not ported");
                    }
                    f.blocks.push((hex(first)?, hex(last)?, flags.contains('w')));
                }
                ("wref", Some(a), None, None) => {
                    f.wrefs.insert(hex(a)?);
                }
                ("func", Some(a), Some(x), None) => {
                    let entry = hex(a)?;
                    f.funcs.insert(entry, at(x));
                    arch.add_function(entry, function_name(x).ok_or_else(|| bad(line))?);
                    // FunctionSymbol::decode: the function's size from 2 to 8 bytes is its symbol's
                    if let Some(f) = arch.functions.get_mut(&entry) {
                        let size = match attr_of(x, "<function", "size") {
                            None => 0,
                            Some(s) => s.parse::<u32>().map_err(|_| bad(line))?,
                        };
                        if (2..=8).contains(&size) {
                            f.consume = size;
                        }
                    }
                    scoped.push((entry, scope_id(x)?));
                }
                ("body", Some(a), ..) => {
                    let entry = hex(a)?;
                    for r in line.split('\t').skip(2) {
                        let (first, last) = r.split_once('-').ok_or_else(|| bad(line))?;
                        f.bodies.insert(hex(first)?, (hex(last)?, entry));
                    }
                }
                ("tracked", Some(a), Some(x), None) => {
                    f.tracked.insert(hex(a)?, at(x));
                }
                ("comments", Some(a), Some(x), None) => {
                    f.comments.insert(hex(a)?, at(x));
                }
                ("data", Some(a), Some(len), Some(x)) => {
                    let head = x.get(..x.find("</").unwrap_or(x.len()).min(400)).unwrap_or(x);
                    let kind = if head.contains("<mapsym><externrefsymbol") {
                        DataKind::ExternRef
                    } else if head.contains("<mapsym><labelsym") {
                        DataKind::Label
                    } else {
                        DataKind::Symbol
                    };
                    let tag = head.split("<mapsym>").nth(1).and_then(|t| t.split('>').next()).unwrap_or("");
                    if !x.starts_with("<doc id=\"0x0\">") {
                        if let Some(name) = attr_of(head, "<mapsym><", "name") {
                            scoped_data.push((scope_id(x)?, name));
                        }
                    }
                    f.data.insert(
                        hex(a)?,
                        DataRec {
                            xml: at(x),
                            len: len.parse().map_err(|_| bad(line))?,
                            kind,
                            readonly: tag.contains(" readonly=\"true\""),
                            volatile: tag.contains(" volatile=\"true\""),
                        },
                    );
                }
                ("extref", Some(a), Some(x), None) => {
                    // the function an external reference resolves to is hung on the pointer's
                    // address (`DecompileCallback.encodeExternalRef`), as the prelude's
                    // `map function <slot> <name> nocode` and `map externalref <slot> <slot>`
                    let slot = hex(a)?;
                    f.extrefs.insert(slot, at(x));
                    arch.add_function(slot, function_name(x).ok_or_else(|| bad(line))?);
                    arch.add_externref(slot, slot);
                    scoped.push((slot, scope_id(x)?));
                }
                ("label", Some(a), Some(name), own) => {
                    f.labels.insert(hex(a)?, (at(name), own.map(hex).transpose()?));
                }
                ("depth", Some(entry), Some(to), Some(_)) => {
                    // a target outside memory is never the address of a queried function
                    if to != "-" {
                        f.depths.insert(hex(entry)?);
                    }
                }
                ("string", Some(a), Some(len), Some(n)) => {
                    let len = len.parse().map_err(|_| bad(line))?;
                    f.strings.insert(hex(a)?, (len, n.parse().ok()));
                }
                ("undef", Some(first), Some(last), Some(prefix)) => {
                    f.undef.insert(hex(first)?, (hex(last)?, at(prefix)));
                }
                ("override", Some(a), Some(kind), None) => {
                    f.overrides.entry(hex(a)?).or_default().push(at(kind));
                }
                ("type", Some(id), Some(x), None) => {
                    dec.records.insert(hex(id)?, x);
                }
                ("ns", Some(id), Some(x), None) => {
                    let path = parse(x)?;
                    let names: Vec<String> =
                        path.kids.iter().filter(|v| !v.text.is_empty()).map(|v| v.text.clone()).collect();
                    let mut text = String::new();
                    for (n, name) in names.iter().enumerate() {
                        if !text.is_empty() {
                            f.ns_names.insert((text.clone(), name.clone()));
                        }
                        text.push_str(name);
                        text.push_str("::");
                        let path = names[..=n].to_vec();
                        let known = f.ns_paths.entry(text.clone()).or_insert_with(|| Ok(path.clone()));
                        if known.as_ref().is_ok_and(|k| *k != path) {
                            *known = Err(());
                        }
                    }
                    f.ns.insert(hex(id)?, text);
                }
                ("underived", Some(a), Some("data"), Some(last)) => {
                    f.underived_data.insert(hex(a)?, hex(last)?);
                }
                ("underived", Some(a), Some(what), None) if what != "data" => {
                    f.underived.entry(hex(a)?).or_default().push(at(what));
                }
                _ => return Err(bad(line)),
            }
        }
        for (entry, id) in scoped.into_iter().filter(|s| s.1 != 0) {
            let prefix = f.ns.get(&id).ok_or_else(|| facts_err(format!("no namespace with id {id:#x}")))?;
            if let Some(func) = arch.functions.get_mut(&entry) {
                f.ns_names.insert((prefix.clone(), func.name.clone()));
                func.name.insert_str(0, prefix);
            }
        }
        for (id, name) in scoped_data {
            let prefix = f.ns.get(&id).ok_or_else(|| facts_err(format!("no namespace with id {id:#x}")))?;
            f.ns_names.insert((prefix.clone(), name));
        }
        // in one order, so that every load gives the same types
        let mut ids: Vec<u64> = dec.records.keys().copied().collect();
        ids.sort_unstable();
        for id in ids {
            if !dec.done.contains_key(&id) {
                let t = xml::parse(dec.records[&id]).and_then(|r| dec.decode_new(&mut arch.types, &r, Some(id)));
                dec.done.to_mut().entry(id).or_insert(t);
            }
        }
        let TypeDecoder { done, .. } = dec;
        f.types = done.into_owned();
        // an external reference's symbol is named by its record (`<name>_exref`)
        let named: Vec<(u64, String)> = f
            .data
            .iter()
            .filter(|(_, r)| r.kind == DataKind::ExternRef)
            .filter_map(|(&a, r)| Some((a, attr_of(&text[r.xml.clone()], "<externrefsymbol", "name")?)))
            .collect();
        for (slot, name) in named {
            arch.name_externref(slot, name);
        }
        f.text = text;
        Ok(f)
    }

    fn xml(&self, r: &Range<usize>) -> &str {
        &self.text[r.clone()]
    }

    fn decoder(&self) -> TypeDecoder<'_> {
        TypeDecoder { records: HashMap::new(), done: Cow::Borrowed(&self.types), depth: 0, later: Vec::new() }
    }

    /// The `data` record holding `addr`.
    fn data_at(&self, addr: u64) -> Option<(u64, &DataRec)> {
        let (&first, rec) = self.data.range(..=addr).next_back()?;
        (addr - first < rec.len).then_some((first, rec))
    }

    /// The name prefix of the symbol Java makes for `addr` when it is an undefined byte of a
    /// block that is not writable (an `undef` record) and has no `data` record of its own.
    fn undef_prefix(&self, addr: u64) -> Option<&str> {
        let (_, (last, prefix)) = self.undef.range(..=addr).next_back()?;
        (addr <= *last).then(|| self.xml(prefix))
    }

    /// The defined string data holding `addr` (`DecompileCallback.getStringData` reads the
    /// listing's string there, not the bytes up to a terminator): the offset of `addr` in it
    /// and, when the export found the string plain (one-byte ASCII characters, the data's own
    /// first bytes, zeros after them, no translation), its number of characters.
    pub(crate) fn string_at(&self, addr: u64) -> Option<(u64, Option<u64>)> {
        // data that is not derived may be a string: not a plain one, so that the printer fails
        if let Some(first) = self.underived_data_at(addr) {
            return Some((addr - first, None));
        }
        let (&first, &(len, chars)) = self.strings.range(..=addr).next_back()?;
        (addr - first < len).then_some((addr - first, chars))
    }

    /// The first address of the data holding `addr` that the facts name as not derived.
    fn underived_data_at(&self, addr: u64) -> Option<u64> {
        let (&first, &last) = self.underived_data.range(..=addr).next_back()?;
        (addr <= last).then_some(first)
    }

    /// The function whose body holds `addr`: its entry and the last address of that range.
    fn body_at(&self, addr: u64) -> Option<(u64, u64, u64)> {
        let (&first, &(last, entry)) = self.bodies.range(..=addr).next_back()?;
        (addr <= last).then_some((first, last, entry))
    }

    /// Whether Java answers a query at `addr` with the function containing it
    /// (`DecompileCallback.lookupSymbol`: an external reference at the address comes first).
    fn in_function(&self, addr: u64) -> bool {
        self.body_at(addr).is_some() && !self.data.get(&addr).is_some_and(|r| r.kind == DataKind::ExternRef)
    }

    /// The read-only property of `addr` after a query there (`ScopeGhidra::dump2Cache`,
    /// `decodeHole`): a data symbol's flag over the symbol; in a function, read-only past the
    /// first `MAX_FUNCTION_OFFCUT` bytes after the entry (a hole to the end of the range) and
    /// before the entry; else the hole's (`MappedEntry.getMutabilityOfAddress`: a block that
    /// is not writable, unless the address has a write reference).
    pub(crate) fn readonly(&self, addr: u64) -> bool {
        if !self.data.get(&addr).is_some_and(|r| r.kind == DataKind::ExternRef) {
            if let Some((first, last, entry)) = self.body_at(addr) {
                let in_entry_range = first <= entry && entry <= last;
                return !(in_entry_range && addr >= entry && addr - entry < MAX_FUNCTION_OFFCUT);
            }
        }
        if let Some((_, rec)) = self.data_at(addr) {
            return rec.readonly;
        }
        self.blocks.iter().any(|&(first, last, write)| first <= addr && addr <= last && !write)
            && !self.wrefs.contains(&addr)
    }

    /// The data symbol holding `addr` (`ScopeGhidra::removeQuery` answered with a `<symbol>`),
    /// its data-type decoded into `types`. None for a hole, a function or an external
    /// reference.
    pub(crate) fn data_symbol(&self, types: &mut TypeFactory, addr: u64) -> Result<Option<DataSym>> {
        if self.in_function(addr) {
            return Ok(None);
        }
        if let Some(first) = self.underived_data_at(addr) {
            return err(underived_data(first));
        }
        let (first, kind, xml) = match (self.data_at(addr), self.undef_prefix(addr)) {
            (Some((_, rec)), _) if rec.kind == DataKind::ExternRef => return Ok(None),
            (Some((first, rec)), _) if rec.volatile => {
                return err(format!("facts: the volatile symbol at {first:#x} is not ported"));
            }
            (Some((first, rec)), _) => (first, rec.kind, Cow::Borrowed(self.xml(&rec.xml))),
            // `DecompileCallback.encodeData` of an undefined byte without a symbol, in a block
            // that is not writable: the text `ExportFacts.java` checked against Java's
            (None, Some(prefix)) => (
                addr,
                DataKind::Symbol,
                Cow::Owned(format!(
                    "<doc id=\"0x0\"><mapsym><symbol id=\"0x0\" name=\"{prefix}{addr:08x}\" typelock=\"true\" \
                     namelock=\"true\" readonly=\"true\" merge=\"false\" cat=\"-1\"><typeref name=\"undefined\" \
                     id=\"0xc000000000000000\"/></symbol><addr space=\"ram\" offset=\"{addr:#x}\" size=\"1\"/>\
                     <rangelist/></mapsym></doc>"
                )),
            ),
            (None, None) => return Ok(None),
        };
        let doc = parse(&xml)?;
        let (sym, prefix) = self.mapsym(&doc)?;
        let (Some(head), Some(addr_el)) = (sym.kids.first(), sym.kid("addr")) else {
            return err(format!("facts: bad symbol at {first:#x}"));
        };
        let name = format!("{prefix}{}", head.req("name").map_err(facts_err)?);
        let size = addr_el.int("size").map_err(facts_err)? as u32;
        let ty = match kind {
            // LabSymbol::buildType
            DataKind::Label => types.base(1, Meta::Unknown),
            _ => {
                let [t] = head.kids.as_slice() else { return err(format!("facts: symbol {name} without a data-type")) };
                self.decoder()
                    .decode(types, t)
                    .map_err(|e| LowlevelError(format!("facts: the data-type of {name}: {e}")))?
            }
        };
        if head.attr_names().any(|a| matches!(a, "format" | "hiddenretparm" | "indirectstorage" | "thisptr")) {
            return err(format!("facts: an attribute of symbol {name} is not ported"));
        }
        // Symbol::decodeHeader: `merge="false"` isolates the symbol and locks its type
        let isolated = head.attr("merge").is_some() && !head.flag("merge");
        Ok(Some(DataSym { addr: first, size, name, ty, type_locked: head.flag("typelock") || isolated }))
    }

    /// The function at `entry` as a caller sees it, or as its own decompile starts (`own`):
    /// `FuncProto::decode` of its `<prototype>` over the parameters of its `<localdb>`
    /// (`ProtoStoreSymbol`).
    pub(crate) fn function(&self, arch: &Arch, types: &mut TypeFactory, entry: u64, own: bool) -> Result<FuncFact> {
        self.derived(entry, "function")?;
        if own {
            self.derived(entry, "locals")?;
            self.derived(entry, "overrides")?;
        }
        let rec =
            if arch.externref_target(entry).is_some() { self.extrefs.get(&entry) } else { self.funcs.get(&entry) };
        let rec = rec.ok_or_else(|| LowlevelError(format!("facts: no function at {entry:#x}")))?;
        let doc = parse(self.xml(rec))?;
        let (sym, prefix) = self.mapsym(&doc)?;
        let func = sym.kid("function").ok_or_else(|| facts_err("no <function>".into()))?;
        let name = func.attr("name").unwrap_or("");
        let unported = |what: &str| LowlevelError(format!("facts: function {name}: {what} is not ported"));
        let _ = prefix;
        if func.flag("inline") || func.kid("jumptablelist").is_some() || func.kid("override").is_some() {
            return Err(unported("an inline flag, jump-table override or prototype override"));
        }
        let e = |m: String| LowlevelError(format!("facts: function {name}: {m}"));
        let mut dec = self.decoder();
        // the local scope: parameters (category 0, by index) and name recommendations
        let (mut params, mut name_recs) = (Vec::new(), Vec::new());
        for m in func.find("symbollist").map_or(&[][..], |l| l.kids.as_slice()) {
            let is_param = m.kid("symbol").is_some_and(|s| s.attr("cat") == Some("0"));
            if !own && !is_param {
                continue; // a caller reads the prototype only
            }
            let (Some(sym), Some(addr)) = (m.kid("symbol"), m.kids.get(1)) else {
                return Err(unported("a local symbol that is no <symbol>"));
            };
            if addr.name != "addr" {
                return Err(unported("a dynamic (hash) local symbol"));
            }
            if sym.attr_names().any(|a| matches!(a, "format" | "hiddenretparm" | "indirectstorage")) {
                return Err(unported("a hidden return parameter or a display format"));
            }
            let storage = storage(arch, addr).map_err(e)?.ok_or_else(|| unported("a symbol without storage"))?;
            let sname = sym.req("name").map_err(e)?.to_string();
            let locked = sym.flag("typelock") || (sym.attr("merge").is_some() && !sym.flag("merge"));
            if is_param {
                if !locked {
                    return Err(unported("a parameter without a locked data-type"));
                }
                let [t] = sym.kids.as_slice() else { return Err(e("bad parameter".into())) };
                let ty = dec.decode(types, t).map_err(e)?;
                let name_locked = sym.flag("namelock");
                params.push((
                    sym.int("index").map_err(e)?,
                    Param { name: sname, storage: Some(storage), ty, name_locked, hidden_ret: false },
                ));
            } else if locked {
                return Err(unported("a local variable with a locked data-type"));
            } else if sym.flag("namelock") {
                if m.kid("rangelist").is_some_and(|r| !r.kids.is_empty()) {
                    return Err(unported("a name for a variable with a use point"));
                }
                name_recs.push(NameRec { storage, name: sname });
            }
        }
        params.sort_by_key(|p| p.0);
        let p = func.kid("prototype").ok_or_else(|| e("no <prototype>".into()))?;
        if p.flag("constructor") || p.flag("destructor") || p.flag("inline") {
            return Err(unported("a constructor or destructor, or an inline prototype"));
        }
        // ActionPrototypeWarnings: what the C++ reads the flag for, a warning about an unknown model
        if p.flag("custom") && matches!(p.attr("model"), None | Some("" | "unknown")) {
            return Err(unported("custom storage with an unknown model"));
        }
        let models = &arch.spec.models;
        let mut proto = FuncProto::default();
        // FuncProto::decode: the model first (an unrecognized name makes an unknown model)
        let model = match p.attr("model") {
            None | Some("" | "default") => models.default,
            Some(n) => models
                .find(n)
                .map_err(|_| unported(&format!("the unrecognized model name {n} (createUnknownModel)")))?,
        };
        // DecompileCallback.getExtraPopOverride: a callee's extrapop is the override at a call
        // site of the function being decompiled; the facts hold each function's own value only
        if own && self.depths.contains(&entry) {
            return Err(unported("a stack-depth-change override at a call site (getExtraPopOverride)"));
        }
        proto.set_model(models, model);
        match p.attr("extrapop") {
            Some("unknown") => proto.extrapop = ExtraPop::Unknown,
            Some(_) => proto.extrapop = ExtraPop::Known(p.int("extrapop").map_err(e)? as i32),
            None => {}
        }
        proto.no_return = p.flag("noreturn") || func.flag("noreturn");
        if let Some(inject) = p.kid("inject") {
            let id = arch.spec.injects.callfixup_id(inject.text.trim());
            proto.inject = Some(id.ok_or_else(|| e(format!("unknown call fixup {}", inject.text)))?);
        }
        let ret = p.kid("returnsym").ok_or_else(|| e("Missing <returnsym> tag".into()))?;
        let [raddr, rtype] = ret.kids.as_slice() else { return Err(e("bad <returnsym>".into())) };
        let output_locked = ret.flag("typelock");
        let input_locked = !params.is_empty() || p.flag("voidlock");
        proto.model_locked = p.flag("modellock") || p.flag("voidlock") || output_locked;
        if p.kid("internallist").is_some() {
            return Err(unported("an <internallist>"));
        }
        // FuncProto::decodeEffect / decodeLikelyTrash: a prototype's own lists (isCompatible
        // compares them)
        if ["unaffected", "killedbycall", "returnaddress", "likelytrash"].iter().any(|k| p.kid(k).is_some()) {
            return Err(unported("a prototype with its own effect or likely-trash list"));
        }
        if output_locked && !input_locked {
            return Err(unported("a prototype with only its output locked"));
        }
        if input_locked {
            let ty = dec.decode(types, rtype).map_err(e)?;
            let storage = storage(arch, raddr).map_err(e)?;
            if output_locked && storage.is_none() && types.meta(ty) != Meta::Void {
                return Err(unported("a locked return value without storage"));
            }
            proto.locked = Some(Box::new(Locked {
                inputs: params.into_iter().map(|p| p.1).collect(),
                output: Param {
                    name: String::new(),
                    storage: storage.filter(|_| output_locked && types.meta(ty) != Meta::Void),
                    ty,
                    name_locked: false,
                    hidden_ret: false,
                },
                dotdotdot: p.flag("dotdotdot"),
                output_size_locked: output_locked && types.meta(ty) == Meta::Unknown,
                output_locked,
            }));
        } else if p.flag("dotdotdot") {
            return Err(unported("an unlocked varargs prototype"));
        }
        Ok(FuncFact { proto, name_recs })
    }

    /// The range (first address, length) of the data symbol or label holding `addr`, without
    /// reading it.
    pub(crate) fn data_range(&self, addr: u64) -> Option<(u64, u64)> {
        if self.in_function(addr) {
            return None;
        }
        // to the end of the memory: a read that goes on past the data is one of it too, and
        // `data_symbol` then fails
        if let Some(first) = self.underived_data_at(addr) {
            return Some((first, u64::MAX - first));
        }
        match self.data_at(addr) {
            Some((first, rec)) => (rec.kind != DataKind::ExternRef).then_some((first, rec.len)),
            None => self.undef_prefix(addr).map(|_| (addr, 1)),
        }
    }

    /// Whether a data symbol of a composite data-type lies where
    /// `TypeSpacebase::nearestArrayedComponentForward` and `Backward` look from `addr`: up to
    /// `MAX_ARRAY_SLACK_BACKWARD` (8) bytes before and `MAX_ARRAY_SLACK_FORWARD` (128) after,
    /// in the 8-byte steps of `ScopeGhidra::findSymbolBefore`/`After` (so 8 more each way).
    pub(crate) fn composite_near(&self, types: &mut TypeFactory, addr: u64) -> Result<bool> {
        let (lo, hi) = (addr.saturating_sub(16), addr.saturating_add(136));
        let start = self.data_at(lo).map_or(lo, |(first, _)| first);
        for (&a, _) in self.data.range(start..=hi) {
            let Some(d) = self.data_symbol(types, a)? else { continue };
            let base = types.strip_typedefs(d.ty);
            if matches!(types.meta(base), Meta::Struct | Meta::Union | Meta::Array) {
                return Ok(true);
            }
        }
        // the ranges do not overlap: the last one that starts by `hi` ends last
        match self.underived_data.range(..=hi).next_back() {
            Some((&first, &last)) if last >= lo => err(underived_data(first)),
            _ => Ok(false),
        }
    }

    /// The XML of the `func` record of the function at `entry`.
    pub(crate) fn function_xml(&self, entry: u64) -> Option<&str> {
        self.funcs.get(&entry).map(|r| self.xml(r))
    }

    /// Puts `xml` in the place of the `func` record of `entry`, for the decompiles to come.
    pub(crate) fn replace_function(&mut self, entry: u64, xml: &str) {
        let start = self.text.len();
        self.text.push_str(xml);
        self.funcs.insert(entry, start..self.text.len());
    }

    /// The Ghidra id of each core type and each data-type of a `type` record, the lowest of several.
    pub(crate) fn type_ids(&self) -> HashMap<TypeId, u64> {
        let mut ids = HashMap::new();
        for (&id, t) in &self.types {
            if let Ok(t) = t {
                ids.entry(*t).and_modify(|i: &mut u64| *i = id.min(*i)).or_insert(id);
            }
        }
        ids
    }

    /// Fails when the facts name `what` at `addr` as not derived (an `underived` record).
    pub(crate) fn derived(&self, addr: u64, what: &str) -> Result<()> {
        match self.underived.get(&addr) {
            Some(v) if v.iter().any(|r| self.xml(r) == what) => {
                err(format!("facts: the {what} at {addr:#x} are not derived by ghidra-rs (analyze --facts)"))
            }
            _ => Ok(()),
        }
    }

    /// `getCodeLabel`: the listing's label at an instruction, while the function at `entry` is
    /// decompiled.
    pub(crate) fn label(&self, addr: u64, entry: u64) -> Result<Option<&str>> {
        self.derived(addr, "label")?;
        let Some((name, own)) = self.labels.get(&addr) else { return Ok(None) };
        if own.is_some_and(|o| o != entry) {
            return err(format!(
                "facts: the label at {addr:#x} is in the namespace of another function (getCodeLabel prefixes it): not ported"
            ));
        }
        Ok(Some(self.xml(name)))
    }

    /// `getComments` of the function at `entry`.
    pub(crate) fn comments(&self, entry: u64) -> Result<Vec<ListingComment>> {
        self.derived(entry, "comments")?;
        let Some(r) = self.comments.get(&entry) else { return Ok(Vec::new()) };
        let root = parse(self.xml(r))?;
        let mut out = Vec::new();
        for c in root.kids_named("comment") {
            let [_, addr, text] = c.kids.as_slice() else { return err("facts: bad <comment>") };
            out.push(ListingComment {
                kind: c.req("type").map_err(facts_err)?.to_string(),
                addr: addr.int("offset").map_err(facts_err)? as u64,
                text: text.text.clone(),
            });
        }
        Ok(out)
    }

    /// `getTrackedRegisters` at the entry of a function: space, offset, size, value.
    pub(crate) fn tracked(&self, arch: &Arch, entry: u64) -> Result<Vec<(u32, u64, u32, u64)>> {
        let Some((_, r)) = self.tracked.range(..=entry).next_back() else { return Ok(Vec::new()) };
        let root = parse(self.xml(r))?;
        let mut out = Vec::new();
        for s in root.kids_named("set") {
            let name = s.req("space").map_err(facts_err)?;
            let space = arch.sleigh.spaces.iter().position(|sp| sp.name == name);
            let space = space.ok_or_else(|| facts_err(format!("Unknown space name: {name}")))? as u32;
            let int = |n| s.int(n).map_err(facts_err);
            out.push((space, int("offset")? as u64, int("size")? as u32, int("val")? as u64));
        }
        Ok(out)
    }

    /// The overrides of the instruction at `addr` (`CALL_RETURN`, ...).
    pub(crate) fn overrides(&self, addr: u64) -> impl Iterator<Item = &str> {
        self.overrides.get(&addr).into_iter().flatten().map(|r| self.xml(r))
    }
}

/// Port of `ScopeGhidra::removeQuery` answered with a data symbol: the symbol holding `addr`
/// joins the function's global scope (the cache of `ScopeGhidra`), unless one holds the address
/// already. Nothing without facts or outside ram.
pub(crate) fn query_symbol(fd: &mut Funcdata, arch: &Arch, space: Space, addr: u64) -> Result<()> {
    let Some(facts) = &arch.facts else {
        // without facts the global scope still has the `<default_symbols>` of the processor
        // spec (`SleighArchitecture::buildSymbols`: `Scope::addSymbol`, no lock on the symbol)
        let Space::Sleigh(sp) = space else { return Ok(()) };
        let Some(s) = arch.default_symbol(sp, addr) else { return Ok(()) };
        if fd.symtab.find_container(GLOBAL, space, addr, 1, None)?.is_some() {
            return Ok(());
        }
        let ty = fd.types.base(s.size, super::types::Meta::Unknown);
        let entry = SymbolEntry {
            space,
            offset: s.addr,
            size: s.size,
            uselimit: UseLimit::default(),
            conflict: false,
            piece: None,
        };
        fd.symtab.add_symbol(GLOBAL, &s.name, Some(ty), None, Some(entry))?;
        return Ok(());
    };
    if space != Space::Sleigh(arch.spec.stack_container)
        || fd.symtab.find_container(GLOBAL, space, addr, 1, None)?.is_some()
    {
        return Ok(());
    }
    let Some(d) = facts.data_symbol(&mut fd.types, addr)? else { return Ok(()) };
    let entry = SymbolEntry {
        space,
        offset: d.addr,
        size: d.size,
        uselimit: UseLimit::default(),
        conflict: false,
        piece: None,
    };
    let sym = fd.symtab.add_symbol(GLOBAL, &d.name, Some(d.ty), None, Some(entry))?;
    fd.symtab.lock_symbol(&fd.types, sym, d.type_locked, true);
    Ok(())
}

/// What a data symbol of the facts gives the ram varnodes it holds when they are made
/// (`Varnode::setSymbolProperties`): its data-type, locked, when the symbol's is locked and
/// known (`SymbolEntry::updateType`; `Varnode::updateType` takes an unknown type as not
/// locked), and the link to the symbol, which every data symbol of Java Ghidra isolates from
/// speculative merging ([`Funcdata::isolated`]). Runs where
/// [`super::infertypes::symbol_types`] does. A varnode inside a symbol of a composite
/// data-type would need `TypeFactory::getExactPiece` and the partial types: not ported.
pub(crate) fn symbol_types(fd: &mut Funcdata, arch: &Arch) -> Result<()> {
    let (Some(facts), Some(ram)) = (&arch.facts, fd.ram) else { return Ok(()) };
    for vn in fd.loc_space(Space::Sleigh(ram)) {
        let v = fd.vn(vn);
        let (off, size, locked) = (v.offset, v.size, v.has(VnFlags::TYPELOCK));
        if !arch.data_holds(off, size) {
            continue;
        }
        fd.isolated.insert(vn);
        if locked {
            continue;
        }
        // ScopeGhidra::findContainer: the cache (the global scope) first, which keeps what
        // ActionNameVars gave a size-locked symbol over a restart; then Ghidra
        let cached = fd.symtab.find_container(GLOBAL, Space::Sleigh(ram), off, size, None)?;
        let (ty, type_locked, addr) = match cached {
            Some((sym, ei)) => {
                let s = fd.symtab.symbol(sym);
                // a C++ symbol always has a data-type
                let Some(ty) = s.ty else {
                    return err(format!("facts: the cached global symbol {} has no data-type", s.name));
                };
                let e = &s.entries[ei];
                (ty, s.flags.type_locked, e.offset)
            }
            None => {
                let Some(d) = facts.data_symbol(&mut fd.types, off)? else { continue };
                (d.ty, d.type_locked, d.addr)
            }
        };
        // Symbol::getSizedType: the symbol's type for the whole symbol, else its component of
        // that size, or a piece of the structure
        if type_locked {
            let piece = fd.types.exact_piece(ty, (off - addr) as i64, size)?;
            if let Some(piece) = piece.filter(|&t| fd.types.meta(t) != Meta::Unknown) {
                update_type(fd, vn, piece, true, true);
            }
        }
    }
    Ok(())
}

/// The value of attribute `attr` of the first `tag` element of `xml`, unescaped: a scan, for
/// the load, which parses no record.
fn attr_of(xml: &str, tag: &str, attr: &str) -> Option<String> {
    let rest = &xml[xml.find(tag)? + tag.len()..];
    let rest = &rest[..rest.find('>')?];
    let pat = format!(" {attr}=\"");
    let v = &rest[rest.find(&pat)? + pat.len()..];
    let v = &v[..v.find('"')?];
    Some(
        v.replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&quot;", "\"")
            .replace("&apos;", "'")
            .replace("&amp;", "&"),
    )
}

/// The name of the `<function>` of a record.
fn function_name(xml: &str) -> Option<String> {
    attr_of(xml, "<function", "name")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attribute_scan() {
        let x =
            r#"<doc id="0x0"><mapsym><function id="0x1" name="a&lt;b&gt;" size="2"><addr/></function></mapsym></doc>"#;
        assert_eq!(function_name(x).as_deref(), Some("a<b>"));
        assert_eq!(attr_of(x, "<function", "size").as_deref(), Some("2"));
        assert_eq!(attr_of(x, "<function", "label"), None);
    }

    /// Reads the type of id 1 of some records.
    fn decoded(records: &[(u64, String)]) -> (TypeFactory, TypeId) {
        let mut types = TypeFactory::new();
        let mut decoder = TypeDecoder {
            records: records.iter().map(|(id, x)| (*id, x.as_str())).collect(),
            done: Cow::Owned(TypeIds::new()),
            depth: 0,
            later: Vec::new(),
        };
        let root = xml::parse(r#"<typeref name="" id="0x1"/>"#).unwrap();
        let t = decoder.decode(&mut types, &root).unwrap();
        (types, t)
    }

    fn structure(name: &str, size: u32, fields: &str) -> String {
        format!(r#"<type name="{name}" metatype="struct" size="{size}" alignment="4">{fields}</type>"#)
    }

    fn pointer_field(name: &str, offset: u32, to: u64) -> String {
        format!(
            r#"<field name="{name}" offset="{offset}"><type name="" metatype="ptr" size="4"><typeref name="" id="{to:#x}"/></type></field>"#
        )
    }

    fn int_field(name: &str, offset: u32) -> String {
        format!(r#"<field name="{name}" offset="{offset}"><type name="int4" metatype="int" size="4"/></field>"#)
    }

    /// `struct a::Item { b::Item *o; int x; }` and `struct b::Item { int p; int q; }`: the records have the
    /// names without their namespaces.
    #[test]
    fn two_structures_of_one_name() {
        let first = structure("Item", 8, &(pointer_field("o", 0, 2) + &int_field("x", 4)));
        let second = structure("Item", 8, &(int_field("p", 0) + &int_field("q", 4)));
        let (types, a) = decoded(&[(1, first), (2, second)]);
        let b = types.ptr_to(types.sub_type(a, 0).unwrap().0).unwrap();
        assert_ne!(a, b);
        assert_eq!(types.meta(types.sub_type(b, 0).unwrap().0), Meta::Int);
    }

    /// Of a chain longer than what is read at once one structure can't be read: those after it are, and it
    /// tells why when it is asked for a field, not before.
    #[test]
    fn a_structure_that_cannot_be_read_is_loud() {
        let last = 3 * DEEP as u64;
        let record = |i: u64| {
            let fields = match i {
                _ if i == last => int_field("end", 0),
                _ if i == last - 9 => "<bogus/>".to_string() + &pointer_field("next", 0, i + 1),
                _ => pointer_field("other", 0, i + 1) + &pointer_field("next", 4, i % last + 1),
            };
            (i, structure(&format!("E{i}"), 8, &fields))
        };
        let (types, mut t) = decoded(&(1..=last).map(record).collect::<Vec<_>>());
        for _ in 1..last - 9 {
            t = types.sub_type(t, 4).and_then(|f| types.ptr_to(f.0)).unwrap();
        }
        assert_eq!((types.name(t), types.missed()), (Some("E183"), None));
        assert_eq!(types.sub_type(t, 0), None);
        assert_eq!(types.missed(), Some("struct E183: a <bogus> of this form is not ported"));
    }
}
