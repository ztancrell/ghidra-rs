//! A PDB found for a program (`find`) and what of it the analysis and the facts take (`Applied`): the
//! functions to make (`analysis::driver`), and their names, signatures, data and types as the facts
//! have them (`factsout`).
use super::program::{self, Path};
use super::{Identity, Pdb, Result};
use crate::gdt::protos;
use crate::gdt::Kind;
use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;

/// The name of a symbol: with its namespaces, or as the public symbol has it, for the demangler.
#[derive(Debug, Clone, PartialEq)]
pub enum Name {
    Path(Vec<String>, String),
    Raw(String),
}

#[derive(Debug, Clone)]
pub struct Function {
    pub name: Name,
    /// the `func` record's text of its signature, with places for its address and size; `Err`: what of
    /// it is not ported
    pub signature: Option<Result<String>>,
    pub noreturn: bool,
    /// in a 32-bit program, the bytes it pops by its signature, which Java's callee purge analyzer then leaves
    pub purge: Option<u32>,
}

#[derive(Debug, Clone)]
pub struct Data {
    pub name: Name,
    /// the reference to its type, and its size
    pub ty: Option<(String, u64)>,
    /// the mangled public symbol there
    pub mangled: Option<String>,
}

#[derive(Debug, Default)]
pub struct Applied {
    pub functions: BTreeMap<u64, Function>,
    pub data: BTreeMap<u64, Data>,
    /// the records of the types, by id
    pub types: HashMap<String, Result<String>>,
    /// the limit on the text of all this cut it: functions, data or types are without theirs
    pub cut: bool,
}

fn name(n: &Result<Path>) -> Name {
    match n {
        Ok(p) => match p.split_last() {
            Some((n, ns)) => Name::Path(ns.to_vec(), n.clone()),
            None => Name::Raw(String::new()),
        },
        Err(raw) => Name::Raw(raw.clone()),
    }
}

impl Applied {
    /// What a Windows program whose pointers have `pointer` bytes takes of a PDB.
    pub fn new(p: &program::Program, pointer: i32) -> Result<Applied> {
        // a record of 20 bytes makes a few hundred bytes of text; the limit is far over that
        let mut ex = protos::Program::new(&p.archive, (64 << 20) + 16 * p.file_size, pointer)?;
        let mut out = Applied::default();
        for (&a, f) in &p.functions {
            let decorated = f.convention.filter(|_| {
                let def = f.signature.and_then(|s| p.archive.types.get(&s)).map(|t| &t.kind);
                matches!(def, Some(Kind::FunctionDef { convention, .. }) if Some(convention.as_str()) == f.convention)
            });
            let signature = f.signature.map(|s| ex.function(s));
            let extrapop = |x: &str| x.split("<prototype extrapop=\"").nth(1)?.split('"').next()?.parse::<u32>().ok();
            // no function of a 64-bit program pops its parameters
            let purged = |s: &Result<String>| extrapop(s.as_ref().ok()?)?.checked_sub(4).filter(|_| pointer == 4);
            let mut purge = signature.as_ref().and_then(purged);
            // Java gives the function the PDB's `__cdecl` signature, whose purge is 0; the demangler then
            // sets the convention and leaves the purge
            let signature = signature.map(|s| match (decorated, purge) {
                (Some(_), Some(n)) if n > 0 => {
                    purge = Some(0);
                    s.map(|x| x.replacen(&format!("<prototype extrapop=\"{}\"", n + 4), "<prototype extrapop=\"4\"", 1))
                }
                _ => s,
            });
            out.functions.insert(a, Function { name: name(&f.name), signature, noreturn: f.noreturn, purge });
        }
        for (&a, d) in &p.data {
            // a type without a size (an array without a bound) makes no data
            let ty = d.ty.and_then(|t| ex.data(t).ok());
            out.data.insert(a, Data { name: name(&d.name), ty, mangled: d.mangled.clone() });
        }
        let texts = out.functions.values().filter_map(|f| f.signature.as_ref()?.as_deref().ok());
        let types = ex.records(texts.chain(out.data.values().filter_map(|d| Some(d.ty.as_ref()?.0.as_str()))));
        (out.types, out.cut) = (types, ex.is_full());
        Ok(out)
    }
}

/// A PDB file and how it was found.
pub struct Found {
    pub path: PathBuf,
    pub data: Vec<u8>,
    /// the user named it
    pub named: bool,
    /// it may be another program's, and is applied because the user named it
    pub warning: Option<String>,
}

/// The PDB of a Windows program (`PdbAnalyzerCommon.findPdb`): the file the user names, else one beside
/// the program (`SameDirSymbolStore.find`): of the name its CodeView entry has, then of the program's name
/// with `.pdb` after it, then in place of its extension. The GUID and the age must be those of the entry
/// (`SymbolFileInfo.isExactMatch`); no more of a file is read before they are. There is no search anywhere
/// else, and none over a network.
pub fn find(program: &std::path::Path, data: &[u8], named: Option<&std::path::Path>) -> Result<Option<Found>> {
    use object::Object;
    let file = object::File::parse(data).map_err(|e| e.to_string())?;
    // lean: the entry of Visual C++ 7 and later (`RSDS`). Upgrade: `NB10`, with a signature for a GUID
    let entry = file
        .pdb_info()
        .ok()
        .flatten()
        .map(|c| (Identity { guid: Some(c.guid()), signature: 0, age: c.age() }, super::text(c.path())));
    let read = |path: &std::path::Path| -> Result<(Vec<u8>, Identity)> {
        let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let identity = Pdb::identity(&bytes).map_err(|e| format!("{}: {e}", path.display()))?;
        Ok((bytes, identity))
    };
    let same = |a: &Identity, b: &Identity| a.guid == b.guid && a.age == b.age;
    if let Some(path) = named {
        let (data, own) = read(path)?;
        let warning = match &entry {
            None => Some(format!(
                "this may be another program's PDB: the program names none. It is applied because --pdb names it ({own})"
            )),
            Some((id, _)) if !same(id, &own) => Some(format!(
                "this is another program's PDB. It is applied because --pdb names it; names and types can be wrong \
                 (it is {own}, the program's is {id})"
            )),
            Some(_) => None,
        };
        return Ok(Some(Found { path: path.into(), data, named: true, warning }));
    }
    let Some((id, path)) = entry else { return Ok(None) };
    let own = path.rsplit(['\\', '/']).next().unwrap_or_default().to_string();
    let file_name = |p: Option<&std::ffi::OsStr>| p.map(|n| format!("{}.pdb", n.to_string_lossy()));
    let names = [Some(own), file_name(program.file_name()), file_name(program.file_stem())];
    for name in names.into_iter().flatten().filter(|n| !n.is_empty() && *n != "..") {
        let path = program.with_file_name(name);
        if !path.is_file() {
            continue;
        }
        // a file that is not a PDB, or damaged, is passed over as any other that does not match
        match read(&path) {
            Ok((data, own)) if same(&id, &own) => {
                return Ok(Some(Found { path, data, named: false, warning: None }));
            }
            Ok((_, own)) => eprintln!("warning: {}: not the program's PDB: {own}, wanted {id}", path.display()),
            Err(e) => eprintln!("warning: {e}"),
        }
    }
    Ok(None)
}
