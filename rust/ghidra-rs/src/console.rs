//! Milestone 3, stage S0: the harness the decompiler stages are checked with (see
//! `docs/plans/m3-decompiler.md`). It has three parts:
//!
//! - [`prelude`]: the console commands both engines read before a function, generated from
//!   ghidra-rs's own analysis (functions, import slots, read-only `.rdata`);
//! - [`Console`]: the Rust side of Ghidra's console decompiler (`decomp_dbg`). It reads the same
//!   scripts and prints in the same format. `decompile` runs the ported actions up to a `break
//!   start` (see [`crate::decomp::action`]); every command the corpora do not need fails loudly;
//! - [`datatest`]: a port of `testfunction.cc`, which runs the upstream XML datatests (corpus D)
//!   on either engine and checks their `<stringmatch>` patterns.

use crate::analysis::{Analysis, Image, Section};
use crate::decomp::action::{self, ActionTree, Outcome};
use crate::decomp::{raw_addr, Arch, Funcdata, LowlevelError};
use crate::lang::Language;
use crate::sleigh::Sleigh;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::Write;

/// A name the console reads as one token: whitespace and anything outside the usual symbol
/// characters become `_`.
fn token(name: &str) -> String {
    name.chars().map(|c| if c.is_ascii_alphanumeric() || "_@?$.:<>~".contains(c) { c } else { '_' }).collect()
}

/// The shared prelude, for `source` before `load addr`:
/// - `option readonly on`: Ghidra's default ("respect read-only flags"); the console's is off;
/// - `readonly` over `.rdata`, so constants there (floats, tables) fold as in Ghidra;
/// - for each IAT slot, a function at the slot (`nocode`, named after the import) and an
///   external reference from the slot to it, so `CALL [slot]` becomes a call to the import
///   instead of a decode of the bound address the slot holds;
/// - `map function` for every function, with the name of its PDB, the loader's (`tls_callback_<i>`, `entry`),
///   Function ID's or its export's, when it has one;
/// - after a function's `map function` (which makes it the current function, as in the
///   datatests), `override flow <address> callreturn` for each instruction of its body with a
///   CALL_RETURN override in the facts (`factsout::call_returns`: Shared Return Calls and calls
///   that do not return), so flow stops at a tail jump to another function, as in Ghidra.
pub fn prelude(img: &Image, an: &Analysis, fid: &BTreeMap<u64, crate::fid::Applied>) -> String {
    let mut s = String::from("option readonly on\n");
    // a PIE linked at 0: bfd's sections move where ghidra-rs's image has them (IfcAdjustVma);
    // the read-only ranges bfd gave at load stay at the old addresses, so all are marked again
    if img.elf_adjust != 0 {
        let _ = writeln!(s, "adjust vma 0x{:x}", img.elf_adjust);
    }
    // ELF: bfd marks the sections without SHF_WRITE read-only itself (LoadImageBfd::getReadonly,
    // loadimage_bfd.cc:286-301), not `.got` nor what is read-only by its segment or by
    // PT_GNU_RELRO: every read-only block of ghidra-rs's image is marked
    let marked = |sec: &crate::analysis::Section| match img.is_elf() {
        true => sec.readonly,
        false => sec.name == ".rdata",
    };
    for sec in img.sections.iter().filter(|s| marked(s)) {
        let _ = writeln!(s, "readonly {}:{}", raw_addr(sec.addr), sec.data.len());
    }
    let mut imports: Vec<_> = img.imports.iter().collect();
    imports.sort();
    for (slot, (_, name)) in imports {
        let (slot, name) = (raw_addr(*slot), token(name));
        let _ = writeln!(s, "map function {slot} {name} nocode");
        let _ = writeln!(s, "map externalref {slot} {slot} {name}");
    }
    let exports: BTreeMap<u64, &str> = img.exports.iter().map(|(a, n)| (*a, n.as_str())).collect();
    let symbols = crate::factsout::symbol_names(img);
    let overrides = crate::factsout::call_returns(img, an, fid);
    for &f in &an.funcs {
        let name =
            symbols.get(&f).map(String::as_str).or(fid.get(&f).map(|a| a.name.as_str())).or(exports.get(&f).copied());
        let _ =
            writeln!(s, "map function {}{}", raw_addr(f), name.map(|n| format!(" {}", token(n))).unwrap_or_default());
        for a in an.bodies.get(&f).into_iter().flatten().filter(|a| overrides.contains(a)) {
            let _ = writeln!(s, "override flow 0x{a:x} callreturn");
        }
    }
    s
}

/// The Rust console. It echoes each command after the `init> ` prompt, as `decomp_dbg -i` does.
#[derive(Default)]
pub struct Console {
    /// the program from `load file`
    arch: Option<Arch>,
    function: Option<(u64, String)>,
    /// functions from `map function`, by name
    functions: std::collections::HashMap<String, u64>,
    /// functions mapped `nocode` (imports): `decompile` prints "No code for"
    nocode: std::collections::HashSet<u64>,
    /// the action `break start` stops before
    break_start: Option<String>,
    /// the function `decompile` worked on last
    fd: Option<Funcdata>,
    /// the action tree working on `fd`, kept for `continue`
    actions: Option<ActionTree>,
    /// groups switched off with `option currentaction decompile <group> off`
    disabled: std::collections::HashSet<String>,
    /// `load facts` was given
    facts: bool,
    /// `override flow <address> callreturn`, by function entry: the C++ keeps them in the
    /// function's `Override`, which `Funcdata::clear` leaves
    call_returns: std::collections::HashMap<u64, std::collections::BTreeSet<u64>>,
    /// functions `load function` or `load addr` selected: the C++ follows the flow there
    /// (`IfaceDecompData::followFlow`), so a flow override given later does not reach it
    flowed: std::collections::HashSet<u64>,
    /// `--store <file>` and whether `--new-store` makes it
    store_path: Option<(String, bool)>,
    /// the project store, read (or made) at `load file`: its function names, variable
    /// names and comments reach every decompile; `rename` and `comment` edit it
    store: Option<crate::store::Store>,
    /// no `--store`, but `load file` makes a store kept in memory (the MCP server without a
    /// store file): the edit commands work and nothing is written
    memory_store: bool,
    /// `map address s0x<offset> <type> <name>`, by function entry: the locked stack locals the
    /// C++ keeps in the function's scope
    locals: std::collections::HashMap<u64, Vec<(u32, String)>>,
    /// functions `decompile` was given
    tried: std::collections::HashSet<u64>,
    /// the functions that failed, by entry
    failed: std::collections::HashSet<u64>,
}

/// Why a command failed. Ghidra's console ends a script at the first error of either kind
/// (`IfaceStatus::pushScript`); that `run_file` goes on after a function's is ghidra-rs's own.
enum Failure {
    /// of the script: `run_file` ends
    Script(String),
    /// of the current function: `run_file` prints it and goes on with the next command
    Function(String),
    /// a command on the result of the current function, which has none: it failed, or it is an
    /// import or was not decompiled
    NoResult(String),
}

impl From<String> for Failure {
    fn from(e: String) -> Failure {
        Failure::Script(e)
    }
}

impl From<&str> for Failure {
    fn from(e: &str) -> Failure {
        Failure::Script(e.into())
    }
}

/// An error of the decompiler on the current function.
fn of_function(e: LowlevelError) -> Failure {
    Failure::Function(e.to_string())
}

/// The prelude of a `<binaryimage>` file of an ELF (`ghidra-rs elf-xml`), for both engines:
/// read-only memory propagates as constants (the literal pools of ARM code); `set context`
/// over each run of instructions the analysis decoded with the language's mode bit set
/// (`lang::Language::mode_bit`: Thumb code), since the console's engines decode by address;
/// and `map function` for every function, a PLT thunk by the name of its import.
// lean: no `nocode` externals, no flow overrides and no names but the thunks': what
// `prelude` has for the files the reference loads through bfd. Upgrade: one writer
pub fn image_prelude(img: &Image, an: &Analysis, sl: &Sleigh) -> String {
    use std::fmt::Write as _;
    let mut s = String::from("option readonly on\n");
    if let Some(mode) = img.lang.mode_bit {
        // (start, end) of the run of instructions with the bit set
        let mut run: Option<(u64, u64)> = None;
        for (&a, i) in &an.insns {
            let end = a + u64::from(i.len);
            match (sl.context_at(a, mode).unwrap_or(0) != 0, &mut run) {
                (true, Some((_, e))) => *e = end,
                (true, None) => run = Some((a, end)),
                (false, _) => {
                    if let Some((b, e)) = run.take() {
                        let _ = writeln!(s, "set context {mode} 1 0x{b:x} 0x{e:x}");
                    }
                }
            }
        }
        if let Some((b, e)) = run {
            let _ = writeln!(s, "set context {mode} 1 0x{b:x} 0x{e:x}");
        }
    }
    for &f in &an.funcs {
        let name = an.ext_thunks.get(&f).and_then(|slot| img.imports.get(slot)).map(|(_, n)| format!(" {}", token(n)));
        let _ = writeln!(s, "map function {}{}", raw_addr(f), name.unwrap_or_default());
        // a jump to another function is a call that returns (Java's CALL_RETURN override of
        // Shared Return Calls, `Analysis::call_return`), so flow stops there
        for a in an.bodies.get(&f).into_iter().flatten() {
            if an.insns.get(a).is_some_and(|i| an.call_return(*a, i)) {
                let _ = writeln!(s, "override flow 0x{a:x} callreturn");
            }
        }
    }
    // the function entries of Java's EXTERNAL block, which the GOT slots of the imports hold:
    // functions without code, after the thunks of the same name (`load function` finds the
    // first), so a jump there is no flow into unmapped bytes. A data import is left unmapped
    for x in img.externals.iter().filter(|x| x.func) {
        let _ = writeln!(s, "map function {} {} nocode", raw_addr(x.addr), token(&x.name));
    }
    s
}

/// The language `load file` gives a program, as `BfdArchitecture::resolveArchitecture`
/// (bfd_arch.cc:88-110) picks it from the bfd target: a 32-bit PE is x86:LE:32:default:windows,
/// an ELF64 x86:LE:64:default:gcc. Returns the `.sla` (`GHIDRA_RS_SLA`, else the one built by
/// `build-sla.sh`; for x86-64, `x86-64.sla` next to it, whose `.pspec` `Sleigh::load` reads), the
/// text of the compiler spec next to it and the language description of x86.ldefs.
/// A MIPS image (a PSP PRX, or its `<binaryimage>` of arch [`ALLEGREX_ARCH`]) is
/// Allegrex:LE:32:default with `allegrex.cspec`, as `allegrex.ldefs` gives it.
fn language(image: &Image) -> Result<(Sleigh, String, &'static str), String> {
    let path =
        std::env::var_os("GHIDRA_RS_SLA").map(std::path::PathBuf::from).unwrap_or_else(|| Sleigh::sla_path("x86"));
    let lang = image.lang;
    if !lang.decompiler {
        return Err(format!("the decompiler is not ported for {}", lang.id));
    }
    // `GHIDRA_RS_SLA` names x86's `.sla`: x86-64's is next to it, another processor's is where
    // `build-sla.sh` puts it
    let path = lang.sla_beside_x86(&path).unwrap_or_else(|| lang.sla_path());
    let (cspec, desc) = (lang.cspec, lang.desc);
    let cspec_path = path.with_file_name(cspec);
    let cspec = std::fs::read_to_string(&cspec_path).map_err(|e| format!("{}: {e}", cspec_path.display()))?;
    Sleigh::refuse_truncated(&path, lang.id)?;
    // with the processor spec the language names (ARM: `ARMt.pspec`)
    Ok((lang.load_sleigh(&path)?, cspec, desc))
}

/// The `arch` of the `<binaryimage>` file `ghidra-rs prx-xml` writes: the language and compiler
/// of ghidra-allegrex's `allegrex.ldefs`.
pub const ALLEGREX_ARCH: &str = "Allegrex:LE:32:default:default";

/// The `arch` of the `<binaryimage>` file `ghidra-rs elf-xml` writes of an AArch64 ELF: the
/// language and the `default` compiler of AARCH64.ldefs.
pub const AARCH64_ARCH: &str = "AARCH64:LE:64:v8A:default";

/// The `arch` of the `<binaryimage>` file `ghidra-rs elf-xml` writes of an ARM ELF: the
/// language and the default compiler of `ARM.ldefs` (`ARM.cspec`).
pub const ARM_ARCH: &str = "ARM:LE:32:v8:default";

/// The `arch` of the `<binaryimage>` file `ghidra-rs elf-xml` writes for a 32-bit big-endian
/// PowerPC ELF: the language and the `default` compiler of `ppc.ldefs` (`ppc_32.cspec`).
pub const PPC_ARCH: &str = "PowerPC:BE:32:default:default";

/// The archs of the `<binaryimage>` files `prx-xml` and `elf-xml` write and `load file` takes,
/// one line each: the arch and its language. The image counts as the language's file format
/// (`Language::prx`).
fn binaryimage_archs() -> [(&'static str, &'static Language); 4] {
    use crate::lang::{aarch64::AARCH64, arm::ARM, mips::ALLEGREX, ppc::PPC32BE};
    [(ALLEGREX_ARCH, &ALLEGREX), (AARCH64_ARCH, &AARCH64), (ARM_ARCH, &ARM), (PPC_ARCH, &PPC32BE)]
}

/// The `arch` a `<binaryimage>` file of the language has, where `load file` takes one.
pub fn binaryimage_arch(lang: &Language) -> Option<&'static str> {
    binaryimage_archs().into_iter().find(|(_, l)| l.id == lang.id).map(|(arch, _)| arch)
}

/// A `<binaryimage>` file (`LoadImageXml::open`): each `<bytechunk>` of the ram space is a
/// block, read-only by its `readonly` attribute. Only the archs of
/// [`binaryimage_archs`] are taken.
/// lean: `<symbol>` elements and any other arch are refused, so the upstream datatests still
/// do not load; reading the arch's language from the `.ldefs` files is the way to them.
fn binaryimage(text: &str) -> Result<Image, String> {
    let root = crate::xml::parse(text).map_err(|e| e.to_string())?;
    if root.name != "binaryimage" {
        return Err("Missing binaryimage tag".into());
    }
    let Some((_, lang)) = binaryimage_archs().into_iter().find(|a| root.attr("arch") == Some(a.0)) else {
        let archs: Vec<&str> = binaryimage_archs().iter().map(|a| a.0).collect();
        return Err(format!("<binaryimage>: only the archs {} are supported", archs.join(", ")));
    };
    let format = if lang.prx { crate::analysis::Format::Prx } else { crate::analysis::Format::Elf };
    let mut sections = Vec::new();
    for el in &root.kids {
        if el.name != "bytechunk" || el.attr("space") != Some("ram") {
            return Err(format!("<binaryimage>: <{}> is not supported", el.name));
        }
        let addr = el.int("offset").map_err(|e| e.to_string())? as u64;
        let hex: Vec<u8> = el.text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
        let nibble = |b: u8| (b as char).to_digit(16).map(|d| d as u8).ok_or("<bytechunk>: not a hex digit");
        let data = hex.chunks(2).map(|c| Ok(nibble(c[0])? << 4 | nibble(*c.get(1).unwrap_or(&b'0'))?));
        let data = data.collect::<Result<Vec<u8>, &str>>()?;
        let readonly = el.attr("readonly") == Some("true");
        sections.push(Section { name: String::new(), exec: false, readonly, zero_tail: 0, addr, data });
    }
    Ok(Image { sections, lang, format, ..Image::default() })
}

impl Console {
    /// The program `load file` loaded (the MCP server reads its image and SLEIGH).
    pub(crate) fn arch(&self) -> Option<&Arch> {
        self.arch.as_ref()
    }

    /// A console whose `load file` reads the project store at `path` (or, with `new`, makes it
    /// there: an existing file is then an error, as a missing one is without `new`).
    pub fn with_store(path: String, new: bool) -> Console {
        Console { store_path: Some((path, new)), ..Console::default() }
    }

    /// A console whose `load file` makes a project store that is never written: the edits last
    /// as long as the console.
    pub fn with_memory_store() -> Console {
        Console { memory_store: true, ..Console::default() }
    }

    /// Write the store to its file; a store kept in memory has none.
    fn save_store(&self) -> Result<(), String> {
        match (&self.store_path, &self.store) {
            (Some((path, _)), Some(store)) => store.save(path),
            _ => Ok(()),
        }
    }

    /// The project store and the program's record of the function at `a` (its name and its
    /// prototype, which a decompile locks from the store), for `restore` to put back.
    pub(crate) fn snapshot(&self, a: u64) -> (Option<crate::store::Store>, Option<crate::decomp::Function>) {
        let func = self.arch.as_ref().and_then(|arch| arch.functions.get(&a).cloned());
        (self.store.clone(), func)
    }

    /// Undo edits: what `snapshot` took of the function at `a` is the state again, and the store
    /// is written to the store file.
    pub(crate) fn restore(
        &mut self,
        a: u64,
        (store, func): (Option<crate::store::Store>, Option<crate::decomp::Function>),
    ) -> Result<(), String> {
        self.store = store;
        if let (Some(arch), Some(func)) = (self.arch.as_mut(), func) {
            if let Some((at, n)) = &mut self.function {
                if *at == a {
                    n.clone_from(&func.name);
                }
            }
            arch.functions.insert(a, func);
        }
        self.save_store()
    }

    /// The name the store gives the function at `a`.
    fn stored_name(&self, a: u64) -> Option<String> {
        self.store.as_ref().and_then(|s| s.names.get(&a).cloned())
    }

    /// Run (or resume) the actions on the current function and print where they stopped, as
    /// `IfcDecompile`/`IfcContinue` do. `set` is the outcome of what comes before them. An error
    /// is reported and drops the function (`abortFunction`), and is no error of the command: a
    /// script goes on, where Ghidra's console ends it.
    fn run_actions(&mut self, set: Result<(), LowlevelError>, out: &mut dyn Write) -> Result<(), Failure> {
        let io = |e: std::io::Error| e.to_string();
        let (Some(arch), Some(fd)) = (&self.arch, &mut self.fd) else { return Err("no function decompiled".into()) };
        let name = self.function.as_ref().map_or("", |f| f.1.as_str());
        let res = set.and_then(|()| match &mut self.actions {
            Some(t) => t.perform(fd, arch),
            None => Err(LowlevelError("no actions".into())),
        });
        match res {
            Ok(Outcome::Break(path)) => writeln!(out, "Break at {path}").map_err(io)?,
            Ok(Outcome::Complete) => {
                writeln!(out, "Decompilation complete").map_err(io)?;
                // the store's variable names (`rename`), on the names the decompiler gave
                let entry = Some(fd.entry);
                for ((_, from), to) in self.store.iter().flat_map(|s| &s.vars).filter(|((f, _), _)| Some(*f) == entry) {
                    if !crate::decomp::rename_variable(fd, from, to).map_err(of_function)? {
                        writeln!(out, "store: no variable {from} to rename to {to}").map_err(io)?;
                    }
                }
            }
            Err(e) => {
                writeln!(out, "Low-level ERROR: {e}\nUnable to proceed with function: {name}").map_err(io)?;
                self.drop_function();
                return Ok(());
            }
        }
        // the function's prototype lives on in the scope, as the C++ Funcdata's does
        let entry = fd.entry;
        let proto = fd.proto.clone();
        if let Some(f) = self.arch.as_mut().and_then(|a| a.functions.get_mut(&entry)) {
            f.proto = proto;
        }
        Ok(())
    }

    /// Makes the function at `a` the current one. The result of another function goes; its own stays,
    /// as the C++ `Funcdata` does when its function is selected again.
    fn select(&mut self, a: u64, name: String) {
        if self.fd.as_ref().is_some_and(|fd| fd.entry != a) {
            self.fd = None;
            self.actions = None;
        }
        self.function = Some((a, name));
    }

    /// The current function failed: nothing is left of it to print or to resume.
    fn drop_function(&mut self) {
        self.fd = None;
        self.actions = None;
        self.failed.extend(self.function.as_ref().map(|f| f.0));
    }

    /// How many functions failed so far.
    pub fn failed(&self) -> usize {
        self.failed.len()
    }

    /// The error of a command that needs the result of the current function where there is none.
    fn no_result(&self, why: &str) -> Failure {
        match &self.function {
            Some((a, _)) if self.flowed.contains(a) || self.tried.contains(a) => Failure::NoResult(why.into()),
            _ => Failure::Script(why.into()),
        }
    }

    /// Run the commands of a script file. An error of one function is printed as Ghidra's console
    /// prints it, and the script goes on ([`Console::failed`] counts them); `Err` is an error of
    /// the script, which ends it.
    pub fn run_file(&mut self, path: &str, out: &mut dyn Write) -> Result<bool, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
        for line in text.lines() {
            let said = match self.step(line, out) {
                Ok(true) => continue,
                Ok(false) => return Ok(false),
                Err(Failure::Script(e)) => return Err(e),
                Err(Failure::Function(e)) => {
                    let name = self.function.as_ref().map_or("", |f| f.1.as_str());
                    format!("Low-level ERROR: {e}\nUnable to proceed with function: {name}")
                }
                Err(Failure::NoResult(e)) => format!("Execution error: {e}"),
            };
            writeln!(out, "{said}").map_err(|e| e.to_string())?;
        }
        Ok(true)
    }

    /// Run one command; `Ok(false)` after `quit`. An error is not in the output, except that of a
    /// `decompile`, which is only there.
    pub fn command(&mut self, line: &str, out: &mut dyn Write) -> Result<bool, String> {
        self.step(line, out).map_err(|e| match e {
            Failure::Script(e) | Failure::Function(e) | Failure::NoResult(e) => e,
        })
    }

    /// `command`, with whose error it is; a function that failed is dropped. An import has no
    /// result, and did not fail.
    fn step(&mut self, line: &str, out: &mut dyn Write) -> Result<bool, Failure> {
        let done = self.run_command(line, out);
        let import = self.function.as_ref().is_some_and(|f| self.nocode.contains(&f.0));
        match done {
            Err(Failure::Function(_)) => self.drop_function(),
            Err(Failure::NoResult(_)) if !import => self.drop_function(),
            _ => {}
        }
        done
    }

    fn run_command(&mut self, line: &str, out: &mut dyn Write) -> Result<bool, Failure> {
        let io = |e: std::io::Error| e.to_string();
        let words: Vec<&str> = line.split_whitespace().collect();
        if words.is_empty() || words[0].starts_with('#') {
            return Ok(true);
        }
        writeln!(out, "init> {line}").map_err(io)?;
        let addr = |w: Option<&&str>| -> Result<u64, String> {
            let w = w.ok_or(format!("{line}: missing address"))?;
            let a = w.split(':').next().unwrap_or("");
            u64::from_str_radix(a.trim_start_matches("0x"), 16).map_err(|e| format!("{line}: {e}"))
        };
        match words.as_slice() {
            ["quit"] => return Ok(false),
            ["source", file] => return Ok(self.run_file(file, out)?),
            ["load", "file", path] => {
                let data = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
                let image = if data.starts_with(b"<bi") {
                    // XmlArchitectureCapability::isFileMatch
                    binaryimage(&String::from_utf8_lossy(&data))
                } else if crate::psp::is_prx(&data) {
                    Image::from_prx(&data)
                } else if data.starts_with(b"\x7fELF") {
                    Image::from_elf(&data)
                } else {
                    Image::from_pe(&data)
                };
                let image = image.map_err(|e| format!("{path}: {e}"))?;
                if let Some((p, new)) = &self.store_path {
                    // the console's own store names no seed set: the analysis without seeds
                    let basis = crate::store::Basis::new(&data, &[], false);
                    let store = match (std::path::Path::new(p).exists(), *new) {
                        (true, false) => crate::store::Store::load(p)?,
                        (false, true) => {
                            let s = crate::store::Store::new(basis);
                            s.save(p)?;
                            s
                        }
                        (true, true) => {
                            return Err(format!("{p}: exists; --new-store makes a store only where none is").into())
                        }
                        (false, false) => return Err(format!("{p}: no such store (--new-store makes one)").into()),
                    };
                    if store.basis.binary != basis.binary {
                        return Err(format!("{p}: the store was made on another binary than {path}").into());
                    }
                    self.store = Some(store);
                } else if self.memory_store {
                    self.store = Some(crate::store::Store::new(crate::store::Basis::new(&data, &[], false)));
                }
                let (sleigh, cspec, desc) = language(&image)?;
                for n in &image.elf_notes {
                    writeln!(out, "ELF loader: {n}").map_err(io)?;
                }
                self.arch = Some(Arch::new(sleigh, image, &cspec).map_err(|e| e.to_string())?);
                writeln!(out, "{path} successfully loaded: {desc}").map_err(io)?;
            }
            // `load facts <file>` (stage S10, no console command of Ghidra's): the facts of a
            // Ghidra program replace the prelude; from here on names, data-types, prototypes
            // and memory properties are Java Ghidra's
            ["load", "facts", path] => {
                let arch = self.arch.as_mut().ok_or("load facts: no program loaded")?;
                let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
                arch.load_facts(text).map_err(|e| e.to_string())?;
                self.facts = true;
                writeln!(out, "{path} successfully loaded: facts").map_err(io)?;
            }
            ["load", "addr", rest @ ..] if self.arch.is_some() => {
                let a = addr(rest.first())?;
                // with facts, the function has the name the listing gives it
                let listed = self.arch.as_ref().filter(|_| self.facts).and_then(|arch| arch.function_name(a));
                let name = self
                    .stored_name(a)
                    .or(rest.get(1).map(|n| n.to_string()))
                    .or(listed.map(String::from))
                    .unwrap_or_else(|| format!("func_{}", raw_addr(a)));
                writeln!(out, "Function {name}: {}", raw_addr(a)).map_err(io)?;
                // `IfcAddrrangeLoad`: the function joins the global scope (`addFunction`), where
                // constants and variables at its address find it. One already mapped there stays
                // (the C++ warns of the overlap and adds a second symbol; not ported)
                if let Some(arch) = self.arch.as_mut().filter(|arch| !arch.functions.contains_key(&a)) {
                    arch.add_function(a, name.clone());
                }
                self.flowed.insert(a);
                self.select(a, name);
            }
            // `map function <addr> [<name>] [nocode]`: remembered for `load function`
            ["map", "function", a, rest @ ..] => {
                let a = addr(Some(a))?;
                let given = rest
                    .first()
                    .filter(|n| **n != "nocode")
                    .map_or_else(|| format!("func_{}", raw_addr(a)), |n| n.to_string());
                // a name in the store wins; `load function` still finds the given one
                let name = self.stored_name(a).unwrap_or_else(|| given.clone());
                let arch = self.arch.as_mut().ok_or("map function: no program loaded")?;
                arch.add_function(a, name.clone());
                // a name mapped twice finds the first (`findFirstByName`: the lowest dedup number)
                self.functions.entry(given).or_insert(a);
                self.functions.entry(name.clone()).or_insert(a);
                if rest.contains(&"nocode") {
                    self.nocode.insert(a);
                }
                // `IfcMapfunction` makes it the current function (`dcp->fd`), not loaded yet
                self.select(a, name);
            }
            ["load", "function", name] if self.arch.is_some() => {
                let a = *self.functions.get(*name).ok_or(format!("Unknown function name: {name}"))?;
                let name = self.stored_name(a).unwrap_or_else(|| name.to_string());
                writeln!(out, "Function {name}: {}", raw_addr(a)).map_err(io)?;
                self.flowed.insert(a);
                self.select(a, name);
            }
            ["break", "start", action] if self.arch.is_some() => self.break_start = Some(action.to_string()),
            // `map externalref <slot> <refaddr> [<name>]`: the slot's symbol (read-only lookups skip it)
            ["map", "externalref", slot, refaddr, name @ ..] => {
                let arch = self.arch.as_mut().ok_or("map externalref: no program loaded")?;
                let slot = addr(Some(slot))?;
                arch.add_externref(slot, addr(Some(refaddr))?);
                if let Some(name) = name.first() {
                    arch.name_externref(slot, name.to_string());
                }
            }
            // `set context <name> <value> <start> <end>` (IfcSetcontextrange): the context
            // variable over the addresses, for the decodes from here on (ARM's TMode)
            ["set", "context", name, value, start, end] => {
                let (start, end) = (addr(Some(start))?, addr(Some(end))?);
                let value = match value.strip_prefix("0x") {
                    Some(hex) => u32::from_str_radix(hex, 16),
                    None => value.parse(),
                };
                let value = value.map_err(|e| format!("{line}: {e}"))?;
                if end <= start {
                    return Err("Bad address range".into());
                }
                let arch = self.arch.as_mut().ok_or("No load image present")?;
                arch.sleigh.set_context_region(name, value, start, end).map_err(|e| e.to_string())?;
            }
            // `adjust vma <n>`: ghidra-rs's ELF image is already where Ghidra loads it
            ["adjust", "vma", n] => {
                let arch = self.arch.as_ref().ok_or("No load image present")?;
                let n = u64::from_str_radix(n.trim_start_matches("0x"), 16).map_err(|e| format!("{line}: {e}"))?;
                if n != arch.image.elf_adjust {
                    return Err(format!("{line}: not ported: an adjustment other than the image's own").into());
                }
            }
            ["option", "readonly", on @ ("on" | "off")] => {
                let arch = self.arch.as_mut().ok_or("option: no program loaded")?;
                arch.readonly_propagate = *on == "on";
                let msg = if arch.readonly_propagate { "now propagate as constants" } else { "now do not propagate" };
                writeln!(out, "Read-only memory locations {msg}").map_err(io)?;
            }
            // `option currentaction decompile <group> on|off`: the groups of the root action
            ["option", "currentaction", "decompile", group, on @ ("on" | "off")] if self.arch.is_some() => {
                if *on == "off" {
                    self.disabled.insert(group.to_string());
                } else {
                    self.disabled.remove(*group);
                }
                writeln!(out, "Toggled {group} in action decompile").map_err(io)?;
            }
            // `option togglerule <rule> on|off` (its message precedes `load function`, which the
            // checks compare from, so none is printed)
            ["option", "togglerule", rule, on @ ("on" | "off")] if self.arch.is_some() => {
                let key = format!("rule:{rule}");
                if *on == "off" {
                    self.disabled.insert(key);
                } else {
                    self.disabled.remove(&key);
                }
            }
            // `option nanignore none|compare|all` (`OptionNanIgnore::apply`): `none` disables
            // rule `ignorenan`, the others enable it; `all` also sets `nan_ignore_all`
            ["option", "nanignore", mode @ ("none" | "compare" | "all")] => {
                let arch = self.arch.as_mut().ok_or("option: no program loaded")?;
                let old = (arch.nan_ignore_all, !self.disabled.contains("rule:ignorenan"));
                arch.nan_ignore_all = *mode == "all";
                if *mode == "none" {
                    self.disabled.insert("rule:ignorenan".to_string());
                } else {
                    self.disabled.remove("rule:ignorenan");
                }
                if old == (arch.nan_ignore_all, *mode != "none") {
                    writeln!(out, "NaN ignore configuration unchanged").map_err(io)?;
                } else {
                    writeln!(out, "Nan ignore configuration set to: {mode}").map_err(io)?;
                }
            }
            // options that only change the printed C, which ghidra-rs does not print yet: read
            // and ignored
            ["option", "nullprinting" | "inplaceops" | "conventionprinting" | "nocastprinting" | "maxlinewidth"
            | "indentincrement" | "commentindent" | "commentstyle" | "commentheader" | "commentinstruction"
            | "integerformat" | "braceformat" | "namespacestrategy" | "forloops", ..]
                if self.arch.is_some() => {}
            // every other option can change the ported analysis: not ported, so an error rather
            // than a silent difference
            ["option", ..] if self.arch.is_some() => return Err(format!("{line}: option not ported").into()),
            // `readonly <addr>:<size>`
            ["readonly", range] => {
                let arch = self.arch.as_mut().ok_or("readonly: no program loaded")?;
                let size =
                    range.split_once(':').and_then(|(_, s)| s.parse().ok()).ok_or(format!("{line}: bad size"))?;
                arch.add_readonly(addr(Some(range))?, size);
                writeln!(out, "Successfully marked range as readonly").map_err(io)?;
            }
            // `IfcFlowOverride`: `override flow <address> branch|call|callreturn|return` on the
            // current function, the one `map function` made last (the datatests' order). Only
            // `callreturn` is ported, and only before the function is loaded: the C++ follows the
            // flow at `load function`, and an override given after it waits for a second `decompile`
            ["override", "flow", a, kind] => {
                let (f, _) = self.function.as_ref().ok_or("No function selected")?;
                if *kind != "callreturn" {
                    return Err(format!("{line}: not ported: a flow override other than callreturn").into());
                }
                if self.flowed.contains(f) {
                    return Err(format!("{line}: not ported: a flow override on a function already loaded").into());
                }
                self.call_returns.entry(*f).or_default().insert(addr(Some(a))?);
                writeln!(out, "Successfully added flow override").map_err(io)?;
            }
            ["fixup", "apply", fixup, func] => {
                let arch = self.arch.as_mut().ok_or("fixup apply: no program loaded")?;
                let a = *self.functions.get(*func).ok_or(format!("Unknown function name: {func}"))?;
                arch.apply_fixup(fixup, a).map_err(|e| e.to_string())?;
                writeln!(out, "Successfully applied callfixup").map_err(io)?;
            }
            ["decompile"] => {
                self.arch.as_ref().ok_or("decompile: no program loaded")?;
                let (a, name) = self.function.as_ref().ok_or("decompile: no function selected")?;
                self.tried.insert(*a);
                // the result before goes, whatever fails from here on
                self.fd = None;
                self.actions = None;
                // `IfcDecompile`: a function mapped without code (an import) is not decompiled
                if self.nocode.contains(a) {
                    writeln!(out, "No code for {name}").map_err(io)?;
                    return Ok(true);
                }
                writeln!(out, "Decompiling {name}").map_err(io)?;
                // `DECOMP_SKIP_ACTIONS` (comma list): a check-only switch the reference patch reads
                // too; those actions do nothing on both sides. It is read on every decompile, so a
                // name that is not a single action of the tree (with every group on) is an error:
                // the C++ would skip a group of that name and the engines would disagree.
                let mut disabled = self.disabled.clone();
                if let Ok(skip) = std::env::var("DECOMP_SKIP_ACTIONS") {
                    let all = action::universal(&Default::default());
                    for s in skip.split(',').filter(|s| !s.is_empty()) {
                        all.has_leaf(s)
                            .then_some(())
                            .ok_or(format!("DECOMP_SKIP_ACTIONS: {s} is not an action of the decompile tree"))?;
                        disabled.insert(format!("action:{s}"));
                    }
                }
                let mut actions = action::universal(&disabled);
                // a name the script has wrong, for every function
                if let Some(b) = &self.break_start {
                    actions.set_break_start(b).map_err(|e| e.to_string())?;
                }
                // what fails this function alone: a script goes on
                let mut set = Ok(());
                // the store's prototypes (`retype` of a parameter) lock their functions, and its
                // locals (`retype` of a local) join those of `map address`
                let mut locked_locals = Vec::new();
                if let Some(arch) = &mut self.arch {
                    for (&f, decl) in self.store.iter().flat_map(|s| &s.protos) {
                        if arch.functions.contains_key(&f) {
                            // one that can't be locked fails its function and the callers alone
                            if let Err(e) = crate::decomp::lock_function(arch, f, decl) {
                                if let Some(func) = arch.functions.get_mut(&f) {
                                    func.proto.unread = Some(format!("store: {e}"));
                                }
                            }
                        }
                    }
                    for (off, decl) in self.locals.get(a).into_iter().flatten() {
                        let local = crate::decomp::locked_local(arch, u64::from(*off), decl);
                        locked_locals.push(local.map_err(|e| format!("map address: {e}"))?);
                    }
                    let stored = self.store.iter().flat_map(|s| &s.locals);
                    for ((_, off), decl) in stored.filter(|((f, _), _)| f == a) {
                        match crate::decomp::locked_local(arch, u64::from(*off), decl) {
                            Ok(local) => locked_locals.push(local),
                            Err(e) => set = set.and(Err(e)),
                        }
                    }
                }
                self.fd = Some(Funcdata::new(*a));
                if let (Some(fd), Some(arch)) = (&mut self.fd, &self.arch) {
                    fd.types = arch.types.clone();
                    fd.locked_locals = locked_locals;
                    fd.call_returns = self.call_returns.get(a).cloned().unwrap_or_default();
                    // the function symbol's prototype (`Funcdata::funcp`), locked by `parse line`
                    match arch.function_proto(*a) {
                        Ok(Some(p)) => fd.proto = p,
                        Ok(None) => {}
                        Err(e) => set = set.and(Err(e)),
                    }
                }
                // with facts, the function starts from its record
                let set = match (&mut self.fd, &mut self.arch) {
                    (Some(fd), Some(arch)) => set.and_then(|()| arch.start_function(fd)),
                    _ => set,
                };
                // the store's comments join the listing's (`print C` places those of the function)
                if let (Some(fd), Some(s)) = (&mut self.fd, &self.store) {
                    for (&c, text) in &s.comments {
                        crate::decomp::add_comment(fd, c, text);
                    }
                }
                self.actions = set.is_ok().then_some(actions);
                self.run_actions(set, out)?;
            }
            // `IfcContinue`: resume the actions after a breakpoint
            ["continue"] => {
                if self.fd.is_none() || self.actions.is_none() {
                    return Err(self.no_result("continue: no function being decompiled"));
                }
                self.run_actions(Ok(()), out)?;
            }
            ["print", "raw"] => {
                let (Some(arch), Some(fd)) = (&self.arch, &mut self.fd) else {
                    return Err(self.no_result("print raw: no function decompiled"));
                };
                // the C++ types a ram varnode from its global symbol when it is made; ghidra-rs before
                // a pass reads types, and none has run at a break with `typerecovery` off
                crate::decomp::symbol_types(fd, arch);
                write!(out, "{}", crate::decomp::print_raw(fd, arch).map_err(of_function)?).map_err(io)?;
            }
            // `IfcParseLine`: a C declaration (types, or a locked function prototype)
            ["parse", "line", ..] => {
                let Some(arch) = &mut self.arch else { return Err("parse line: no architecture loaded".into()) };
                let text = line
                    .trim_start()
                    .strip_prefix("parse")
                    .map(str::trim_start)
                    .and_then(|s| s.strip_prefix("line"))
                    .unwrap_or("");
                let functions = &self.functions;
                crate::decomp::parse_line(arch, text, &|n| functions.get(n).copied()).map_err(|e| e.to_string())?;
            }
            // `IfcPrintMap` without a name: the local scope of the current function
            ["print", "map"] => {
                let (Some(arch), Some(fd)) = (&self.arch, &self.fd) else {
                    return Err(self.no_result("print map: no function selected"));
                };
                write!(
                    out,
                    "{}",
                    crate::decomp::print_map(fd, arch, self.function.as_ref().map_or("", |f| f.1.as_str()))
                        .map_err(of_function)?
                )
                .map_err(io)?;
            }
            // read by the corpora but needing later stages
            ["print", "tree", "block"] => {
                let Some(fd) = &self.fd else { return Err(self.no_result("No function selected")) };
                write!(out, "{}", crate::decomp::print_block_tree(fd).map_err(of_function)?).map_err(io)?;
            }
            // `IfcPrintCStruct`: the first slice of the C printer (decomp/printc.rs)
            ["print", "C"] => {
                let (Some(arch), Some(fd)) = (&self.arch, &mut self.fd) else {
                    return Err(self.no_result("No function selected"));
                };
                let name = self.function.as_ref().map_or("", |f| f.1.as_str());
                write!(out, "{}", crate::decomp::print_c(fd, arch, name).map_err(of_function)?).map_err(io)?;
            }
            // the project store's edits (`--store`, no console command of Ghidra's but `IfcRename` in
            // shape): each is written to the store at once and reaches every
            // decompile from here on. `rename <old> <new>`: the current function, or a variable of
            // it once decompiled (renamed in the decompiled function too)
            ["rename", from, to] => {
                if !crate::store::is_name(to) {
                    return Err(format!("{line}: {to} is not a C identifier").into());
                }
                let (a, fname) = self.function.clone().ok_or("rename: no function selected")?;
                let Some(store) = &mut self.store else {
                    return Err("rename: no project store (--store)".into());
                };
                if *from == fname {
                    let arch = self.arch.as_mut().ok_or("rename: no program loaded")?;
                    if let Some(f) = arch.functions.get_mut(&a) {
                        f.name = to.to_string();
                    }
                    self.functions.entry(to.to_string()).or_insert(a);
                    self.function = Some((a, to.to_string()));
                    store.names.insert(a, to.to_string());
                } else {
                    let Some(fd) = self.fd.as_mut().filter(|fd| fd.entry == a) else {
                        let why = format!("rename: {from} is not the function; decompile it to rename a variable");
                        return Err(why.into());
                    };
                    if !crate::decomp::rename_variable(fd, from, to).map_err(|e| e.to_string())? {
                        return Err(format!("rename: {from} is neither the function nor one of its variables").into());
                    }
                    // the record keys the name the decompiler gives, whatever it was renamed to since
                    let own = store.vars.iter().find(|((f, _), n)| *f == a && n == from).map(|((_, o), _)| o.clone());
                    let own = own.unwrap_or_else(|| from.to_string());
                    store.vars.remove(&(a, own.clone()));
                    if own != *to {
                        store.vars.insert((a, own), to.to_string());
                    }
                }
                self.save_store()?;
                writeln!(out, "Renamed {from} to {to}").map_err(io)?;
            }
            // `comment <address> <text>`: a pre comment at the address
            ["comment", at, text @ ..] if !text.is_empty() => {
                let at = addr(Some(at))?;
                let Some(store) = &mut self.store else {
                    return Err("comment: no project store (--store)".into());
                };
                store.comments.insert(at, text.join(" "));
                self.save_store()?;
                writeln!(out, "Comment set at {}", raw_addr(at)).map_err(io)?;
            }
            // `IfcMapaddress` on a stack address with a current function: a name- and
            // type-locked symbol of its local scope (`map address s0xffffffec int4 count`).
            // Any other address is not ported
            ["map", "address", at, decl @ ..] if at.starts_with("s0x") && !decl.is_empty() => {
                let (a, _) = self.function.clone().ok_or("map address: no function selected")?;
                let off = u32::from_str_radix(&at[3..], 16).map_err(|_| format!("map address: bad address {at}"))?;
                self.locals.entry(a).or_default().push((off, decl.join(" ")));
            }
            // `retype <variable> <type>`: a parameter or a stack local of the function decompiled
            // last takes the data-type, as Ghidra commits it: a parameter as the function's
            // locked prototype (`proto`), a local as a locked symbol (`local`). The next
            // `decompile` shows it
            ["retype", var, ty @ ..] if !ty.is_empty() => {
                let (a, fname) = self.function.clone().ok_or("retype: no function selected")?;
                let Some(store) = &mut self.store else {
                    return Err("retype: no project store (--store)".into());
                };
                let arch = self.arch.as_mut().ok_or("retype: no program loaded")?;
                let Some(fd) = self.fd.as_ref().filter(|fd| fd.entry == a) else {
                    return Err(format!("retype: decompile {fname} first").into());
                };
                let ty = ty.join(" ");
                // the declaration names the function when its name is an identifier
                let dname = if crate::store::is_name(&fname) { fname.as_str() } else { "f" };
                let (record, names) = crate::decomp::retype(fd, arch, dname, var, &ty).map_err(|e| e.to_string())?;
                match record {
                    crate::decomp::Retype::Proto(decl) => store.protos.insert(a, decl),
                    crate::decomp::Retype::Local(off, decl) => store.locals.insert((a, off), decl),
                };
                // the record carries the names the variables have now: their `var` records go
                store.vars.retain(|(f, _), to| *f != a || !names.contains(to));
                self.save_store()?;
                writeln!(out, "Retyped {var} to {ty}").map_err(io)?;
            }
            _ => return Err(format!("not implemented in ghidra-rs: {line}").into()),
        }
        Ok(true)
    }
}

pub mod datatest {
    //! Port of `testfunction.cc`: an upstream XML datatest is a `<binaryimage>`, a `<script>` of
    //! console commands and `<stringmatch>` checks, each a regular expression (one per line for
    //! a multi-line match) that must match between `min` and `max` times in the bulk output.

    use std::path::Path;

    pub struct Test {
        pub commands: Vec<String>,
        pub checks: Vec<Check>,
    }

    pub struct Check {
        pub name: String,
        pub min: usize,
        pub max: usize,
        pub patterns: Vec<regex_lite::Regex>,
    }

    /// std::regex (ECMAScript) reads `\<` and `\>` as the characters; regex-lite reads them as
    /// word boundaries.
    pub fn ecmascript(pat: &str) -> String {
        let mut s = String::new();
        let mut it = pat.chars();
        while let Some(c) = it.next() {
            match (c, it.clone().next()) {
                ('\\', Some(n @ ('<' | '>'))) => s.push(n),
                ('\\', Some(n)) => s.extend(['\\', n]),
                _ => {
                    s.push(c);
                    continue;
                }
            }
            it.next();
        }
        s
    }

    pub fn load(path: &Path) -> Result<Test, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let root = crate::xml::parse(&text).map_err(|e| format!("{}: {e}", path.display()))?;
        let script = root.find("script").ok_or("Did not see <script> tag in <decompilertest>")?;
        // stripNewlines: CR removed, LF made a space
        let commands = script.kids_named("com").map(|c| c.text.replace('\r', "").replace('\n', " ")).collect();
        let mut checks = Vec::new();
        for tag in root.kids_named("stringmatch") {
            let num = |n| tag.attr(n).and_then(|v| v.trim().parse().ok()).ok_or(format!("stringmatch: bad {n}"));
            let mut patterns = Vec::new();
            // one regex per line, leading blanks removed (FunctionTestProperty::restoreXml)
            for line in tag.text.split('\n') {
                let line = line.trim_start_matches([' ', '\t']);
                if !line.is_empty() {
                    patterns.push(regex_lite::Regex::new(&ecmascript(line)).map_err(|e| format!("{line}: {e}"))?);
                }
            }
            checks.push(Check {
                name: tag.attr("name").unwrap_or_default().to_string(),
                min: num("min")?,
                max: num("max")?,
                patterns,
            });
        }
        if checks.is_empty() {
            return Err("Did not see any <stringmatch> tags in <decompilertest>".into());
        }
        Ok(Test { commands, checks })
    }

    impl Check {
        /// FunctionTestProperty::processLine over every line, then endTest.
        pub fn passes(&self, output: &str) -> bool {
            let (mut count, mut patnum) = (0, 0);
            for line in output.split_terminator('\n') {
                if self.patterns[patnum].is_match(line) {
                    patnum += 1;
                    if patnum == self.patterns.len() {
                        count += 1;
                        patnum = 0;
                    }
                } else if patnum > 0 {
                    patnum = usize::from(self.patterns[0].is_match(line));
                }
            }
            self.min <= count && count <= self.max
        }
    }

    /// The bulk output of the test's script on the reference: `decomp_dbg` (by absolute path)
    /// loads the test file, sends bulk output to a file and runs the commands. `Err` when the
    /// console reports an error, as the C++ runner stops a test on one.
    pub fn run_reference(decomp_dbg: &Path, xml: &Path, test: &Test, work: &Path) -> Result<String, String> {
        let stem = xml.file_stem().unwrap_or_default().to_string_lossy();
        let (script, bulk) = (work.join(format!("{stem}.txt")), work.join(format!("{stem}.out")));
        let abs = std::fs::canonicalize(xml).map_err(|e| format!("{}: {e}", xml.display()))?;
        let mut s = format!("load test file {}\nopenfile write {}\n", abs.display(), bulk.display());
        // the C++ runner's script just ends; a `quit` here would skip `closefile`
        test.commands.iter().filter(|c| c.trim() != "quit").for_each(|c| s += &format!("{c}\n"));
        s += "closefile\nquit\n";
        std::fs::write(&script, s).map_err(|e| e.to_string())?;
        let out = std::process::Command::new(decomp_dbg)
            .arg("-i")
            .arg(&script)
            .stdin(std::process::Stdio::null())
            .output()
            .map_err(|e| format!("{}: {e}", decomp_dbg.display()))?;
        let stdout = String::from_utf8_lossy(&out.stdout);
        if let Some(e) =
            stdout.lines().find(|l| l.starts_with("Execution error") || l.starts_with("Command parsing error"))
        {
            return Err(e.to_string());
        }
        // no bulk output: decomp_dbg died early (e.g. "Could not discover root of Ghidra
        // installation" without SLEIGHHOME); show what it said
        std::fs::read_to_string(&bulk).map_err(|e| {
            match stdout.lines().find(|l| !l.is_empty() && !l.starts_with("init>")) {
                Some(l) => format!("decomp_dbg: {l}"),
                None => format!("{}: {e}", bulk.display()),
            }
        })
    }

    /// The bulk output on the Rust console. It cannot load a test's `<binaryimage>` yet.
    pub fn run_rust(_test: &Test) -> Result<String, String> {
        Err("not implemented in ghidra-rs: load test file".into())
    }
}
