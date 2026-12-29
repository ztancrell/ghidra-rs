//! `ghidra-rs mcp`: an MCP server (Model Context Protocol, JSON-RPC 2.0 over stdio, one
//! message per line) over the console and the analysis. Eight tools: `open`, `functions`,
//! `decompile`, `disasm`, `xrefs` and the edits `rename`, `retype`, `comment`. Results are
//! compact plain text; errors are short.
//!
//! `open` runs what `decomp-diff.sh` does before a function: `load file`, then the prelude of
//! the analysis (`console::prelude`, as `analyze --decomp-prelude` writes it) through the same
//! [`Console`]. `decompile` is the console's `load addr`, `decompile` and `print C`, so its C is
//! the console's. An edit tool is the console's command of its name on the console's project
//! store (the `store` file of `open`, else one kept in memory), then `decompile` again.

use crate::analysis::{Analysis, Flow};
use crate::console::Console;
use crate::decomp::raw_addr;
use crate::json::{self, Value};
use std::collections::HashMap;
use std::io::{BufRead, Write};

/// Most lines a list (`functions`, each side of `xrefs`) returns.
const MAX_LINES: usize = 200;
/// Most instructions `disasm` returns.
const MAX_INSNS: u64 = 500;
const PROTOCOL: &str = "2025-06-18";

/// The tool schemas of `tools/list`, kept small (agents pay for them on every turn).
const TOOLS: &str = r#"[
{"name":"open","description":"Load and analyze a binary (PE32, ELF x86-64, PSP PRX). Replaces the open one. Edits go to the store file (made if missing), else last the session.","inputSchema":{"type":"object","properties":{"path":{"type":"string"},"store":{"type":"string"}},"required":["path"]}},
{"name":"functions","description":"List functions: address, name, size in bytes. Optional filter: part of a name, or the start of an address as listed (0x...).","inputSchema":{"type":"object","properties":{"filter":{"type":"string"}}}},
{"name":"decompile","description":"C of the function at addr (hex).","inputSchema":{"type":"object","properties":{"addr":{"type":"string"}},"required":["addr"]}},
{"name":"disasm","description":"n instructions from addr (hex); n defaults to 20.","inputSchema":{"type":"object","properties":{"addr":{"type":"string"},"n":{"type":"integer"}},"required":["addr"]}},
{"name":"xrefs","description":"References to and from addr (hex); from a function entry, those of its body.","inputSchema":{"type":"object","properties":{"addr":{"type":"string"}},"required":["addr"]}},
{"name":"rename","description":"Rename the function at addr (hex), or its variable var. Returns the new C.","inputSchema":{"type":"object","properties":{"addr":{"type":"string"},"var":{"type":"string"},"name":{"type":"string"}},"required":["addr","name"]}},
{"name":"retype","description":"Set the type of var, a parameter or stack local of the function at addr (hex). Returns the new C.","inputSchema":{"type":"object","properties":{"addr":{"type":"string"},"var":{"type":"string"},"type":{"type":"string"}},"required":["addr","var","type"]}},
{"name":"comment","description":"Comment above the code at addr (hex). Returns the new C.","inputSchema":{"type":"object","properties":{"addr":{"type":"string"},"text":{"type":"string"}},"required":["addr","text"]}}
]"#;

/// The open program: the console holding it, and the analysis its prelude came from.
struct Program {
    console: Console,
    an: Analysis,
    /// instruction -> the function whose body holds it
    owner: HashMap<u64, u64>,
}

/// Serve requests from `input` until it ends. Only a failed write to `out` is an error.
pub fn serve(input: impl BufRead, out: &mut dyn Write) -> Result<(), String> {
    let mut prog = None;
    for line in input.lines() {
        let line = line.map_err(|e| e.to_string())?;
        if line.trim().is_empty() {
            continue;
        }
        if let Some(reply) = handle(&mut prog, &line) {
            writeln!(out, "{reply}").and_then(|()| out.flush()).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

/// The reply to one message; `None` for a notification (no `id`).
fn handle(prog: &mut Option<Program>, line: &str) -> Option<Value> {
    let msg = match json::parse(line) {
        Ok(m) => m,
        Err(e) => return Some(error(Value::Null, -32700, &e)),
    };
    let id = msg.get("id").cloned()?;
    let Some(method) = msg.get("method").and_then(Value::as_str) else {
        return Some(error(id, -32600, "missing method"));
    };
    let params = msg.get("params").cloned().unwrap_or(Value::Obj(Vec::new()));
    let result = match method {
        "initialize" => {
            let version = params.get("protocolVersion").and_then(Value::as_str).unwrap_or(PROTOCOL);
            Value::obj([
                ("protocolVersion", Value::str(version)),
                ("capabilities", Value::obj([("tools", Value::Obj(Vec::new()))])),
                (
                    "serverInfo",
                    Value::obj([("name", Value::str("ghidra-rs")), ("version", Value::str(env!("CARGO_PKG_VERSION")))]),
                ),
            ])
        }
        "ping" => Value::Obj(Vec::new()),
        "tools/list" => match json::parse(TOOLS) {
            Ok(tools) => Value::obj([("tools", tools)]),
            Err(e) => return Some(error(id, -32603, &e)),
        },
        "tools/call" => {
            let name = params.get("name").and_then(Value::as_str).unwrap_or("");
            let args = params.get("arguments").cloned().unwrap_or(Value::Obj(Vec::new()));
            let (text, is_error) = match call(prog, name, &args) {
                Ok(t) => (t, false),
                Err(e) => (e, true),
            };
            let content = Value::obj([("type", Value::str("text")), ("text", Value::Str(text))]);
            Value::obj([("content", Value::Arr(vec![content])), ("isError", Value::Bool(is_error))])
        }
        _ => return Some(error(id, -32601, &format!("method not found: {method}"))),
    };
    Some(Value::obj([("jsonrpc", Value::str("2.0")), ("id", id), ("result", result)]))
}

fn error(id: Value, code: i32, message: &str) -> Value {
    let err = Value::obj([("code", Value::Num(f64::from(code))), ("message", Value::str(message))]);
    Value::obj([("jsonrpc", Value::str("2.0")), ("id", id), ("error", err)])
}

/// Run one tool; `Err` is the short message the client sees with `isError`.
fn call(prog: &mut Option<Program>, name: &str, args: &Value) -> Result<String, String> {
    if name == "open" {
        let path = args.get("path").and_then(Value::as_str).ok_or("open: path is required")?;
        let store = match args.get("store") {
            None => None,
            Some(s) => Some(s.as_str().filter(|s| !s.is_empty()).ok_or("open: store is a file path")?),
        };
        let (p, summary) = open(path, store)?;
        *prog = Some(p);
        return Ok(summary);
    }
    let p = prog.as_mut().ok_or("no binary open: call open first")?;
    match name {
        "functions" => Ok(p.functions(args.get("filter").and_then(Value::as_str).unwrap_or(""))),
        "decompile" => p.decompile(addr_arg(args, name)?),
        "disasm" => {
            let n = match args.get("n") {
                None => 20,
                Some(v) => {
                    v.as_u64().filter(|n| (1..=MAX_INSNS).contains(n)).ok_or(format!("disasm: n is 1..{MAX_INSNS}"))?
                }
            };
            p.disasm(addr_arg(args, name)?, n)
        }
        "xrefs" => Ok(p.xrefs(addr_arg(args, name)?)),
        "rename" => {
            let var = match args.get("var") {
                None => None,
                Some(_) => Some(word_arg(args, name, "var")?),
            };
            p.rename(addr_arg(args, name)?, var, word_arg(args, name, "name")?)
        }
        "retype" => p.retype(addr_arg(args, name)?, word_arg(args, name, "var")?, &text_arg(args, name, "type")?),
        "comment" => p.comment(addr_arg(args, name)?, &text_arg(args, name, "text")?),
        _ => Err(format!("unknown tool: {name}")),
    }
}

/// The `addr` argument: a hex string (`0x` optional) or a number.
fn addr_arg(args: &Value, tool: &str) -> Result<u64, String> {
    let bad = || format!("{tool}: addr is required, hex like 0x401000");
    match args.get("addr").ok_or_else(bad)? {
        Value::Str(s) => {
            let s = s.trim();
            u64::from_str_radix(s.strip_prefix("0x").or(s.strip_prefix("0X")).unwrap_or(s), 16).map_err(|_| bad())
        }
        v => v.as_u64().ok_or_else(bad),
    }
}

/// A string argument of one word: the console reads its commands word by word.
fn word_arg<'a>(args: &'a Value, tool: &str, key: &str) -> Result<&'a str, String> {
    let s = args.get(key).and_then(Value::as_str);
    s.filter(|s| !s.is_empty() && !s.chars().any(char::is_whitespace))
        .ok_or(format!("{tool}: {key} is required, one word"))
}

/// A string argument of one or more words, as the console keeps it: single spaces between them.
fn text_arg(args: &Value, tool: &str, key: &str) -> Result<String, String> {
    let s = args.get(key).and_then(Value::as_str).unwrap_or("");
    let words: Vec<&str> = s.split_whitespace().collect();
    if words.is_empty() {
        return Err(format!("{tool}: {key} is required"));
    }
    Ok(words.join(" "))
}

/// Run one console command; its output without the echoed command line.
fn command(console: &mut Console, cmd: &str) -> Result<String, String> {
    let mut buf = Vec::new();
    console.command(cmd, &mut buf)?;
    let text = String::from_utf8_lossy(&buf);
    Ok(text.split_once('\n').map_or("", |(_, rest)| rest).to_string())
}

/// `open`: `load file`, the analysis, and its prelude run through the console. The console's
/// project store is the file `store` (read, or made where there is none), else one in memory.
fn open(path: &str, store: Option<&str>) -> Result<(Program, String), String> {
    // the console reads `load file` word by word
    if path.is_empty() || path.chars().any(char::is_whitespace) {
        return Err("open: path must be non-empty with no whitespace".into());
    }
    let (mut console, kept) = match store {
        Some(s) => {
            let new = !std::path::Path::new(s).exists();
            (Console::with_store(s.to_string(), new), format!("edits kept in {s}{}", if new { " (new)" } else { "" }))
        }
        None => (Console::with_memory_store(), "edits kept for this session only".to_string()),
    };
    let loaded = command(&mut console, &format!("load file {path}"))?;
    let arch = console.arch().ok_or("open: no program loaded")?;
    let (img, sl) = (&arch.image, &arch.sleigh);
    let an = Analysis::run(img, sl, &[], false)?;
    let (fid, _) = crate::fid::apply_default(img, &an, sl)?;
    let prelude = crate::console::prelude(img, &an, &fid);
    let format = match img.format {
        crate::analysis::Format::Prx => "PSP PRX",
        crate::analysis::Format::Elf if img.ptr_size() == 8 => "ELF64",
        crate::analysis::Format::Elf => "ELF32",
        crate::analysis::Format::Pe if img.ptr_size() == 8 => "PE32+",
        crate::analysis::Format::Pe => "PE32",
        crate::analysis::Format::Raw => "raw binary",
        crate::analysis::Format::IntelHex => "Intel HEX",
        crate::analysis::Format::MotorolaHex => "Motorola S-record",
        // the console loads none yet (docs/ports/macho.md)
        crate::analysis::Format::MachO => "Mach-O",
    };
    let desc = loaded.trim().rsplit(": ").next().unwrap_or("").to_string();
    let summary = format!(
        "{format}, {desc}, {} functions, {} imports, {} FID names; {kept}{}",
        an.funcs.len(),
        img.imports.len(),
        fid.len(),
        img.elf_notes.iter().map(|n| format!("; ELF loader: {n}")).collect::<String>()
    );
    for line in prelude.lines() {
        console.command(line, &mut std::io::sink())?;
    }
    let owner = crate::scripts::containing(&an);
    Ok((Program { console, an, owner }, summary))
}

impl Program {
    /// The function's name as the prelude mapped it.
    fn name(&self, f: u64) -> String {
        let named = self.console.arch().and_then(|a| a.function_name(f));
        named.map_or_else(|| format!("func_{}", raw_addr(f)), String::from)
    }

    /// Bytes of a function's body instructions.
    fn size(&self, f: u64) -> u64 {
        let body = self.an.bodies.get(&f).into_iter().flatten();
        body.filter_map(|a| self.an.insns.get(a)).map(|i| u64::from(i.len)).sum()
    }

    fn functions(&self, filter: &str) -> String {
        let filter = filter.to_lowercase();
        // a filter `0x...` also matches the address as the list prints it, from its start
        let at = |f: u64| filter.starts_with("0x") && format!("0x{f:08x}").starts_with(&filter);
        let hits: Vec<(u64, String)> = (self.an.funcs.iter().map(|&f| (f, self.name(f))))
            .filter(|(f, n)| at(*f) || n.to_lowercase().contains(&filter))
            .collect();
        let mut s = String::new();
        for (f, n) in hits.iter().take(MAX_LINES) {
            s += &format!("0x{f:08x} {n} {}\n", self.size(*f));
        }
        if hits.len() > MAX_LINES {
            s += &format!("... {} more of {}; narrow the filter\n", hits.len() - MAX_LINES, hits.len());
        }
        if hits.is_empty() {
            s += "no functions match\n";
        }
        s
    }

    /// The console's `load addr`: the function at `a` is its current one.
    fn select(&mut self, a: u64) -> Result<(), String> {
        if self.console.arch().and_then(|arch| arch.function_name(a)).is_none() {
            return Err(format!("no function at 0x{a:08x}"));
        }
        let name = self.name(a);
        command(&mut self.console, &format!("load addr 0x{a:08x} {name}")).map(|_| ())
    }

    /// The console's `rename` of the function at `a` or, with `var`, of a variable of it (which
    /// the console finds in the decompiled function); the function's new C.
    fn rename(&mut self, a: u64, var: Option<&str>, to: &str) -> Result<String, String> {
        let from = match var {
            Some(v) if v == self.name(a) => return Err(format!("rename: {v} is the function, not a variable")),
            Some(v) => {
                self.decompile(a)?;
                v.to_string()
            }
            None => {
                self.select(a)?;
                self.name(a)
            }
        };
        self.edit(a, &format!("rename {from} {to}"))
    }

    /// The console's `retype` on the decompiled function at `a`; the next `decompile` shows it.
    fn retype(&mut self, a: u64, var: &str, ty: &str) -> Result<String, String> {
        self.decompile(a)?;
        self.edit(a, &format!("retype {var} {ty}"))
    }

    /// The console's `comment` at the instruction `a`; the new C of the function holding it.
    fn comment(&mut self, a: u64, text: &str) -> Result<String, String> {
        let f = *self.owner.get(&a).ok_or(format!("comment: 0x{a:08x} is not an instruction of a function"))?;
        self.edit(f, &format!("comment 0x{a:08x} {text}"))
    }

    /// Run the edit command `cmd`; the new C of the function at `f`. When that decompile fails
    /// the edit is undone: the store, its file and the function's name and prototype are as
    /// before, and the error is the decompile's.
    fn edit(&mut self, f: u64, cmd: &str) -> Result<String, String> {
        let before = self.console.snapshot(f);
        command(&mut self.console, cmd)?;
        self.decompile(f).or_else(|e| {
            self.console.restore(f, before).map_err(|undo| format!("{e}; undoing the edit failed: {undo}"))?;
            Err(e)
        })
    }

    /// The console's `load addr`, `decompile`, `print C`.
    fn decompile(&mut self, a: u64) -> Result<String, String> {
        self.select(a)?;
        let done = command(&mut self.console, "decompile")?;
        if !done.contains("Decompilation complete") {
            let why = done.lines().filter(|l| !l.starts_with("Decompiling ")).collect::<Vec<_>>().join("; ");
            return Err(format!("0x{a:08x}: {why}"));
        }
        command(&mut self.console, "print C")
    }

    /// `n` instructions from `a`: address, mnemonic, operands, and the name of a called or
    /// jumped-to function.
    fn disasm(&self, a: u64, n: u64) -> Result<String, String> {
        let arch = self.console.arch().ok_or("no program loaded")?;
        let (img, sl) = (&arch.image, &arch.sleigh);
        let sec = img.block_of(a).ok_or(format!("0x{a:08x} is not in the image"))?;
        // a word that does not decode is skipped whole on MIPS (fixed 4-byte instructions)
        let bad_step = img.lang.bad_step;
        let mut p = sl.new_parse();
        let (mut at, mut s) = (a, String::new());
        for _ in 0..n {
            let Some(rest) =
                at.checked_sub(sec.addr).and_then(|o| sec.data.get(o as usize..)).filter(|r| !r.is_empty())
            else {
                break;
            };
            match sl.disasm(&mut p, at, rest) {
                Ok(ins) if ins.len > 0 && ins.len <= rest.len() => {
                    s += &format!("0x{at:08x} {} {}", ins.mnemonic, ins.body);
                    let target = self.an.insns.get(&at).and_then(|i| i.target).filter(|t| self.an.funcs.contains(t));
                    if let Some(t) = target {
                        s += &format!("  ; {}", self.name(t));
                    }
                    s.push('\n');
                    at = at.wrapping_add(ins.len as u64);
                }
                r => {
                    let why = r.err().map_or_else(|| "truncated".to_string(), |e| e.to_string());
                    s += &format!("0x{at:08x} (bad: {why})\n");
                    at = at.wrapping_add(bad_step.into());
                }
            }
        }
        Ok(s)
    }

    /// The kind of a reference from instruction `i` to `t`.
    fn kind(i: &crate::analysis::Ins, t: u64) -> &'static str {
        match i.flow {
            Flow::Call | Flow::CallInd if i.target == Some(t) || i.computed == Some(t) || i.slot == Some(t) => "call",
            Flow::Jump | Flow::CondJump | Flow::JumpInd if i.target == Some(t) || i.computed == Some(t) => "jump",
            _ => "data",
        }
    }

    /// Every address instruction `i` refers to.
    fn targets(i: &crate::analysis::Ins) -> impl Iterator<Item = u64> + '_ {
        let flows = i.target.into_iter().chain(i.computed).chain(i.slot);
        let mut seen = Vec::new();
        flows.chain(i.refs.iter().copied()).filter(move |t| {
            let new = !seen.contains(t);
            seen.push(*t);
            new
        })
    }

    /// References to `a` (from any instruction) and from `a` (its body if it is a function
    /// entry, else the instruction there).
    fn xrefs(&self, a: u64) -> String {
        let where_ = |x: u64| self.owner.get(&x).map(|&f| format!(" in {}", self.name(f))).unwrap_or_default();
        let to: Vec<String> = (self.an.insns.iter())
            .filter(|(_, i)| Self::targets(i).any(|t| t == a))
            .map(|(&x, i)| format!("0x{x:08x} {}{}", Self::kind(i, a), where_(x)))
            .collect();
        let body = match self.an.bodies.get(&a) {
            Some(b) => b.clone(),
            None => vec![a],
        };
        let from: Vec<String> = (body.iter().filter_map(|x| Some((*x, self.an.insns.get(x)?))))
            .flat_map(|(x, i)| {
                // a function's jumps inside its own body are its control flow, not references
                let inner = move |t: &u64| Self::kind(i, *t) == "jump" && self.owner.get(t) == Some(&a);
                Self::targets(i).filter(move |t| !inner(t)).map(move |t| {
                    let name = if self.an.funcs.contains(&t) { format!(" {}", self.name(t)) } else { String::new() };
                    format!("0x{x:08x} -> 0x{t:08x} {}{name}", Self::kind(i, t))
                })
            })
            .collect();
        let mut s = String::new();
        for (label, lines) in [("to", &to), ("from", &from)] {
            s += &format!("{label} 0x{a:08x}: {}\n", lines.len());
            lines.iter().take(MAX_LINES).for_each(|l| s += &format!("  {l}\n"));
            if lines.len() > MAX_LINES {
                s += &format!("  ... {} more\n", lines.len() - MAX_LINES);
            }
        }
        s
    }
}
