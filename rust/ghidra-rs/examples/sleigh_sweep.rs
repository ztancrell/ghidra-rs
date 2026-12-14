//! The twin of `rust/tools/sleigh_ref.cc` on ghidra-rs's engine: a linear sweep of a raw code
//! file, printed in the same format, so that the two outputs compare with `cmp`. It takes a
//! language `disasm` has no loader for (docs/ports/sleigh-engine.md has the commands).
//!
//! usage: sleigh_sweep <.sla> <raw code file> <base address hex> [pcode|text]
//!        [<context field>=<default> | badstep=<bytes> | truncate=<space>:<size> ...]
//!
//! The context defaults are those of the `.pspec` named after the `.sla`, where there is one,
//! then the ones given (`sleigh_ref` has its own, by the name of the `.sla`). `badstep`: the
//! bytes skipped at a word that does not decode (1 without it). `truncate`: a
//! `<truncate_space>` of the language's `.ldefs`.

use ghidra_rs::sleigh::Sleigh;
use std::io::Write;

fn number(text: &str) -> Result<u32, String> {
    let parsed = match text.strip_prefix("0x") {
        Some(hex) => u32::from_str_radix(hex, 16),
        None => text.parse(),
    };
    parsed.map_err(|e| format!("{text}: {e}"))
}

fn main() -> Result<(), String> {
    let args: Vec<String> = std::env::args().collect();
    let [_, sla, raw, base, rest @ ..] = args.as_slice() else {
        return Err("usage: sleigh_sweep <.sla> <raw code file> <base hex> [pcode|text] [<name>=<value> ...]".into());
    };
    let mut sl = Sleigh::load(std::path::Path::new(sla))?;
    let code = std::fs::read(raw).map_err(|e| format!("{raw}: {e}"))?;
    let base = u64::from_str_radix(base, 16).map_err(|e| format!("{base}: {e}"))?;
    let pcode = rest.first().is_some_and(|mode| mode != "text");
    let mut bad_step = 1;
    for arg in rest.iter().skip(1) {
        let Some((name, value)) = arg.split_once('=') else { continue };
        match name {
            "badstep" => bad_step = (number(value)? as usize).max(1),
            "truncate" => {
                let (space, size) = value.split_once(':').ok_or_else(|| format!("{arg}: <space>:<size>"))?;
                sl.truncate_space(space, number(size)?)?;
            }
            _ => sl.set_context_default(name, number(value)?)?,
        }
    }
    let io = |e: std::io::Error| e.to_string();
    let mut out = std::io::BufWriter::new(std::io::stdout().lock());
    let mut p = sl.new_parse();
    let mut off = 0;
    while off < code.len() {
        let addr = base + off as u64;
        match sl.disasm(&mut p, addr, &code[off..]) {
            // as in sleigh_ref, an instruction that runs past the end of the file is bad too
            Ok(ins) if off + ins.len <= code.len() => {
                writeln!(out, "{addr:016x}  {} {}", ins.mnemonic, ins.body).map_err(io)?;
                if pcode {
                    match sl.pcode(&p) {
                        Ok(ops) => {
                            for op in &ops {
                                writeln!(out, "    {}", sl.fmt_op(op)).map_err(io)?;
                            }
                        }
                        Err(_) => writeln!(out, "    <no p-code>").map_err(io)?,
                    }
                }
                off += ins.len;
            }
            _ => {
                writeln!(out, "{addr:016x}  (bad)").map_err(io)?;
                off += bad_step;
            }
        }
    }
    out.flush().map_err(io)
}
