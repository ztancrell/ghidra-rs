//! What the Mach-O loader makes of a file (`analysis::macho::Macho::load`), in the lines of
//! tools/ghidra/DumpLoad.java, which prints Java's import of the same file: tools/macho-ref.sh
//! compares the two. `macho_load <mach-o> <out>` writes `<out>`, and the bytes of the
//! initialized blocks to `<out>.bin`.

use ghidra_rs::analysis::macho::Macho;
use std::fmt::Write as _;

fn main() {
    if let Err(e) = run() {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [file, out] = args.as_slice() else {
        return Err("usage: macho_load <mach-o> <out>".into());
    };
    let data = std::fs::read(file).map_err(|e| format!("{file}: {e}"))?;
    let m = Macho::load(&data).map_err(|e| format!("{file}: {e}"))?;
    let at = |space: &Option<String>, a: u64| match space {
        Some(s) => format!("{s}:{a:x}"),
        None => format!("{a:x}"),
    };
    let flag = |on: bool, c: char| if on { c } else { '-' };
    let (mut text, mut bin) = (String::new(), Vec::new());
    // the compiler spec (`gcc`, `default`, `golang`) is Java's choice by the file, not the
    // loader's: tools/macho-ref.sh leaves the column out
    let _ = writeln!(text, "I {} - {:x}", m.lang.id, m.image_base);
    for b in &m.blocks {
        let sum = b.data.as_ref().map(|d| {
            bin.extend_from_slice(d);
            // FNV-1a, 64 bits
            format!(
                "{:x}",
                d.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, &x| (h ^ u64::from(x)).wrapping_mul(0x0100_0000_01b3))
            )
        });
        let init = if b.data.is_some() { "init" } else { "uninit" };
        let sum = sum.as_deref().unwrap_or("-");
        let _ = writeln!(text, "B {} {:x} {} {init} {sum} {}", at(&b.space, b.start), b.size, b.perm, b.name);
    }
    for s in &m.symbols {
        if s.external {
            let _ = writeln!(text, "X {}", s.name);
            continue;
        }
        let entry = s.space.is_none() && m.entry_points.contains(&s.addr);
        let source = if s.imported { "IMPORTED" } else { "DEFAULT" };
        let kind = if s.function { 'F' } else { 'L' };
        let (primary, entry) = (flag(s.primary, 'P'), flag(entry, 'E'));
        let _ = writeln!(text, "S {} {kind} {primary} {entry} {source} {}", at(&s.space, s.addr), s.name);
    }
    for a in &m.entry_points {
        let _ = writeln!(text, "E {a:x}");
    }
    for f in &m.functions {
        let _ = writeln!(text, "F {:x} {} {}", f.addr, f.thunk.as_deref().unwrap_or("-"), f.name);
    }
    for r in &m.fixups {
        let _ = writeln!(
            text,
            "R {:x} {} {} {} {}",
            r.addr,
            r.status,
            r.kind,
            r.len,
            r.symbol.as_deref().unwrap_or("null")
        );
    }
    m.notes.iter().for_each(|n| eprintln!("note: {n}"));
    std::fs::write(out, text).map_err(|e| format!("{out}: {e}"))?;
    std::fs::write(format!("{out}.bin"), bin).map_err(|e| format!("{out}.bin: {e}"))
}
