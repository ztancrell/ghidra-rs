//! What the PE loader makes of a file (`Image::from_pe`), in the lines of
//! tools/ghidra/DumpLoad.java, which prints Java's import of the same file: tools/pe64-ref.sh
//! compares the two. `pe_load <pe> <out>` writes `<out>`: the language and compiler spec, the
//! blocks (without a checksum), the imports, the external entry points and the functions of the
//! loader.

use ghidra_rs::analysis::Image;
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
        return Err("usage: pe_load <pe> <out>".into());
    };
    let data = std::fs::read(file).map_err(|e| format!("{file}: {e}"))?;
    let img = Image::from_pe(&data).map_err(|e| format!("{file}: {e}"))?;
    let mut text = String::new();
    let base = img.sections.first().map_or(0, |s| s.addr);
    let _ = writeln!(text, "I {} {} {base:x}", img.lang.id, img.lang.compiler);
    for s in &img.sections {
        // every block of a PE is readable in Java's import
        let (w, x) = (if s.readonly && s.name != "Headers" { '-' } else { 'w' }, if s.exec { 'x' } else { '-' });
        let _ = writeln!(text, "B {:x} {:x} r{w}{x} {}", s.addr, s.data.len(), s.name);
    }
    for (_, name) in img.imports.values() {
        // the name alone: DumpLoad.java prints an external location without its library
        let _ = writeln!(text, "X {name}");
    }
    for a in img.exports.iter().map(|e| e.0).chain(img.entry) {
        let _ = writeln!(text, "E {a:x}");
    }
    for f in &img.elf_funcs {
        let _ = writeln!(text, "F {:x}", f.0);
    }
    std::fs::write(out, text).map_err(|e| format!("{out}: {e}"))
}
