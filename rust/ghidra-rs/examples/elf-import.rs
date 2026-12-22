//! An ELF as `Image::from_elf` loads it, in the lines `tools/ghidra/DumpImport.java` writes of
//! Java's import of the same file: the memory blocks (`block <start> <end> <name> <rwx>
//! <init|uninit>`), the symbols (`sym <address> <name>`), the functions (`func <entry>`) and
//! every byte of an initialized block (`byte <address> <value>`). `tools/mips-elf-ref.sh`
//! compares the two.
//!
//! Usage: cargo run --release --example elf-import -- <elf> <out>

use ghidra_rs::analysis::Image;
use std::collections::BTreeSet;
use std::fmt::Write as _;

fn main() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [elf, out] = args.as_slice() else { return Err("usage: elf-import <elf> <out>".into()) };
    let bytes = std::fs::read(elf).map_err(|e| format!("{elf}: {e}"))?;
    let img = Image::from_elf(&bytes).map_err(|e| format!("{elf}: {e}"))?;
    let mut text = String::new();
    for s in &img.sections {
        // a `.bss`: all of it is past the bytes of the file
        let init = s.zero_tail as usize != s.data.len();
        let (end, w, x) = (
            s.addr + (s.data.len() as u64 - 1),
            if s.readonly { '-' } else { 'w' },
            if img.block_exec(s) { 'x' } else { '-' },
        );
        let _ = writeln!(
            text,
            "block {:08x} {end:08x} {} r{w}{x} {}",
            s.addr,
            s.name,
            if init { "init" } else { "uninit" }
        );
        for (i, b) in s.data.iter().enumerate().filter(|_| init) {
            let _ = writeln!(text, "byte {:08x} {b:02x}", s.addr + i as u64);
        }
    }
    if let Some((lo, hi)) = img.external_block {
        let _ = writeln!(text, "block {lo:08x} {hi:08x} EXTERNAL rw- uninit");
    }
    // Java's labels: the symbols of the tables, the names of the entry points, and the entries
    // of the EXTERNAL block that are no functions (a function there is a thunk without a name)
    let externals = img.externals.iter().filter(|x| !x.func).map(|x| (x.addr, x.name.as_str()));
    let named = img.elf_symbols.iter().chain(&img.exports).map(|s| (s.0, s.1.as_str()));
    for (a, name) in named.chain(externals).collect::<BTreeSet<_>>() {
        let _ = writeln!(text, "sym {a:08x} {name}");
    }
    let funcs = img.elf_funcs.iter().map(|f| f.0).chain(img.externals.iter().filter(|x| x.func).map(|x| x.addr));
    for a in funcs.collect::<BTreeSet<_>>() {
        let _ = writeln!(text, "func {a:08x}");
    }
    eprintln!(
        "{elf}: {}, image base moved by {:#x}, {} relocations not applied",
        img.lang.id, img.elf_adjust, img.unapplied_relocs
    );
    std::fs::write(out, text).map_err(|e| format!("{out}: {e}"))
}
