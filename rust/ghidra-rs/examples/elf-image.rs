//! The import of an ELF as `Image::from_elf` makes it, in the lines of
//! `rust/tools/ghidra/DumpImage.java` (Java's import of the same file); `rust/tools/elf-import-riscv.sh`
//! compares the two.
//!
//! - `B <start> <size> <rwx> <init|uninit> <name>`: a memory block
//! - `D <address> <hex>`: up to 32 bytes of an initialized block, counted from its start
//! - `S <address> <name>`: a symbol of the file's symbol tables, or the name the loader gives
//!   an entry point
//! - `U <count>`: the relocations that were not applied
//!
//! usage: cargo run --release --example elf-image -- <elf> <out>

use ghidra_rs::analysis::Image;
use std::collections::BTreeSet;
use std::fmt::Write as _;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [elf, out] = args.as_slice() else {
        eprintln!("usage: elf-image <elf> <out>");
        std::process::exit(2);
    };
    if let Err(e) = run(elf, out) {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

fn run(elf: &str, out: &str) -> Result<(), String> {
    let bytes = std::fs::read(elf).map_err(|e| format!("{elf}: {e}"))?;
    let img = Image::from_elf(&bytes)?;
    let mut s = String::new();
    for b in &img.sections {
        let init = b.zero_tail == 0;
        let (w, x) = (if b.readonly { '-' } else { 'w' }, if img.block_exec(b) { 'x' } else { '-' });
        let state = if init { "init" } else { "uninit" };
        let _ = writeln!(s, "B {:08x} {:x} r{w}{x} {state} {}", b.addr, b.data.len(), b.name);
        for (i, row) in b.data.chunks(32).enumerate().filter(|_| init) {
            let _ = write!(s, "D {:08x} ", b.addr + 32 * i as u64);
            for v in row {
                let _ = write!(s, "{v:02x}");
            }
            s.push('\n');
        }
    }
    let names: BTreeSet<_> = img.elf_symbols.iter().chain(&img.elf_funcs).collect();
    for (a, name) in names {
        let _ = writeln!(s, "S {a:08x} {name}");
    }
    let _ = writeln!(s, "U {}", img.unapplied_relocs);
    std::fs::write(out, s).map_err(|e| format!("{out}: {e}"))
}
