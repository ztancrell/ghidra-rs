//! Prints an ELF as `Image::from_elf` loads it, in the lines of tools/ghidra/DumpElfImage.java
//! (tools/elf-import-ppc64.sh compares the two): the memory blocks, the entries of the EXTERNAL
//! block, the functions, the symbols, and the bytes of the initialized blocks in rows of 16.

use ghidra_rs::analysis::Image;
use std::fmt::Write;

fn main() -> Result<(), String> {
    let path = std::env::args().nth(1).ok_or("usage: elf_image <elf>")?;
    let img = Image::from_elf(&std::fs::read(&path).map_err(|e| format!("{path}: {e}"))?)?;
    for s in &img.sections {
        let (w, x) = (if s.readonly { '-' } else { 'w' }, if s.exec { 'x' } else { '-' });
        let init = if s.zero_tail == 0 { "init" } else { "uninit" };
        println!("block {} {:x} {:x} r{w}{x} {init}", s.name, s.addr, u64::from(s.addr) + s.data.len() as u64 - 1);
    }
    if let Some((lo, hi)) = img.external_block {
        println!("block EXTERNAL {lo:x} {hi:x}");
    }
    for x in &img.externals {
        println!("ext {:x} {}", x.addr, x.name);
    }
    for (a, name) in &img.elf_funcs {
        println!("func {a:x} {name}");
    }
    for (a, name) in img.elf_symbols.iter().chain(&img.elf_funcs) {
        println!("sym {a:x} {name}");
    }
    for s in img.sections.iter().filter(|s| s.zero_tail == 0) {
        for (i, row) in s.data.chunks(16).enumerate() {
            let hex = row.iter().fold(String::new(), |mut h, b| {
                let _ = write!(h, "{b:02x}");
                h
            });
            println!("{:x}: {hex}", u64::from(s.addr) + 16 * i as u64);
        }
    }
    Ok(())
}
