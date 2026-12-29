//! What Function ID makes of a PE (`fid::apply_default` on the analysis `analyze --facts` runs),
//! in the lines of tools/ghidra/DumpFid.java, which prints Java's of the same file:
//! tools/fid-ref.sh compares the two. `fid_dump <pe> <out>` writes `<out>`: each function with
//! its hash (`F`), its children (`K`) and parents (`P`), the name Function ID gives it (`N`: 1
//! for a `FID_conflict:` name, then the name) and its plate comment (`C`); and `<out>.insns`:
//! each instruction of a body as the hasher sees it. The `.sla` is the language's own, or the
//! one `GHIDRA_RS_SLA` names, as `analyze` takes it.

use ghidra_rs::analysis::{Analysis, Image};
use ghidra_rs::fid;
use ghidra_rs::sleigh::FidObj;
use std::fmt::Write as _;

fn main() {
    if let Err(e) = run() {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn list(v: impl Iterator<Item = u64>) -> String {
    v.map(|a| format!(" {a:x}")).collect()
}

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [file, out] = args.as_slice() else {
        return Err("usage: fid_dump <pe> <out>".into());
    };
    let data = std::fs::read(file).map_err(|e| format!("{file}: {e}"))?;
    let img = Image::from_pe(&data).map_err(|e| format!("{file}: {e}"))?;
    let sla = match std::env::var_os("GHIDRA_RS_SLA").map(std::path::PathBuf::from) {
        Some(p) => img.lang.sla_beside_x86(&p).unwrap_or(p),
        None => img.lang.sla_path(),
    };
    let mut sl = img.lang.load_sleigh(&sla)?;
    img.program_context(&mut sl)?;
    let mut an = Analysis::run(&img, &sl, &[], false)?;
    an.disassemble(&img, &sl, &[], true);
    let (applied, dbs) = fid::apply_default(&img, &an, &sl)?;
    eprintln!("function id: {} functions named from {dbs} databases", applied.len());
    let quads = fid::hashes(&img, &an, &sl);
    let (kids, parents) = fid::relations(&img, &an);
    let (mut text, mut insns) = (String::new(), String::new());
    let mut p = sl.new_parse();
    p.fid = true;
    for &f in an.bodies.keys() {
        let thunked = an.thunk_of.get(&f).map_or("-".to_string(), |t| format!("{t:x}"));
        let quad = quads.get(&f).map_or("-".to_string(), |q| {
            format!("{} {:x} {} {:x}", q.code_units, q.full, q.specific_count, q.specific)
        });
        let _ = writeln!(text, "F {f:x} {thunked} {} {quad}", an.body_size(f));
        let _ = writeln!(text, "K {f:x}{}", list(kids.get(&f).into_iter().flatten().copied()));
        let _ = writeln!(text, "P {f:x}{}", list(parents.get(&f).into_iter().flatten().copied()));
        if let Some(a) = applied.get(&f) {
            let _ = writeln!(text, "N {f:x} {} {}", u8::from(a.conflict), a.name);
            if let Some(c) = &a.comment {
                let _ = writeln!(text, "C {f:x} {}", c.replace('\\', "\\\\").replace('\n', "\\n"));
            }
        }
        for i in fid::hash_insns(&img, &an, &sl, f) {
            let _ = write!(insns, "{:x} {} {}", i.addr, i.bytes.len(), u8::from(i.call));
            match sl.decode(&mut p, i.addr, i.bytes).map(|_| sl.fid_parts(&p)) {
                Ok(parts) => {
                    let _ = write!(insns, " {}", hex(&parts.mask));
                    for op in &parts.ops {
                        let _ = write!(insns, " | {}", hex(&op.mask));
                        for o in &op.objs {
                            let _ = match o {
                                FidObj::Scalar(v) => write!(insns, " S{v}"),
                                FidObj::Reg(r) => write!(insns, " R{r}"),
                                FidObj::Addr => write!(insns, " A"),
                            };
                        }
                    }
                }
                Err(e) => {
                    let _ = write!(insns, " undecoded: {e}");
                }
            }
            insns.push('\n');
        }
    }
    std::fs::write(out, text).map_err(|e| format!("{out}: {e}"))?;
    let out = format!("{out}.insns");
    std::fs::write(&out, insns).map_err(|e| format!("{out}: {e}"))
}
