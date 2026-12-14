// The three loaders on `objcopy`'s conversions of an ELF: every byte of every loaded section of
// the ELF, as the file has it, is at its address in the raw image (loaded at the address of the
// file's first byte), in the Intel HEX image and in the S-record image, and the two hex images
// hold no other byte. The ELF is `RAWHEX_ELF` (default /usr/bin/ls), the converter `OBJCOPY`
// (default objcopy; llvm-objcopy converts an ELF of a machine the system's binutils do not
// know). Skipped where either is missing. `--nocapture` shows the counts.
use ghidra_rs::analysis::raw::{Loader, Options};
use object::{Object, ObjectSection};

#[test]
fn objcopy_conversions_hold_the_sections_at_their_addresses() {
    let elf = std::env::var("RAWHEX_ELF").unwrap_or_else(|_| "/usr/bin/ls".into());
    let objcopy = std::env::var("OBJCOPY").unwrap_or_else(|_| "objcopy".into());
    let Ok(data) = std::fs::read(&elf) else {
        eprintln!("skipped: no {elf}");
        return;
    };
    let lang = ghidra_rs::lang::for_elf(&data).expect("the language of the ELF");
    let file = object::File::parse(&*data).expect("the ELF");
    // the sections `objcopy` writes: allocated, with bytes in the file
    let allocated = |s: &object::Section| {
        let alloc = u64::from(object::elf::SHF_ALLOC);
        matches!(s.flags(), object::SectionFlags::Elf { sh_flags } if sh_flags & alloc != 0)
    };
    let loaded: Vec<(u64, &[u8])> = file
        .sections()
        .filter(allocated)
        .filter_map(|s| Some((s.address(), s.data().ok()?)))
        .filter(|s| !s.1.is_empty())
        .collect();
    let base = loaded.iter().map(|s| s.0).min().expect("a loaded section");
    let name = std::path::Path::new(&elf).file_name().expect("a file name").to_string_lossy().into_owned();
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"));
    let formats =
        [("bin", "binary", Loader::Binary), ("hex", "ihex", Loader::IntelHex), ("srec", "srec", Loader::MotorolaHex)];
    for (suffix, format, loader) in formats {
        let out = dir.join(format!("rawhex-{name}.{suffix}"));
        let done = std::process::Command::new(&objcopy).args(["-O", format]).arg(&elf).arg(&out).status();
        if !done.is_ok_and(|s| s.success()) {
            eprintln!("skipped: {objcopy} -O {format} {elf} did not run");
            return;
        }
        let bytes = std::fs::read(&out).expect("the converted file");
        let mut opts = Options { processor: Some(lang.id.to_string()), ..Options::default() };
        if loader == Loader::Binary {
            opts.base = Some(base);
        }
        // the file is told by its first line
        assert_eq!(opts.loader_for(&bytes, false), Ok(Some(loader)), "{suffix}");
        let (img, log) = opts.load(loader, &bytes, None).unwrap_or_else(|e| panic!("{suffix}: {e}"));
        assert!(log.is_empty(), "{suffix}: {log:?}");
        let mut compared = 0;
        for (addr, want) in &loaded {
            // a section may lie in more than one block: an Intel HEX block ends at each base
            let mut done = 0;
            while done < want.len() {
                let a = u64::from(u32::try_from(addr + done as u64).expect("an address of 32 bits"));
                let block = img.block_of(a).unwrap_or_else(|| panic!("{suffix}: no block at {a:#x}"));
                let at = (a - block.addr) as usize;
                let n = (block.data.len() - at).min(want.len() - done);
                assert!(block.data[at..at + n] == want[done..done + n], "{suffix}: the bytes at {a:#x}");
                done += n;
            }
            compared += done;
        }
        let held: usize = img.sections.iter().filter(|s| s.zero_tail == 0).map(|s| s.data.len()).sum();
        if loader != Loader::Binary {
            assert_eq!(held, compared, "{suffix}: bytes outside the ELF's sections");
        }
        eprintln!(
            "{name}.{suffix} ({}): {} sections, {compared} bytes at their addresses; {} blocks of {held} bytes",
            lang.id,
            loaded.len(),
            img.sections.len()
        );
        let _ = std::fs::remove_file(&out);
    }
}
