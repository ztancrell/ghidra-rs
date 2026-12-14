//! The loader of a PSP PRX (`Image::from_prx`), over `psp::load`.

use super::{Format, Image, Section};
use std::collections::HashSet;

impl Image {
    /// A PSP PRX as `psp::load` lays it out at `psp::DEFAULT_BASE`, its relocations applied: the
    /// loaded sections as blocks, the ELF entry point as the entry. The module's tables
    /// (`psp::Module`) give the exports (each exported function, `module_start` among them, an
    /// entry point with its name) and the imports: an import is keyed by its stub, the two
    /// instructions the firmware fills in, where x86 has the slot of the import table.
    pub fn from_prx(bytes: &[u8]) -> Result<Image, String> {
        use object::read::elf::{FileHeader, SectionHeader};
        let prx = crate::psp::load(bytes, crate::psp::DEFAULT_BASE)?;
        let le = object::Endianness::Little;
        let head = object::elf::FileHeader32::<object::Endianness>::parse(bytes).map_err(|e| e.to_string())?;
        let heads = head.sections(le, bytes).map_err(|e| e.to_string())?;
        // (link address, size) of the sections that are writable, and of those without file bytes
        let with = |f: &dyn Fn(&object::elf::SectionHeader32<object::Endianness>) -> bool| -> HashSet<(u32, u32)> {
            heads.iter().filter(|h| f(h)).map(|h| (h.sh_addr(le), h.sh_size(le))).collect()
        };
        let writable = with(&|h| h.sh_flags(le) & object::elf::SHF_WRITE != 0);
        let nobits = with(&|h| h.sh_type(le) == object::elf::SHT_NOBITS);
        let sections = prx
            .sections
            .iter()
            .map(|s| {
                let at = (s.addr - prx.base) as usize;
                let key = (s.addr - prx.base, s.size);
                Section {
                    name: s.name.clone(),
                    exec: s.exec,
                    readonly: !writable.contains(&key),
                    zero_tail: if nobits.contains(&key) { s.size } else { 0 },
                    addr: s.addr.into(),
                    data: prx.mem[at..at + s.size as usize].to_vec(),
                }
            })
            .collect();
        let lang = crate::lang::for_prx().ok_or("no language of the processor registry takes a PSP PRX")?;
        let mut img = Image { sections, entry: Some(prx.entry.into()), lang, format: Format::Prx, ..Image::default() };
        match &prx.module {
            Ok(m) => {
                for s in m.exports.iter().filter(|s| !s.var) {
                    img.exports.push((s.addr.into(), s.name.clone()));
                }
                for s in m.imports.iter().filter(|s| !s.var) {
                    img.imports.insert(s.addr.into(), (s.library.clone(), s.name.clone()));
                }
                img.psp_notes = m.notes.clone();
            }
            Err(e) => img.psp_notes.push(format!("sceModuleInfo not read, so no exports and no imports: {e}")),
        }
        Ok(img)
    }
}
