//! The loader of a 32-bit PE (`Image::from_pe`).

use super::{Image, Section};

impl Image {
    pub fn from_pe(bytes: &[u8]) -> Result<Image, String> {
        use object::read::pe::{ImageNtHeaders, ImageOptionalHeader, PeFile32};
        use object::{LittleEndian as LE, Object};
        let pe = PeFile32::parse(bytes).map_err(|e| e.to_string())?;
        let opt = pe.nt_headers().optional_header();
        let base = opt.image_base() as u32;
        let hdr = opt.size_of_headers() as usize;
        // the language by the machine of the file header (`lang::Language::pe_machine`).
        // lean: a PE32 of a machine that is not in the registry is still taken as x86, as before
        // the registry. Upgrade: refuse it
        let lang = crate::lang::for_pe(pe.nt_headers().file_header().machine.get(LE)).unwrap_or_default();
        let mut img = Image { lang, ..Image::default() };
        img.sections.push(Section {
            name: "Headers".into(),
            exec: false,
            readonly: false, // not a section of the file, so not in bfd's list
            zero_tail: 0,
            addr: base.into(),
            data: bytes[..hdr.min(bytes.len())].to_vec(),
        });
        for s in pe.section_table().iter() {
            let name = String::from_utf8_lossy(s.raw_name()).trim_end_matches('\0').to_string();
            let mut data = s.pe_data(bytes).map_err(|e| e.to_string())?.to_vec();
            data.resize(s.virtual_size.get(LE) as usize, 0);
            let exec =
                s.characteristics.get(LE) & (object::pe::IMAGE_SCN_CNT_CODE | object::pe::IMAGE_SCN_MEM_EXECUTE) != 0;
            let flags = s.characteristics.get(LE);
            let readonly = flags & object::pe::IMAGE_SCN_MEM_WRITE == 0;
            // bfd (_bfd_XXi_swap_scnhdr_in) takes the virtual size when the raw size is larger, or
            // for uninitialized data without raw bytes; else the raw size
            let (raw, virt) = (s.size_of_raw_data.get(LE), s.virtual_size.get(LE));
            let uninit = flags & object::pe::IMAGE_SCN_CNT_UNINITIALIZED_DATA != 0;
            let bfd_size = if raw > virt || uninit && raw == 0 { virt } else { raw };
            let zero_tail = virt.saturating_sub(bfd_size);
            let addr = base + s.virtual_address.get(LE);
            img.sections.push(Section { name, exec, readonly, zero_tail, addr: addr.into(), data });
        }
        let entry = opt.address_of_entry_point();
        img.entry = (entry != 0).then_some((base + entry).into());
        for x in pe.exports().map_err(|e| e.to_string())? {
            img.exports.push(((x.address() as u32).into(), String::from_utf8_lossy(x.name()).into_owned()));
        }
        // The loader types the export address table as image-base offsets (ibo32): each slot
        // references base + RVA.
        if let Some(d) = pe.data_directory(object::pe::IMAGE_DIRECTORY_ENTRY_EXPORT) {
            let at = base + d.virtual_address.get(LE);
            img.export_dir = (at.into(), d.size.get(LE).into());
            let (n, funcs) =
                (img.read_u32((at + 0x14).into()).unwrap_or(0), img.read_u32((at + 0x1c).into()).unwrap_or(0));
            for i in 0..n.min(0x10000) {
                if let Some(rva) = img.read_u32((base + funcs + 4 * i).into()).filter(|&r| r != 0) {
                    img.eat.push(((base + funcs + 4 * i).into(), (base + rva).into()));
                }
            }
        }
        // Import descriptors, read through the loaded image: names and thunks may lie in other
        // sections than the directory (the mercs2 image keeps its IAT in .rdata and the
        // directory in .securom), which object's section-bound ImportTable cannot read.
        let dir = pe.data_directory(object::pe::IMAGE_DIRECTORY_ENTRY_IMPORT).map_or(0, |d| d.virtual_address.get(LE));
        // A zero directory means no imports; otherwise the table ends at an all-zero descriptor.
        let mut d = base + dir;
        while dir != 0 && d < base + dir + 20 * 0x10000 {
            let f = |i: u32| img.read_u32((d + 4 * i).into()).unwrap_or(0);
            let (orig, name, first) = (f(0), f(3), f(4));
            if name == 0 || first == 0 {
                break;
            }
            let lib = img.c_string((base + name).into()).to_uppercase();
            let mut i = 0;
            let names = if orig != 0 { orig } else { first };
            while let Some(th) = img.read_u32((base + names + 4 * i).into()).filter(|&t| t != 0) {
                let name = if th & 0x8000_0000 != 0 {
                    format!("Ordinal_{}", th & 0xffff)
                } else {
                    img.c_string((base + th + 2).into())
                };
                img.imports.insert((base + first + 4 * i).into(), (lib.clone(), name));
                i += 1;
            }
            d += 20;
        }
        Ok(img)
    }
}
