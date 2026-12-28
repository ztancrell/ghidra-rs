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
        // BaseRelocationDataDirectory.parse, BaseRelocation: blocks of a page, a size and 16-bit entries,
        // each a type and an offset. Java's table has every entry, the padding of type 0 too, and none of
        // a block whose page is past 2 GiB or whose size is past 0x10000 (MAX_SANE_COUNT).
        // None of a directory at an address outside the image or of a negative size
        // (DataDirectory.processDataDirectory, DataDirectory.java:70-81, and NTHeader.checkRVA)
        let image_size = opt.size_of_image().min(1 << 31);
        let relocs = pe.data_directory(object::pe::IMAGE_DIRECTORY_ENTRY_BASERELOC);
        if let Some(d) = relocs.filter(|d| d.virtual_address.get(LE) < image_size && d.size.get(LE) as i32 >= 0) {
            let mut at = u64::from(base) + u64::from(d.virtual_address.get(LE));
            let end = at + u64::from(d.size.get(LE));
            while let Some((page, size)) = img.read_u32(at).zip(img.read_u32(at + 4)).filter(|_| at < end) {
                if page == 0 || (size as i32) < 8 {
                    break;
                }
                if page as i32 > 0 && size <= 0x10000 {
                    let entries = img.block_of(at).and_then(|s| s.data.get((at - s.addr) as usize + 8..));
                    let entries = entries.unwrap_or_default().as_chunks().0.iter().take((size as usize - 8) / 2);
                    let offset = |e: &[u8; 2]| u32::from(u16::from_le_bytes(*e) & 0xfff);
                    let slots: Vec<u64> = entries.map(|e| (base + page + offset(e)).into()).collect();
                    img.relocations.extend(slots);
                }
                at += u64::from(size);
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

#[cfg(test)]
mod tests {
    use crate::analysis::{Analysis, Image};
    use crate::sleigh::Sleigh;

    /// The base relocation blocks of an image: each one's page and entries.
    type Blocks<'a> = &'a [(u32, &'a [u16])];

    /// A PE32 with `.text` at 0x401000, `.data` at 0x402000 and a base relocation block for the
    /// page of each `(page, entries)`. Its pointers are the word at 0x401010 (undefined bytes of
    /// the code), the word at 0x402000 and the table of two at 0x402010.
    fn pe(blocks: Blocks) -> Vec<u8> {
        const CODE: [(usize, &[u8]); 7] = [
            (0x200, &[0x35, 0x10, 0x10, 0x40, 0x00]),             // 401000 XOR EAX,0x401010
            (0x205, &[0xc7, 0x01, 0x00, 0x20, 0x40, 0x00, 0xc3]), // 401005 MOV [ECX],0x402000; RET
            (0x210, &[0x20, 0x10, 0x40, 0x00]),
            (0x220, &[0x8b, 0xc1, 0xc3]), // 401020 MOV EAX,ECX; RET
            (0x230, &[0x8b, 0xc2, 0xc3]), // 401030 MOV EAX,EDX; RET
            (0x240, &[0x8b, 0xc3, 0xc3]), // 401040 MOV EAX,EBX; RET
            (0x250, &[0x8b, 0xc6, 0xc3]), // 401050 MOV EAX,ESI; RET
        ];
        let relocs: Vec<u8> = blocks
            .iter()
            .flat_map(|(page, entries)| {
                let size = 8 + 2 * entries.len() as u32;
                let head = [page.to_le_bytes(), size.to_le_bytes()].concat();
                head.into_iter().chain(entries.iter().flat_map(|e| e.to_le_bytes()))
            })
            .collect();
        let mut b = vec![0u8; 0x600];
        let mut put = |at: usize, bytes: &[u8]| b[at..at + bytes.len()].copy_from_slice(bytes);
        let (opt, sec) = (0x58, 0x58 + 0xe0);
        let words: [(usize, u32); 30] = [
            (0, 0x5a4d),                                                    // MZ
            (0x3c, 0x40),                                                   // e_lfanew
            (0x40, 0x4550),                                                 // PE\0\0
            (0x44, 0x0002_014c),                                            // i386, two sections
            (0x54, 0x0102_00e0),   // size of the optional header, characteristics
            (opt, 0x10b),          // PE32
            (opt + 16, 0x1000),    // entry point
            (opt + 28, 0x40_0000), // image base
            (opt + 32, 0x1000),    // section alignment
            (opt + 36, 0x200),     // file alignment
            (opt + 56, 0x3000),    // size of image
            (opt + 60, 0x200),     // size of headers
            (opt + 92, 16),        // data directories
            (opt + 96 + 8 * 5, if relocs.is_empty() { 0 } else { 0x2100 }), // base relocations
            (opt + 96 + 8 * 5 + 4, relocs.len() as u32),
            (sec, u32::from_le_bytes(*b".tex")),
            (sec + 4, u32::from(b't')),
            (sec + 8, 0x200),        // virtual size
            (sec + 12, 0x1000),      // virtual address
            (sec + 16, 0x200),       // raw size
            (sec + 20, 0x200),       // raw pointer
            (sec + 36, 0x6000_0020), // code, execute, read
            (sec + 40, u32::from_le_bytes(*b".dat")),
            (sec + 44, u32::from(b'a')),
            (sec + 48, 0x200),
            (sec + 52, 0x2000),
            (sec + 56, 0x200),
            (sec + 60, 0x400),
            (sec + 76, 0xc000_0040), // data, read, write
            (0x400, 0x40_1030),      // 402000
        ];
        words.iter().for_each(|&(at, v)| put(at, &v.to_le_bytes()));
        CODE.iter().for_each(|(at, code)| put(*at, code));
        put(0x410, &[0x40, 0x10, 0x40, 0x00, 0x50, 0x10, 0x40, 0x00]); // 402010
        put(0x500, &relocs);
        b
    }

    /// Java's `isValidRelocationAddress` (OperandReferenceAnalyzer.java:1045-1056,
    /// AddressTable.java:1434-1445): a PE with base relocations has pointers only where it has one,
    /// in a block of code or of data, alone or in a table.
    #[test]
    fn a_relocatable_pe_has_pointers_at_its_relocations() {
        let sl = Sleigh::load(&Sleigh::sla_path("x86")).unwrap();
        // HIGHLOW is type 3; the words of the operands at 0x401001 and 0x401007 are relocated too
        let cases: [(Blocks, &[u64]); 6] = [
            (&[], &[0x401020, 0x401030, 0x401040, 0x401050]),
            (&[(0x1000, &[0x3001, 0x3007])], &[]),
            (&[(0x1000, &[0x3001, 0x3007, 0x3010])], &[0x401020]),
            (&[(0x1000, &[0x3001, 0x3007]), (0x2000, &[0x3000, 0x3010])], &[0x401030]),
            (&[(0x2000, &[0x3010, 0x3014])], &[0x401040, 0x401050]),
            // an entry of type 0 (padding) is in Java's table as any other
            (&[(0x1000, &[0x0010])], &[0x401020]),
        ];
        for (blocks, want) in cases {
            let img = Image::from_pe(&pe(blocks)).unwrap();
            let an = Analysis::run(&img, &sl, &[0x401000], true).unwrap();
            let got: Vec<u64> =
                [0x401020, 0x401030, 0x401040, 0x401050].into_iter().filter(|a| an.insns.contains_key(a)).collect();
            assert_eq!(got, want, "{blocks:x?}");
        }
    }

    /// DataDirectory.processDataDirectory (DataDirectory.java:70-81): a directory at an address outside
    /// the image, or of a negative size, is skipped, and the program has no relocations then.
    #[test]
    fn a_base_relocation_directory_java_skips() {
        // the size of the image and the directory's, as they are in `pe`
        for (size_of_image, size, taken) in
            [(0x3000u32, 10u32, true), (0x2000, 10, false), (0x3000, 0x8000_000a, false)]
        {
            let mut b = pe(&[(0x1000, &[0x3001])]);
            b[0x90..0x94].copy_from_slice(&size_of_image.to_le_bytes());
            b[0xe4..0xe8].copy_from_slice(&size.to_le_bytes());
            let img = Image::from_pe(&b).unwrap();
            assert_eq!(img.relocations.contains(&0x401001), taken, "{size_of_image:#x} {size:#x}");
        }
    }
}
