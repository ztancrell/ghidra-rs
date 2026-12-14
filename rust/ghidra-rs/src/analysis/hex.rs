//! The parsers of the two hex formats, each to the memory blocks Java makes of the file: Intel
//! HEX (IntelHexLoader with IntelHexRecordReader, IntelHexRecord, IntelHexMemImage and
//! AddressSetPartitioner) and Motorola S-records (MotorolaHexLoader). `raw.rs` makes the image
//! of the blocks.
//!
//! Where Java's reading of a damaged line puts bytes at a wrong address or throws, this one
//! stops, or takes the address the format gives: docs/ports/raw-hex.md lists each case.

use super::raw::Loader;
use std::collections::BTreeSet;

/// A memory block of a hex file: its bytes at an address of the default space.
#[derive(Debug, PartialEq, Eq)]
pub struct Block {
    pub addr: u64,
    pub data: Vec<u8>,
    /// writable and executable (every block is readable). MotorolaHexLoader makes the last
    /// block it creates so, and no other
    pub rwx: bool,
}

/// What IntelHexLoader makes of a file.
#[derive(Debug, PartialEq, Eq)]
pub struct Intel {
    /// the memory blocks, by address
    pub blocks: Vec<Block>,
    /// the start linear address (record type 05): Java's label `entry`, an entry point
    pub entry: Option<u64>,
}

/// MotorolaHexLoader.isPossibleHexFile, which both of Java's hex loaders go by: the first line
/// that is not blank is `:` or `S`, then hex digits and nothing else. Both loaders claim such a
/// file, at the same tier and priority; here the first character tells the two apart.
pub fn sniff(data: &[u8]) -> Option<Loader> {
    // lean: the line is looked for in the first 64 KiB (Java: past up to 100 blank lines)
    let head = &data[..data.len().min(1 << 16)];
    let line = head.split(|&b| b == b'\n' || b == b'\r').find(|l| !l.iter().all(u8::is_ascii_whitespace))?;
    let (first, digits) = line.split_first()?;
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    match first {
        b':' => Some(Loader::IntelHex),
        b'S' => Some(Loader::MotorolaHex),
        _ => None,
    }
}

/// The lines of a text as Java's BufferedReader.readLine gives them: ended by `\n`, `\r` or
/// `\r\n`.
fn lines(text: &str) -> impl Iterator<Item = &str> {
    text.split('\n').flat_map(|l| l.strip_suffix('\r').unwrap_or(l).split('\r'))
}

/// The byte the two hex digits of `line` at `at` spell; None where the line ends before them
/// or they are no hex digits.
fn byte_at(line: &[u8], at: usize) -> Option<u8> {
    let d = line.get(at..at + 2)?;
    let digit = |c: u8| (c as char).to_digit(16);
    Some((digit(d[0])? << 4 | digit(d[1])?) as u8)
}

/// The last address of a space of `space_bytes`-byte addresses.
pub(super) fn last_address(space_bytes: u32) -> u64 {
    if space_bytes >= 8 {
        u64::MAX
    } else {
        (1 << (8 * space_bytes)) - 1
    }
}

/// A record of an Intel HEX file.
struct IntelRecord {
    offset: u16,
    kind: u8,
    data: Vec<u8>,
    /// the checksum of the line and the one its bytes give, where they differ
    bad_sum: Option<(u8, u8)>,
}

/// IntelHexRecordReader.readRecord with the checks of IntelHexRecord: the record of a line
/// (its white space removed), or why Java throws the line out.
fn intel_record(line: &[u8]) -> Result<IntelRecord, String> {
    if line.len() < 11 {
        return Err("too short to hold a record".into());
    }
    if line[0] != b':' {
        return Err("does not start with the record mark (:)".into());
    }
    let field = |at: usize, what: &str| byte_at(line, at).ok_or(format!("{what}: not two hex digits"));
    let len = field(1, "record length")?;
    let offset = u16::from_be_bytes([field(3, "load offset")?, field(5, "load offset")?]);
    let kind = field(7, "record type")?;
    if line.len() != 11 + 2 * usize::from(len) {
        return Err(format!("not as long as a record of {len} bytes is"));
    }
    let data = (0..usize::from(len)).map(|i| field(9 + 2 * i, "data byte")).collect::<Result<Vec<u8>, _>>()?;
    let sum = field(9 + 2 * usize::from(len), "checksum")?;
    // IntelHexRecord.checkRecordType: the length of each record that is not data, at offset 0
    let fixed = match kind {
        0 => None,
        1 => Some((0, "End Of File")),
        2 => Some((2, "Extended Segment Address")),
        3 => Some((4, "Start Segment Address")),
        4 => Some((2, "Extended Linear Address")),
        5 => Some((4, "Start Linear Address")),
        _ => return Err(format!("illegal record type {kind}")),
    };
    if let Some((want, name)) = fixed {
        if len != want {
            return Err(format!("bad length ({len}) for {name} Record"));
        }
        if offset != 0 {
            return Err(format!("bad load offset ({offset}) for {name} Record"));
        }
    }
    let head = [len, (offset >> 8) as u8, offset as u8, kind];
    let actual = head.iter().chain(&data).fold(0u8, |a, b| a.wrapping_add(*b)).wrapping_neg();
    Ok(IntelRecord { offset, kind, data, bad_sum: (sum != actual).then_some((sum, actual)) })
}

/// IntelHexLoader.processIntelHex: the blocks of an Intel HEX file loaded at `base` in a space
/// of `space_bytes`-byte addresses, and its entry. `base` holds until the first extended
/// address record, which names an address of its own (IntelHexMemImage.parseLine). A line Java
/// reports and passes over is reported in `log` and passed over; a record with a wrong
/// checksum is reported and loaded, as in Java.
pub fn intel(text: &str, base: u64, space_bytes: u32, log: &mut Vec<String>) -> Intel {
    let max = last_address(space_bytes);
    let mut base = base;
    let (mut ended, mut after_end) = (false, 0);
    let mut ranges: Vec<(u64, Vec<u8>)> = Vec::new();
    let mut partitions = BTreeSet::new();
    let mut entry = None;
    for (n, line) in lines(text).enumerate() {
        let n = n + 1;
        let line: Vec<u8> = line.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
        if line.is_empty() {
            continue;
        }
        let record = match intel_record(&line) {
            Ok(r) => r,
            Err(e) => {
                log.push(format!("line {n}: {e}; passed over"));
                continue;
            }
        };
        if let Some((is, should)) = record.bad_sum {
            log.push(format!(
                "line {n}: checksum is {is:02X}, should be {should:02X}; the record is taken all the same"
            ));
        }
        match record.kind {
            0 if ended => after_end += 1,
            0 if record.data.is_empty() => log.push(format!("line {n}: a data record without data; passed over")),
            0 => {
                // Address.addWrap: an address past the end of the space wraps to its start,
                // where Java splits the record in two
                let start = base.wrapping_add(u64::from(record.offset)) & max;
                let mut data = record.data;
                if (data.len() - 1) as u64 > max - start {
                    ranges.push((0, data.split_off((max - start) as usize + 1)));
                }
                ranges.push((start, data));
            }
            1 => ended = true,
            // after the end-of-file record Java's base is in its OTHER space
            2 | 4 if ended => {}
            2 | 4 => {
                let field = u64::from(u16::from_be_bytes([record.data[0], record.data[1]]));
                let new = if record.kind == 2 { field << 4 } else { field << 16 };
                if new > max {
                    log.push(format!("line {n}: the address {new:#x} is past the address space; passed over"));
                } else {
                    base = new;
                    partitions.insert(new);
                }
            }
            // a start segment address (CS:IP) is an entry in a segmented space only
            3 => {}
            _ => {
                let d = &record.data;
                entry = Some(u64::from(u32::from_be_bytes([d[0], d[1], d[2], d[3]])));
            }
        }
    }
    if after_end > 0 {
        log.push(format!(
            "{after_end} data records after the end-of-file record are not loaded (Java puts them in its OTHER space)"
        ));
    }
    if entry.is_some_and(|e| e > max) {
        log.push(format!("the start address {:#x} is past the address space: no entry", entry.unwrap_or(0)));
        entry = None;
    }
    Intel { blocks: intel_blocks(&ranges, &partitions, log), entry }
}

/// IntelHexMemImage.createMemory: the blocks of the data records, by address. Records that
/// touch are one block (Java's AddressSet joins them), cut where an extended address record put
/// its base inside it (AddressSetPartitioner).
fn intel_blocks(ranges: &[(u64, Vec<u8>)], partitions: &BTreeSet<u64>, log: &mut Vec<String>) -> Vec<Block> {
    // the first and the last address of each record, then of each run of records that touch
    let mut spans: Vec<(u64, u64)> = ranges.iter().map(|(a, d)| (*a, a + (d.len() as u64 - 1))).collect();
    spans.sort_unstable();
    let mut joined: Vec<(u64, u64)> = Vec::new();
    for (start, last) in spans {
        match joined.last_mut() {
            Some(j) if start <= j.1.saturating_add(1) => j.1 = j.1.max(last),
            _ => joined.push((start, last)),
        }
    }
    let mut blocks: Vec<Block> = joined
        .iter()
        .map(|&(start, last)| Block { addr: start, data: vec![0; (last - start) as usize + 1], rwx: true })
        .collect();
    // the bytes, in the file's order: of two records with the same address the later one stays
    // (Java copies them in the order of a hash set and reports an overwrite)
    let mut filled: Vec<Vec<bool>> = blocks.iter().map(|b| vec![false; b.data.len()]).collect();
    let mut twice = None;
    for (addr, data) in ranges {
        let i = blocks.partition_point(|b| b.addr <= *addr) - 1;
        let at = (addr - blocks[i].addr) as usize;
        blocks[i].data[at..at + data.len()].copy_from_slice(data);
        let seen = &mut filled[i][at..at + data.len()];
        if twice.is_none() && seen.iter().any(|f| *f) {
            twice = Some(*addr);
        }
        seen.fill(true);
    }
    if let Some(a) = twice {
        log.push(format!("bytes at {a:#x} are given more than once: the last record stays (Java: in no fixed order)"));
    }
    // AddressSetPartitioner: a block is cut at each base that lies in it past its first byte
    let mut out = Vec::new();
    for mut b in blocks {
        let last = b.addr + (b.data.len() as u64 - 1);
        let cuts: Vec<u64> = match b.addr.checked_add(1) {
            Some(from) if from <= last => partitions.range(from..=last).copied().collect(),
            _ => Vec::new(),
        };
        let mut tail = Vec::new();
        for p in cuts.into_iter().rev() {
            tail.push(Block { addr: p, data: b.data.split_off((p - b.addr) as usize), rwx: true });
        }
        out.push(b);
        out.extend(tail.into_iter().rev());
    }
    out
}

/// The bytes MotorolaHexLoader keeps of a block before it makes it.
const BUFSIZE: usize = 64 * 1024;

/// MotorolaHexLoader.processMotorolaHex: the blocks of an S-record file loaded at `base` in a
/// space of `space_bytes`-byte addresses, in the order Java makes them. A block ends where a
/// record does not follow the one before it and where the loader's 64 KiB buffer has no room
/// for the next record; the last block alone is writable and executable. An end record (S7, S8,
/// S9) ends the reading; its start address makes no entry in Java.
///
/// Java reads the checksum of a record and does not compare it: a wrong one is reported in
/// `log` and the record taken. An S1, S2 or S3 line whose count, address or data is cut short
/// or is no hex is an error: Java passes over such a line and puts the bytes of the records
/// after it at wrong addresses, or throws.
pub fn motorola(text: &str, base: u64, space_bytes: u32, log: &mut Vec<String>) -> Result<Vec<Block>, String> {
    let max = last_address(space_bytes);
    // a block of the bytes kept: Address.add refuses an address past the space
    let block = |start: u64, data: Vec<u8>, rwx: bool| {
        let addr = base.checked_add(start).filter(|a| *a <= max && data.len() as u64 - 1 <= max - a);
        let addr = addr.ok_or(format!(
            "a block of {:#x} bytes at {base:#x} + {start:#x} runs past the address space",
            data.len()
        ))?;
        Ok::<Block, String>(Block { addr, data, rwx })
    };
    let (mut start, mut end) = (0u64, 0u64);
    let mut buf: Vec<u8> = Vec::new();
    let mut blocks = Vec::new();
    for (n, line) in lines(text).enumerate() {
        let n = n + 1;
        // String.trim
        let line = line.trim_matches(|c: char| c <= ' ').as_bytes();
        if line.len() < 10 {
            if !line.is_empty() {
                log.push(format!("line {n}: too short to hold a record; passed over"));
            }
            continue;
        }
        if line[0] != b'S' {
            log.push(format!("line {n}: does not start with S; passed over"));
            continue;
        }
        let field = |at: usize, what: &str| {
            byte_at(line, at).ok_or(format!("line {n}: {what} is cut short or is no hex; nothing is loaded"))
        };
        let count = usize::from(field(2, "the byte count")?);
        let addr_len = match line[1] {
            b'7' | b'8' | b'9' => break,
            b'1' => 2,
            b'2' => 3,
            b'3' => 4,
            // a header, or a count of the records
            b'0' | b'5' | b'6' => continue,
            kind => {
                log.push(format!("line {n}: no record type S{}; passed over", kind as char));
                continue;
            }
        };
        let data_len = count
            .checked_sub(addr_len + 1)
            .ok_or(format!("line {n}: a byte count of {count} holds no address and checksum; nothing is loaded"))?;
        let mut addr = 0u64;
        for i in 0..addr_len {
            addr = addr << 8 | u64::from(field(4 + 2 * i, "the address")?);
        }
        // Java counts the address and checksum bytes of the record against the buffer too
        if addr != end || buf.len() + count > BUFSIZE {
            if !buf.is_empty() {
                blocks.push(block(start, std::mem::take(&mut buf), false)?);
            }
            (start, end) = (addr, addr);
        }
        end += data_len as u64;
        let at = 4 + 2 * addr_len;
        for i in 0..data_len {
            buf.push(field(at + 2 * i, "the data")?);
        }
        // the ones' complement of the sum of the count, the address and the data
        let sum =
            addr.to_be_bytes().iter().chain(&buf[buf.len() - data_len..]).fold(count as u8, |a, b| a.wrapping_add(*b));
        match byte_at(line, at + 2 * data_len) {
            Some(is) if is == !sum => {}
            Some(is) => log.push(format!(
                "line {n}: checksum is {is:02X}, should be {:02X}; the record is taken all the same",
                !sum
            )),
            None => log.push(format!("line {n}: no checksum; the record is taken all the same")),
        }
    }
    if !buf.is_empty() {
        blocks.push(block(start, buf, true)?);
    }
    Ok(blocks)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An Intel HEX record with the checksum its bytes give.
    fn ihex(offset: u16, kind: u8, data: &[u8]) -> String {
        let mut bytes = vec![data.len() as u8, (offset >> 8) as u8, offset as u8, kind];
        bytes.extend(data);
        let sum: u32 = bytes.iter().map(|b| u32::from(*b)).sum();
        bytes.push((0x100 - (sum & 0xff)) as u8);
        format!(":{}", bytes.iter().map(|b| format!("{b:02X}")).collect::<String>())
    }

    /// An S-record of type `kind` ('1', '2' or '3') with the checksum its bytes give.
    fn srec(kind: char, addr: u32, data: &[u8]) -> String {
        let addr_len = kind as usize - '0' as usize + 1;
        let mut bytes = vec![(addr_len + data.len() + 1) as u8];
        bytes.extend(&addr.to_be_bytes()[4 - addr_len..]);
        bytes.extend(data);
        let sum: u32 = bytes.iter().map(|b| u32::from(*b)).sum();
        bytes.push(0xff - (sum & 0xff) as u8);
        format!("S{kind}{}", bytes.iter().map(|b| format!("{b:02X}")).collect::<String>())
    }

    fn rwx(addr: u64, data: &[u8]) -> Block {
        Block { addr, data: data.to_vec(), rwx: true }
    }

    // An Intel HEX file with a checksum error, both kinds of extended address record, gaps, a
    // block cut at a base, and records after the end: the blocks and the entry worked out by hand.
    #[test]
    fn intel_hex_blocks() {
        let text = [
            // 32 bytes at 0x100 past the base the caller gives, in two records that touch
            ":10010000214601360121470136007EFE09D2190140".to_string(),
            ":100110002146017E17C20001FF5F16002148011928".to_string(),
            // extended linear address: the base is 0x1_0000 from here, whatever the caller's
            ihex(0, 4, &[0x00, 0x01]),
            // a gap, then 4 bytes at 0x1_0200 whose checksum (EC) is off by one
            ":04020000AABBCCDDED".to_string(),
            // two records that touch across the next base: one run of bytes, cut at 0x2_0000
            ihex(0xfffe, 0, &[1, 2]),
            ihex(0, 4, &[0x00, 0x02]),
            ihex(0, 0, &[3, 4]),
            // extended segment address: the base is 0x1234 << 4
            ihex(0, 2, &[0x12, 0x34]),
            ihex(0x10, 0, &[9]),
            // start linear address, start segment address (nothing in a flat space), the end
            ihex(0, 5, &[0x00, 0x01, 0x00, 0xcd]),
            ihex(0, 3, &[0x00, 0x00, 0x38, 0x00]),
            ":00000001FF".to_string(),
            ihex(0x300, 0, &[7]),
        ]
        .join("\r\n");
        let mut log = Vec::new();
        let got = intel(&text, 0x4000, 4, &mut log);
        assert_eq!((got.blocks[0].addr, got.blocks[0].data.len(), got.blocks[0].rwx), (0x4100, 32, true));
        assert_eq!(got.blocks[0].data[..4], [0x21, 0x46, 0x01, 0x36]);
        assert_eq!(got.blocks[0].data[30..], [0x01, 0x19]);
        let rest = [
            rwx(0x1_0200, &[0xaa, 0xbb, 0xcc, 0xdd]),
            rwx(0x1_2350, &[9]),
            rwx(0x1_fffe, &[1, 2]),
            rwx(0x2_0000, &[3, 4]),
        ];
        assert_eq!(got.blocks[1..], rest);
        assert_eq!(got.entry, Some(0x1_00cd));
        assert_eq!(log.len(), 2, "{log:?}");
        assert!(log[0].starts_with("line 4: checksum is ED, should be EC"), "{log:?}");
        assert!(log[1].starts_with("1 data records after the end-of-file record"), "{log:?}");
    }

    // Lines Java throws out are passed over, each with a message; a record past the end of a
    // 16-bit space wraps to its start.
    #[test]
    fn intel_hex_damaged_lines_and_wrap() {
        let text = [
            "this is no record".to_string(),
            ":0100".to_string(),
            ":02000000AA".to_string(),
            ihex(0, 6, &[1]),
            ihex(0, 4, &[0x00, 0x01]),
            ihex(0xffff, 0, &[0xaa, 0xbb]),
            ihex(0x10, 0, &[]),
        ]
        .join("\n");
        let mut log = Vec::new();
        let got = intel(&text, 0, 2, &mut log);
        assert_eq!(got.blocks, [rwx(0, &[0xbb]), rwx(0xffff, &[0xaa])]);
        assert_eq!(got.entry, None);
        let starts = [
            "line 1: does not start with the record mark",
            "line 2: too short",
            "line 3: not as long as a record of 2 bytes",
            "line 4: illegal record type 6",
            "line 5: the address 0x10000 is past the address space",
            "line 7: a data record without data",
        ];
        assert_eq!(log.len(), starts.len(), "{log:?}");
        for (l, s) in log.iter().zip(starts) {
            assert!(l.starts_with(s), "{l}");
        }
    }

    // An S-record file with a checksum error, 16-, 24- and 32-bit addresses, gaps and records
    // after the end record: the blocks in Java's order, the last one alone writable and executable.
    #[test]
    fn s_record_blocks() {
        let text = [
            "S00F000068656C6C6F202020202000003C".to_string(),
            "S11F00007C0802A6900100049421FFF07C6C1B787C8C23783C6000003863000026".to_string(),
            "S11F001C4BFFFFE5398000007D83637880010014382100107C0803A64E800020E9".to_string(),
            // its checksum (42) is off by one
            "S111003848656C6C6F20776F726C642E0A0043".to_string(),
            "S5030003F9".to_string(),
            // a gap, then a 24-bit and a 32-bit address that touch
            srec('2', 0x01_0000, &[1, 2]),
            srec('3', 0x0001_0002, &[3]),
            // another gap
            srec('3', 0x8000_0000, &[4]),
            "S9030000FC".to_string(),
            srec('1', 0x9000, &[5]),
        ]
        .join("\n");
        let mut log = Vec::new();
        let got = motorola(&text, 0x100, 4, &mut log).unwrap();
        assert_eq!(got.len(), 3);
        assert_eq!((got[0].addr, got[0].data.len(), got[0].rwx), (0x100, 0x46, false));
        assert_eq!(got[0].data[..4], [0x7c, 0x08, 0x02, 0xa6]);
        assert_eq!(got[0].data[0x38..], *b"Hello world.\n\0");
        assert_eq!(got[1], Block { addr: 0x1_0100, data: vec![1, 2, 3], rwx: false });
        assert_eq!(got[2], rwx(0x8000_0100, &[4]));
        assert_eq!(log.len(), 1, "{log:?}");
        assert!(log[0].starts_with("line 4: checksum is 43, should be 42"), "{log:?}");
    }

    // Java's 64 KiB buffer: of 64 KiB of 16-byte records in a row the last record is a block of
    // its own (the buffer counts its 3 address and checksum bytes too). Damaged data records and
    // a block past the space are errors.
    #[test]
    fn s_record_buffer_and_errors() {
        let text: String = (0..4096u32).map(|i| srec('1', 16 * i, &[i as u8; 16]) + "\n").collect();
        let got = motorola(&text, 0, 4, &mut Vec::new()).unwrap();
        let shape: Vec<(u64, usize, bool)> = got.iter().map(|b| (b.addr, b.data.len(), b.rwx)).collect();
        assert_eq!(shape, [(0, 0xfff0, false), (0xfff0, 0x10, true)]);
        assert_eq!(got[0].data[0xffef], 0xfe);

        let mut log = Vec::new();
        let cut = motorola("S1130000285F245F2212226A0004", 0, 4, &mut log);
        assert!(cut.is_err_and(|e| e.starts_with("line 1: the data is cut short")));
        let no_hex = motorola("S1050000ZZ0000", 0, 4, &mut log);
        assert!(no_hex.is_err_and(|e| e.starts_with("line 1: the data is cut short or is no hex")));
        let small = motorola("S10100000000FE", 0, 4, &mut log);
        assert!(small.is_err_and(|e| e.starts_with("line 1: a byte count of 1")));
        let past = motorola(&srec('3', 0xffff_fff0, &[0; 16]), 0x10, 4, &mut log);
        assert!(past.is_err_and(|e| e.contains("runs past the address space")));
        // lines that are no S-records are passed over
        let got = motorola(&format!("junk line here\n\n{}\nS4050000AAAA", srec('1', 8, &[6])), 0, 4, &mut log);
        assert_eq!(got, Ok(vec![rwx(8, &[6])]));
        assert_eq!(log.len(), 2, "{log:?}");
    }

    // An extended linear address of 0x8000 or more and a start address of 0x8000_0000 or more
    // are the addresses the format gives (Java shifts them in an `int`, so they are negative
    // there). Of two records for one address the later one stays.
    #[test]
    fn intel_hex_high_addresses_and_bytes_given_twice() {
        let records = [ihex(0, 4, &[0x80, 0x00]), ihex(0x10, 0, &[1, 1]), ihex(0x11, 0, &[2]), ihex(0, 5, &[0xff; 4])];
        let mut log = Vec::new();
        let got = intel(&records.join("\n"), 0, 4, &mut log);
        assert_eq!(got.blocks, [rwx(0x8000_0010, &[1, 2])]);
        assert_eq!(got.entry, Some(0xffff_ffff));
        assert_eq!(log.len(), 1, "{log:?}");
        assert!(log[0].starts_with("bytes at 0x80000011 are given more than once"), "{log:?}");
    }

    // The first line that is not blank tells a hex file, and which of the two.
    #[test]
    fn hex_files_by_their_first_line() {
        assert_eq!(sniff(b"\r\n\n:10010000214601360121470136007EFE09D2190140\n"), Some(Loader::IntelHex));
        assert_eq!(sniff(b"S00F000068656C6C6F202020202000003C"), Some(Loader::MotorolaHex));
        assert_eq!(sniff(b"s00F000068656C6C6F202020202000003C"), None);
        assert_eq!(sniff(b":10 01"), None);
        assert_eq!(sniff(b":"), None);
        assert_eq!(sniff(b"\x7fELF\x02\x01\x01"), None);
        assert_eq!(sniff(b""), None);
    }
}
