//! The container of a PDB (`pdbreader/msf/`): a file of pages and the streams made of them. Both
//! forms Java reads: the "big" one (`Msf700`, 32-bit page numbers) and the "small" one of Visual
//! C++ 6 and before (`Msf200`, 16-bit page numbers).
use super::{Cur, Result};
use std::cell::Cell;

/// `Msf700.IDENTIFICATION`, with its three zero bytes
const BIG: &[u8] = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0";
/// `Msf200.IDENTIFICATION`, with its two zero bytes
const SMALL: &[u8] = b"Microsoft C/C++ program database 2.00\r\n\x1aJG\0\0";

/// A stream: its length and its pages.
struct Stream {
    len: usize,
    pages: Vec<u32>,
}

/// The streams of a PDB file.
pub struct Msf<'a> {
    file: &'a [u8],
    page: usize,
    streams: Vec<Stream>,
    /// the bytes that may still be read: each page belongs to one stream, so all streams together are no
    /// longer than the file. Twice that, for a stream that is read again
    left: Cell<usize>,
}

/// The page numbers of a stream of `len` bytes, 4 or 2 bytes each.
fn page_list(c: &mut Cur, len: usize, page: usize, big: bool) -> Result<Vec<u32>> {
    let n = len.div_ceil(page);
    // the list is in the bytes at hand, so its size is checked before anything is allocated
    let bytes = c.bytes(n * if big { 4 } else { 2 })?;
    Ok(match big {
        true => bytes.as_chunks().0.iter().map(|b| u32::from_le_bytes(*b)).collect(),
        false => bytes.as_chunks().0.iter().map(|b| u16::from_le_bytes(*b).into()).collect(),
    })
}

impl<'a> Msf<'a> {
    /// The container's header and its directory (`AbstractMsf.deserialize`).
    pub fn open(file: &'a [u8]) -> Result<Msf<'a>> {
        let big = file.starts_with(BIG);
        if !big && !file.starts_with(SMALL) {
            return Err("not a PDB: no MSF signature".into());
        }
        let mut c = Cur::new(file);
        c.skip(if big { BIG.len() } else { SMALL.len() })?;
        let page = c.u32()? as usize;
        if !page.is_power_of_two() || !(0x200..=0x10000).contains(&page) {
            return Err(format!("a page size of {page:#x}"));
        }
        let mut msf = Msf { file, page, streams: Vec::new(), left: Cell::new(2 * file.len()) };
        // the directory: a stream whose pages are listed in the header (small), or in the pages of a
        // list of their own (big)
        let directory = if big {
            c.skip(8)?; // the free page map, the number of pages
            let len = c.u32()? as usize;
            c.skip(4)?;
            let list_len = len.div_ceil(page) * 4;
            let list = Stream { len: list_len, pages: page_list(&mut c, list_len, page, true)? };
            let list = msf.read(&list)?;
            Stream { len, pages: page_list(&mut Cur::new(&list), len, page, true)? }
        } else {
            c.skip(4)?; // the free page map, the number of pages
            let len = c.u32()? as usize;
            c.skip(4)?;
            Stream { len, pages: page_list(&mut c, len, page, false)? }
        };
        let directory = msf.read(&directory)?;
        let mut c = Cur::new(&directory);
        let n = if big { c.u32()? as usize } else { c.u32()? as usize & 0xffff };
        let sizes = (0..n)
            .map(|_| {
                let len = c.u32()?;
                if !big {
                    c.skip(4)?;
                }
                // a deleted stream has the size -1
                Ok(if len == u32::MAX { 0 } else { len as usize })
            })
            .collect::<Result<Vec<usize>>>()?;
        for len in sizes {
            let pages = page_list(&mut c, len, page, big)?;
            msf.streams.push(Stream { len, pages });
        }
        Ok(msf)
    }

    /// The number of streams.
    pub fn len(&self) -> usize {
        self.streams.len()
    }

    pub fn is_empty(&self) -> bool {
        self.streams.is_empty()
    }

    fn read(&self, s: &Stream) -> Result<Vec<u8>> {
        // pages may repeat in a damaged file: no stream is longer than the file
        if s.len > self.file.len() {
            return Err(format!("a stream of {:#x} bytes in a file of {:#x}", s.len, self.file.len()));
        }
        self.left.set(self.left.get().checked_sub(s.len).ok_or("streams that share pages")?);
        let mut out = Vec::with_capacity(s.len);
        for (i, &p) in s.pages.iter().enumerate() {
            let n = self.page.min(s.len - i * self.page);
            let at = p as usize * self.page;
            let bytes = self.file.get(at..at + n).ok_or(format!("page {p:#x} is outside the file"))?;
            out.extend_from_slice(bytes);
        }
        Ok(out)
    }

    /// The bytes of a stream.
    pub fn stream(&self, n: usize) -> Result<Vec<u8>> {
        let s = self.streams.get(n).ok_or(format!("no stream {n}"))?;
        self.read(s).map_err(|e| format!("stream {n}: {e}"))
    }
}
