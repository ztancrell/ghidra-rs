//! The Windows x86 PE RTTI Analyzer (RttiAnalyzer.java and ghidra/app/cmd/data/rtti): Microsoft's
//! C++ run-time type information. It finds the type descriptors (RTTI 0) by the vftable of
//! `type_info`, the complete object locators (RTTI 4) by the descriptors, and lays down what they
//! lead to: the class hierarchy descriptor (RTTI 3), the array of base classes (RTTI 2), the base
//! class descriptors (RTTI 1) and the vftables. docs/ports/rtti.md has what is ported.
//!
//! A model (`Rtti0` .. `Rtti4`) is Java's class of that name: an address, checked when something
//! first asks (`AbstractCreateDataTypeModel.validate`). `Maker` has the commands
//! (`CreateRtti4BackgroundCmd` and its kin) that lay the data down.

use super::pe::{compiler, is_cli, Compiler};
use super::{Image, Section};
use crate::factsout::ensure_name_length;
use crate::mdmang;
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::rc::Rc;

/// What stands where the analyzer laid data down.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// `TypeDescriptor`, without its name
    TypeDescriptor,
    /// `char[n]`: the name behind a type descriptor, its zero byte and the padding
    TypeName(u32),
    /// `RTTICompleteObjectLocator`
    CompleteObjectLocator,
    /// `RTTIClassHierarchyDescriptor`
    ClassHierarchyDescriptor,
    /// `RTTIBaseClassDescriptor *[n]`
    BaseClassArray(u32),
    /// `RTTIBaseClassDescriptor`
    BaseClassDescriptor,
    /// `pointer[n]`
    VfTable(u32),
    /// the pointer before a vftable (to its RTTI 4), and the zero behind one
    Pointer,
}

impl Kind {
    /// The bytes it has, in a program with pointers of `ptr` bytes.
    pub fn size(self, ptr: u64) -> u64 {
        match self {
            Kind::TypeDescriptor => 2 * ptr,
            Kind::TypeName(n) => n.into(),
            Kind::CompleteObjectLocator => 20,
            Kind::ClassHierarchyDescriptor => 16,
            Kind::BaseClassArray(n) => 4 * u64::from(n),
            Kind::BaseClassDescriptor => 28,
            Kind::VfTable(n) => ptr * u64::from(n),
            Kind::Pointer => ptr,
        }
    }
}

/// A symbol: its name and its namespace, an index into `Rtti::namespaces`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Label {
    pub name: String,
    pub ns: usize,
}

/// A vftable: where it is, the RTTI 4 in front of it and its number of functions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VfTable {
    pub at: u64,
    pub locator: u64,
    pub count: u32,
}

/// What the analyzer made of a program.
#[derive(Clone, Debug, Default)]
pub struct Rtti {
    /// the vftable of `type_info` (`RttiUtil.findTypeInfoVftableAddress`)
    pub type_info: Option<u64>,
    pub data: BTreeMap<u64, Kind>,
    /// the symbols it made, the primary one last
    pub labels: BTreeMap<u64, Vec<Label>>,
    /// the class namespaces, outermost name first
    pub namespaces: Vec<Vec<String>>,
    pub plates: BTreeMap<u64, String>,
    pub eol_comments: BTreeMap<u64, String>,
    /// in the order Java makes them, that of their RTTI 4s
    pub tables: Vec<VfTable>,
    /// Java's error bookmarks
    pub notes: Vec<(u64, String)>,
    /// where the analyzer ended before it was through, and why: what follows is missing
    pub ended: Option<(u64, String)>,
    /// type descriptors whose name `mdmang` does not convert: their namespace is not Java's
    pub underived: HashSet<u64>,
}

/// Why no structure is at an address (`InvalidDataTypeException`).
#[derive(Clone, Copy, Debug)]
pub(super) struct Invalid {
    at: u64,
    why: &'static str,
}

/// The analyzer ends here (`Rtti::ended`): an exception of Java's, or a limit of this port's.
struct Stopped;

pub(super) type Check<T> = Result<T, Invalid>;

const DESCRIPTOR: &str = "RTTI_Type_Descriptor";
/// `Rtti3Model.MAX_RTTI_1_COUNT`
const MAX_BASES: u32 = 1000;
/// `StringDataInstance.MAX_STRING_LENGTH`
const MAX_NAME: usize = 16 * 1024;
/// How many class hierarchies may lead from one to the next before the analyzer ends.
// lean: Java ends where its stack does, with a StackOverflowError, at a depth that is not known; the
// longest real chain is the depth of an inheritance. Upgrade: a list of what is left to do in place of
// the recursion
const MAX_CHAIN: u32 = 500;

/// `TypeDescriptorModel`: the namespace is the one the descriptor had when the model was made, or
/// what `getDescriptorAsNamespace` found when something first asked.
pub(super) struct Rtti0 {
    pub(super) at: u64,
    ns: Option<usize>,
}

/// `Rtti1Model`. `follow`: shouldValidateReferredToData.
pub(super) struct Rtti1 {
    pub(super) at: u64,
    follow: bool,
    refs: Option<Check<(Rtti0, Box<Rtti3>)>>,
}

/// `Rtti2Model`: the base classes, fewer than `count` where the array has a word that is no pointer.
pub(super) struct Rtti2 {
    at: u64,
    count: u32,
    follow: bool,
    /// known to be valid, with its bases
    checked: bool,
    bases: Option<Check<Vec<Rtti1>>>,
}

/// `Rtti3Model`
pub(super) struct Rtti3 {
    at: u64,
    follow: bool,
    array: Option<Check<Rtti2>>,
}

/// `Rtti4Model`
struct Rtti4 {
    at: u64,
    refs: Option<Check<(Rtti0, Rtti3)>>,
}

/// The program the models are checked against.
pub(super) struct Program<'a> {
    img: &'a Image,
    /// whether an instruction lies in the addresses, the last one included
    code_in: &'a dyn Fn(u64, u64) -> bool,
    /// the primary symbol `RTTI_Type_Descriptor` of a type descriptor: its namespace
    described: HashMap<u64, usize>,
    /// the size of a pointer: 8 in a 64-bit program, whose structures hold image-base offsets
    pub(super) ptr: u64,
    base: u64,
    /// SectionAlignment and FileAlignment of the optional header
    alignment: [u64; 2],
    /// the sections without a virtual size: their raw size stands for it. Not one without a raw size, which
    /// makes no block
    raw_sized: HashSet<u64>,
    /// the checks of the type descriptors, and of the base class arrays by address and length: many
    /// locators may lead to one, and nothing changes them while the analyzer runs
    descriptors: RefCell<HashMap<u64, Check<u64>>>,
    arrays: RefCell<HashMap<(u64, u32), Check<()>>>,
}

/// A block of the file with bytes (`getLoadedAndInitializedAddressSet`): PeLoader makes one without
/// raw data an uninitialized block.
fn initialized(s: &Section) -> bool {
    (s.zero_tail as usize) < s.data.len()
}

impl<'a> Program<'a> {
    pub(super) fn new(img: &'a Image, code_in: &'a dyn Fn(u64, u64) -> bool) -> Self {
        let base = img.section("Headers").map_or(0, |s| s.addr);
        let (descriptors, arrays) = Default::default();
        let ptr = img.ptr_size().into();
        let word = |at: u64| -> u64 { img.read_u32(base.wrapping_add(at)).unwrap_or(0).into() };
        let nt = word(0x3c);
        let (count, table) = (word(nt + 6) & 0xffff, nt + 24 + (word(nt + 20) & 0xffff));
        let alignment = [32, 36].map(|at| word(nt + 24 + at).max(1));
        let sections = (0..count).map(|k| table + 40 * k);
        let raw_sized = sections.filter(|h| word(h + 8) == 0 && word(h + 16) as i32 > 0);
        let raw_sized = raw_sized.map(|h| base.wrapping_add(word(h + 12))).collect();
        Program { img, code_in, described: HashMap::new(), ptr, base, alignment, raw_sized, descriptors, arrays }
    }

    fn has(&self, a: u64) -> bool {
        self.img.block_of(a).is_some_and(initialized)
    }

    fn u32(&self, a: u64) -> Option<u32> {
        self.img.read_u32(a).filter(|_| self.has(a))
    }

    pub(super) fn int(&self, a: u64) -> Option<i32> {
        self.u32(a).map(|v| v as i32)
    }

    /// `MSDataTypeUtils.getAbsoluteAddress`: a pointer.
    pub(super) fn absolute(&self, a: u64) -> Option<u64> {
        self.img.read_word(a).filter(|_| self.has(a))
    }

    /// `MSDataTypeUtils.getReferencedAddress`: a pointer, in a 64-bit program an image-base offset
    /// (`IBO32DataType`), of which 0 is none.
    pub(super) fn reference(&self, a: u64) -> Option<u64> {
        let v = u64::from(self.u32(a)?);
        match self.ptr {
            4 => Some(v),
            _ => (v != 0).then(|| self.base.wrapping_add(v)),
        }
    }

    /// The size of a block: a section's is rounded up to the section alignment, or to the file alignment
    /// without a virtual size (SectionHeader.getAlignedVirtualSize; `Section::data` is not). The headers' is the
    /// loader's.
    fn block_size(&self, s: &Section) -> u64 {
        let [section, file] = self.alignment;
        let to = if s.addr == self.base {
            1
        } else if self.raw_sized.contains(&s.addr) {
            file
        } else {
            section
        };
        (s.data.len() as u64).next_multiple_of(to)
    }

    /// `AbstractCreateDataTypeModel.doValidate`: `len` bytes at `at` in one block of the file, at a
    /// multiple of `align`, that no instruction has.
    /// The room Java asks for from an array of `count` words on, which `fits`: it multiplies the length of the
    /// array by its entries once more (AbstractCreateDataTypeModel.java:221, :329). Its block is rounded
    /// up (`block_size`).
    fn room(&self, at: u64, count: u32) -> Check<()> {
        let bad = |why| Err(Invalid { at, why });
        let len = (4 * u64::from(count)).saturating_mul(count.into());
        let block = self.img.block_of(at).map_or(0, |s| s.addr.saturating_add(self.block_size(s)));
        if len > block.saturating_sub(at) {
            return bad("doesn't fit in a single memory block");
        }
        if (self.code_in)(at, at + len - 1) {
            return bad("has instructions in the way");
        }
        Ok(())
    }

    fn fits(&self, at: u64, len: u64, align: u64) -> Check<()> {
        let bad = |why| Err(Invalid { at, why });
        let Some(s) = self.img.block_of(at).filter(|s| initialized(s)) else {
            return bad("isn't on a loaded and initialized address");
        };
        if len == 0 {
            return bad("has no length");
        }
        if at - s.addr + len > self.block_size(s) {
            return bad("doesn't fit in a single memory block");
        }
        if !at.is_multiple_of(align) {
            return bad("is not properly aligned");
        }
        if (self.code_in)(at, at + len - 1) {
            return bad("has instructions in the way");
        }
        Ok(())
    }

    /// The bytes of a type descriptor's name (`TerminatedStringDataType`), without its zero byte.
    fn name_bytes(&self, at: u64) -> Option<&[u8]> {
        let a = at.checked_add(2 * self.ptr)?;
        let s = self.img.block_of(a).filter(|s| initialized(s))?;
        let b = s.data.get((a - s.addr) as usize..)?;
        let end = b.iter().take(MAX_NAME).position(|&c| c == 0)?;
        b.get(..end)
    }

    /// The name of a type descriptor. The characters are US-ASCII, any other byte is U+FFFD.
    pub(super) fn name(&self, at: u64) -> String {
        let bytes = self.name_bytes(at).unwrap_or_default();
        bytes.iter().map(|&b| if b < 0x80 { char::from(b) } else { char::REPLACEMENT_CHARACTER }).collect()
    }

    /// `TypeDescriptorModel.validate`; the length of the structure and its name
    /// (`getDataTypeLength`).
    fn descriptor(&self, at: u64) -> Check<u64> {
        let known = self.descriptors.borrow().get(&at).copied();
        known.unwrap_or_else(|| {
            let check = self.check_descriptor(at);
            self.descriptors.borrow_mut().insert(at, check);
            check
        })
    }

    fn check_descriptor(&self, at: u64) -> Check<u64> {
        let bad = |why| Err(Invalid { at, why });
        let Some(name) = self.name_bytes(at) else { return bad("can't determine a null terminated type name") };
        let len = (2 * self.ptr + name.len() as u64 + 1).next_multiple_of(self.ptr);
        self.fits(at, len, self.ptr)?;
        // checkVfTablePointerComponent, checkSpareDataComponent
        if !self.absolute(at).is_some_and(|v| v != 0 && self.has(v)) {
            return bad("doesn't point to a vfTable address in a loaded and initialized memory block");
        }
        if self.absolute(at + self.ptr).is_some_and(|v| v != 0 && !self.has(v)) {
            return bad("doesn't point to a spare data address in a loaded and initialized memory block");
        }
        // checkTypeNameComponent: Character.isWhitespace
        if name.is_empty() || name.iter().any(|b| matches!(b, 9..=13 | 28..=32)) {
            return bad("doesn't have a valid type name");
        }
        Ok(len)
    }

    /// `new TypeDescriptorModel`, as the RTTI 1 and RTTI 4 models make it: with the namespace of the
    /// symbol a descriptor has by then.
    fn rtti0(&self, at: u64) -> Rtti0 {
        Rtti0 { at, ns: self.described.get(&at).copied() }
    }

    /// `Rtti2Model.validRefData`
    fn valid_ref(&self, a: u64) -> bool {
        self.reference(a).is_some_and(|v| v != 0 && (self.ptr == 4 || v != self.base) && self.has(v))
    }
}

impl Rtti1 {
    fn new(at: u64, follow: bool) -> Self {
        Rtti1 { at, follow, refs: None }
    }

    /// One of a hierarchy that is known to be valid (`Program::arrays`), as its check leaves it.
    fn checked(at: u64, px: &Program) -> Self {
        let refs = px.reference(at).zip(px.reference(at + 24));
        let refs = refs.map(|(rtti0, rtti3)| Ok((px.rtti0(rtti0), Box::new(Rtti3::new(rtti3, false)))));
        Rtti1 { at, follow: true, refs }
    }

    /// `Rtti1Model.validateModelSpecificInfo`: the type descriptor and the class hierarchy.
    fn refs(&mut self, px: &Program) -> Check<&mut (Rtti0, Box<Rtti3>)> {
        let (at, follow) = (self.at, self.follow);
        let check = || {
            let bad = |why| Err(Invalid { at, why });
            px.fits(at, 28, 4)?;
            let Some(rtti0) = px.reference(at) else { return bad("has no TypeDescriptor") };
            if follow {
                px.descriptor(rtti0)?;
            } else if !px.has(rtti0) {
                return bad("has a TypeDescriptor that isn't loaded and initialized");
            }
            // numContainedBases, mdisp, pdisp (-1: no virtual base) and vdisp
            let least = [(4, 0), (8, 0), (12, -1), (16, 0)];
            if least.iter().any(|&(o, min)| px.int(at + o).is_none_or(|v| v < min)) {
                return bad("has a displacement or a count out of range");
            }
            let Some(rtti3) = px.reference(at + 24) else { return bad("has no class hierarchy") };
            // the hierarchy's own bases are not followed: a class is in the array of its bases
            let mut rtti3 = Box::new(Rtti3::new(rtti3, false));
            if follow {
                rtti3.array(px)?;
            } else if !px.has(rtti3.at) {
                return bad("has a class hierarchy that isn't loaded and initialized");
            }
            Ok((px.rtti0(rtti0), rtti3))
        };
        self.refs.get_or_insert_with(check).as_mut().map_err(|e| *e)
    }
}

impl Rtti2 {
    /// `Rtti2Model.validateModelSpecificInfo`: the RTTI 1 of each word, up to one that is no pointer.
    pub(super) fn bases(&mut self, px: &Program) -> Check<&mut Vec<Rtti1>> {
        let (at, count, follow, checked) = (self.at, self.count, self.follow, self.checked);
        let check = || {
            px.fits(at, 4 * u64::from(count), 4)?;
            px.room(at, count)?;
            if !px.valid_ref(at) {
                return Err(Invalid { at, why: "isn't valid" });
            }
            let words = (0..count).map(|i| at + 4 * u64::from(i)).take_while(|&a| px.valid_ref(a));
            let model = |a| if checked { Rtti1::checked(a, px) } else { Rtti1::new(a, follow) };
            let mut bases: Vec<Rtti1> = words.filter_map(|a| px.reference(a)).map(model).collect();
            if follow && !checked {
                bases.iter_mut().try_for_each(|b| b.refs(px).map(|_| ()))?;
            }
            Ok(bases)
        };
        self.bases.get_or_insert_with(check).as_mut().map_err(|e| *e)
    }

    /// `Rtti2Model.getRtti0Model`: the first base is the class itself. `None` where its RTTI 1 is
    /// not valid.
    pub(super) fn class(&mut self, px: &Program) -> Check<Option<&mut Rtti0>> {
        let at = self.at;
        match self.bases(px)?.first_mut() {
            Some(b) => Ok(b.refs(px).ok().map(|r| &mut r.0)),
            None => Err(Invalid { at, why: "needs at least one entry" }),
        }
    }
}

impl Rtti3 {
    pub(super) fn new(at: u64, follow: bool) -> Self {
        Rtti3 { at, follow, array: None }
    }

    /// `Rtti3Model.validateModelSpecificInfo`: the array of base classes.
    pub(super) fn array(&mut self, px: &Program) -> Check<&mut Rtti2> {
        let (at, follow) = (self.at, self.follow);
        let check = || {
            let bad = |why| Err(Invalid { at, why });
            px.fits(at, 16, 4)?;
            let Some(count) = px.u32(at + 8).filter(|n| (1..=MAX_BASES).contains(n)) else {
                return bad("doesn't have a valid RTTIBaseClassDescriptor count");
            };
            let Some(rtti2) = px.reference(at + 12).filter(|&a| px.img.block_of(a).is_some()) else {
                return bad("doesn't refer to a valid location for the RTTIBaseClassArray");
            };
            let known = px.arrays.borrow().get(&(rtti2, count)).copied().filter(|_| follow);
            known.unwrap_or(Ok(()))?;
            let mut array = Rtti2 { at: rtti2, count, follow, checked: known.is_some(), bases: None };
            if follow {
                let check = array.bases(px).map(|_| ());
                px.arrays.borrow_mut().insert((rtti2, count), check);
                check?;
            } else if !px.has(rtti2) {
                return bad("has an RTTIBaseClassArray that isn't loaded and initialized");
            }
            Ok(array)
        };
        self.array.get_or_insert_with(check).as_mut().map_err(|e| *e)
    }
}

impl Rtti4 {
    fn new(at: u64) -> Self {
        Rtti4 { at, refs: None }
    }

    /// `Rtti4Model.validateModelSpecificInfo`: the type descriptor and the class hierarchy, with
    /// everything they lead to.
    fn refs(&mut self, px: &Program) -> Check<&mut (Rtti0, Rtti3)> {
        let at = self.at;
        let check = || {
            let bad = |why| Err(Invalid { at, why });
            px.fits(at, 20, 4)?;
            let Some(rtti0) = px.reference(at + 12) else { return bad("has no TypeDescriptor") };
            px.descriptor(rtti0)?;
            let Some(rtti3) = px.reference(at + 16) else { return bad("has no class hierarchy") };
            let mut rtti3 = Rtti3::new(rtti3, true);
            rtti3.array(px)?;
            Ok((px.rtti0(rtti0), rtti3))
        };
        self.refs.get_or_insert_with(check).as_mut().map_err(|e| *e)
    }

    /// `Rtti4Model.refersToRtti0`: the descriptor is this RTTI 4's own and one of its base classes'.
    fn refers_to(&mut self, px: &Program, rtti0: u64) -> bool {
        let Ok((own, rtti3)) = self.refs(px) else { return false };
        let bases = own.at == rtti0;
        let Ok(bases) = rtti3.array(px).and_then(|a| a.bases(px)).map(|b| b.iter_mut().filter(|_| bases)) else {
            return false;
        };
        let mut found = bases.filter_map(|b| b.refs(px).ok());
        found.any(|r| r.0.at == rtti0)
    }
}

/// The initialized blocks whose name starts with one of `names`, by address
/// (`ProgramMemoryUtil.getMemoryBlocksStartingWithName`).
fn blocks<'a>(img: &'a Image, names: &[&str]) -> Vec<&'a Section> {
    let named = |s: &&Section| initialized(s) && names.iter().any(|n| s.name.starts_with(n));
    let mut out: Vec<&Section> = img.sections.iter().filter(named).collect();
    out.sort_by_key(|s| s.addr);
    out
}

/// Every place in `blocks`, aligned or not, that holds one of `values` in `width` bytes, by address
/// (`MemoryBytePatternSearcher.search`, `ProgramMemoryUtil.findBytePattern`).
fn places(blocks: &[&Section], values: &HashSet<u64>, width: usize) -> Vec<(u64, u64)> {
    let (Some(&lo), Some(&hi)) = (values.iter().min(), values.iter().max()) else { return Vec::new() };
    let mut out = Vec::new();
    for s in blocks {
        for (o, b) in s.data.windows(width).enumerate() {
            let v = b.iter().rev().fold(0, |v, &b| v << 8 | u64::from(b));
            if (lo..=hi).contains(&v) && values.contains(&v) {
                out.push((s.addr + o as u64, v));
            }
        }
    }
    out
}

/// `RttiUtil.findTypeInfoVftableAddress`: the word in front of the names of classes (`.?A`) in the
/// `.data` blocks, the one more than two of them have in a row if there is one, else the last.
/// Java looks for a symbol first, but asks for a local variable of that name (`findTypeInfoVftableLabel`,
/// `SymbolManager.getLocalVariableSymbol`), which no program has.
fn type_info_vftable(px: &Program) -> Option<u64> {
    let (mut common, mut matching) = (None, 0);
    for s in blocks(px.img, &[".data"]) {
        let mut o = 0;
        while let Some(k) = s.data.get(o..).and_then(|d| d.windows(3).position(|w| w == b".?A")) {
            let name = s.addr + (o + k) as u64;
            o += k + 3;
            // CommonRTTIMatchCounter.accept
            let Some(v) = name.checked_sub(2 * px.ptr).and_then(|a| px.absolute(a)).filter(|&v| v != 0) else {
                continue;
            };
            if common != Some(v) {
                if matching > 2 {
                    continue; // an outlier
                }
                matching = 0;
            }
            common = Some(v);
            matching += 1;
            if matching > 5 {
                return common;
            }
        }
    }
    common
}

/// The commands that lay the data down and what they have made.
struct Maker<'a> {
    px: Program<'a>,
    out: Rtti,
    ns_ids: HashMap<Vec<String>, usize>,
    /// the namespaces with a symbol `RTTI_Type_Descriptor`
    named: HashSet<usize>,
    /// the names of the type descriptors (`type_name`)
    names: HashMap<u64, Rc<Name>>,
    /// how many base classes are left to be visited (`visit`)
    left: usize,
}

/// The name of a type descriptor, and what it says where it is a class or a struct.
type Name = (String, Option<mdmang::TypeName>);

impl Maker<'_> {
    fn note(&mut self, at: u64, text: String) {
        self.out.notes.push((at, text));
    }

    fn failed(&mut self, kind: &str, at: u64, e: Invalid) {
        self.note(at, format!("Couldn't create {kind} data @ {at:08x}. {:08x} {}.", e.at, e.why));
    }

    fn stop(&mut self, at: u64, why: &str) -> Stopped {
        self.out.ended = Some((at, why.into()));
        Stopped
    }

    /// Bounds the work. Structures that overlap can lead to each other again and again, or along more
    /// ways than there is time for, at any depth.
    // lean: Java has no such limit. A file whose structures do not overlap has an array's word for each
    // visit, so none of those reaches it. Upgrade: none needed
    fn visit(&mut self, at: u64) -> Result<(), Stopped> {
        match self.left.checked_sub(1) {
            Some(left) => self.left = left,
            None => return Err(self.stop(at, "more base classes than the file has room for: the structures overlap")),
        }
        Ok(())
    }

    fn namespace_id(&mut self, path: Vec<String>) -> usize {
        let next = self.out.namespaces.len();
        *self.ns_ids.entry(path).or_insert_with_key(|p| {
            self.out.namespaces.push(p.clone());
            next
        })
    }

    /// The names of a type descriptor: `None` where it is no class or struct, whose namespace is
    /// the name as it is.
    fn type_name(&mut self, at: u64) -> Rc<Name> {
        if let Some(known) = self.names.get(&at) {
            return known.clone();
        }
        let ctx = mdmang::Context { arch: 8 * self.px.ptr as u32, is_function: false };
        let name = self.px.name(at);
        let demangled = mdmang::microsoft_demangle_type(&name, ctx).unwrap_or_else(|_| {
            self.out.underived.insert(at);
            None
        });
        let name = Rc::new((name, demangled));
        self.names.insert(at, name.clone());
        name
    }

    /// `TypeDescriptorModel.getDescriptorAsNamespace` (TypeDescriptorModel.java:605-641): the
    /// namespace of the class, or `<name>_<address>` where another descriptor has its symbol there.
    fn namespace(&mut self, model: &mut Rtti0) -> usize {
        if let Some(ns) = model.ns {
            return ns;
        }
        let mut path = match &*self.type_name(model.at) {
            (_, Some(t)) => t.path.iter().map(|n| ensure_name_length(n)).collect(),
            (name, None) => vec![name.clone()],
        };
        let mut ns = self.namespace_id(path.clone());
        if self.named.contains(&ns) {
            if let Some(last) = path.last_mut() {
                *last = format!("{last}_{:08x}", model.at);
            }
            ns = self.namespace_id(path);
        }
        model.ns = Some(ns);
        ns
    }

    /// `DataUtilities.createData` with CLEAR_ALL_CONFLICT_DATA: false where the same data is there
    /// (`matchingDataExists`). Where the address is inside data of the same type, that stays and Java
    /// takes it for made (DataUtilities.isExistingNonDynamicType).
    fn lay(&mut self, at: u64, kind: Kind) -> bool {
        if self.out.data.get(&at) == Some(&kind) {
            return false;
        }
        if self.out.at(at, self.px.ptr) == Some(kind) {
            return true;
        }
        let end = at.saturating_add(kind.size(self.px.ptr));
        let conflicts = self.out.over(at, end, self.px.ptr);
        conflicts.iter().for_each(|a| {
            self.out.data.remove(a);
        });
        self.out.data.insert(at, kind);
        true
    }

    /// `EHDataTypeUtilities.createPlateCommentIfNeeded`
    fn plate(&mut self, at: u64, prefix: &str, what: &str, suffix: &str) {
        let text = self.out.plates.entry(at).or_default();
        if !text.contains(what) {
            let line = if text.is_empty() { "" } else { "\n" };
            *text += &format!("{line}{prefix}{what}{suffix}");
        }
    }

    /// `RttiUtil.createSymbolFromDemangledType`: the symbol in the namespace of the class, the primary
    /// one from now on; true where it was not there.
    // lean: it looks through the analyzer's own symbols only. A vftable that a DLL exports
    // (`??_7name@@6B@`) keeps the demangler's `name::`vftable'` as its primary symbol in Java, and is
    // `name::vftable` here. Upgrade: the symbols of the loader (and of a PDB) as an input
    fn symbol(&mut self, at: u64, model: &mut Rtti0, name: &str) -> bool {
        let ns = self.namespace(model);
        let label = Label { name: name.replace(' ', "_"), ns };
        let there = self.out.labels.entry(at).or_default();
        if there.contains(&label) {
            return false;
        }
        there.push(label);
        true
    }

    /// `getOriginalDescriptorTypeNamespace`: the class as the plate comments name it.
    fn class_name(&mut self, model: &Rtti0) -> String {
        let name = self.type_name(model.at);
        name.1.as_ref().map_or(&name.0, |t| &t.plate).clone()
    }

    /// `getOriginalDemangled`, or the name as it is.
    fn original(&mut self, rtti0: u64) -> String {
        let name = self.type_name(rtti0);
        name.1.as_ref().map_or(&name.0, |t| &t.original).clone()
    }

    /// The symbol and the plate comment of an RTTI structure (`createMarkup` of its command).
    fn markup(&mut self, at: u64, model: &mut Rtti0, prefix: &str, what: &str, suffix: &str) {
        if self.symbol(at, model, &format!("{what}{suffix}")) {
            let class = self.class_name(model);
            self.plate(at, &format!("{prefix}{class}::"), what, suffix);
        }
    }

    /// `CreateTypeDescriptorBackgroundCmd`
    fn make_rtti0(&mut self, model: &mut Rtti0) -> bool {
        let at = model.at;
        let len = match self.px.descriptor(at) {
            Ok(len) => len,
            Err(e) => {
                self.failed("TypeDescriptor", at, e);
                return false;
            }
        };
        let head = 2 * self.px.ptr;
        if self.lay(at, Kind::TypeDescriptor) {
            self.lay(at + head, Kind::TypeName((len - head) as u32));
            self.out.eol_comments.insert(at + head, "TypeDescriptor.name".into());
        }
        let demangled = self.original(at);
        self.plate(at, &format!("{demangled} "), "RTTI Type Descriptor", "");
        let ns = self.namespace(model);
        let name = if demangled.ends_with("__ptr64") { format!("__ptr64_{DESCRIPTOR}") } else { DESCRIPTOR.into() };
        // EHDataTypeUtilities.createSymbolIfNeeded
        let there = self.out.labels.entry(at).or_default();
        if !there.iter().any(|l| l.name.contains(&name) && l.ns == ns) {
            if name == DESCRIPTOR {
                self.px.described.insert(at, ns);
                self.named.insert(ns);
            }
            there.push(Label { name, ns });
        }
        true
    }

    /// `CreateRtti1BackgroundCmd`
    fn make_rtti1(&mut self, model: &mut Rtti1, chain: u32) -> Result<bool, Stopped> {
        let at = model.at;
        self.visit(at)?;
        let (rtti0, rtti3) = match model.refs(&self.px) {
            Ok(refs) => refs,
            Err(e) => {
                self.failed("RTTIBaseClassDescriptor", at, e);
                return Ok(false);
            }
        };
        let made = self.lay(at, Kind::BaseClassDescriptor);
        // getPMDAttrList
        let [m, p, v, attributes] = [8, 12, 16, 20].map(|o| self.px.int(at + o).unwrap_or(0));
        let suffix = format!(" at ({m},{p},{v},{attributes})");
        self.markup(at, rtti0, "", "RTTI Base Class Descriptor", &suffix);
        if !made {
            return Ok(true);
        }
        let made0 = self.make_rtti0(rtti0);
        Ok(self.make_rtti3(rtti3, chain + 1)? | made0)
    }

    /// `CreateRtti2BackgroundCmd`
    fn make_rtti2(&mut self, model: &mut Rtti2, chain: u32) -> Result<bool, Stopped> {
        const KIND: &str = "RTTIBaseClassArray";
        let at = model.at;
        if let Err(e) = model.bases(&self.px) {
            self.failed(KIND, at, e);
            return Ok(false);
        }
        let made = self.lay(at, Kind::BaseClassArray(model.count));
        match model.class(&self.px) {
            Ok(Some(class)) => self.markup(at, class, "", "RTTI Base Class Array", ""),
            Ok(None) => {}
            Err(e) => {
                self.failed(KIND, at, e);
                return Ok(false);
            }
        }
        if !made {
            return Ok(true);
        }
        let count = model.count as usize;
        let Ok(bases) = model.bases(&self.px) else { return Ok(false) };
        for base in bases.iter_mut() {
            if !self.make_rtti1(base, chain)? {
                return Ok(false);
            }
        }
        if bases.len() < count {
            // Rtti2Model.getRtti1Model(i) of an entry that is no pointer
            return Err(
                self.stop(at, "an entry of the base class array is no pointer (Java's IndexOutOfBoundsException)")
            );
        }
        Ok(true)
    }

    /// `CreateRtti3BackgroundCmd`
    fn make_rtti3(&mut self, model: &mut Rtti3, chain: u32) -> Result<bool, Stopped> {
        const KIND: &str = "RTTIClassHierarchyDescriptor";
        let at = model.at;
        if chain > MAX_CHAIN {
            let why = format!("more than {MAX_CHAIN} class hierarchies lead here, one from the other");
            return Err(self.stop(at, &why));
        }
        let array = match model.array(&self.px) {
            Ok(array) => array,
            Err(e) => {
                self.failed(KIND, at, e);
                return Ok(false);
            }
        };
        let made = self.lay(at, Kind::ClassHierarchyDescriptor);
        match array.class(&self.px) {
            Ok(Some(class)) => self.markup(at, class, "", "RTTI Class Hierarchy Descriptor", ""),
            Ok(None) => {}
            Err(e) => {
                self.failed(KIND, at, e);
                return Ok(false);
            }
        }
        match made {
            true => self.make_rtti2(array, chain),
            false => Ok(true),
        }
    }

    /// `CreateRtti4BackgroundCmd` at one address
    fn make_rtti4(&mut self, at: u64) -> Result<bool, Stopped> {
        let mut model = Rtti4::new(at);
        let (rtti0, rtti3) = match model.refs(&self.px) {
            Ok(refs) => refs,
            Err(e) => {
                self.failed("RTTICompleteObjectLocator", at, e);
                return Ok(false);
            }
        };
        let made = self.lay(at, Kind::CompleteObjectLocator);
        self.markup(at, rtti0, "const ", "RTTI Complete Object Locator", "");
        if !made {
            return Ok(true);
        }
        let made0 = self.make_rtti0(rtti0);
        Ok(self.make_rtti3(rtti3, 0)? && made0)
    }

    /// `CreateVfTableBackgroundCmd`, without the functions
    fn make_vftable(&mut self, table: VfTable) {
        let (at, meta) = (table.at, table.at - self.px.ptr);
        let made = self.lay(at, Kind::VfTable(table.count));
        let mut locator = Rtti4::new(table.locator);
        let class = match locator.refs(&self.px) {
            Ok(refs) => &mut refs.0,
            Err(e) => return self.failed("vftable", at, e),
        };
        self.markup(at, class, "const ", "vftable", "");
        if self.symbol(meta, class, "vftable_meta_ptr") {
            let class = self.class_name(class);
            self.plate(meta, &format!("meta pointer for {class}::"), "vftable", "");
        }
        if !made {
            return;
        }
        // createTableTerminator, createMetaPointer
        let end = at + self.px.ptr * u64::from(table.count);
        if self.px.absolute(end) == Some(0) && !(self.px.code_in)(end, end + self.px.ptr - 1) {
            self.lay(end, Kind::Pointer);
            let class = self.original(class.at);
            self.out.eol_comments.insert(end, format!("terminator for {class}::vftable"));
        }
        self.lay(meta, Kind::Pointer);
    }
}

impl Rtti {
    /// `RttiAnalyzer.added`: what it makes of the image. `code_in` tells whether an instruction lies
    /// in the addresses given, both ends included, and `functions_at` is `RttiUtil.getVfTableCount`: how
    /// many virtual functions a table at an address has, with the structures laid down by then.
    pub(super) fn find(
        img: &Image,
        code_in: &dyn Fn(u64, u64) -> bool,
        functions_at: &mut dyn FnMut(&Rtti, u64) -> u32,
    ) -> Rtti {
        let px = Program::new(img, code_in);
        let (ptr, base) = (px.ptr, px.base);
        let left = img.sections.iter().map(|s| s.data.len() / 4).sum();
        let (ns_ids, named, names) = Default::default();
        let mut mk = Maker { px, out: Rtti::default(), ns_ids, named, names, left };
        let Some(type_info) = type_info_vftable(&mk.px) else { return mk.out };
        mk.out.type_info = Some(type_info);
        // createTypeInfoVftableSymbol
        let ns = mk.namespace_id(vec!["type_info".into()]);
        mk.out.labels.insert(type_info, vec![Label { name: "vftable".into(), ns }]);

        // locatePotentialRTTI0Entries, processRtti0: every aligned pointer to it in `.data`
        let width = ptr as usize;
        let mut rtti0s = HashSet::new();
        for (at, _) in places(&blocks(img, &[".data"]), &HashSet::from([type_info]), width) {
            if at.is_multiple_of(ptr) && mk.make_rtti0(&mut Rtti0 { at, ns: None }) {
                rtti0s.insert(at);
            }
        }

        // processRtti4sForRtti0, getRefsToRtti0: each place that holds a descriptor's address, or in a
        // 64-bit program its offset from the image base
        let searched = blocks(img, &[".rdata", ".data", ".text"]);
        let offset = |a: u64| if ptr == 4 { a } else { a.wrapping_sub(base) & 0xffff_ffff };
        let named: HashMap<u64, u64> = rtti0s.iter().map(|&a| (offset(a), a)).collect();
        let mut rtti4s = Vec::new();
        for (at, v) in places(&searched, &named.keys().copied().collect(), 4) {
            let Some(rtti4) = at.checked_sub(12) else { continue };
            if Rtti4::new(rtti4).refers_to(&mk.px, named[&v]) {
                rtti4s.push(rtti4);
            }
        }
        let mut any = false;
        for &at in &rtti4s {
            match mk.make_rtti4(at) {
                Ok(made) => any |= made,
                Err(Stopped) => return mk.out,
            }
        }
        if any {
            mk.vftables(&searched, &rtti4s, functions_at);
        }
        mk.out
    }

    /// What a user is to know: Java's error bookmarks, and where the analyzer ended early.
    pub(super) fn warnings(&self) -> Vec<String> {
        let first = self.notes.first().map(|(at, text)| {
            let n = self.notes.len();
            format!("RTTI Analyzer: {n} places Java marks with an error bookmark, the first 0x{at:x}: {text}")
        });
        let ended = self.ended.as_ref();
        let ended =
            ended.map(|(at, why)| format!("RTTI Analyzer: ended early at 0x{at:x}, its vftables are missing: {why}"));
        first.into_iter().chain(ended).collect()
    }

    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    /// The data that has a byte in `lo..hi`.
    fn over(&self, lo: u64, hi: u64, ptr: u64) -> Vec<u64> {
        // the data does not overlap, so only the last one before `lo` can reach into it
        let before = self.data.range(..lo).next_back().filter(|(&a, &k)| a + k.size(ptr) > lo);
        before.into_iter().chain(self.data.range(lo..hi)).map(|(&a, _)| a).collect()
    }

    /// Whether `a` lies in data that is no pointer: Create Address Tables takes no such byte
    /// (`Analysis::undefined`).
    pub(super) fn holds(&self, a: u64, ptr: u64) -> bool {
        self.at(a, ptr).is_some_and(|k| k != Kind::Pointer)
    }

    /// Whether `a` lies in the data.
    pub(super) fn defines(&self, a: u64, ptr: u64) -> bool {
        self.at(a, ptr).is_some()
    }

    /// The data `a` lies in.
    fn at(&self, a: u64, ptr: u64) -> Option<Kind> {
        let (&d, &k) = self.data.range(..=a).next_back()?;
        (a - d < k.size(ptr)).then_some(k)
    }

    /// The references of the data: each pointer in it, or image-base offset, and what it points to.
    pub(super) fn pointers(&self, img: &Image) -> BTreeMap<u64, u64> {
        let ptr = u64::from(img.ptr_size());
        let px = Program::new(img, &|_, _| false);
        let mut out = BTreeMap::new();
        for (&at, &kind) in &self.data {
            // the pointers of the program's size, and the fields that may be offsets
            let (pointers, fields): (u32, &[u64]) = match kind {
                Kind::TypeDescriptor => (2, &[]),
                Kind::TypeName(_) => (0, &[]),
                Kind::CompleteObjectLocator => (0, &[12, 16]),
                Kind::ClassHierarchyDescriptor => (0, &[12]),
                Kind::BaseClassArray(_) => (0, &[]),
                Kind::BaseClassDescriptor => (0, &[0, 24]),
                Kind::VfTable(n) => (n, &[]),
                Kind::Pointer => (1, &[]),
            };
            let words = if let Kind::BaseClassArray(n) = kind { n } else { 0 };
            let fields = fields.iter().copied().chain((0..words).map(|i| 4 * u64::from(i))).map(|o| at + o);
            out.extend(fields.filter_map(|a| Some((a, px.reference(a)?))));
            let pointers = (0..pointers).map(|i| at + ptr * u64::from(i));
            out.extend(pointers.filter_map(|a| Some((a, px.absolute(a)?))));
        }
        out.retain(|_, v| *v != 0);
        out
    }

    /// The functions of the vftables, in the order `createVfTableMarkup` makes them.
    pub(super) fn functions(&self, img: &Image) -> Vec<u64> {
        let ptr = u64::from(img.ptr_size());
        let slots = self.tables.iter().flat_map(|t| (0..t.count).map(move |i| t.at + ptr * u64::from(i)));
        slots.filter_map(|a| img.read_word(a)).collect()
    }
}

impl Maker<'_> {
    /// `CreateRtti4BackgroundCmd.createAssociatedVfTables`: the table behind each pointer to an RTTI 4,
    /// of several the last, then their data in the order of the RTTI 4s.
    fn vftables(&mut self, searched: &[&Section], rtti4s: &[u64], functions_at: &mut dyn FnMut(&Rtti, u64) -> u32) {
        let ptr = self.px.ptr;
        let mut found: HashMap<u64, VfTable> = HashMap::new();
        for (meta, locator) in places(searched, &rtti4s.iter().copied().collect(), ptr as usize) {
            let at = meta + ptr;
            // VfTableModel: not without a function
            let count = if self.px.has(at) { functions_at(&self.out, at) } else { 0 };
            if self.px.fits(at, ptr * u64::from(count), ptr).is_err() {
                continue;
            }
            if found.insert(locator, VfTable { at, locator, count }).is_some() {
                self.note(
                    locator,
                    format!("More than one possible vfTable found for RTTICompleteObjectLocator @ {locator:08x}"),
                );
            }
        }
        for &at in rtti4s {
            match found.get(&at) {
                Some(&table) => {
                    self.make_vftable(table);
                    self.out.tables.push(table);
                }
                None => self.note(at, format!("No vfTable found for RTTICompleteObjectLocator @ {at:08x}")),
            }
        }
    }
}

/// `PEUtil.isVisualStudioOrClangPe`, `RttiAnalyzer.canAnalyze`: the compiler the loader's rules tell from
/// the "Headers" block and the names of the blocks (`pe::compiler`).
pub(crate) fn visual_studio_or_clang(img: &Image) -> bool {
    let Some(headers) = img.section("Headers") else { return false };
    let int = |at: u32| img.read_u32(headers.addr + u64::from(at));
    let word = |at| int(at).unwrap_or(0);
    let lfanew = word(0x3c);
    let opt = lfanew.saturating_add(24);
    let dirs = if word(opt) & 0xffff == 0x20b { 112 } else { 96 };
    let dir = opt.saturating_add(dirs + 8 * 14);
    let cli = is_cli((word(dir), word(dir.saturating_add(4))), int);
    let names: Vec<String> = img.sections.iter().map(|s| s.name.clone()).collect();
    matches!(compiler(&headers.data, lfanew, cli, &names), Compiler::VisualStudio | Compiler::Clang)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lang::x86::{X86, X86_64};

    /// An image with `.text`, `.rdata` and `.data`, one 0x1000 after the other from `BASE`, whose
    /// structures are written with pointers or image-base offsets as the language has them.
    struct Build {
        img: Image,
        ptr: u64,
    }

    const BASE: u64 = 0x40_0000;
    const TEXT: u64 = BASE + 0x1000;
    const RDATA: u64 = BASE + 0x2000;
    const DATA: u64 = BASE + 0x3000;
    /// the vftable of `type_info`
    const TYPE_INFO: u64 = RDATA + 0xf00;

    impl Build {
        fn new(wide: bool) -> Build {
            let block = |name: &str, addr| Section {
                name: name.into(),
                exec: name == ".text",
                readonly: name != ".data",
                zero_tail: 0,
                addr,
                data: vec![0; 0x1000],
            };
            let sections =
                vec![block("Headers", BASE), block(".text", TEXT), block(".rdata", RDATA), block(".data", DATA)];
            let lang = if wide { &X86_64 } else { &X86 };
            Build { img: Image { sections, lang, ..Image::default() }, ptr: if wide { 8 } else { 4 } }
        }

        fn put(&mut self, at: u64, bytes: &[u8]) {
            let s = self.img.sections.iter_mut().find(|s| at >= s.addr && at < s.addr + 0x1000).unwrap();
            let o = (at - s.addr) as usize;
            s.data[o..o + bytes.len()].copy_from_slice(bytes);
        }

        fn words(&mut self, at: u64, words: &[u32]) {
            words.iter().enumerate().for_each(|(i, w)| self.put(at + 4 * i as u64, &w.to_le_bytes()));
        }

        fn pointer(&mut self, at: u64, v: u64) {
            let bytes = v.to_le_bytes();
            self.put(at, &bytes[..self.ptr as usize]);
        }

        fn reference(&self, a: u64) -> u32 {
            (if self.ptr == 4 { a } else { a - BASE }) as u32
        }

        fn descriptor(&mut self, at: u64, name: &str) {
            self.pointer(at, TYPE_INFO);
            self.put(at + 2 * self.ptr, name.as_bytes());
        }

        /// The hierarchy of a class at `at`: RTTI 3, its array 0x10 on and the RTTI 1s given.
        fn hierarchy(&mut self, at: u64, bases: &[u64]) {
            let bases: Vec<u32> = bases.iter().map(|&b| self.reference(b)).collect();
            self.words(at, &[0, 0, bases.len() as u32, self.reference(at + 0x10)]);
            self.words(at + 0x10, &bases);
        }

        fn base(&mut self, at: u64, rtti0: u64, count: u32, pmd: [i32; 3], attributes: u32, rtti3: u64) {
            let [m, p, v] = pmd.map(|x| x as u32);
            let words = [self.reference(rtti0), count, m, p, v, attributes, self.reference(rtti3)];
            self.words(at, &words);
        }

        fn locator(&mut self, at: u64, offset: u32, rtti0: u64, rtti3: u64) {
            let words = [0, offset, 0, self.reference(rtti0), self.reference(rtti3)];
            self.words(at, &words);
        }

        /// The vftable behind a pointer to its RTTI 4 at `at`, of functions in `.text`.
        fn table(&mut self, at: u64, locator: u64, functions: &[u64]) {
            self.pointer(at - self.ptr, locator);
            for (i, &f) in functions.iter().enumerate() {
                self.pointer(at + self.ptr * i as u64, f);
            }
        }

        /// The PE32 of `len` bytes that has each block at its RVA, as the loader loads it. Its header is the
        /// caller's, but for what makes it a PE32.
        fn loaded(mut self, len: usize) -> Build {
            self.put(BASE, b"MZ");
            self.put(BASE + 0x78, b"PE\0\0");
            self.words(BASE + 0x78 + 24, &[0x10b]);
            self.words(BASE + 0x78 + 24 + 28, &[BASE as u32]);
            let mut bytes = self.img.sections.iter().map(|s| s.data.as_slice()).collect::<Vec<_>>().concat();
            bytes.truncate(len);
            Build { img: Image::from_pe(&bytes).unwrap(), ptr: 4 }
        }

        fn find(&self) -> Rtti {
            let text = |v: &u64| (TEXT..TEXT + 0x1000).contains(v);
            let slot = |at: u64, i: u64| self.img.read_word(at + self.ptr * i).filter(text);
            Rtti::find(&self.img, &|_, _| false, &mut |_, at| {
                (0..).take_while(|&i| slot(at, i).is_some()).count() as u32
            })
        }

        /// `Base` and `Derived : Base`, each with a vftable of two functions.
        fn two_classes(wide: bool) -> Build {
            let mut b = Build::new(wide);
            let (td_base, td) = (DATA + 0x100, DATA + 0x140);
            b.descriptor(td_base, ".?AVBase@@");
            b.descriptor(td, ".?AUDerived@inner@@");
            b.base(RDATA + 0x100, td_base, 0, [0, -1, 0], 0x40, RDATA + 0x200);
            b.base(RDATA + 0x120, td, 1, [0, -1, 0], 0x40, RDATA + 0x240);
            b.hierarchy(RDATA + 0x200, &[RDATA + 0x100]);
            b.hierarchy(RDATA + 0x240, &[RDATA + 0x120, RDATA + 0x100]);
            b.locator(RDATA + 0x300, 0, td_base, RDATA + 0x200);
            b.locator(RDATA + 0x320, 0, td, RDATA + 0x240);
            b.table(RDATA + 0x410, RDATA + 0x300, &[TEXT + 0x10, TEXT + 0x20]);
            b.table(RDATA + 0x450, RDATA + 0x320, &[TEXT + 0x30, TEXT + 0x20]);
            b
        }
    }

    impl Rtti {
        /// The primary symbol at an address, with its namespace.
        fn label(&self, at: u64) -> String {
            let l = self.labels.get(&at).and_then(|l| l.last());
            l.map_or(String::new(), |l| format!("{}::{}", self.namespaces[l.ns].join("::"), l.name))
        }
    }

    /// The structures of two classes and what each has, with pointers and with image-base offsets.
    #[test]
    fn two_classes_in_both_sizes() {
        for wide in [false, true] {
            let b = Build::two_classes(wide);
            let r = b.find();
            assert_eq!(r.type_info, Some(TYPE_INFO), "{wide}");
            assert_eq!(r.notes, []);
            let p = b.ptr;
            let want = [
                (DATA + 0x100, Kind::TypeDescriptor, "Base::RTTI_Type_Descriptor"),
                (DATA + 0x100 + 2 * p, Kind::TypeName(if wide { 16 } else { 12 }), ""),
                (DATA + 0x140, Kind::TypeDescriptor, "inner::Derived::RTTI_Type_Descriptor"),
                (RDATA + 0x100, Kind::BaseClassDescriptor, "Base::RTTI_Base_Class_Descriptor_at_(0,-1,0,64)"),
                (RDATA + 0x200, Kind::ClassHierarchyDescriptor, "Base::RTTI_Class_Hierarchy_Descriptor"),
                (RDATA + 0x210, Kind::BaseClassArray(1), "Base::RTTI_Base_Class_Array"),
                (RDATA + 0x250, Kind::BaseClassArray(2), "inner::Derived::RTTI_Base_Class_Array"),
                (RDATA + 0x320, Kind::CompleteObjectLocator, "inner::Derived::RTTI_Complete_Object_Locator"),
                (RDATA + 0x410, Kind::VfTable(2), "Base::vftable"),
                (RDATA + 0x410 - p, Kind::Pointer, "Base::vftable_meta_ptr"),
                (RDATA + 0x410 + 2 * p, Kind::Pointer, ""),
            ];
            for (at, kind, label) in want {
                assert_eq!((r.data.get(&at), r.label(at).as_str()), (Some(&kind), label), "{wide} {at:x}");
            }
            // 2 x (descriptor, name, RTTI 1, 2, 3 and 4, the table, its meta pointer and terminator)
            assert_eq!(r.data.len(), 18);
            let plate = |at: u64| r.plates.get(&at).map_or("", |s| s.as_str());
            assert_eq!(plate(DATA + 0x140), "struct inner::Derived RTTI Type Descriptor");
            assert_eq!(plate(RDATA + 0x100), "Base::RTTI Base Class Descriptor at (0,-1,0,64)");
            assert_eq!(plate(RDATA + 0x320), "const inner::Derived::RTTI Complete Object Locator");
            assert_eq!(plate(RDATA + 0x450), "const inner::Derived::vftable");
            assert_eq!(plate(RDATA + 0x450 - p), "meta pointer for inner::Derived::vftable");
            assert_eq!(r.eol_comments[&(RDATA + 0x410 + 2 * p)], "terminator for class Base::vftable");
            // the functions in the order of the RTTI 4s, and the references of the data
            assert_eq!(r.functions(&b.img), [TEXT + 0x10, TEXT + 0x20, TEXT + 0x30, TEXT + 0x20]);
            let refs = r.pointers(&b.img);
            assert_eq!(refs.get(&(RDATA + 0x32c)), Some(&(DATA + 0x140)));
            assert_eq!(refs.get(&(RDATA + 0x254)), Some(&(RDATA + 0x100)));
            assert_eq!(refs.get(&(RDATA + 0x410 - p)), Some(&(RDATA + 0x300)));
            assert_eq!(refs.get(&(DATA + 0x100)), Some(&TYPE_INFO));
            // 2 x (descriptor, RTTI 1 and 4: 1 + 2 + 2), the hierarchies, 3 entries, 2 x 3 slots
            assert_eq!(refs.len(), 10 + 2 + 3 + 6);
        }
    }

    /// Two descriptors of one name: the second class gets the address in its namespace, on every
    /// structure (getDescriptorAsNamespace). A descriptor that is no class has its name as it is.
    #[test]
    fn namespaces_of_the_type_descriptor_model() {
        let mut b = Build::two_classes(false);
        b.descriptor(DATA + 0x140, ".?AVBase@@\0\0\0\0\0\0\0\0\0\0");
        b.descriptor(DATA + 0x180, ".?AW4Colour@@");
        let r = b.find();
        assert_eq!(r.label(DATA + 0x100), "Base::RTTI_Type_Descriptor");
        assert_eq!(r.label(DATA + 0x140), "Base_00403140::RTTI_Type_Descriptor");
        assert_eq!(r.label(RDATA + 0x450), "Base_00403140::vftable");
        assert_eq!(r.label(RDATA + 0x410), "Base::vftable");
        assert_eq!(r.plates[&(RDATA + 0x450)], "const Base::vftable");
        assert_eq!(r.label(DATA + 0x180), ".?AW4Colour@@::RTTI_Type_Descriptor");
        assert_eq!(r.plates[&(DATA + 0x180)], ".?AW4Colour@@ RTTI Type Descriptor");
    }

    /// The word in front of the names: the one of the last name until three in a row agree, which
    /// outliers do not change, and six end the search.
    #[test]
    fn the_vftable_of_type_info() {
        let find = |words: &[u64]| {
            let mut b = Build::new(false);
            for (i, &w) in words.iter().enumerate() {
                b.descriptor(DATA + 0x40 * i as u64, ".?AVA@@");
                b.pointer(DATA + 0x40 * i as u64, w);
            }
            b.find().type_info
        };
        let (x, y) = (TYPE_INFO, TYPE_INFO + 0x10);
        assert_eq!(find(&[]), None);
        assert_eq!(find(&[0]), None);
        assert_eq!(find(&[x, y]), Some(y));
        assert_eq!(find(&[x, x, x, y]), Some(x));
        assert_eq!(find(&[x, x, y, y, y, x]), Some(y));
    }

    /// What each model refuses: nothing is laid down for the class but its type descriptor.
    #[test]
    fn structures_that_are_not_valid() {
        type Damage = (&'static str, fn(&mut Build));
        let bad: [Damage; 8] = [
            ("no bases", |b| b.words(RDATA + 0x248, &[0])),
            ("more than 1000 bases", |b| b.words(RDATA + 0x248, &[1001])),
            ("a count no block holds", |b| b.words(RDATA + 0x248, &[1000])),
            ("a negative member displacement", |b| b.words(RDATA + 0x128, &[u32::MAX])),
            ("a vbtable displacement below -1", |b| b.words(RDATA + 0x12c, &[u32::MAX - 1])),
            ("a base that is no RTTI 1", |b| b.words(RDATA + 0x254, &[DATA as u32])),
            ("a blank in the name of a base", |b| b.put(DATA + 0x10c, b" ")),
            ("a hierarchy without the class", |b| b.words(RDATA + 0x250, &[(RDATA + 0x100) as u32])),
        ];
        for (why, change) in bad {
            let mut b = Build::two_classes(false);
            if why == "a count no block holds" {
                b.words(RDATA + 0x24c, &[(RDATA + 0xf80) as u32]);
            }
            change(&mut b);
            let r = b.find();
            assert!(!r.data.contains_key(&(RDATA + 0x320)), "{why}");
            assert!(!r.data.contains_key(&(RDATA + 0x450)), "{why}");
            assert_eq!(r.data.get(&(DATA + 0x140)), Some(&Kind::TypeDescriptor), "{why}");
        }
        // an RTTI 4 whose vftable has no function: its data stays, Java's bookmark names it
        let mut b = Build::two_classes(false);
        b.words(RDATA + 0x450, &[0]);
        let r = b.find();
        assert_eq!(r.data.get(&(RDATA + 0x320)), Some(&Kind::CompleteObjectLocator));
        assert_eq!(r.notes.len(), 1);
        assert_eq!(r.notes[0].1, "No vfTable found for RTTICompleteObjectLocator @ 00402320");
    }

    /// Damage: a class that is its own base, an array with a hole, and a chain of hierarchies longer
    /// than any stack.
    #[test]
    fn damaged_hierarchies_end() {
        // Base's hierarchy is Derived's: each leads to the other
        let mut b = Build::two_classes(false);
        b.base(RDATA + 0x100, DATA + 0x100, 0, [0, -1, 0], 0x40, RDATA + 0x240);
        assert_eq!(b.find().tables.len(), 2);
        // the second base of Derived is 0: valid to Java, which then asks for a base it does not have
        let mut b = Build::two_classes(false);
        b.words(RDATA + 0x254, &[0]);
        let r = b.find();
        assert!(r.ended.as_ref().is_some_and(|e| e.0 == RDATA + 0x250 && e.1.contains("IndexOutOfBounds")));
        assert_eq!((r.notes.len(), r.warnings().len()), (0, 1));
        assert!(r.tables.is_empty() && r.data.contains_key(&(RDATA + 0x320)));
        // class n has the bases n and n + 1
        let mut b = Build::new(false);
        const N: u64 = 2000;
        for (i, addr) in [(2, 0x100_0000), (3, 0x200_0000)] {
            b.img.sections[i].addr = addr;
            b.img.sections[i].data = vec![0; 0x80 * (N as usize + 2)];
        }
        let words = |s: &mut Section, at: u64, w: &[u32]| {
            let o = (at - s.addr) as usize;
            w.iter().enumerate().for_each(|(i, w)| s.data[o + 4 * i..o + 4 * i + 4].copy_from_slice(&w.to_le_bytes()));
        };
        for n in 0..=N {
            let (rtti1, rtti0) = (0x100_0000 + 0x80 * n, 0x200_0000 + 0x40 * n);
            let (rtti3, last) = (rtti1 + 0x20, n == N);
            words(&mut b.img.sections[2], rtti1, &[rtti0 as u32, 0, 0, u32::MAX, 0, 0x40, rtti3 as u32]);
            let count = if last { 1 } else { 2 };
            words(&mut b.img.sections[2], rtti3, &[0, 0, count, rtti3 as u32 + 16]);
            words(&mut b.img.sections[2], rtti3 + 16, &[rtti1 as u32, if last { 0 } else { rtti1 as u32 + 0x80 }]);
            words(&mut b.img.sections[2], rtti1 + 0x40, &[0, 0, 0, rtti0 as u32, rtti3 as u32]);
            words(&mut b.img.sections[3], rtti0, &[TEXT as u32, 0]);
            b.img.sections[3].data[0x40 * n as usize + 8..][..14].copy_from_slice(format!(".?AVc{n:07}@@").as_bytes());
        }
        let r = b.find();
        assert!(r.warnings()[0].contains("ended early") && r.warnings()[0].contains("more than 500 class hierarchies"));
        assert!(r.data.values().filter(|k| **k == Kind::CompleteObjectLocator).count() > 0);
    }

    /// One word of the structures at a time replaced by a few addresses, counts and garbage: no panic, no
    /// endless run. Damage of several words, which makes structures overlap, is in
    /// `overlapping_structures_end`.
    #[test]
    fn any_word_may_be_damaged() {
        for wide in [false, true] {
            let whole = Build::two_classes(wide);
            let words = (RDATA + 0x100..RDATA + 0x460).chain(DATA + 0x100..DATA + 0x160).step_by(4);
            for at in words {
                for v in [0, 1, 1000, u32::MAX, 0x7fff_ffff, whole.reference(RDATA + 0xffc), whole.reference(at)] {
                    let mut b = Build::two_classes(wide);
                    b.words(at, &[v]);
                    let r = b.find();
                    r.pointers(&b.img);
                    r.functions(&b.img);
                    crate::analysis::classes::write(&b.img, &r, &|a| format!("{a:x}"));
                }
            }
        }
    }

    /// Structures that lie over each other. The first file is the review's `overlap2`: what is inside data
    /// of its own type leaves that data (Java's listing has these 9 structures). In the second each
    /// structure takes the others away, endlessly. In the third a class has two ways to the next one, so
    /// that there are 2^30 to the last.
    #[test]
    fn overlapping_structures_end() {
        let rd = |o: u64| (RDATA + o) as u32;
        let mut b = Build::new(false);
        b.descriptor(DATA, ".?AVa@@");
        b.words(RDATA + 0x100, &[0, 0, 2, rd(0x300), 2, rd(0x304)]);
        b.words(RDATA + 0x200, &[DATA as u32, DATA as u32, 0, 0, 0, rd(0x100), rd(0x108), rd(0x100)]);
        b.words(RDATA + 0x300, &[rd(0x200), rd(0x204), rd(0x200)]);
        b.locator(RDATA + 0x400, 0, DATA, RDATA + 0x100);
        b.table(RDATA + 0x504, RDATA + 0x400, &[TEXT]);
        let r = b.find();
        let at: Vec<u64> = r.data.keys().copied().collect();
        let rdata = [0x100, 0x200, 0x300, 0x400, 0x500, 0x504, 0x508].map(|o| RDATA + o);
        assert_eq!(at, [&rdata[..], &[DATA, DATA + 8]].concat());
        assert!(r.warnings().is_empty());

        let mut b = Build::new(false);
        b.descriptor(DATA, ".?AVa@@");
        b.words(RDATA + 0x200, &[DATA as u32, 0, 0, 1, rd(0x214), rd(0x200), rd(0x204)]);
        b.locator(RDATA + 0x400, 0, DATA, RDATA + 0x204);
        b.table(RDATA + 0x504, RDATA + 0x400, &[TEXT]);
        let r = b.find();
        assert!(r.ended.as_ref().is_some_and(|e| e.1.contains("class hierarchies")) && r.tables.is_empty());

        const N: u64 = 30;
        let mut b = Build::new(false);
        b.descriptor(DATA, ".?AVa@@");
        for k in 0..=N {
            // the last class first: the ways of one lead through what the next has laid down
            let at = |k: u64| 0x60 * (N - k);
            let (h, a, x, l) = (at(k), at(k) + 0x18, at(k) + 0x24, at(k) + 0x44);
            let next = if k == N { h } else { at(k + 1) + 8 };
            b.words(RDATA + h, &[0, 0, 2, rd(a), 2, rd(a + 4)]);
            b.words(RDATA + a, &[rd(x), rd(x + 4), rd(x + 4)]);
            b.words(RDATA + x, &[DATA as u32, DATA as u32, 0, 0, 0, 0, rd(h), rd(next)]);
            b.locator(RDATA + l, 0, DATA, RDATA + h);
        }
        let r = b.find();
        assert!(r.ended.as_ref().is_some_and(|e| e.1.contains("overlap")), "{:?}", r.warnings());
    }

    /// A block close to the last address, whose rounded end is past it.
    #[test]
    fn the_room_at_the_top_of_the_address_space() {
        let mut b = Build::new(true);
        b.words(BASE + 0x3c, &[0x78]);
        b.words(BASE + 0x78 + 24 + 32, &[0x10000]);
        let at = u64::MAX - 0x2fff;
        b.img.sections[2].addr = at;
        assert!(Program::new(&b.img, &|_, _| false).room(at, 4).is_ok());
    }

    /// The data-type of an array of a 64-bit program has Java's name (IBO32DataType).
    #[test]
    fn the_name_of_an_array_of_offsets() {
        let b = Build::two_classes(true);
        let text = crate::analysis::classes::dump(&b.img, &b.find());
        assert!(text.contains(" RTTIBaseClassDescriptor *32 __((image-base-relative))["), "{text}");
    }

    /// An image of one section, `.rdata`, whose header has these sizes, with SectionAlignment 0x1000,
    /// FileAlignment 0x200 and this SizeOfHeaders.
    fn one_section(virtual_size: u32, raw_size: u32, size_of_headers: u32) -> Build {
        let mut b = Build::new(false);
        b.words(BASE + 0x3c, &[0x78]);
        b.words(BASE + 0x78 + 4, &[1 << 16]);
        b.words(BASE + 0x78 + 20, &[0xe0]);
        b.words(BASE + 0x78 + 24 + 32, &[0x1000, 0x200]);
        b.words(BASE + 0x78 + 24 + 60, &[size_of_headers]);
        b.words(BASE + 0x78 + 24 + 0xe0 + 8, &[virtual_size, (RDATA - BASE) as u32, raw_size]);
        b
    }

    /// Whether arrays of 8 and of 9 words have their room at `at`.
    fn room_for_8_and_9(b: &Build, at: u64) -> [bool; 2] {
        [8, 9].map(|count| Program::new(&b.img, &|_, _| false).room(at, count).is_ok())
    }

    /// The block of a section without a virtual size ends at a multiple of the file alignment (the review's
    /// `deep12.exe`, changed). A header without a raw size too makes no block: the section at its address keeps
    /// the section alignment.
    #[test]
    fn the_end_of_a_block_without_a_virtual_size() {
        let fits = |virt, raw| {
            let mut b = one_section(virt, raw, 0x400);
            b.img.sections[2].data.truncate(0xd10);
            room_for_8_and_9(&b, RDATA + 0xd00)
        };
        assert_eq!(fits(0xd10, 0xe00), [true, true]);
        assert_eq!(fits(0, 0xd10), [true, false]);
        assert_eq!(fits(0, 0), [true, true]);
    }

    /// The block of the headers ends at a multiple of the file alignment, behind the section table at the
    /// least and with the file at the latest.
    #[test]
    fn the_end_of_the_headers() {
        let fits = |size_of_headers: u32, file_size: usize, at: u64| {
            room_for_8_and_9(&one_section(0xd10, 0xe00, size_of_headers).loaded(file_size), BASE + at)
        };
        assert_eq!(fits(0x400, 0x4000, 0x300), [true, false]);
        assert_eq!(fits(0x300, 0x4000, 0x280), [true, true]);
        assert_eq!(fits(0x300, 0x4000, 0x300 - 4), [true, false]);
        assert_eq!(fits(0x300, 0x380, 0x280), [true, false]);
        // five sections behind an optional header without directories: the table ends at 0x238 all the same
        let mut b = one_section(0, 0, 0x190);
        b.words(BASE + 0x78 + 4, &[5 << 16]);
        b.words(BASE + 0x78 + 20, &[0x60]);
        b.words(BASE + 0x78 + 24 + 0xe0 + 8, &[0, 0, 0]);
        assert_eq!(room_for_8_and_9(&b.loaded(0x4000), BASE + 0x100), [true, true]);
    }

    /// The array of a class lies across SizeOfHeaders, in a block that goes on to the file alignment: its class
    /// and the ones behind it are there. A SizeOfHeaders of 2 GiB or more is negative to Java, and the section
    /// table ends the headers: they don't cover the sections.
    #[test]
    fn classes_of_a_file_with_an_odd_size_of_headers() {
        let file = |size_of_headers: u32, array: u64| {
            let mut b = Build::two_classes(false);
            let (td, base, rtti3, locator) = (DATA + 0x180, RDATA + 0x140, RDATA + 0x280, RDATA + 0x340);
            b.descriptor(td, ".?AVLater@@");
            b.base(base, td, 0, [0, -1, 0], 0x40, rtti3);
            b.hierarchy(rtti3, &[base]);
            b.locator(locator, 0, td, rtti3);
            b.table(RDATA + 0x490, locator, &[TEXT + 0x40]);
            // the array of Derived
            b.words(RDATA + 0x240 + 12, &[array as u32]);
            b.words(array, &[RDATA as u32 + 0x120, RDATA as u32 + 0x100]);
            b.words(BASE + 0x3c, &[0x78]);
            b.words(BASE + 0x78 + 4, &[3 << 16]);
            b.words(BASE + 0x78 + 20, &[0xe0]);
            b.words(BASE + 0x78 + 24 + 32, &[0x1000, 0x200]);
            b.words(BASE + 0x78 + 24 + 60, &[size_of_headers]);
            for (k, rva) in [0x1000, 0x2000, 0x3000].into_iter().enumerate() {
                b.words(BASE + 0x170 + 40 * k as u64 + 8, &[0x1000, rva, 0x1000, rva]);
            }
            // the names the analyzer looks for
            [".text", ".rdata", ".data"].iter().zip(0..).for_each(|(n, k)| b.put(BASE + 0x170 + 40 * k, n.as_bytes()));
            b.loaded(0x4000)
        };
        for (size_of_headers, array, headers) in
            [(0x300, BASE + 0x2fc, 0x400), (0x8000_0000, RDATA + 0x250, 0x200), (u32::MAX, RDATA + 0x250, 0x200)]
        {
            let b = file(size_of_headers, array);
            let r = b.find();
            assert_eq!(r.ended, None, "{size_of_headers:#x}");
            let tables: Vec<String> = r.tables.iter().map(|t| r.label(t.at)).collect();
            assert_eq!(tables, ["Base::vftable", "inner::Derived::vftable", "Later::vftable"], "{size_of_headers:#x}");
            assert_eq!(b.img.sections[0].data.len(), headers, "{size_of_headers:#x}");
        }
    }

    /// A type descriptor that ends in the last bytes of `.data`: its length is rounded up, and so is the block.
    #[test]
    fn a_descriptor_at_the_end_of_its_block() {
        let descriptor = |alignment: u32| {
            let mut b = Build::new(false);
            b.words(BASE + 0x3c, &[0x78]);
            b.words(BASE + 0x78 + 24 + 32, &[alignment]);
            b.descriptor(DATA + 0x20, ".?AVab@@");
            b.img.sections[3].data.truncate(0x20 + 8 + 9);
            Program::new(&b.img, &|_, _| false).descriptor(DATA + 0x20).ok()
        };
        assert_eq!((descriptor(0x1000), descriptor(1)), (Some(20), None));
    }

    /// An array of 12 words asks for 12 x 48 bytes to the end of its block, without an instruction in them,
    /// as Java counts; the data laid down has its 48. The block ends at a multiple of the section alignment
    /// (the review's `deep12.exe`: the last array is 0x60 bytes before the end of `.rdata`, and Java takes it).
    #[test]
    fn an_array_asks_for_the_room_of_its_square() {
        let array = |room: u64, code: u64, cut: Option<u32>| {
            let mut b = Build::new(false);
            let at = RDATA + 0x1000 - room;
            b.descriptor(DATA, ".?AVa@@");
            b.base(RDATA, DATA, 0, [0, -1, 0], 0x40, at - 0x10);
            b.hierarchy(at - 0x10, &[RDATA; 12]);
            b.locator(RDATA + 0x100, 0, DATA, at - 0x10);
            if let Some(alignment) = cut {
                b.words(BASE + 0x3c, &[0x78]);
                b.words(BASE + 0x78 + 24 + 32, &[alignment]);
                b.img.sections[2].data.truncate(0xf10);
            }
            let r = Rtti::find(&b.img, &|lo, hi| (lo..=hi).contains(&(at + code)), &mut |_, _| 0);
            r.data.get(&at).map(|k| k.size(4))
        };
        assert_eq!((array(576, 0x8000, None), array(572, 0x8000, None)), (Some(48), None));
        assert_eq!((array(0x300, 576, None), array(0x300, 575, None)), (Some(48), None));
        // 0xd00 + 576 is 0xf40: past 0xf10 and 0xf20, and before 0x1000
        assert_eq!((array(0x300, 0x8000, Some(0x1000)), array(0x300, 0x8000, Some(0x20))), (Some(48), None));
    }

    /// Many locators to one hierarchy of many bases: what is valid is looked at once, not once a locator.
    #[test]
    fn a_hierarchy_is_checked_once() {
        let mut b = Build::new(false);
        b.descriptor(DATA, ".?AVa@@");
        b.base(RDATA, DATA, 0, [0, -1, 0], 0x40, RDATA + 0x20);
        b.hierarchy(RDATA + 0x20, &[RDATA; 30]);
        (0..50).for_each(|i| b.locator(RDATA + 0x200 + 20 * i, 0, DATA, RDATA + 0x20));
        let looks = std::cell::Cell::new(0);
        let code_in = |_, _| {
            looks.set(looks.get() + 1);
            false
        };
        let r = Rtti::find(&b.img, &code_in, &mut |_, _| 0);
        assert_eq!(r.data.values().filter(|k| **k == Kind::CompleteObjectLocator).count(), 50);
        // 50 x 30 bases, three times over, before
        assert!(looks.get() < 2000, "{}", looks.get());
    }

    /// The text of `analyze --classes`: a class with a base at an offset, one with a virtual base
    /// inside another, and the vftable of each part.
    #[test]
    fn classes_as_text() {
        let mut b = Build::two_classes(false);
        // `Derived : A, private B` and `B : virtual Base`; `Base` has a plain base `A`, so that is a plain
        // one in a virtual one
        let (td_a, td_b) = (DATA + 0x180, DATA + 0x1c0);
        b.descriptor(td_a, ".?AUA@@");
        b.descriptor(td_b, ".?AUB@@");
        for (at, td) in [(0x500, td_a), (0x540, td_b)] {
            b.base(RDATA + at, td, 0, [0, -1, 0], 0x40, RDATA + at + 0x20);
            b.hierarchy(RDATA + at + 0x20, &[RDATA + at]);
        }
        b.base(RDATA + 0x580, td_b, 2, [4, -1, 0], 0x44, RDATA + 0x560);
        b.base(RDATA + 0x5a0, DATA + 0x100, 1, [0, 8, 4], 0x50, RDATA + 0x200);
        b.base(RDATA + 0x5c0, td_a, 0, [0, 8, 4], 0x40, RDATA + 0x520);
        b.base(RDATA + 0x120, DATA + 0x140, 4, [0, -1, 0], 0x40, RDATA + 0x240);
        let bases = [0x120, 0x500, 0x580, 0x5a0, 0x5c0].map(|o| RDATA + o);
        b.hierarchy(RDATA + 0x240, &bases);
        b.words(RDATA + 0x244, &[3]);
        b.words(RDATA + 0x324, &[4]);
        let text = crate::analysis::classes::write(&b.img, &b.find(), &|a| format!("f{:x}", a - TEXT));
        let want = "\
class inner::Derived
  type 00403140, hierarchy 00402240, multiple, virtual
  base A +0x0
  base B private +0x4
    base Base virtual, vbptr +0x8, vbtable +0x4
      base A +0x0 in a virtual one, vbptr +0x8, vbtable +0x4
  vftable 00402450 +0x4, 2 functions
    00401030 f30
    00401020 f20
";
        assert!(text.contains(want), "{text}");
        assert!(text
            .starts_with("ghidra-rs-classes 1\nclass Base\n  type 00403100, hierarchy 00402200\n  vftable 00402410"));
    }

    /// CompilerOpinion: a Rich header, clang's stub, gcc's symbol table, a stub of another linker.
    #[test]
    fn compilers_of_the_rtti_analyzer() {
        let stub = [0x0e, 0x1f, 0xba, 0x0e, 0x00, 0xb4, 0x09, 0xcd, 0x21, 0xb8, 0x01, 0x4c, 0xcd, 0x21];
        let takes = |pe: u32, text: &str, words: &[(u64, u32)], section: &str| {
            let mut b = Build::new(false);
            b.words(BASE + 0x3c, &[pe]);
            b.put(BASE + 0x40, &stub);
            b.put(BASE + 0x40 + stub.len() as u64, text.as_bytes());
            words.iter().for_each(|&(at, w)| b.words(BASE + at, &[w]));
            b.img.sections[1].name = section.into();
            visual_studio_or_clang(&b.img)
        };
        let vs = "This program cannot be run in DOS mode.\r\r\n$";
        assert!(takes(0x78, "This program cannot be run in DOS mode.$", &[], ".text"));
        assert!(takes(0x100, "", &[(0x80, 0x1111_1111 ^ 0x536e_6144), (0x84, 0x1111_1111)], ".text"));
        assert!(takes(0x80, vs, &[], ".text"));
        assert!(!takes(0x80, vs, &[(0x8c, 0x1000)], ".text"));
        assert!(!takes(0x80, vs, &[], ".bss"));
        assert!(!takes(0x80, "", &[], ".text"));
        // a CLI program is one of IL code only, without a managed native header
        let (dir, flags, native) = ((0x78 + 24 + 96 + 112, 0x2000), 0x2010, 0x2040);
        assert!(!takes(0x78, vs, &[dir, (flags, 1)], ".text"));
        assert!(takes(0x78, vs, &[dir, (flags, 2)], ".text"));
        assert!(takes(0x78, vs, &[dir, (flags, 1), (native, 0x3000)], ".text"));
    }
}
