//! The layout of a class, structure or union as Java's default (`ObjectOrientedClassLayout.MEMBERS_ONLY`)
//! has it (`DefaultCompositeMember.applyDataTypeMembers`, DefaultCompositeMember.java): the members of the
//! type itself, by offset. Members over one another are put into unions and structures of their own;
//! the room of what is left out (base classes, table pointers) is `_padding_`, where that gives back the
//! size the compiler had.
use std::collections::BTreeMap;
use std::rc::Rc;

/// The type of a component: one the caller knows by its number, or one the layout makes.
#[derive(Debug, Clone, PartialEq, Hash)]
pub enum Ty<T> {
    Known(T),
    /// an integer of 1, 2, 4 or 8 bytes
    Padding(u8),
    /// `char[n]`
    Bytes(u32),
    Made(Box<Layout<T>>),
}

/// A member: its bytes, and its bits in them.
#[derive(Debug, Clone, PartialEq, Hash)]
pub struct Member<T> {
    pub offset: u32,
    pub len: u32,
    pub align: u32,
    pub name: Option<Rc<str>>,
    pub ty: Ty<T>,
    /// (the first bit, the number of bits)
    pub bits: Option<(u8, u8)>,
}

#[derive(Debug, Clone, PartialEq, Hash)]
pub struct Layout<T> {
    pub union: bool,
    /// what a made one is named by: `_u_<offset>` after its parent's name, or `_s_<ordinal>`
    pub suffix: String,
    pub len: u32,
    pub align: u32,
    pub packed: bool,
    pub members: Vec<Member<T>>,
}

/// A place in a container: one member or a run of bitfields of one unit; or a container, with its end.
enum Item<T> {
    One(Member<T>),
    Bits(Vec<Member<T>>),
    Union(u32, Vec<Items<T>>),
}

impl<T> Item<T> {
    fn end(&self) -> u32 {
        match self {
            Item::One(m) => m.offset.saturating_add(m.len),
            Item::Bits(v) => v[0].offset.saturating_add(v[0].len),
            Item::Union(end, _) => *end,
        }
    }
}

/// The items of a structure in their order, by where they start and when they came.
struct Items<T> {
    at: BTreeMap<(u32, u32), Item<T>>,
    count: u32,
}

/// How deep the containers go; a member past it is one more alternative.
const DEPTH: usize = 32;

impl<T> Items<T> {
    fn new() -> Items<T> {
        Items { at: BTreeMap::new(), count: 0 }
    }

    fn one(m: Member<T>) -> Items<T> {
        let mut items = Items::new();
        items.put(m);
        items
    }

    /// Puts a member after those that start where it does or before.
    fn put(&mut self, m: Member<T>) {
        self.count += 1;
        let at = (m.offset, self.count);
        self.at.insert(at, if m.bits.is_some() { Item::Bits(vec![m]) } else { Item::One(m) });
    }

    /// The item that has the byte at an offset: none are over one another, so the last that starts there or
    /// before.
    fn covers(&self, offset: u32) -> Option<((u32, u32), &Item<T>)> {
        let (at, item) = self.at.range(..=(offset, u32::MAX)).next_back()?;
        (offset < item.end()).then_some((*at, item))
    }

    /// Puts a member into the items of a structure (`DefaultCompositeMember.addMember`).
    fn add(&mut self, m: Member<T>, depth: usize) {
        // the next bits of the unit before
        if let (Some((first, _)), Some(mut last)) = (m.bits, self.at.last_entry()) {
            if let Item::Bits(run) = last.get_mut() {
                let last = &run[run.len() - 1];
                if (last.offset, last.len) == (m.offset, m.len)
                    && last.bits.is_some_and(|b| b.0.saturating_add(b.1) <= first)
                {
                    run.push(m);
                    return;
                }
            }
        }
        let Some((at, item)) = self.covers(m.offset) else {
            // a member before the last ones, where nothing is
            self.put(m);
            return;
        };
        if !matches!(item, Item::Union(..)) {
            // it and what follows it become the first of the alternatives
            let first = Items { at: self.at.split_off(&at), count: self.count };
            let end = first.at.values().map(Item::end).max().unwrap_or(at.0);
            self.at.insert(at, Item::Union(end, vec![first]));
        }
        if let Some(Item::Union(end, all)) = self.at.get_mut(&at) {
            *end = (*end).max(m.offset.saturating_add(m.len));
            // into the last alternative, unless it would cut a member of it
            let into = |v: &&mut Items<T>| {
                v.covers(m.offset).is_none_or(|(at, i)| at.0 == m.offset || matches!(i, Item::Union(..)))
            };
            match all.last_mut().filter(|_| m.offset > at.0 && depth < DEPTH).filter(into) {
                Some(last) => last.add(m, depth + 1),
                None => all.push(Items::one(m)),
            }
        }
    }
}

fn align_up(n: u32, align: u32) -> u32 {
    n.div_ceil(align.max(1)).saturating_mul(align.max(1))
}

/// The bitfields of a unit: each in the fewest bytes, with padding for the bits between them.
fn bitfields<T: Clone>(run: Vec<Member<T>>, out: &mut Vec<Member<T>>) {
    let mut next = 0;
    let mut put = |m: &Member<T>, name: Option<Rc<str>>, first: u8, n: u8| {
        out.push(Member {
            offset: m.offset + u32::from(first / 8),
            len: (u32::from(first % 8) + u32::from(n)).div_ceil(8),
            align: m.align,
            name,
            ty: m.ty.clone(),
            bits: Some((first % 8, n)),
        });
    };
    for m in run {
        let (first, n) = m.bits.unwrap_or((0, 0));
        if first > next {
            put(&m, Some("_padding_".into()), next, first - next);
        }
        put(&m, m.name.clone(), first, n);
        next = first.saturating_add(n);
    }
}

/// The components of the items of a container at `base`, and the containers in it.
fn components<T: Clone>(items: Items<T>, base: u32, union: bool, pointer: u32, room: &mut usize) -> Vec<Member<T>> {
    let mut out = Vec::new();
    for ((at, _), item) in items.at {
        match item {
            Item::One(mut m) => {
                m.offset -= base;
                out.push(m);
            }
            Item::Bits(mut run) => {
                run.iter_mut().for_each(|m| m.offset -= base);
                bitfields(run, &mut out);
            }
            Item::Union(_, all) => {
                let suffix = if union { format!("_u_{}", out.len()) } else { format!("_u_{}", at - base) };
                out.push(container(alternatives(all, at, pointer, room), at - base, true, suffix, pointer, room));
            }
        }
    }
    out
}

/// The components of a union: the lone member of an alternative, or a structure of its members.
fn alternatives<T: Clone>(all: Vec<Items<T>>, base: u32, pointer: u32, room: &mut usize) -> Vec<Member<T>> {
    let mut out: Vec<Member<T>> = Vec::new();
    for items in all {
        let mut of = components(items, base, true, pointer, room);
        if of.len() == 1 && of[0].offset == 0 {
            out.append(&mut of);
        } else {
            let suffix = format!("_s_{}", out.len());
            out.push(container(of, 0, false, suffix, pointer, room));
        }
    }
    out
}

/// A member without a name that holds a container.
fn container<T: Clone>(
    members: Vec<Member<T>>,
    offset: u32,
    union: bool,
    suffix: String,
    pointer: u32,
    room: &mut usize,
) -> Member<T> {
    let end = members.iter().map(|m| m.offset.saturating_add(m.len)).max().unwrap_or(1);
    let align = members.iter().map(|m| m.align).max().unwrap_or(1);
    let len = align_up(end, align);
    let made = finish(members, len, union, suffix, pointer, room);
    Member { offset, len: made.len, align: made.align, name: None, ty: Ty::Made(Box::new(made)), bits: None }
}

/// The offsets the members have when each is at its alignment, no more than `pack`, and the length.
fn packed<T>(members: &[Member<T>], union: bool, pack: u32) -> Option<(u32, u32)> {
    let (mut end, mut align) = (0u32, 1);
    for m in members {
        let a = m.align.min(pack).max(1);
        align = align.max(a);
        // the bytes a bitfield is in follow from the unit it is in, which has the alignment of its type
        let at = if union { 0 } else { align_up(end, a) };
        if m.bits.is_none() && at != m.offset {
            return None;
        }
        end = end.max(m.offset.saturating_add(m.len));
    }
    Some((align_up(end.max(1), align), align))
}

/// `DefaultCompositeMember.finalizeDataType` and `CompositeAlignmentHelper.alignComposite`.
fn finish<T: Clone>(
    mut members: Vec<Member<T>>,
    len: u32,
    union: bool,
    suffix: String,
    pointer: u32,
    room: &mut usize,
) -> Layout<T> {
    if union {
        if members.iter().all(|m| m.len < len && align_up(m.len, m.align) < len) {
            members.push(Member {
                offset: 0,
                len,
                align: 1,
                name: Some("_padding_".into()),
                ty: Ty::Bytes(len),
                bits: None,
            });
        }
    } else {
        members = pad(members, pointer, room);
    }
    let padded = members.iter().any(|m| matches!(m.ty, Ty::Padding(_)));
    // of the members without the padding, as Java has it
    // `DataOrganization.getMachineAlignment` of x86-64-win.cspec and x86win.cspec
    let machine = if pointer == 8 { 2 } else { 8 };
    match packed(&members, union, u32::MAX) {
        Some((n, align)) if n == len => return Layout { union, suffix, len, align, packed: true, members },
        Some((n, _)) if align_up(n, machine) == len => {
            return Layout { union, suffix, len, align: machine, packed: true, members };
        }
        _ => {}
    }
    members.retain(|m| !matches!(m.ty, Ty::Padding(_)));
    if !padded && packed(&members, union, 1).is_some_and(|(n, _)| n == len) {
        return Layout { union, suffix, len, align: 1, packed: true, members };
    }
    let align = members.iter().map(|m| m.align).max().unwrap_or(1);
    Layout { union, suffix, len, align, packed: false, members }
}

/// The members with `_padding_` in the room before one that its alignment does not account for.
fn pad<T>(members: Vec<Member<T>>, pointer: u32, room: &mut usize) -> Vec<Member<T>> {
    let (mut out, mut end) = (Vec::with_capacity(members.len()), 0u32);
    for m in members {
        // lean: 256 integers at most: the padding of a longer gap is dropped with the rest (`finish`
        // cannot give the type its length then). Java has no such limit. Upgrade: an array
        if m.offset > align_up(end, m.align) && m.offset - end <= 1024 && *room >= 1024 {
            while end < m.offset {
                // the largest integer up to a pointer that fits at the next offset of its alignment
                // (`getPaddingDataType`)
                // lean: Java also takes integers of 3, 5, 6 and 7 bytes. Upgrade: `int3` and its kin in
                // `gdt::protos`
                let (at, n) = [8u32, 4, 2]
                    .into_iter()
                    .filter(|n| *n <= pointer)
                    .map(|n| (align_up(end, n), n))
                    .find(|(at, n)| at + n <= m.offset)
                    .unwrap_or((end, 1));
                out.push(Member {
                    offset: at,
                    len: n,
                    align: n,
                    name: Some("_padding_".into()),
                    ty: Ty::Padding(n as u8),
                    bits: None,
                });
                *room -= 1;
                end = at + n;
            }
        }
        end = end.max(m.offset.saturating_add(m.len));
        out.push(m);
    }
    out
}

/// The layout of a type of `len` bytes with these members, in the order of its record.
/// `pointer`: the bytes of the program's pointers. `room`: the paddings there may still be.
pub fn layout<T: Clone>(members: Vec<Member<T>>, len: u32, union: bool, pointer: u32, room: &mut usize) -> Layout<T> {
    let members = if union {
        // a member that is not at the start belongs to a structure with the one before it
        let mut all: Vec<Items<T>> = Vec::new();
        for m in members {
            match all.last_mut() {
                Some(last) if m.offset > 0 => last.add(m, 0),
                _ => all.push(Items::one(m)),
            }
        }
        alternatives(all, 0, pointer, room)
    } else {
        let mut items = Items::new();
        members.into_iter().for_each(|m| items.add(m, 0));
        components(items, 0, false, pointer, room)
    };
    finish(members, len, union, String::new(), pointer, room)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn layout(members: Vec<Member<u8>>, len: u32, union: bool) -> Layout<u8> {
        super::layout(members, len, union, 4, &mut 5000)
    }

    fn m(name: &str, offset: u32, len: u32) -> Member<u8> {
        Member { offset, len, align: len.min(8), name: Some(name.into()), ty: Ty::Known(0), bits: None }
    }

    /// (offset, length, name, the made type) of each member
    fn text(l: &Layout<u8>) -> String {
        let of = |x: &Member<u8>| {
            let name = x.name.as_deref().unwrap_or("-");
            let bits = x.bits.map(|b| format!(":{},{}", b.0, b.1)).unwrap_or_default();
            match &x.ty {
                Ty::Made(l) => format!("{}:{}{}({})", x.offset, x.len, l.suffix, text(l)),
                _ => format!("{}:{}:{name}{bits}", x.offset, x.len),
            }
        };
        l.members.iter().map(of).collect::<Vec<_>>().join(" ")
    }

    #[test]
    fn members_over_one_another_are_a_union() {
        // struct { int k; union { int a; struct { short b, c; }; }; int d; }
        let l = layout(vec![m("k", 0, 4), m("a", 4, 4), m("b", 4, 2), m("c", 6, 2), m("d", 8, 4)], 12, false);
        assert_eq!(text(&l), "0:4:k 4:4_u_4(0:4:a 0:4_s_1(0:2:b 2:2:c)) 8:4:d");
        // the structure first: the members after its first are taken into it
        let l = layout(vec![m("b", 0, 2), m("c", 2, 2), m("a", 0, 4), m("d", 4, 4)], 8, false);
        assert_eq!(text(&l), "0:4_u_0(0:4_s_0(0:2:b 2:2:c) 0:4:a) 4:4:d");
        assert!(l.packed && l.align == 4);
    }

    #[test]
    fn padding_is_kept_where_it_gives_the_length() {
        // a table pointer and a base class of 8 bytes before the members (`circle` of the sample)
        let l = layout(vec![m("r_", 8, 4), m("k_", 12, 1)], 16, false);
        assert_eq!((text(&l).as_str(), l.packed), ("0:4:_padding_ 4:4:_padding_ 8:4:r_ 12:1:k_", true));
        // a virtual base after them (`diamond`): it does not, and none is left
        let l = layout(vec![m("d", 16, 4)], 28, false);
        assert_eq!((text(&l).as_str(), l.packed, l.align), ("16:4:d", false, 4));
        // room the alignment accounts for, and a structure packed to 1
        assert_eq!(text(&layout(vec![m("a", 0, 1), m("b", 4, 4)], 8, false)), "0:1:a 4:4:b");
        let l = layout(vec![m("a", 0, 1), m("b", 1, 4)], 5, false);
        assert_eq!((l.packed, l.align), (true, 1));
    }

    #[test]
    fn bitfields_are_in_the_fewest_bytes() {
        let bits = |name: &str, first, n| Member { bits: Some((first, n)), ..m(name, 0, 4) };
        let l = layout(vec![bits("a", 0, 3), bits("b", 3, 5), bits("c", 8, 24), m("tail", 4, 4)], 8, false);
        assert_eq!(text(&l), "0:1:a:0,3 0:1:b:3,5 1:3:c:0,24 4:4:tail");
        assert_eq!(
            text(&layout(vec![bits("a", 0, 3), bits("b", 8, 2)], 4, false)),
            "0:1:a:0,3 0:1:_padding_:3,5 1:1:b:0,2"
        );
    }
}
