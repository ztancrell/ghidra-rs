//! Function Start Search (FunctionStartAnalyzer): the pattern files, their matches, and what a
//! match does.

use super::{Analysis, Image, Section};
use crate::lang::StartSearch;
use crate::sleigh::Sleigh;
use std::collections::{BTreeSet, HashSet};

// x86win_patterns.xml, the two <patternpairs> whose matches are definite function starts.
// Pattern bytes are (value, mask); prepatterns end right before the candidate.
type Pat = &'static [(u8, u8)];
const PRE_FILL: [Pat; 6] = [
    &[(0xcc, 0xff)],
    &[(0xcc, 0xff), (0xcc, 0xff)],
    &[(0x90, 0xff)],
    &[(0xc3, 0xff)],
    &[(0xc9, 0xff), (0xc3, 0xff)],
    &[(0xc2, 0xff), (0, 0x03), (0, 0xff)],
];
const PRE_JMP: [Pat; 2] = [&[(0xe9, 0xff), (0, 0), (0, 0), (0, 0), (0, 0)], &[(0xeb, 0xff), (0, 0)]];
const POST_FILL: [Pat; 19] = [
    &[(0x55, 0xff), (0x8b, 0xff), (0xec, 0xff)],
    &[(0x55, 0xff), (0x89, 0xff), (0xe5, 0xff)],
    &[(0x83, 0xff), (0xec, 0xff), (0x00, 0x83)],
    &[
        (0x6a, 0xff),
        (0xff, 0xff),
        (0x68, 0xff),
        (0, 0),
        (0, 0),
        (0, 0),
        (0, 0),
        (0x64, 0xff),
        (0xa1, 0xff),
        (0, 0xff),
        (0, 0xff),
        (0, 0xff),
        (0, 0xff),
    ],
    &[(0x56, 0xff), (0x8b, 0xff), (0xf1, 0xff)],
    &[(0xb8, 0xff), (0, 0), (0, 0), (0, 0), (0, 0), (0xe8, 0xff)],
    &[(0x8b, 0xff), (0xff, 0xff), (0x55, 0xff), (0x8b, 0xff), (0xec, 0xff)],
    &[(0x53, 0xff), (0x8b, 0xff), (0xd8, 0xfc)],
    &[(0x53, 0xff), (0x56, 0xff), (0x57, 0xff)],
    &[(0x53, 0xff), (0x55, 0xff), (0x56, 0xff)],
    &[(0x53, 0xff), (0x56, 0xff), (0x51, 0xff)],
    &[(0x53, 0xff), (0x56, 0xff), (0x8b, 0xff), (0xf2, 0xff)],
    &[(0x53, 0xff), (0x56, 0xff), (0x8b, 0xff), (0xd8, 0xff)],
    &[(0x53, 0xff), (0x56, 0xff), (0x8b, 0xff), (0xf1, 0xff)],
    &[(0x53, 0xff), (0x56, 0xff), (0x8b, 0xff), (0xda, 0xff)],
    &[(0x53, 0xff), (0x56, 0xff), (0x8b, 0xff), (0xf0, 0xff)],
    &[(0x56, 0xff), (0x57, 0xff), (0x8b, 0xff), (0xf9, 0xff)],
    &[(0x56, 0xff), (0x57, 0xff), (0x8b, 0xff), (0xf1, 0xff)],
    &[(0x55, 0xff), (0x57, 0xff), (0x56, 0xff), (0x53, 0xff)],
];
const POST_JMP: [Pat; 4] = [POST_FILL[0], POST_FILL[4], POST_FILL[5], POST_FILL[6]];
// x86win_patterns.xml, the two <patternpairs> of <possiblefuncstart/>: `PUSH imm8 : PUSH imm32 :
// CALL` after `CC` filler, and (`after="defined"`) `PUSH reg : MOV reg,[ESP + small]` after
// filler, a return or a jump.
const PRE_CC: [Pat; 3] = [&[(0xcc, 0xff); 2], &[(0xcc, 0xff); 3], &[(0xcc, 0xff); 4]];
const POST_PUSH_CALL: [Pat; 1] = [&[(0x6a, 0xff), (0, 0), (0x68, 0xff), (0, 0), (0, 0), (0, 0), (0, 0), (0xe8, 0xff)]];
const PRE_DEFINED: [Pat; 8] =
    [PRE_FILL[0], PRE_FILL[1], PRE_FILL[2], PRE_FILL[3], PRE_FILL[4], PRE_FILL[5], PRE_JMP[0], PRE_JMP[1]];
const POST_PUSH_MOV: [Pat; 1] = [&[(0x50, 0xf8), (0x8b, 0xff), (0x44, 0xc7), (0x24, 0x3f), (0x00, 0xe3)]];

/// What one search of Function Start Search found (FunctionStartAnalyzer's `funcResult`,
/// `potentialFuncResult` and `disassemResult`, FunctionStartAnalyzer.java:86-89).
#[derive(Default, Debug, PartialEq, Eq)]
pub(super) struct StartHits {
    /// `<funcstart/>` matches to make a function at
    pub(super) funcs: BTreeSet<u64>,
    /// `<possiblefuncstart/>` matches, for the delayed creator; none is in `funcs`
    pub(super) possible: BTreeSet<u64>,
    /// the matches of both at undefined bytes: to disassemble
    pub(super) disassemble: BTreeSet<u64>,
    /// every accepted match outside defined data, taken or not (`codeLocations`,
    /// FunctionStartAnalyzer.java:178-182, 305, 322): `Analysis::protected`
    pub(super) protected: BTreeSet<u64>,
}

pub(super) fn matches(bytes: &[u8], pat: &[(u8, u8)]) -> bool {
    bytes.len() >= pat.len() && pat.iter().zip(bytes).all(|(&(v, m), &b)| b & m == v & m)
}

/// The labelled `<pattern>`s of x86win_patterns.xml (lines 94-156): the `<data>`, the `label`
/// of its `<funcstart>` and its `noreturn`. The last two have `validcode="function"`.
const START_LABELS: [(&str, &str, bool); 7] = [
    (
        "0x518d4c24042bc81bc0f7d023c88bc42500f0ffff3bc8720a8bc159948b00890424c32d001000008500ebe9",
        "__alloca_probe",
        false,
    ),
    ("0x518d4c24082bc883e10f03c11bc90bc159e9........", "__alloca_probe_16", false),
    ("0x518d4c24082bc883e10703c11bc90bc159e9........", "__alloca_probe_8", false),
    ("0x8b4df4 0x64890d 0x00000000 0x59 0x5f 0x5f 0x5e 0x5b 0x8be5 0x5d 0x51 0xc3", "__EH_epilog3", false),
    ("0x8b4df0 0x64890d 0x00000000 0x59 0x5f 0x5f 0x5e 0x5b 0x8be5 0x5d 0x51 0xc3", "__SEH_epilog4", false),
    ("0xcc", "__break", true),
    ("0x3b 0x0d 0x.. 0x.. 0x.. 0x.. 0x75 0x01 0xc3 0xe9", "__security_check_cookie", false),
];

/// The label the Function Start analyzer gives the function at `a` and whether it marks it as
/// not returning (`FunctionStartAction.applyActionToSet` and `setFunctionLabel`,
/// FunctionStartAnalyzer.java:288-366): the first labelled pattern of x86win_patterns.xml whose
/// bytes are at `a`. The label is made primary there (java:363-368), so it stays the function's
/// name when Function ID adds its own as a second label (`ApplyFidEntriesCommand`,
/// ApplyFidEntriesCommand.java:479-483).
// lean: for the entry of a function there is at the end of the analysis. Java applies a label
// where its search comes by, at code in no function too, and the five patterns without
// `validcode="function"` are function starts as well; `start_hits_x86` does not search them,
// and the `noreturn` of `__break` does not reach the flow of its callers.
// Upgrade: the labelled patterns in `start_hits_x86`, their labels and `noreturn` in `Analysis`.
pub(crate) fn start_label(img: &Image, a: u64) -> Option<(&'static str, bool)> {
    if !matches!(img.lang.start_search, StartSearch::X86Win) {
        return None;
    }
    let s = img.block_of(a).filter(|s| s.exec)?;
    start_label_at(s.data.get((a - s.addr) as usize..)?)
}

/// A labelled start pattern: its bytes (value, mask), its label and its `noreturn`.
type LabelPattern = (Vec<(u8, u8)>, &'static str, bool);

/// `start_label` on the bytes at an address.
fn start_label_at(bytes: &[u8]) -> Option<(&'static str, bool)> {
    static PATTERNS: std::sync::OnceLock<Vec<LabelPattern>> = std::sync::OnceLock::new();
    let patterns = PATTERNS.get_or_init(|| {
        START_LABELS.iter().filter_map(|&(data, label, noreturn)| Some((ditted(data).ok()?, label, noreturn))).collect()
    });
    // lean: `__break` (one `CC`, `validcode="function"`) is not applied. Java labels a function
    // of one INT3 only where it was a function when the analyzer came by: 2 of the 5 of mercs2
    // (0x407653, 0x41509e), which this end-state rule cannot tell from the other 3.
    // Upgrade: with the patterns in `start_hits_x86`, the potential matches Java keeps
    // (FunctionStartAnalyzer.java:236-242).
    let hit = patterns.iter().find(|(p, ..)| matches(bytes, p)).map(|&(_, label, noreturn)| (label, noreturn));
    hit.filter(|h| h.0 != "__break")
}

/// PatternPairSet.createFinalPatterns: a prepattern/postpattern pair of `<patternpairs
/// totalbits="32" postbits="16">` is a pattern only when the postpattern has 16 fixed bits and
/// both together 32 (`getNumFixedBits`); e.g. `CC` + `SUB ESP,small` (8 + 19 bits) is none.
/// True when such a pair matches with the postpattern at `d[o]`.
fn pair_hit(d: &[u8], o: usize, pres: &[Pat], posts: &[Pat]) -> bool {
    let bits = |p: Pat| p.iter().map(|&(_, m)| m.count_ones()).sum::<u32>();
    pres.iter().filter(|p| o >= p.len() && matches(&d[o - p.len()..o], p)).any(|&pre| {
        posts.iter().any(|&post| bits(post) >= 16 && bits(pre) + bits(post) >= 32 && matches(&d[o..], post))
    })
}

/// x86-64gcc_patterns.xml, the pattern file of x86:LE:64 with the gcc compiler spec
/// (patternconstraints.xml), read as Java reads it.
const GCC64_PATTERNS: &str = include_str!("../../../../Ghidra/Processors/x86/data/patterns/x86-64gcc_patterns.xml");

/// The function start patterns of ghidra-allegrex (`rust/processors/Allegrex/NOTICE`), read as
/// data at build time
pub(crate) const ALLEGREX_PATTERNS: &str =
    include_str!("../../../processors/Allegrex/data/patterns/Allegrex_patterns.xml");

/// The function start patterns of PowerPC:BE:*:* (patternconstraints.xml), read as data at build time
pub(crate) const PPC_BE_PATTERNS: &str =
    include_str!("../../../../Ghidra/Processors/PowerPC/data/patterns/PPC_BE_patterns.xml");

/// What a pattern of a Function Start Search file does where it matches (FunctionStartAnalyzer's
/// match actions): `<funcstart/>`, `<funcstart after="defined" .../>`, `<codeboundary/>`,
/// `<possiblefuncstart/>`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum StartAct {
    Func,
    FuncAfterDefined,
    Boundary,
    PossibleFunc,
    /// `<possiblefuncstart after="defined" .../>` (AARCH64_LE_patterns.xml)
    PossibleFuncAfterDefined,
    /// no action: the patterns of aarch64-pltThunks.xml, which their analyzer applies itself
    Nothing,
}

/// The actions of one pattern, in the file's order: an optional `<codeboundary/>`, then at most
/// one `<funcstart/>` or `<possiblefuncstart/>` with its attributes
/// (FunctionStartAction.restoreXmlAttributes, FunctionStartAnalyzer.java:564-679).
#[derive(Clone, Copy, Debug)]
pub(super) struct StartActs {
    pub(super) kind: StartAct,
    /// a `<codeboundary/>` stands before the function action
    pub(super) boundary: bool,
    /// `validcode="N"`: that many instructions must decode in a row from the match
    /// (validCodeMin, and validCodeMax with it); 0 for none
    pub(super) validcode: u32,
    /// `validcode="function"`: only at the entry of a function (validFunction)
    pub(super) valid_function: bool,
    /// `thunk="true"`: the function there becomes a thunk (isThunk)
    pub(super) thunk: bool,
    /// `after="data"`, `"ptr"` or `"function"` (checkAfterName); `"defined"` is in `kind`
    pub(super) after: After,
    /// `validcodemax="N"`: how many instructions the validity check looks at; 0: `validcode`
    pub(super) validcode_max: u32,
    /// `<align mark="0" bits="N"/>`: the match lies at a multiple of 2^N (ARM_LE_patterns.xml)
    pub(super) align: u32,
    /// `<setcontext name=".." value="N"/>`: the context a match is disassembled with (ARM's
    /// TMode, `lang::Language::mode_bit`)
    pub(super) setcontext: Option<u32>,
}

/// The `after` of a function action that is not `"defined"` (FunctionStartAction.checkAfterName).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub(super) enum After {
    #[default]
    None,
    Data,
    Ptr,
    Function,
}

/// AARCH64_LE_patterns.xml, the pattern file of AARCH64:*:64:* (patternconstraints.xml), read as
/// data at build time
pub(crate) const AARCH64_PATTERNS: &str =
    include_str!("../../../../Ghidra/Processors/AARCH64/data/patterns/AARCH64_LE_patterns.xml");

/// A `<patternpairs>` set (prepatterns end right before the candidate), or a `<pattern>`: no
/// prepatterns and no bit counts.
#[derive(Debug)]
pub(super) struct StartSet {
    pub(super) total: u32,
    pub(super) post: u32,
    pub(super) pres: Vec<Vec<(u8, u8)>>,
    pub(super) posts: Vec<Vec<(u8, u8)>>,
    pub(super) act: StartActs,
}

impl StartSet {
    /// PatternPairSet.createFinalPatterns (PatternPairSet.java:73-91): a prepattern and a
    /// postpattern make a pattern when the postpattern has `post` fixed bits and both `total`.
    pub(super) fn hit(&self, d: &[u8], o: usize) -> bool {
        let bits = |p: &[(u8, u8)]| p.iter().map(|&(_, m)| m.count_ones()).sum::<u32>();
        let posts = || self.posts.iter().filter(|p| matches(&d[o..], p) && bits(p) >= self.post);
        if self.pres.is_empty() {
            return posts().next().is_some();
        }
        self.pres
            .iter()
            .filter(|p| o >= p.len() && matches(&d[o - p.len()..o], p))
            .any(|pre| posts().any(|post| bits(pre) + bits(post) >= self.total))
    }
}

/// DittedBitSequence.initFromDittedStringData (DittedBitSequence.java:365-460): words of hex
/// digits after `0x`, or of bits; a `.` is a nibble or a bit that is not tested.
fn ditted(text: &str) -> Result<Vec<(u8, u8)>, String> {
    let bad = || format!("bad ditted bit sequence: {text}");
    let mut out = Vec::new();
    for word in text.split_whitespace() {
        let (digits, width) = match word.strip_prefix("0x") {
            Some(hex) => (hex, 4),
            None => (word, 1),
        };
        let per_byte = 8 / width;
        if digits.len() % per_byte != 0 {
            return Err(bad());
        }
        for chunk in digits.as_bytes().chunks(per_byte) {
            let (mut value, mut mask) = (0u8, 0u8);
            for &c in chunk {
                let (v, m) = match c {
                    b'.' => (0, 0),
                    _ => ((c as char).to_digit(1 << width).ok_or_else(bad)? as u8, (1u8 << width) - 1),
                };
                (value, mask) = (value << width | v, mask << width | m);
            }
            out.push((value, mask));
        }
    }
    Ok(out)
}

/// Pattern.readPatterns on a pattern file: its `<patternpairs>` and `<pattern>` elements. An
/// action or a rule other than the three of `StartAct` is an error (not ported).
pub(super) fn start_patterns(xml: &str) -> Result<Vec<StartSet>, String> {
    // without the comments
    let mut text = String::new();
    let mut rest = xml;
    while let Some((before, after)) = rest.split_once("<!--") {
        text.push_str(before);
        rest = after.split_once("-->").ok_or("pattern file: a comment does not end")?.1;
    }
    text.push_str(rest);
    // a `#` starts a comment to the end of its line (aarch64-pltThunks.xml)
    let datas = |s: &str| -> Result<Vec<Vec<(u8, u8)>>, String> {
        s.split("<data>")
            .skip(1)
            .map(|d| {
                let d = d.split_once("</data>").map_or(d, |(d, _)| d);
                ditted(&d.lines().map(|l| l.split_once('#').map_or(l, |(l, _)| l)).collect::<Vec<_>>().join(" "))
            })
            .collect()
    };
    let attr = |tag: &str, name: &str| -> Option<u32> {
        tag.split_once(&format!("{name}=\""))?.1.split_once('"')?.0.parse().ok()
    };
    let act = |s: &str| -> Result<StartActs, String> {
        let tags: Vec<&str> = s.split('<').skip(1).filter(|t| !t.starts_with("data>") && !t.starts_with('/')).collect();
        let bad = || format!("pattern file: not ported: the actions {tags:?}");
        let boundary = tags.iter().any(|t| t.starts_with("codeboundary"));
        // `<align>` and `<setcontext>` are rules of the match, read below
        let rule = |t: &&str| ["codeboundary", "align", "setcontext"].iter().any(|r| t.starts_with(r));
        let funcs: Vec<&str> = tags.iter().copied().filter(|t| !rule(t)).collect();
        let mut acts = StartActs {
            kind: if boundary { StartAct::Boundary } else { StartAct::Nothing },
            boundary,
            validcode: 0,
            valid_function: false,
            thunk: false,
            after: After::None,
            validcode_max: 0,
            align: 0,
            setcontext: None,
        };
        for t in &tags {
            if t.starts_with("align") {
                acts.align = attr(t, "bits").ok_or_else(bad)?;
            } else if t.starts_with("setcontext") {
                acts.setcontext = Some(attr(t, "value").ok_or_else(bad)?);
            }
        }
        let tag = match funcs.as_slice() {
            [] => return Ok(acts),
            [t] => t.trim_end().trim_end_matches('>').trim_end().trim_end_matches('/'),
            _ => return Err(bad()),
        };
        let (name, attrs) = tag.split_once(char::is_whitespace).unwrap_or((tag, ""));
        let mut after = false;
        for kv in attrs.split_whitespace() {
            let (k, v) = kv.split_once('=').ok_or_else(bad)?;
            match (k, v.trim_matches('"')) {
                ("after", "defined") => after = true,
                // ARM_LE_patterns.xml
                ("after", "data") => acts.after = After::Data,
                ("after", "ptr") => acts.after = After::Ptr,
                ("after", "function") => acts.after = After::Function,
                ("validcodemax", n) => acts.validcode_max = n.parse().map_err(|_| bad())?,
                ("validcode", "function") => acts.valid_function = true,
                ("validcode", n) => acts.validcode = n.parse().map_err(|_| bad())?,
                // the default (FunctionStartAnalyzer.java:209)
                ("contiguous", "true") => {}
                ("thunk", _) => acts.thunk = true,
                // PPC_BE_patterns.xml: the label of a `<possiblefuncstart/>` with
                // `validcode="function"`; not applied (`start_search_mips`)
                ("label", _) => {}
                _ => return Err(bad()),
            }
        }
        acts.kind = match (name, after) {
            ("funcstart", false) => StartAct::Func,
            ("funcstart", true) => StartAct::FuncAfterDefined,
            ("possiblefuncstart", false) => StartAct::PossibleFunc,
            ("possiblefuncstart", true) => StartAct::PossibleFuncAfterDefined,
            _ => return Err(bad()),
        };
        Ok(acts)
    };
    let mut sets = Vec::new();
    let mut rest = text.as_str();
    loop {
        let pairs = rest.find("<patternpairs");
        let single = rest.find("<pattern>");
        match (pairs, single) {
            (Some(p), s) if s.is_none_or(|s| p < s) => {
                let (block, after) =
                    rest[p..].split_once("</patternpairs>").ok_or("pattern file: <patternpairs> does not end")?;
                let head = block.split_once('>').map_or("", |(h, _)| h);
                let (pre, post) = block.split_once("<postpatterns>").ok_or("pattern file: no <postpatterns>")?;
                let post = post.split_once("</postpatterns>").map_or(post, |(p, _)| p);
                sets.push(StartSet {
                    total: attr(head, "totalbits").ok_or("pattern file: no totalbits")?,
                    post: attr(head, "postbits").ok_or("pattern file: no postbits")?,
                    pres: datas(pre)?,
                    posts: datas(post)?,
                    act: act(post)?,
                });
                rest = after;
            }
            (_, Some(s)) => {
                let (block, after) =
                    rest[s + 9..].split_once("</pattern>").ok_or("pattern file: <pattern> does not end")?;
                sets.push(StartSet { total: 0, post: 0, pres: Vec::new(), posts: datas(block)?, act: act(block)? });
                rest = after;
            }
            _ => return Ok(sets),
        }
    }
}

impl Analysis {
    /// Function Start Search on x86-64 with the gcc compiler spec (FunctionStartAnalyzer with
    /// x86-64gcc_patterns.xml), at undefined bytes, as `start_search`: a `<funcstart/>` pair
    /// makes a function and disassembles it (FunctionStartAction.applyActionToSet, an undefined
    /// code unit), the `ENDBR64` pair of `<codeboundary/>` disassembles only
    /// (CodeBoundaryAction.apply).
    // ponytail: the `<funcstart after="defined" .../>` patterns are not applied: their matches
    // at undefined bytes right after something defined (or at a block's start) are counted in
    // a warning (`start_after_defined`). Upgrade: checkAfterName with its reference tests and
    // `validcode` (PseudoDisassembler.checkValidSubroutine with an instruction limit),
    // FunctionStartAnalyzer.java:214-283, 337-383. Nor is a match at an instruction outside
    // every function (checkAlreadyInFunctionAbove).
    pub(super) fn start_search_gcc64(
        &mut self,
        img: &Image,
        sl: &Sleigh,
        p: &mut crate::sleigh::Parse,
        owner: &mut [u8],
        queue: &mut Vec<u64>,
    ) -> Result<(), String> {
        let sets = start_patterns(GCC64_PATTERNS)?;
        loop {
            let mut changed = false;
            self.start_after_defined.clear();
            for sec in img.sections.iter().filter(|s| s.exec) {
                let d = &sec.data;
                for o in 0..d.len() {
                    let a = sec.addr + o as u64;
                    let at = (a - self.code_lo) as usize;
                    if owner[at] == 3 || img.in_header(a) {
                        continue;
                    }
                    let Some(set) = sets.iter().find(|s| s.hit(d, o)) else { continue };
                    // `codeLocations`, also at code
                    if set.act.boundary || set.act.kind == StartAct::Func {
                        self.protected.insert(a);
                    }
                    if owner[at] != 0 {
                        continue;
                    }
                    match set.act.kind {
                        StartAct::FuncAfterDefined => {
                            if o == 0 || owner[at - 1] != 0 {
                                self.start_after_defined.insert(a);
                            }
                            continue;
                        }
                        StartAct::Func => drop(self.funcs.insert(a)),
                        // none in x86-64gcc_patterns.xml
                        StartAct::Boundary
                        | StartAct::PossibleFunc
                        | StartAct::PossibleFuncAfterDefined
                        | StartAct::Nothing => {}
                    }
                    queue.push(a);
                    self.descend(img, sl, p, owner, queue, &mut Vec::new());
                    changed |= owner[at] != 0;
                }
            }
            if !changed {
                return Ok(());
            }
        }
    }

    /// The search of FunctionStartAnalyzer.added (FunctionStartAnalyzer.java:795-833) over
    /// `addrs` with AARCH64_LE_patterns.xml (`sets`), at instruction alignment (applyActionToSet
    /// refuses another address, and nothing disassembles there). Every pattern that matches
    /// applies its actions in order: `<codeboundary/>` schedules undefined bytes for
    /// disassembly (CodeBoundaryAction.apply); the function action goes through
    /// checkPreRequisites (`validcode="function"`: a function there, else nothing;
    /// `after="defined"`: `after_defined`; `validcode="N"`: `valid_code_run`) and
    /// applyActionToSet (undefined bytes: disassemble and take; an instruction in no function:
    /// take unless `in_function_above`; in a function: nothing). `pure_data`: as
    /// `start_hits_x86`.
    // lean: `thunk="true"` is applied by `pattern_thunk` when the function is made
    #[allow(clippy::too_many_arguments)]
    pub(super) fn start_hits_aarch64(
        &self,
        img: &Image,
        sl: &Sleigh,
        p: &mut crate::sleigh::Parse,
        owner: &[u8],
        sets: &[StartSet],
        addrs: impl Iterator<Item = u64>,
        pure_data: &HashSet<u64>,
    ) -> StartHits {
        let mut flows: HashSet<u64> = self.tables.values().flatten().copied().collect();
        for i in self.insns.values() {
            flows.extend(i.target);
            flows.extend(self.computed_target(i));
            flows.extend(&i.rw);
        }
        let mut hits = StartHits::default();
        // GCC Exception Handlers' INDIRECTION references, from `.eh_frame_hdr`'s table to each
        // function it lists (FdeTable.java:163-166): a flow type, so a match at code an FDE
        // started is "already in a function above" (checkAlreadyInFunctionAbove) until a
        // function is made right before it
        flows.extend(self.frame_refs.iter().filter(|r| r.2).map(|r| r.1));
        for a in addrs.filter(|&a| a >= self.code_lo && a < self.code_hi && a.is_multiple_of(4)) {
            let Some(s) = img.block_of(a).filter(|s| s.exec && !img.in_header(a)) else { continue };
            let (d, o) = (&s.data, (a - s.addr) as usize);
            let state = owner[(a - self.code_lo) as usize];
            for set in sets.iter().filter(|x| x.hit(d, o)) {
                if set.act.boundary && state != 3 {
                    hits.protected.insert(a);
                }
                if set.act.boundary && state == 0 {
                    hits.disassemble.insert(a);
                }
                let (possible, after) = match set.act.kind {
                    StartAct::Func => (false, false),
                    StartAct::FuncAfterDefined => (false, true),
                    StartAct::PossibleFunc => (true, false),
                    StartAct::PossibleFuncAfterDefined => (true, true),
                    StartAct::Boundary | StartAct::Nothing => continue,
                };
                // checkPreRequisites; at a function (`validcode="function"`) nothing is taken
                if set.act.valid_function && !self.bodies.contains_key(&a)
                    || after && !self.after_defined(img, owner, a, &flows, pure_data)
                    || set.act.validcode > 0
                        && self
                            .valid_code_run(img, sl, p, owner, a, set.act.validcode)
                            .is_none_or(|n| n < set.act.validcode)
                {
                    continue;
                }
                if state != 3 {
                    hits.protected.insert(a);
                }
                if set.act.valid_function {
                    continue;
                }
                let take = match state {
                    0 => {
                        hits.disassemble.insert(a);
                        true
                    }
                    1 => !self.body_owner.contains_key(&a) && !self.in_function_above(owner, a, &flows),
                    _ => false,
                };
                if take {
                    let set = if possible { &mut hits.possible } else { &mut hits.funcs };
                    set.insert(a);
                }
            }
        }
        // potentialFuncResult.subtract(funcResult)
        hits.possible.retain(|a| !hits.funcs.contains(a));
        hits
    }

    /// Function Start Search on MIPS, with ghidra-allegrex's `Allegrex_patterns.xml`, and on
    /// PowerPC, with `PPC_BE_patterns.xml` (`xml`)
    /// (FunctionStartAnalyzer.added): one search of the executable blocks at instruction
    /// alignment. A `<funcstart/>` match at undefined bytes is disassembled and made a function;
    /// a `<possiblefuncstart/>` match there is disassembled (after the others, as Java does at
    /// DISASSEMBLY priority) and left to the delayed task (`possible_starts`).
    /// PowerPC: a `<possiblefuncstart/>` match at an instruction in no function is a possible
    /// start too, unless `in_function_above` (applyActionToSet, FunctionStartAnalyzer.java:
    /// 296-323).
    // lean: on MIPS a match at an instruction outside every function makes no function (Java:
    // unless checkAlreadyInFunctionAbove). Upgrade: the check there too, measured on its samples
    pub(super) fn start_search_mips(
        &mut self,
        xml: &str,
        img: &Image,
        sl: &Sleigh,
        p: &mut crate::sleigh::Parse,
        owner: &mut [u8],
        queue: &mut Vec<u64>,
    ) -> Result<(), String> {
        let sets = start_patterns(xml)?;
        let (mut starts, mut possible) = (Vec::new(), Vec::new());
        // what a reference that is no plain data reference comes to (`in_function_above`): the
        // flows, the READ and WRITE destinations and the locations of `.eh_frame_hdr`'s table
        let mut flows: HashSet<u64> = HashSet::new();
        if img.lang.pairs_in_code {
            flows.extend(self.tables.values().flatten());
            for i in self.insns.values() {
                flows.extend(i.target);
                flows.extend(self.computed_target(i));
                flows.extend(&i.rw);
            }
            flows.extend(self.frame_refs.iter().filter(|r| r.2).map(|r| r.1));
        }
        for sec in img.sections.iter().filter(|s| s.exec) {
            for o in (0..sec.data.len()).step_by(4) {
                let a = sec.addr + o as u64;
                let covered = owner[(a - self.code_lo) as usize];
                if covered == 3 {
                    continue;
                }
                // the first pattern that matches gives the start; CodeBoundaryAction.apply protects
                // the address of any that has it, whatever else that asks for
                let mut act = None;
                for set in sets.iter().filter(|s| s.hit(&sec.data, o)) {
                    if set.act.boundary {
                        self.protected.insert(a);
                    }
                    act = act.or(Some(set.act));
                }
                // `codeLocations`, also at code
                if let Some(StartActs {
                    kind: StartAct::Func | StartAct::PossibleFunc,
                    thunk,
                    validcode,
                    valid_function,
                    ..
                }) = act
                {
                    if !thunk && validcode == 0 && !valid_function {
                        self.protected.insert(a);
                    }
                }
                if covered != 0 && !(img.lang.pairs_in_code && covered == 1) {
                    continue;
                }
                match (covered, act) {
                    // PPC_BE_patterns.xml: `thunk`, `validcode`, and `after="defined"` on a
                    // `<possiblefuncstart/>`, are not applied
                    (_, Some(StartActs { thunk: true, .. }))
                    | (_, Some(StartActs { validcode: 1.., .. }))
                    | (_, Some(StartActs { valid_function: true, .. })) => {}
                    (0, Some(StartActs { kind: StartAct::Func, .. })) => starts.push(a),
                    (0, Some(StartActs { kind: StartAct::PossibleFunc, .. })) => possible.push(a),
                    (1, Some(StartActs { kind: StartAct::PossibleFunc, .. }))
                        if !self.body_owner.contains_key(&a) && !self.in_function_above(owner, a, &flows) =>
                    {
                        possible.push(a)
                    }
                    _ => {}
                }
            }
        }
        for &a in &starts {
            self.funcs.insert(a);
            queue.push(a);
            self.descend(img, sl, p, owner, queue, &mut Vec::new());
        }
        for &a in &possible {
            queue.push(a);
            self.descend(img, sl, p, owner, queue, &mut Vec::new());
        }
        self.possible_starts = possible.into_iter().collect();
        Ok(())
    }

    /// `Listing.getInstructionContaining`, from the bytes' owners: the instruction that holds `a`.
    pub(super) fn instruction_containing(&self, owner: &[u8], a: u64) -> Option<u64> {
        if a < self.code_lo || a >= self.code_hi {
            return None;
        }
        let mut o = (a - self.code_lo) as usize;
        while o > 0 && owner[o] == 2 {
            o -= 1;
        }
        (owner[o] == 1).then(|| self.code_lo + o as u64)
    }

    /// FunctionStartAction.checkAlreadyInFunctionAbove (FunctionStartAnalyzer.java:475-530).
    /// With a function right above (holding the byte before `a`): whether `a` is in that same
    /// function. Without one: whether the instruction before falls through to `a`, or a
    /// reference that is not a plain data reference comes to `a` (`flows`: every flow, READ and
    /// WRITE destination).
    pub(super) fn in_function_above(&self, owner: &[u8], a: u64, flows: &HashSet<u64>) -> bool {
        let before = a.checked_sub(1).and_then(|b| self.instruction_containing(owner, b));
        if let Some(above) = before.and_then(|b| self.body_owner.get(&b)) {
            return self.body_owner.get(&a) == Some(above);
        }
        let falls = |b: u64| {
            self.insns.get(&b).is_some_and(|i| i.falls_through() && !self.call_return(b, i) && b + i.len as u64 == a)
        };
        before.is_some_and(falls) || flows.contains(&a)
    }

    /// FunctionStartAction.checkAfterName for `after="defined"` (FunctionStartAnalyzer.java:
    /// 392-447): `a` starts its block, or an instruction holds the byte before (and `a` is not
    /// in the function above), or defined data does (here: the bytes of a switch table), or
    /// only plain data references come to `a` (`pure_data`: their destinations).
    pub(super) fn after_defined(
        &self,
        img: &Image,
        owner: &[u8],
        a: u64,
        flows: &HashSet<u64>,
        pure_data: &HashSet<u64>,
    ) -> bool {
        if img.block_of(a).is_none_or(|s| s.addr == a) {
            return true;
        }
        if self.instruction_containing(owner, a - 1).is_some() {
            return !self.in_function_above(owner, a, flows);
        }
        let data = a > self.code_lo && owner.get((a - 1 - self.code_lo) as usize) == Some(&3);
        data || pure_data.contains(&a) && !flows.contains(&a)
    }

    /// The destinations of the plain data references (pureDataReferencesOnly,
    /// FunctionStartAnalyzer.java:457-473): of the instructions' constants that are no READ or
    /// WRITE, and of the pointers of the address tables.
    // lean: Java's references here are those its Reference, Data Reference and constant
    // analyzers made by then; these are the constants the local fold sees. Upgrade: a reference
    // store kept by the analyzers of the queue
    pub(super) fn pure_data_refs(&self) -> HashSet<u64> {
        let mut refs: HashSet<u64> = self.table_slots.values().copied().collect();
        for i in self.insns.values() {
            refs.extend(i.refs.iter().filter(|r| !i.rw.contains(r)));
            refs.extend(&i.code_imms);
        }
        refs
    }

    /// The search of FunctionStartAnalyzer.added (FunctionStartAnalyzer.java:795-812) over
    /// `addrs`, with the four `<patternpairs>` of x86win_patterns.xml: each match goes through
    /// its action's prerequisite (checkAfterName) and applyActionToSet
    /// (FunctionStartAnalyzer.java:288-325). A match at undefined bytes is to be disassembled;
    /// a match at an instruction in no function is taken unless `in_function_above`; a match
    /// inside an instruction or in a function does nothing. `pure_data`: `pure_data_refs`, or
    /// none where no analyzer has made a data reference yet.
    // lean: the other patterns of the file are not searched: `<funcstart after="data"/>`, the
    // labelled starts (`__alloca_probe`, `__EH_epilog3`, ...) and `validcode="function"`.
    // Upgrade: read the file with `start_patterns` and port those attributes
    pub(super) fn start_hits_x86(
        &self,
        img: &Image,
        owner: &[u8],
        addrs: impl Iterator<Item = u64>,
        pure_data: &HashSet<u64>,
    ) -> StartHits {
        let mut flows: HashSet<u64> = self.tables.values().flatten().copied().collect();
        for i in self.insns.values() {
            flows.extend(i.target);
            flows.extend(self.computed_target(i));
            flows.extend(&i.rw);
        }
        let mut hits = StartHits::default();
        let mut sec: Option<&Section> = None;
        for a in addrs.filter(|&a| a >= self.code_lo && a < self.code_hi) {
            if sec.is_none_or(|s| a < s.addr || ((a - s.addr) as usize) >= s.data.len()) {
                sec = img.block_of(a);
            }
            let Some(s) = sec.filter(|s| s.exec) else { continue };
            let (d, o) = (&s.data, (a - s.addr) as usize);
            let func = pair_hit(d, o, &PRE_FILL, &POST_FILL) || pair_hit(d, o, &PRE_JMP, &POST_JMP);
            let possible = pair_hit(d, o, &PRE_CC, &POST_PUSH_CALL)
                || pair_hit(d, o, &PRE_DEFINED, &POST_PUSH_MOV) && self.after_defined(img, owner, a, &flows, pure_data);
            if !func && !possible {
                continue;
            }
            let state = owner[(a - self.code_lo) as usize];
            if state != 3 {
                hits.protected.insert(a);
            }
            let take = match state {
                0 => hits.disassemble.insert(a),
                1 => !self.body_owner.contains_key(&a) && !self.in_function_above(owner, a, &flows),
                _ => false,
            };
            if take {
                // potentialFuncResult.subtract(funcResult)
                let set = if func { &mut hits.funcs } else { &mut hits.possible };
                set.insert(a);
            }
        }
        hits
    }

    /// What FunctionStartAnalyzer.added does with its search's results
    /// (FunctionStartAnalyzer.java:814-840): the function starts are disassembled now and made
    /// functions (by the caller's CreateFunctionCmd), the possible starts are disassembled
    /// after them and left in `possible_starts` for the delayed creator. With `sweep`, the
    /// function starts at undefined bytes are left to `start_search`, which runs in between.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn start_apply(
        &mut self,
        img: &Image,
        sl: &Sleigh,
        p: &mut crate::sleigh::Parse,
        owner: &mut [u8],
        queue: &mut Vec<u64>,
        hits: StartHits,
        sweep: bool,
    ) {
        self.protected.extend(&hits.protected);
        for &a in &hits.funcs {
            let undefined = hits.disassemble.contains(&a);
            if !(undefined && sweep) {
                self.funcs.insert(a);
            }
            if undefined && !sweep {
                queue.push(a);
            }
        }
        self.descend(img, sl, p, owner, queue, &mut Vec::new());
        if sweep {
            self.start_search(img, sl, p, owner, queue);
        }
        queue.extend(hits.disassemble.iter().filter(|a| !hits.funcs.contains(a)));
        self.descend(img, sl, p, owner, queue, &mut Vec::new());
        self.possible_starts = hits.possible;
    }

    /// Function Start Search: functions at prologue patterns in bytes no code covers yet, each
    /// disassembled when found; again while a sweep finds one.
    pub(super) fn start_search(
        &mut self,
        img: &Image,
        sl: &Sleigh,
        p: &mut crate::sleigh::Parse,
        owner: &mut [u8],
        queue: &mut Vec<u64>,
    ) {
        loop {
            let before = self.funcs.len();
            for sec in img.sections.iter().filter(|s| s.exec) {
                let d = &sec.data;
                for o in 1..d.len() {
                    let a = sec.addr + o as u64;
                    if owner[(a - self.code_lo) as usize] != 0 {
                        continue;
                    }
                    if pair_hit(d, o, &PRE_FILL, &POST_FILL) || pair_hit(d, o, &PRE_JMP, &POST_JMP) {
                        self.funcs.insert(a);
                        self.protected.insert(a);
                        queue.push(a);
                        self.descend(img, sl, p, owner, queue, &mut Vec::new());
                    }
                }
            }
            if self.funcs.len() == before {
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{ditted, pair_hit, start_patterns, StartAct, GCC64_PATTERNS, POST_FILL, PRE_FILL};
    use crate::analysis::tests::bare;
    use crate::analysis::{Flow, Image, Section};
    use crate::sleigh::Sleigh;
    use std::collections::{BTreeSet, HashSet};

    /// The labelled start patterns of x86win_patterns.xml: every one parses, a `.` nibble is
    /// not tested, and other bytes have no label.
    #[test]
    fn labelled_start_patterns() {
        use super::{start_label_at, START_LABELS};
        assert_eq!(START_LABELS.iter().filter(|p| ditted(p.0).is_ok()).count(), 7);
        let probe16 = [0x51, 0x8d, 0x4c, 0x24, 0x08, 0x2b, 0xc8, 0x83, 0xe1, 0x0f, 0x03, 0xc1, 0x1b, 0xc9, 0x0b, 0xc1];
        let whole = [&probe16[..], &[0x59, 0xe9, 0x12, 0x34, 0x56, 0x78]].concat();
        assert_eq!(start_label_at(&whole), Some(("__alloca_probe_16", false)));
        assert_eq!(start_label_at(&probe16), None); // cut short
        assert_eq!(start_label_at(&[0xcc, 0x90]), None); // `__break` is not applied
        let cookie = [0x3b, 0x0d, 0xaa, 0xbb, 0xcc, 0xdd, 0x75, 0x01, 0xc3, 0xe9, 0, 0, 0, 0];
        assert_eq!(start_label_at(&cookie), Some(("__security_check_cookie", false)));
        assert_eq!(start_label_at(&[0x55, 0x8b, 0xec]), None);
    }

    #[test]
    fn pattern_pairs_need_their_bits() {
        // `CC` + `SUB ESP,8`: 8 + 19 fixed bits, below totalbits 32; `CC CC` + it: 35
        let d = [0x90, 0xcc, 0x83, 0xec, 0x08, 0xcc, 0xcc, 0x83, 0xec, 0x08];
        assert!(!pair_hit(&d, 2, &PRE_FILL, &POST_FILL));
        assert!(pair_hit(&d, 7, &PRE_FILL, &POST_FILL));
    }

    #[test]
    fn start_match_at_an_instruction_outside_every_function() {
        // 0x10 `RET` ends function 0x10; 0x11 is code in no function after it; 0x20 `NOP`
        // (in no function) falls into 0x21; 0x31 follows undefined bytes
        let insns = [
            (0x10, Flow::Return, None),
            (0x11, Flow::Return, None),
            (0x20, Flow::Fall, None),
            (0x21, Flow::Return, None),
        ];
        let (mut an, _) = bare(&insns, &[0x10]);
        an.code_hi = 0x40;
        let mut owner = [0u8; 0x40];
        for a in [0x10, 0x11, 0x20, 0x21] {
            owner[a] = 1;
        }
        let none = HashSet::new();
        assert!(!an.in_function_above(&owner, 0x11, &none));
        assert!(an.in_function_above(&owner, 0x21, &none));
        // a flow (or READ, WRITE) reference makes it part of other code
        assert!(an.in_function_above(&owner, 0x31, &HashSet::from([0x31])));
        assert!(!an.in_function_above(&owner, 0x31, &none));
        // `C3` then `PUSH ESI : MOV ESI,[ESP + 8]` (`possiblefuncstart after="defined"`) at an
        // instruction, at undefined bytes after an instruction, and after undefined bytes
        let mut data = vec![0u8; 0x40];
        data[0x10] = 0xc3;
        data[0x11..0x16].copy_from_slice(&[0x56, 0x8b, 0x74, 0x24, 0x08]);
        data[0x2f] = 0xc3;
        data[0x30..0x35].copy_from_slice(&[0x56, 0x8b, 0x74, 0x24, 0x08]);
        let text = Section { name: ".text".into(), exec: true, readonly: true, zero_tail: 0, addr: 0, data };
        let img = Image { sections: vec![text], ..Image::default() };
        let hits = an.start_hits_x86(&img, &owner, 0..0x40, &none);
        assert_eq!((hits.funcs.len(), hits.possible), (0, BTreeSet::from([0x11])));
        owner[0x2f] = 1;
        let hits = an.start_hits_x86(&img, &owner, 0..0x40, &none);
        assert_eq!(hits.possible, BTreeSet::from([0x11, 0x30]));
        assert_eq!(hits.disassemble, BTreeSet::from([0x30]));
    }

    #[test]
    fn gcc64_start_patterns_read_as_java_reads_them() {
        assert_eq!(
            ditted("0x4883c4 ....1000 0xc3").unwrap(),
            [(0x48, 0xff), (0x83, 0xff), (0xc4, 0xff), (8, 0xf), (0xc3, 0xff)]
        );
        assert_eq!(ditted("0xe9..").unwrap(), [(0xe9, 0xff), (0, 0)]);
        assert!(ditted("0x4").is_err() && ditted("0101").is_err() && ditted("0xzz").is_err());
        let sets = start_patterns(GCC64_PATTERNS).unwrap();
        let acts: Vec<StartAct> = sets.iter().map(|s| s.act.kind).collect();
        assert_eq!(acts[..2], [StartAct::Func, StartAct::Boundary]);
        assert!(acts.len() > 2 && acts[2..].iter().all(|&a| a == StartAct::FuncAfterDefined));
        assert_eq!((sets[0].total, sets[0].post, sets[0].pres.len()), (40, 24, 21));
        // RET NOP, then PUSH RBP; MOV RBP,RSP: 16 + 32 fixed bits
        let d = [0xc3, 0x90, 0x55, 0x48, 0x89, 0xe5, 0x90];
        assert!(sets[0].hit(&d, 2) && !sets[0].hit(&d, 1) && !sets[1].hit(&d, 2));
        // ENDBR64 after the same bytes is a code boundary
        assert!(sets[1].hit(&[0xc3, 0x90, 0xf3, 0x0f, 0x1e, 0xfa], 2));
        // a pattern without prepatterns matches anywhere
        assert!(!sets[2].hit(&d, 2) && sets[2..].iter().any(|s| s.hit(&d, 2)));
    }

    /// FunctionStartAction.applyActionToSet and CodeBoundaryAction.apply: every accepted match is a
    /// protected location (`codeLocations`), at undefined bytes, at an instruction of a function
    /// and for a possible start too.
    #[test]
    fn every_accepted_match_is_a_protected_location() {
        let section =
            |data: Vec<u8>| Section { name: ".text".into(), exec: true, readonly: true, zero_tail: 0, addr: 0, data };
        // x86-32: `C3`, then a `<possiblefuncstart>` at a function and one at undefined bytes
        let mut data = vec![0u8; 0x40];
        for o in [0x10, 0x30] {
            data[o] = 0xc3;
            data[o + 1..o + 7].copy_from_slice(&[0x56, 0x8b, 0x74, 0x24, 0x08, 0xc3]);
        }
        let img = Image { sections: vec![section(data)], ..Image::default() };
        let sl = Sleigh::load(&Sleigh::sla_path("x86")).unwrap();
        let ret = |a| (a, Flow::Return, None);
        let (mut an, _) = bare(&[ret(0x10), ret(0x11), ret(0x30)], &[0x10, 0x11]);
        an.code_hi = 0x40;
        let mut owner = [0u8; 0x40];
        [0x10, 0x11, 0x30].iter().for_each(|&a: &usize| owner[a] = 1);
        let hits = an.start_hits_x86(&img, &owner, 0..0x40, &HashSet::new());
        an.start_apply(&img, &sl, &mut sl.new_parse(), &mut owner, &mut Vec::new(), hits, false);
        assert_eq!(an.protected, BTreeSet::from([0x11, 0x31]));

        // x86-64: RET NOP, then PUSH RBP; MOV RBP,RSP: at an instruction, and at undefined bytes
        let mut data = vec![0u8; 0x40];
        for o in [0x10, 0x30] {
            data[o..o + 7].copy_from_slice(&[0xc3, 0x90, 0x55, 0x48, 0x89, 0xe5, 0xc3]);
        }
        let img = Image { sections: vec![section(data)], lang: &crate::lang::x86::X86_64, ..Image::default() };
        let sl = Sleigh::load(&Sleigh::sla_path("x86-64")).unwrap();
        let (mut an, _) = bare(&[ret(0x12)], &[0x12]);
        an.code_hi = 0x40;
        let mut owner = [0u8; 0x40];
        owner[0x12] = 1;
        an.start_search_gcc64(&img, &sl, &mut sl.new_parse(), &mut owner, &mut Vec::new()).unwrap();
        assert_eq!(an.protected, BTreeSet::from([0x12, 0x32]));

        // PowerPC: `stwu r1,-16(r1)` as a start, `mflr r0` as a possible one
        let xml = "<patternlist><pattern><data>0x9421fff0</data><funcstart/></pattern>\
                   <pattern><data>0x7c0802a6</data><possiblefuncstart/></pattern></patternlist>";
        let mut data = vec![0u8; 0x40];
        for (o, w) in [(0x10, 0x9421_fff0u32), (0x14, 0x4e80_0020), (0x20, 0x9421_fff0), (0x24, 0x4e80_0020)] {
            data[o..o + 4].copy_from_slice(&w.to_be_bytes());
        }
        for (o, w) in [(0x30, 0x7c08_02a6u32), (0x34, 0x4e80_0020)] {
            data[o..o + 4].copy_from_slice(&w.to_be_bytes());
        }
        let img = Image { sections: vec![section(data)], lang: &crate::lang::ppc::PPC32BE, ..Image::default() };
        let sl = Sleigh::load(&crate::lang::ppc::PPC32BE.sla_path()).unwrap();
        let (mut an, _) = bare(&[ret(0x10)], &[0x10]);
        an.code_hi = 0x40;
        let mut owner = [0u8; 0x40];
        owner[0x10] = 1;
        an.start_search_mips(xml, &img, &sl, &mut sl.new_parse(), &mut owner, &mut Vec::new()).unwrap();
        assert_eq!(an.protected, BTreeSet::from([0x10, 0x20, 0x30]));

        // the patterns of Ghidra: `stwu r1; mfspr r0,lr` has `<codeboundary/>` and a start that wants
        // defined bytes before it. Here it is code right behind a call
        let xml = include_str!("../../../../Ghidra/Processors/PowerPC/data/patterns/PPC_BE_patterns.xml");
        let mut data = vec![0u8; 0x40];
        for (o, w) in [(0x10, 0x4800_0021u32), (0x14, 0x9421_fff0), (0x18, 0x7c08_02a6), (0x1c, 0x4e80_0020)] {
            data[o..o + 4].copy_from_slice(&w.to_be_bytes());
        }
        let img = Image { sections: vec![section(data)], lang: &crate::lang::ppc::PPC32BE, ..Image::default() };
        let code = [(0x10, Flow::Call, Some(0x30)), (0x14, Flow::Fall, None), (0x18, Flow::Fall, None), ret(0x1c)];
        let (mut an, _) = bare(&code, &[0x10]);
        an.code_hi = 0x40;
        let mut owner = [0u8; 0x40];
        [0x10, 0x14, 0x18, 0x1c].iter().for_each(|&a: &usize| owner[a] = 1);
        an.start_search_mips(xml, &img, &sl, &mut sl.new_parse(), &mut owner, &mut Vec::new()).unwrap();
        assert_eq!(an.protected, BTreeSet::from([0x14]));

        // AArch64 and ARM: a start and a boundary, each at an instruction of a function, at undefined
        // bytes and at defined data, which is none
        let a64 = [0xa9bf_7bfdu32, 0xd503_233f, 0xd65f_03c0]; // STP x29,x30,[SP,#-16]!; PACIASP; RET
        let arm = [0xe92d_4010u32, 0xe1a0_c00d, 0xe12f_ff1e]; // PUSH {r4,lr}; MOV r12,sp; BX LR
        for (lang, [start, boundary, end]) in [(&crate::lang::aarch64::AARCH64, a64), (&crate::lang::arm::ARM, arm)] {
            let bytes = |w: u32| w.to_le_bytes().iter().fold(String::from("0x"), |s, b| s + &format!("{b:02x}"));
            let xml = format!(
                "<patternlist><pattern><data>{}</data><funcstart/></pattern>\
                 <pattern><data>{}</data><codeboundary/></pattern></patternlist>",
                bytes(start),
                bytes(boundary)
            );
            let sets = start_patterns(&xml).unwrap();
            let mut data = vec![0u8; 0x60];
            for o in [0x10, 0x20, 0x30] {
                for (n, w) in [start, end, boundary].into_iter().enumerate() {
                    data[o + 4 * n..o + 4 * n + 4].copy_from_slice(&w.to_le_bytes());
                }
            }
            let img = Image { sections: vec![section(data)], lang, ..Image::default() };
            let sl = Sleigh::load(&lang.sla_path()).unwrap();
            let (mut an, _) = bare(&[(0x10, Flow::Fall, None), ret(0x14), (0x18, Flow::Fall, None)], &[0x10]);
            an.code_hi = 0x60;
            let mut owner = [0u8; 0x60];
            [0x10, 0x14, 0x18].iter().for_each(|&a: &usize| owner[a] = 1);
            owner[0x30..0x3c].fill(3);
            let mut p = sl.new_parse();
            let hits = match lang.mode_bit {
                Some(_) => an.start_hits_arm(&img, &sl, &mut p, &owner, &sets, None),
                None => an.start_hits_aarch64(&img, &sl, &mut p, &owner, &sets, 0..0x60, &HashSet::new()),
            };
            an.start_apply(&img, &sl, &mut p, &mut owner, &mut Vec::new(), hits, false);
            assert_eq!(an.protected, BTreeSet::from([0x10, 0x18, 0x20, 0x28]), "{}", lang.sla_path().display());
        }
    }
}
