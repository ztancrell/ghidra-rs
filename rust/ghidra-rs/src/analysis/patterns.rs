//! The pattern files of Function Start Search (`data/patterns/*.xml` of a processor module):
//! the reader (Pattern.readPatterns, PatternPairSet.restoreXml, DittedBitSequence, AlignRule
//! and the match actions FunctionStartAnalyzer reads), and the choice of the files for a
//! program from `patternconstraints.xml` and `prepatternconstraints.xml` (Patterns.java,
//! DecisionTree). docs/ports/start-search.md has what each part does with a match.

use crate::xml::{self, Element};

/// A ditted bit sequence (DittedBitSequence): the value and the mask of the tested bits of
/// each byte.
pub(crate) type Bits = Vec<(u8, u8)>;

/// Whether `bytes` start with the sequence `pat`.
pub(crate) fn matches(bytes: &[u8], pat: &[(u8, u8)]) -> bool {
    bytes.len() >= pat.len() && pat.iter().zip(bytes).all(|(&(v, m), &b)| b & m == v & m)
}

/// The `after` of a function action (FunctionStartAction.checkAfterName,
/// FunctionStartAnalyzer.java:379-445): what must stand right before the match. Java tests
/// the start of the word: `func`, `inst`, `data`, `ptr`, `def`.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub(crate) enum After {
    #[default]
    None,
    Function,
    Instruction,
    Data,
    Ptr,
    Defined,
}

/// A `<funcstart>` or `<possiblefuncstart>` with its attributes
/// (FunctionStartAction.restoreXmlAttributes, FunctionStartAnalyzer.java:564-679).
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct FuncStart {
    /// `<possiblefuncstart>`: the function is made by the delayed creator
    pub(crate) possible: bool,
    pub(crate) after: After,
    /// validCodeMin: 0 for no check, -1 for a valid subroutine (`validcode="true"` or
    /// `"subroutine"`, or a `validcodemax` alone), else the instructions that must decode in a
    /// row from the match
    pub(crate) validcode: i32,
    /// validCodeMax: how many instructions the check looks at; `validcode` where it is not
    /// given, -1 for no limit
    pub(crate) validcode_max: i32,
    /// `validcode="function"`: only at the entry of a function (validFunction)
    pub(crate) valid_function: bool,
    pub(crate) contiguous: bool,
    pub(crate) label: Option<String>,
    pub(crate) thunk: bool,
    pub(crate) noreturn: bool,
    /// the name of the memory block must match (sectionNamePattern)
    pub(crate) section: Option<Regex>,
}

/// What a pattern does where it matches, in the file's order
/// (FunctionStartAnalyzer.getMatchActionByName, FunctionStartAnalyzer.java:955-970).
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) enum Action {
    /// `<setcontext name=".." value=".."/>` (ContextAction)
    SetContext { name: String, value: u32 },
    /// `<codeboundary/>` (CodeBoundaryAction)
    CodeBoundary,
    /// `<funcstart>` (FunctionStartAction) or `<possiblefuncstart>` (PossibleFunctionStartAction)
    Func(FuncStart),
}

/// `<align mark="M" bits="N"/>` (AlignRule): the address the pattern starts at, plus `mark`,
/// has its low `N` bits clear.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Align {
    pub(crate) mark: i64,
    pub(crate) mask: u64,
}

/// One `<pattern>`, or one `<postpatterns>` block of a `<patternpairs>` with the prepatterns
/// of the pair: the final patterns Java makes of them (PatternPairSet.createFinalPatterns)
/// share their rules and actions, so they are kept as one set.
#[derive(Debug)]
pub(crate) struct StartSet {
    /// `totalbits` of the pair: the fixed bits a prepattern and a postpattern have together
    total: u32,
    /// the sequences that end right before the mark, each with its fixed bits; none for a
    /// `<pattern>` whose mark is its start
    pres: Vec<(Bits, u32)>,
    /// the sequences that start at the mark, with their fixed bits (`postbits` at least)
    posts: Vec<(Bits, u32)>,
    /// the bytes a sequence of `posts` can start with, as a bit set
    first: [u64; 4],
    pub(crate) aligns: Vec<Align>,
    pub(crate) actions: Vec<Action>,
}

impl StartSet {
    fn new(total: u32, pres: &[Bits], posts: Vec<Bits>, aligns: Vec<Align>, actions: Vec<Action>) -> StartSet {
        let bits = |p: &Bits| p.iter().map(|&(_, m)| m.count_ones()).sum::<u32>();
        let mut first = [0u64; 4];
        for &(v, m) in posts.iter().filter_map(|p| p.first()) {
            for b in (0..=255u8).filter(|b| b & m == v & m) {
                first[usize::from(b >> 6)] |= 1 << (b & 63);
            }
        }
        StartSet {
            total,
            pres: pres.iter().map(|p| (p.clone(), bits(p))).collect(),
            posts: posts.into_iter().map(|p| (bits(&p), p)).map(|(n, p)| (p, n)).collect(),
            first,
            aligns,
            actions,
        }
    }

    /// Whether a final pattern of the set matches with its mark at `d[o]`, `d` being the bytes
    /// of a memory block at `base`, and passes its post rules. A prepattern and a postpattern
    /// make a pattern when they have `totalbits` fixed bits together
    /// (PatternPairSet.java:73-91); a rule is asked about the address the pattern starts at,
    /// not its mark (MemoryBytePatternSearcher.processMatch, AlignRule.apply).
    pub(crate) fn matches_at(&self, d: &[u8], o: usize, base: u64) -> bool {
        let Some(&b) = d.get(o) else { return false };
        if self.first[usize::from(b >> 6)] >> (b & 63) & 1 == 0 {
            return false;
        }
        let Some(post) = self.posts.iter().filter(|(p, _)| matches(&d[o..], p)).map(|p| p.1).max() else {
            return false;
        };
        let aligned =
            |start: usize| self.aligns.iter().all(|r| (base + start as u64).wrapping_add_signed(r.mark) & r.mask == 0);
        if self.pres.is_empty() {
            return aligned(o);
        }
        self.pres.iter().any(|(p, n)| {
            o >= p.len() && n + post >= self.total && matches(&d[o - p.len()..o], p) && aligned(o - p.len())
        })
    }

    /// The function action of the set: the files have at most one a pattern.
    pub(crate) fn func(&self) -> Option<&FuncStart> {
        self.actions.iter().find_map(|a| match a {
            Action::Func(f) => Some(f),
            _ => None,
        })
    }

    /// Whether the set has a `<codeboundary/>`.
    #[cfg(test)]
    pub(crate) fn boundary(&self) -> bool {
        self.actions.contains(&Action::CodeBoundary)
    }

    /// Whether the set stores a context register where it matches.
    pub(crate) fn sets_context(&self) -> bool {
        self.actions.iter().any(|a| matches!(a, Action::SetContext { .. }))
    }
}

/// DittedBitSequence.initFromDittedStringData (DittedBitSequence.java:365-460): words of hex
/// digits after `0x`, or of eight bits; a `.` is a nibble or a bit that is not tested, a `#`
/// starts a comment to the end of its line, and a `*` between words sets the mark at the
/// bytes read so far. Returns the bytes and that mark.
pub(crate) fn ditted(text: &str) -> Result<(Bits, Option<usize>), String> {
    let bad = || format!("bad ditted bit sequence: {}", text.trim());
    let c: Vec<char> = text.chars().collect();
    let (mut out, mut mark) = (Vec::new(), None);
    // what the next character is part of: a word's start, a comment, a hex word or a bit word
    #[derive(PartialEq)]
    enum Mode {
        Start,
        Comment,
        Hex,
        Bits,
    }
    let mut mode = Mode::Start;
    let mut i = 0;
    while i < c.len() {
        let c1 = c[i];
        if mode == Mode::Comment && c1 != '\n' {
            i += 1;
        } else if c1.is_whitespace() {
            mode = Mode::Start;
            i += 1;
        } else if c1 == '#' {
            mode = Mode::Comment;
            i += 1;
        } else if mode == Mode::Start && c1 == '0' && c.get(i + 1) == Some(&'x') {
            mode = Mode::Hex;
            i += 2;
        } else if mode == Mode::Start && c1 == '*' {
            mark = Some(out.len());
            i += 1;
        } else if mode == Mode::Hex {
            let (mut value, mut mask) = (0u8, 0u8);
            for &d in c.get(i..i + 2).ok_or_else(bad)? {
                let (v, m) = if d == '.' { (0, 0) } else { (d.to_digit(16).ok_or_else(bad)? as u8, 0xf) };
                (value, mask) = (value << 4 | v, mask << 4 | m);
            }
            out.push((value, mask));
            i += 2;
        } else {
            if mode == Mode::Start && !matches!(c1, '0' | '1' | '.') {
                return Err(bad());
            }
            // a word that starts with `0` sets no mode (:389-397): the byte behind it is read as a
            // word's start, so `01.01...0x..` in ARM_BE_patterns.xml is a bit byte and a hex byte
            if c1 != '0' {
                mode = Mode::Bits;
            }
            let (mut value, mut mask) = (0u8, 0u8);
            // past its first character a bit word takes anything but `0` and `.` for a 1 (:428-447)
            for &d in c.get(i..i + 8).ok_or_else(bad)? {
                let (v, m) = match d {
                    '0' => (0, 1),
                    '.' => (0, 0),
                    _ => (1, 1),
                };
                (value, mask) = (value << 1 | v, mask << 1 | m);
            }
            out.push((value, mask));
            i += 8;
        }
    }
    Ok((out, mark))
}

/// The integer attribute `name` of `el`, 0 where it is missing (SpecXmlUtils.decodeInt of a
/// null string, SpecXmlUtils.java:127-130): Hexagon_patterns.xml has a `<patternpairs>` without
/// its bit counts.
fn int(el: &Element, name: &str) -> Result<i64, String> {
    el.attr(name).map_or(Ok(0), |_| el.int(name))
}

/// The `<data>` element `el` (DittedBitSequence.restoreXmlData).
fn data(el: &Element) -> Result<(Bits, Option<usize>), String> {
    if el.name != "data" {
        return Err(format!("pattern file: <{}> where a <data> belongs", el.name));
    }
    ditted(&el.text)
}

/// The rules and actions behind the `<data>` of a pattern (Pattern.restoreXmlAttributes,
/// Pattern.java:64-86): `<align>` is the one post rule (getPostRuleByName), the others are
/// match actions; anything else is Java's "Bad <pattern> subtag".
fn rules(els: &[Element]) -> Result<(Vec<Align>, Vec<Action>), String> {
    let (mut aligns, mut actions) = (Vec::new(), Vec::new());
    for el in els {
        match el.name.as_str() {
            "align" => {
                let bits = u32::try_from(int(el, "bits")?).ok().filter(|&b| b < 64);
                let mask = (1u64 << bits.ok_or("pattern file: <align> with bad bits")?) - 1;
                aligns.push(Align { mark: int(el, "mark")?, mask });
            }
            "setcontext" => {
                let value = u32::try_from(int(el, "value")?).map_err(|_| "pattern file: <setcontext> value")?;
                actions.push(Action::SetContext { name: el.req("name")?.to_string(), value });
            }
            "codeboundary" => actions.push(Action::CodeBoundary),
            "funcstart" => actions.push(Action::Func(func_start(el, false)?)),
            "possiblefuncstart" => actions.push(Action::Func(func_start(el, true)?)),
            name => return Err(format!("pattern file: bad <pattern> subtag <{name}>")),
        }
    }
    Ok((aligns, actions))
}

/// FunctionStartAction.restoreXmlAttributes (FunctionStartAnalyzer.java:564-679). Java walks
/// the attributes in the order of a hash map; here in the file's order, which gives the same
/// values unless `validcode="function"` or `"0"` stands with a `validcodemax` (no file has it).
fn func_start(el: &Element, possible: bool) -> Result<FuncStart, String> {
    let mut f = FuncStart {
        possible,
        after: After::None,
        validcode: 0,
        validcode_max: -1,
        valid_function: false,
        contiguous: true,
        label: None,
        thunk: false,
        noreturn: false,
        section: None,
    };
    for name in el.attr_names() {
        let v = el.attr(name).unwrap_or_default();
        let bad = || format!("pattern file: <{}> with {name}=\"{v}\"", el.name);
        match name.to_lowercase().as_str() {
            "after" => {
                f.after = [
                    ("func", After::Function),
                    ("inst", After::Instruction),
                    ("data", After::Data),
                    ("ptr", After::Ptr),
                    ("def", After::Defined),
                ]
                .iter()
                .find(|(word, _)| v.starts_with(word))
                .ok_or_else(bad)?
                .1
            }
            "validcode" => {
                if v == "0" || v == "false" {
                    f.validcode = 0;
                } else if v.eq_ignore_ascii_case("true") || v.eq_ignore_ascii_case("subroutine") {
                    f.validcode = -1;
                } else if v.eq_ignore_ascii_case("function") {
                    (f.valid_function, f.validcode) = (true, 0);
                } else {
                    f.validcode = v.parse().map_err(|_| bad())?;
                }
                if f.validcode_max == -1 {
                    f.validcode_max = f.validcode;
                }
            }
            "validcodemax" => {
                f.validcode_max = v.parse().map_err(|_| bad())?;
                if f.validcode == 0 {
                    f.validcode = -1;
                }
            }
            "contiguous" if v.eq_ignore_ascii_case("true") => f.contiguous = true,
            "contiguous" if v.eq_ignore_ascii_case("false") => f.contiguous = false,
            "label" => f.label = Some(v.to_string()),
            "thunk" => f.thunk = true,
            "section" => f.section = Some(Regex::new(v)?),
            "noreturn" => f.noreturn = true,
            _ => return Err(bad()),
        }
    }
    Ok(f)
}

/// Pattern.readPatterns (Pattern.java:118-155) on the text of a pattern file: each
/// `<patternpairs>` (PatternPairSet.restoreXml, PatternPairSet.java:106-150) and `<pattern>`
/// (Pattern.restoreXml, Pattern.java:88-110) of its `<patternlist>`.
pub(crate) fn read(text: &str) -> Result<Vec<StartSet>, String> {
    let root = xml::parse(text)?;
    if root.name != "patternlist" {
        return Err(format!("pattern file: <{}> where the <patternlist> belongs", root.name));
    }
    let mut sets = Vec::new();
    for el in &root.kids {
        if el.name == "patternpairs" {
            let total = u32::try_from(int(el, "totalbits")?).map_err(|_| "pattern file: totalbits")?;
            let post = u32::try_from(int(el, "postbits")?).map_err(|_| "pattern file: postbits")?;
            let (pre, blocks) = el.kids.split_first().ok_or("pattern file: an empty <patternpairs>")?;
            if pre.name != "prepatterns" {
                return Err("pattern file: a <patternpairs> starts with its <prepatterns>".into());
            }
            let pres: Vec<Bits> = pre.kids.iter().map(|d| Ok(data(d)?.0)).collect::<Result<_, String>>()?;
            for block in blocks {
                if block.name != "postpatterns" {
                    return Err(format!("pattern file: <{}> where a <postpatterns> belongs", block.name));
                }
                let n = block.kids.iter().take_while(|k| k.name == "data").count();
                let mut posts = Vec::new();
                for d in &block.kids[..n] {
                    let bits = data(d)?.0;
                    // a postpattern below `postbits` makes no pattern (PatternPairSet.java:127)
                    if bits.iter().map(|&(_, m)| m.count_ones()).sum::<u32>() >= post {
                        posts.push(bits);
                    }
                }
                let (aligns, actions) = rules(&block.kids[n..])?;
                sets.push(StartSet::new(total, &pres, posts, aligns, actions));
            }
        } else if el.name == "pattern" {
            let (first, rest) = el.kids.split_first().ok_or("pattern file: a <pattern> without <data>")?;
            let (bits, star) = data(first)?;
            // the `*` of the data goes before the `mark` attribute (Pattern.java:97-100)
            let mark = match (star, el.attr("mark")) {
                (Some(m), _) => m,
                (None, Some(_)) => usize::try_from(el.int("mark")?).map_err(|_| "pattern file: mark")?,
                (None, None) => 0,
            };
            if mark >= bits.len() {
                return Err("pattern file: a <pattern> with nothing at its mark".into());
            }
            let (aligns, actions) = rules(rest)?;
            let pres: Vec<Bits> = if mark > 0 { vec![bits[..mark].to_vec()] } else { Vec::new() };
            sets.push(StartSet::new(0, &pres, vec![bits[mark..].to_vec()], aligns, actions));
        } else {
            return Err(format!("pattern file: <{}> where a <pattern> belongs", el.name));
        }
    }
    Ok(sets)
}

/// The part of `java.util.regex` the `section` attributes of the pattern files use
/// (`(?i)(\.plt(\.sec)?)`): a leading `(?i)`, groups, `|`, `?`, `*`, `+`, `.` and escaped
/// punctuation. `matches` is Matcher.matches: the whole name.
// lean: no character classes, anchors, counted repeats or the other `(?..)` forms: reading a
// file that has one fails. Upgrade: those forms, when a pattern file uses one
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Regex {
    fold: bool,
    node: Node,
}

#[derive(Clone, PartialEq, Eq, Debug)]
enum Node {
    Char(char),
    Any,
    Seq(Vec<Node>),
    Alt(Vec<Node>),
    Opt(Box<Node>),
    Star(Box<Node>),
}

impl Regex {
    pub(crate) fn new(text: &str) -> Result<Regex, String> {
        let (fold, body) = match text.strip_prefix("(?i)") {
            Some(rest) => (true, rest),
            None => (false, text),
        };
        let c: Vec<char> = if fold { body.to_lowercase().chars().collect() } else { body.chars().collect() };
        let mut i = 0;
        let node = Regex::alt(&c, &mut i)?;
        if i != c.len() {
            return Err(format!("pattern file: not ported: the regular expression {text}"));
        }
        Ok(Regex { fold, node })
    }

    fn alt(c: &[char], i: &mut usize) -> Result<Node, String> {
        let mut alts = vec![Regex::seq(c, i)?];
        while c.get(*i) == Some(&'|') {
            *i += 1;
            alts.push(Regex::seq(c, i)?);
        }
        Ok(if alts.len() == 1 { alts.remove(0) } else { Node::Alt(alts) })
    }

    fn seq(c: &[char], i: &mut usize) -> Result<Node, String> {
        let bad = || format!("pattern file: not ported: the regular expression {}", c.iter().collect::<String>());
        let mut seq = Vec::new();
        while let Some(&ch) = c.get(*i) {
            let atom = match ch {
                '|' | ')' => break,
                '(' => {
                    *i += 1;
                    if c.get(*i) == Some(&'?') {
                        return Err(bad());
                    }
                    let inner = Regex::alt(c, i)?;
                    if c.get(*i) != Some(&')') {
                        return Err(bad());
                    }
                    inner
                }
                '\\' => {
                    *i += 1;
                    Node::Char(*c.get(*i).filter(|e| e.is_ascii_punctuation()).ok_or_else(bad)?)
                }
                '.' => Node::Any,
                '[' | ']' | '{' | '}' | '^' | '$' | '?' | '*' | '+' => return Err(bad()),
                _ => Node::Char(ch),
            };
            *i += 1;
            let repeated = match c.get(*i) {
                Some('?') => Node::Opt(Box::new(atom)),
                Some('*') => Node::Star(Box::new(atom)),
                Some('+') => Node::Seq(vec![atom.clone(), Node::Star(Box::new(atom))]),
                _ => {
                    seq.push(atom);
                    continue;
                }
            };
            seq.push(repeated);
            *i += 1;
        }
        Ok(Node::Seq(seq))
    }

    pub(crate) fn matches(&self, name: &str) -> bool {
        let s: Vec<char> = if self.fold { name.to_lowercase().chars().collect() } else { name.chars().collect() };
        Regex::run(&self.node, &s, 0, &|end| end == s.len())
    }

    /// Whether `node` matches at `s[i..]` and `then` accepts where it ends (backtracking).
    fn run(node: &Node, s: &[char], i: usize, then: &dyn Fn(usize) -> bool) -> bool {
        match node {
            Node::Char(c) => s.get(i) == Some(c) && then(i + 1),
            Node::Any => i < s.len() && then(i + 1),
            Node::Seq(v) => match v.split_first() {
                None => then(i),
                Some((head, tail)) => Regex::run(head, s, i, &|j| Regex::run(&Node::Seq(tail.to_vec()), s, j, then)),
            },
            Node::Alt(v) => v.iter().any(|a| Regex::run(a, s, i, then)),
            Node::Opt(x) => Regex::run(x, s, i, then) || then(i),
            Node::Star(x) => Regex::run(x, s, i, &|j| j > i && Regex::run(node, s, j, then)) || then(i),
        }
    }
}

macro_rules! ghidra {
    ($processor:literal, $name:literal) => {
        ($name, include_str!(concat!("../../../../Ghidra/Processors/", $processor, "/data/patterns/", $name)))
    };
}

/// The pattern files of the processors `ghidra-rs` analyzes, by name, read as data at build
/// time (Patterns.getPatternFile looks a name up in every module's `data/patterns`). The last
/// is ghidra-allegrex's (`rust/processors/Allegrex/NOTICE`).
const FILES: &[(&str, &str)] = &[
    ghidra!("x86", "x86win_patterns.xml"),
    ghidra!("x86", "x86win_prepatterns.xml"),
    ghidra!("x86", "x86gcc_patterns.xml"),
    ghidra!("x86", "x86gcc_prepatterns.xml"),
    ghidra!("x86", "x86-64win_patterns.xml"),
    ghidra!("x86", "x86-64gcc_patterns.xml"),
    ghidra!("x86", "x86delphi_patterns.xml"),
    ghidra!("x86", "x86-16_default_patterns.xml"),
    ghidra!("ARM", "ARM_LE_patterns.xml"),
    ghidra!("ARM", "ARM_BE_patterns.xml"),
    ghidra!("ARM", "ARM_switch_patterns.xml"),
    ghidra!("AARCH64", "AARCH64_LE_patterns.xml"),
    ghidra!("AARCH64", "AARCH64_win_patterns.xml"),
    ghidra!("MIPS", "MIPS_LE_patterns.xml"),
    ghidra!("MIPS", "MIPS_BE_patterns.xml"),
    ghidra!("PowerPC", "PPC_LE_patterns.xml"),
    ghidra!("PowerPC", "PPC_BE_patterns.xml"),
    ghidra!("PowerPC", "PPC_LE_prepatterns.xml"),
    ghidra!("PowerPC", "PPC_BE_prepatterns.xml"),
    ghidra!("RISCV", "riscv_gc_patterns.xml"),
    ("Allegrex_patterns.xml", include_str!("../../../processors/Allegrex/data/patterns/Allegrex_patterns.xml")),
];

/// ghidra-allegrex's module is here without its `patternconstraints.xml`: its one file is the
/// PSP's.
const ALLEGREX_CONSTRAINTS: &str = "<patternconstraints><language id=\"Allegrex:LE:32:*\">\
    <patternfile>Allegrex_patterns.xml</patternfile></language></patternconstraints>";

/// The `patternconstraints.xml` of those modules (Function Start Search and its After Code,
/// After Data and function variants, Patterns.DEFAULT_PATTERNCONSTRAINTS_XML).
const CONSTRAINTS: &[&str] = &[
    ghidra!("x86", "patternconstraints.xml").1,
    ghidra!("ARM", "patternconstraints.xml").1,
    ghidra!("AARCH64", "patternconstraints.xml").1,
    ghidra!("MIPS", "patternconstraints.xml").1,
    ghidra!("PowerPC", "patternconstraints.xml").1,
    ghidra!("RISCV", "patternconstraints.xml").1,
    ALLEGREX_CONSTRAINTS,
];

/// Their `prepatternconstraints.xml` (Function Start Pre Search,
/// FunctionStartPreFuncAnalyzer.java:32-37).
const PRE_CONSTRAINTS: &[&str] = &[
    ghidra!("x86", "prepatternconstraints.xml").1,
    ghidra!("ARM", "prepatternconstraints.xml").1,
    ghidra!("AARCH64", "prepatternconstraints.xml").1,
    ghidra!("PowerPC", "prepatternconstraints.xml").1,
];

/// The text of the pattern file `name`.
pub(crate) fn file(name: &str) -> Result<&'static str, String> {
    let found = FILES.iter().find(|f| f.0 == name);
    found.map(|f| f.1).ok_or_else(|| format!("can't find pattern file: {name}"))
}

/// A constraint of a decision tree on the program (ProgramConstraint).
#[derive(PartialEq, Eq, Debug)]
enum Constraint {
    /// the root: always satisfied
    Root,
    /// `<language id="..">` (LanguageConstraint): the fields between the colons are equal, or `*`
    Language(String),
    /// `<compiler id="..">` (CompilerConstraint): the id of the compiler spec
    Compiler(String),
}

impl Constraint {
    fn satisfied(&self, language: &str, compiler: &str) -> bool {
        match self {
            Constraint::Root => true,
            Constraint::Compiler(id) => id == compiler,
            // LanguageConstraint.isSatisfied (LanguageConstraint.java:38-56)
            Constraint::Language(id) => {
                let fields =
                    |s: &'_ str| s.split(':').filter(|t| !t.is_empty()).map(str::to_string).collect::<Vec<_>>();
                let (want, have) = (fields(id), fields(language));
                want.len() == have.len() && want.iter().zip(&have).all(|(w, h)| w == "*" || w == h)
            }
        }
    }
}

/// A node of the decision tree (generic.constraint.DecisionNode): equal constraints under one
/// parent are one node, whichever file they come from (getOrCreateNodeForContraint).
#[derive(Debug)]
struct Decision {
    constraint: Constraint,
    file: Option<String>,
    kids: Vec<Decision>,
}

impl Decision {
    /// DecisionTree.loadConstraints on the children of `el`.
    // lean: `<compiler name="..">`, `<executable_format>` and `<property>` are refused: no
    // `patternconstraints.xml` of the repository has one, and an image does not keep the
    // program properties they ask about. Upgrade: those properties in `Image`
    fn load(&mut self, el: &Element) -> Result<(), String> {
        for k in &el.kids {
            let constraint = match k.name.as_str() {
                "patternfile" => {
                    if self.file.replace(k.text.trim().to_string()).is_some() {
                        return Err("pattern constraints: a second <patternfile> in one node".into());
                    }
                    continue;
                }
                "language" => Constraint::Language(k.req("id")?.to_string()),
                "compiler" if k.attr("name").is_none() => Constraint::Compiler(k.req("id")?.to_string()),
                name => return Err(format!("pattern constraints: not ported: <{name}>")),
            };
            let at = self.kids.iter().position(|n| n.constraint == constraint).unwrap_or_else(|| {
                self.kids.push(Decision { constraint, file: None, kids: Vec::new() });
                self.kids.len() - 1
            });
            self.kids[at].load(k)?;
        }
        Ok(())
    }

    /// DecisionNode.populateDecisions (DecisionNode.java:64-82): the files of the deepest
    /// satisfied nodes; a node's own file counts only where no child gave one.
    fn decide(&self, language: &str, compiler: &str, out: &mut Vec<String>) -> bool {
        if !self.constraint.satisfied(language, compiler) {
            return false;
        }
        let mut found = false;
        for k in &self.kids {
            found |= k.decide(language, compiler, out);
        }
        if let (false, Some(file)) = (found, &self.file) {
            out.push(file.clone());
            found = true;
        }
        found
    }
}

/// The decision tree of the constraint files `texts` (Patterns.getPatternDecisionTree).
fn tree(texts: &[&str]) -> Result<Decision, String> {
    let mut root = Decision { constraint: Constraint::Root, file: None, kids: Vec::new() };
    for text in texts {
        root.load(&xml::parse(text)?)?;
    }
    Ok(root)
}

/// Patterns.findPatternFiles: the names of the pattern files of a program with the language
/// `language` and the compiler spec `compiler`, from the modules' `patternconstraints.xml`, or
/// with `pre` from their `prepatternconstraints.xml`. None: the analyzer does not run
/// (FunctionStartAnalyzer.canAnalyze).
pub(crate) fn pattern_files(language: &str, compiler: &str, pre: bool) -> Result<Vec<String>, String> {
    let mut names = Vec::new();
    tree(if pre { PRE_CONSTRAINTS } else { CONSTRAINTS })?.decide(language, compiler, &mut names);
    Ok(names)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every pattern file and every constraint file of the repository reads, and each file an
    /// embedded constraint file names is embedded too.
    #[test]
    fn every_pattern_file_of_the_repository_reads() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let (mut files, mut sets, mut errors) = (0, 0, Vec::new());
        for modules in ["Ghidra/Processors", "rust/processors"] {
            for module in std::fs::read_dir(root.join(modules)).unwrap() {
                let Ok(dir) = std::fs::read_dir(module.unwrap().path().join("data/patterns")) else { continue };
                for path in dir.map(|f| f.unwrap().path()).filter(|p| p.extension().is_some_and(|e| e == "xml")) {
                    let text = std::fs::read_to_string(&path).unwrap();
                    let read = if path.file_name().is_some_and(|n| n.to_string_lossy().ends_with("constraints.xml")) {
                        tree(&[&text]).map(|_| 0)
                    } else {
                        read(&text).map(|s| s.len())
                    };
                    match read {
                        Ok(n) => sets += n,
                        Err(e) => errors.push(format!("{}: {e}", path.display())),
                    }
                    files += 1;
                }
            }
        }
        assert!(errors.is_empty(), "{errors:#?}");
        assert!(files >= 45 && sets > 240, "{files} files, {sets} sets");
        for texts in [CONSTRAINTS, PRE_CONSTRAINTS] {
            let mut names = Vec::new();
            fn walk(d: &Decision, names: &mut Vec<String>) {
                names.extend(d.file.clone());
                d.kids.iter().for_each(|k| walk(k, names));
            }
            walk(&tree(texts).unwrap(), &mut names);
            for name in names {
                read(file(&name).unwrap()).unwrap();
            }
        }
    }

    /// The files Java picks: by the language's fields, `*` for any, and the compiler spec
    /// under it; a language without a file has none.
    #[test]
    fn pattern_files_of_a_program() {
        let files = |l: &str, c: &str, pre| pattern_files(l, c, pre).unwrap();
        assert_eq!(files("x86:LE:32:default", "windows", false), ["x86win_patterns.xml"]);
        assert_eq!(files("x86:LE:32:default", "gcc", false), ["x86gcc_patterns.xml"]);
        assert_eq!(files("x86:LE:64:default", "gcc", false), ["x86-64gcc_patterns.xml"]);
        assert_eq!(files("x86:LE:64:default", "gcc", true), ["x86gcc_prepatterns.xml"]);
        assert_eq!(files("x86:LE:64:default", "windows", true), [""; 0]);
        assert_eq!(files("x86:LE:32:default", "default", false), [""; 0]);
        assert_eq!(files("ARM:LE:32:v8", "default", false), ["ARM_LE_patterns.xml"]);
        assert_eq!(files("ARM:LE:32:v8", "default", true), ["ARM_switch_patterns.xml"]);
        assert_eq!(files("AARCH64:LE:64:v8A", "default", false), ["AARCH64_LE_patterns.xml"]);
        assert_eq!(files("AARCH64:LE:64:v8A", "default", true), [""; 0]);
        assert_eq!(files("AARCH64:LE:64:v8A", "windows", true), ["AARCH64_win_patterns.xml"]);
        assert_eq!(files("MIPS:BE:32:default", "default", false), ["MIPS_BE_patterns.xml"]);
        assert_eq!(files("MIPS:LE:64:default", "default", false), ["MIPS_LE_patterns.xml"]);
        assert_eq!(files("PowerPC:BE:64:A2ALT", "default", false), ["PPC_BE_patterns.xml"]);
        assert_eq!(files("PowerPC:LE:64:A2ALT", "default", true), ["PPC_LE_prepatterns.xml"]);
        assert_eq!(files("RISCV:LE:64:default", "default", false), ["riscv_gc_patterns.xml"]);
        assert_eq!(files("Allegrex:LE:32:default", "default", false), ["Allegrex_patterns.xml"]);
        // a field more or less is another language (LanguageConstraint.java:42-44)
        assert_eq!(files("RISCV:LE:64", "default", false), [""; 0]);
        // equal constraints of two files are one node: the deeper file wins
        let two = [
            "<c><language id=\"A:*\"><patternfile>general.xml</patternfile></language></c>",
            "<c><language id=\"A:*\"><compiler id=\"gcc\"><patternfile>gcc.xml</patternfile></compiler></language></c>",
        ];
        let mut names = Vec::new();
        assert!(tree(&two).unwrap().decide("A:B", "gcc", &mut names));
        assert_eq!(names, ["gcc.xml"]);
        assert!(tree(&["<c><executable_format name=\"x\"/></c>"]).is_err());
    }

    #[test]
    fn ditted_sequences_read_as_java_reads_them() {
        let bits = |t: &str| ditted(t).unwrap().0;
        assert_eq!(bits("0x4883c4 ....1000 0xc3"), [(0x48, 0xff), (0x83, 0xff), (0xc4, 0xff), (8, 0xf), (0xc3, 0xff)]);
        assert_eq!(bits("0xe9.."), [(0xe9, 0xff), (0, 0)]);
        // a comment to the end of the line, and the mark
        assert_eq!(ditted("0xc3 # ret\n * 0x55").unwrap(), (vec![(0xc3, 0xff), (0x55, 0xff)], Some(1)));
        assert!(ditted("0x4").is_err() && ditted("0101").is_err() && ditted("0xzz").is_err() && ditted("2").is_err());
        // a bit word that starts with `0` runs into the next word, which is read as its own
        assert_eq!(bits("01.01...0x..     0xb5"), [(0x48, 0xd8), (0, 0), (0xb5, 0xff)]);
        // one that starts with `1` or `.` goes on in bits: `0x......` is `01......`
        assert_eq!(bits("1..1....0x......"), [(0x90, 0x90), (0x40, 0xc0)]);
    }

    /// x86-64gcc_patterns.xml: a pair needs its bits, a `<codeboundary/>` is an action of its
    /// own, and the patterns behind them ask for something defined before.
    #[test]
    fn gcc64_patterns_read_as_java_reads_them() {
        let sets = read(file("x86-64gcc_patterns.xml").unwrap()).unwrap();
        assert!(sets[0].func().is_some_and(|f| !f.possible && f.after == After::None) && !sets[0].boundary());
        assert!(sets[1].func().is_none() && sets[1].boundary());
        assert!(sets.len() > 2 && sets[2..].iter().all(|s| s.func().is_some_and(|f| f.after == After::Defined)));
        assert!(sets[2..].iter().any(|s| s.func().is_some_and(|f| (f.validcode, f.validcode_max) == (10, 10))));
        assert_eq!((sets[0].total, sets[0].pres.len()), (40, 21));
        // RET NOP, then PUSH RBP; MOV RBP,RSP: 16 + 32 fixed bits
        let d = [0xc3, 0x90, 0x55, 0x48, 0x89, 0xe5, 0x90];
        assert!(sets[0].matches_at(&d, 2, 0) && !sets[0].matches_at(&d, 1, 0) && !sets[1].matches_at(&d, 2, 0));
        // ENDBR64 after the same bytes is a code boundary
        assert!(sets[1].matches_at(&[0xc3, 0x90, 0xf3, 0x0f, 0x1e, 0xfa], 2, 0));
        // a pattern without prepatterns matches anywhere
        assert!(!sets[2].matches_at(&d, 2, 0) && sets[2..].iter().any(|s| s.matches_at(&d, 2, 0)));
        // x86win_patterns.xml: `CC` + `SUB ESP,8` has 8 + 19 fixed bits, below totalbits 32;
        // `CC CC` + it has 35
        let win = read(file("x86win_patterns.xml").unwrap()).unwrap();
        let d = [0x90, 0xcc, 0x83, 0xec, 0x08, 0xcc, 0xcc, 0x83, 0xec, 0x08];
        assert!(!win[0].matches_at(&d, 2, 0) && win[0].matches_at(&d, 7, 0));
    }

    /// The attributes of a function action, a `<pattern>` with a mark, several `<postpatterns>`
    /// of one pair, and the rule on the address a pattern starts at.
    #[test]
    fn every_feature_of_a_pattern_reads() {
        let xml = "<patternlist>\
            <patternpairs totalbits=\"16\" postbits=\"8\"><prepatterns><data>0xc3</data><data>0x90 0xc3</data></prepatterns>\
              <postpatterns><data>0x55</data><data>0x5.</data><align mark=\"0\" bits=\"2\"/>\
                <setcontext name=\"TMode\" value=\"1\"/><codeboundary/>\
                <funcstart after=\"function\" validcode=\"4\" validcodemax=\"20\" contiguous=\"false\"/></postpatterns>\
              <postpatterns><data>0x56</data>\
                <possiblefuncstart validcode=\"function\" label=\"L\" thunk=\"true\" noreturn=\"true\" section=\"(?i)(\\.plt(\\.sec)?)\"/>\
              </postpatterns></patternpairs>\
            <pattern mark=\"1\"><data>0xc3 0x57</data><funcstart after=\"ptr\" validcode=\"true\"/></pattern>\
            <pattern><data>0xc3 * 0x58 0x59</data><funcstart after=\"instruction\" validcodemax=\"7\"/></pattern>\
            </patternlist>";
        let sets = read(xml).unwrap();
        assert_eq!(sets.len(), 4);
        // `0x5.` has 4 fixed bits, below postbits
        assert_eq!((sets[0].pres.len(), sets[0].posts.len(), sets[1].pres.len()), (2, 1, 2));
        assert_eq!(sets[0].actions[0], Action::SetContext { name: "TMode".into(), value: 1 });
        assert_eq!(sets[0].actions[1], Action::CodeBoundary);
        let f = sets[0].func().unwrap();
        assert_eq!(
            (f.after, f.validcode, f.validcode_max, f.contiguous, f.possible),
            (After::Function, 4, 20, false, false)
        );
        let f = sets[1].func().unwrap();
        assert!(f.possible && f.valid_function && f.thunk && f.noreturn && f.label.as_deref() == Some("L"));
        assert_eq!((f.validcode, f.validcode_max), (0, 0));
        let section = f.section.as_ref().unwrap();
        assert!(section.matches(".plt") && section.matches(".PLT.sec") && !section.matches(".plt.got"));
        assert!(!section.matches("x.plt") && Regex::new("a(b|cd)*e+").unwrap().matches("acdbee"));
        assert!(Regex::new("[a-z]").is_err() && Regex::new("(?s)a").is_err() && Regex::new("a)").is_err());
        let f = sets[2].func().unwrap();
        assert_eq!((f.after, f.validcode, f.validcode_max), (After::Ptr, -1, -1));
        let f = sets[3].func().unwrap();
        assert_eq!((f.after, f.validcode, f.validcode_max), (After::Instruction, -1, 7));
        // the mark: of the attribute and of the `*`, the byte the match is reported at
        assert!(sets[2].matches_at(&[0xc3, 0x57], 1, 0) && !sets[2].matches_at(&[0xc3, 0x57], 0, 0));
        assert!(sets[3].matches_at(&[0xc3, 0x58, 0x59], 1, 0) && !sets[3].matches_at(&[0xc3, 0x58], 1, 0));
        // the rule asks about the start of the pattern: `C3` at 4 passes, `90 C3` from 3 does
        // not, and neither does `C3` at 5
        let d = [0, 0, 0, 0x90, 0xc3, 0x55, 0xc3, 0x55];
        assert!(sets[0].matches_at(&d, 5, 0) && !sets[0].matches_at(&d, 7, 0) && sets[0].matches_at(&d, 7, 2));
        for bad in [
            "<patternlist><pattern><data>0xc3</data><data>0x55</data></pattern></patternlist>",
            "<patternlist><pattern><data>0xc3</data><funcstart after=\"x\"/></pattern></patternlist>",
            "<patternlist><pattern><data>0xc3</data><funcstart unknown=\"1\"/></pattern></patternlist>",
            "<patternlist><pattern><data>0xc3 *</data></pattern></patternlist>",
            "<patterns/>",
        ] {
            assert!(read(bad).is_err(), "{bad}");
        }
    }
}
