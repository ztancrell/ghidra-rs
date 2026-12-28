//! Function Start Search (FunctionStartAnalyzer and its four variants): the search of a
//! program for the start patterns of its language (`patterns.rs` reads and picks the files),
//! and what a match does. One engine for every processor; docs/ports/start-search.md.

use super::patterns::{self, Action, After, FuncStart, StartSet};
use super::{Analysis, Image, Section};
use crate::lang::Language;
use crate::sleigh::{Parse, Sleigh};
use std::collections::{BTreeSet, HashMap, HashSet};

/// The pattern lists of a language (Patterns.findPatternFiles, FunctionStartAnalyzer.initialize
/// and readPatterns, FunctionStartAnalyzer.java:897-953).
#[derive(Default, Debug)]
pub(super) struct StartPatterns {
    /// the files `patternconstraints.xml` names: Function Start Search, After Code, After Data
    /// and the function variant search these
    pub(super) main: Vec<StartSet>,
    /// the files `prepatternconstraints.xml` names: Function Start Pre Search
    pub(super) pre: Vec<StartSet>,
    /// a pattern of `main` must follow code, must follow data, or stands at a function
    /// (hasCodeConstraints, hasDataConstraints, hasFunctionStartConstraints,
    /// FunctionStartAnalyzer.java:571-609): which of the variants run (their canAnalyze)
    pub(super) after_code: bool,
    pub(super) after_data: bool,
    pub(super) at_function: bool,
}

impl StartPatterns {
    pub(super) fn of(lang: &Language) -> Result<StartPatterns, String> {
        let read = |pre: bool| -> Result<Vec<StartSet>, String> {
            let mut sets = Vec::new();
            for name in patterns::pattern_files(lang.id, lang.compiler, pre)? {
                sets.extend(patterns::read(patterns::file(&name)?).map_err(|e| format!("{name}: {e}"))?);
            }
            Ok(sets)
        };
        let mut pats = StartPatterns { main: read(false)?, pre: read(true)?, ..StartPatterns::default() };
        for f in pats.main.iter().filter_map(StartSet::func) {
            pats.after_code |= matches!(f.after, After::Function | After::Instruction | After::Defined);
            pats.after_data |= matches!(f.after, After::Data | After::Ptr | After::Defined);
            pats.at_function |= f.valid_function;
        }
        Ok(pats)
    }
}

/// The five analyzers of the search: one `added` (FunctionStartAnalyzer.java:794-862), on
/// five schedules and two pattern lists.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum StartPass {
    /// Function Start Pre Search (FunctionStartPreFuncAnalyzer): a byte analyzer at
    /// BLOCK_ANALYSIS.before(), with the prepattern files
    Pre,
    /// Function Start Search (FunctionStartAnalyzer): a byte analyzer at
    /// CODE_ANALYSIS.after().after()
    Search,
    /// Function Start Search After Code (FunctionStartPostAnalyzer): an instruction analyzer
    /// at DATA_TYPE_PROPOGATION.before().before()
    AfterCode,
    /// Function Start Search After Data (FunctionStartDataPostAnalyzer): a data analyzer at
    /// the same priority
    AfterData,
    /// FunctionStartFuncAnalyzer: a function analyzer at FUNCTION_ANALYSIS.before().before()
    Functions,
}

/// What one search found (FunctionStartAnalyzer's running state, FunctionStartAnalyzer.java:
/// 79-86).
#[derive(Default, Debug, PartialEq, Eq)]
pub(super) struct StartHits {
    /// `<funcstart/>` matches to make a function at (funcResult)
    pub(super) funcs: BTreeSet<u64>,
    /// `<possiblefuncstart/>` matches, for the delayed creator; none is in `funcs`
    /// (potentialFuncResult)
    pub(super) possible: BTreeSet<u64>,
    /// the matches at undefined bytes: to disassemble (disassemResult)
    pub(super) disassemble: BTreeSet<u64>,
    /// every accepted match at undefined bytes or in an instruction, taken or not
    /// (codeLocations, FunctionStartAnalyzer.java:178-182, 305, 322): `Analysis::protected`
    pub(super) protected: BTreeSet<u64>,
    /// the functions a `noreturn` pattern matched in (func.setNoReturn, :327-329)
    pub(super) noreturn: BTreeSet<u64>,
    /// the functions a `thunk="true"` pattern matched at (CreateThunkFunctionCmd, :331-335)
    pub(super) thunks: BTreeSet<u64>,
    /// the labels of the patterns that matched, by address (setFunctionLabel, :350-373)
    pub(super) labels: Vec<(u64, String)>,
    /// `validcode="function"` matches where no function is: the breadcrumbs the function
    /// variant goes by (potentialMatchAddressSetPropertyMap, :241-248)
    pub(super) potential: BTreeSet<u64>,
}

/// What a search reads of the program besides its bytes.
struct Program<'a> {
    img: &'a Image,
    owner: &'a [u8],
    /// the patterns searched
    sets: &'a [StartSet],
    /// what a reference that is no plain data reference comes to: the flows, the READ and
    /// WRITE destinations, and GCC Exception Handlers' INDIRECTION references from
    /// `.eh_frame_hdr`'s table to each function it lists (FdeTable.java:163-166, a flow type)
    flows: HashSet<u64>,
    /// the destinations of the plain data references (`pure_data_refs`), or none where no
    /// analyzer has made one yet
    pure_data: &'a HashSet<u64>,
}

/// What FunctionStartAction.checkPreRequisites says of a match.
enum Prerequisites {
    Met,
    /// not met, and the address goes to postreqFailedResult: no context is stored there
    Failed,
    NotMet,
}

impl Analysis {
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

    /// `Listing.getFunctionContaining`: the function whose body holds the instruction at or
    /// around `a`.
    fn function_containing(&self, owner: &[u8], a: u64) -> Option<u64> {
        self.instruction_containing(owner, a).and_then(|i| self.body_owner.get(&i)).copied()
    }

    /// FunctionStartAction.checkAlreadyInFunctionAbove (FunctionStartAnalyzer.java:475-530).
    /// With a function right above (holding the byte before `a`): whether `a` is in that same
    /// function. Without one: whether the instruction before falls through to `a`, or a
    /// reference that is not a plain data reference comes to `a` (`flows`: every flow, READ and
    /// WRITE destination).
    pub(super) fn in_function_above(&self, owner: &[u8], a: u64, flows: &HashSet<u64>) -> bool {
        let before = a.checked_sub(1).and_then(|b| self.instruction_containing(owner, b));
        if let Some(above) = before.and_then(|b| self.body_owner.get(&b)) {
            return self.function_containing(owner, a) == Some(*above);
        }
        let falls = |b: u64| {
            self.insns.get(&b).is_some_and(|i| i.falls_through() && !self.call_return(b, i) && b + i.len as u64 == a)
        };
        before.is_some_and(falls) || flows.contains(&a)
    }

    /// FunctionStartAction.checkAfterName (FunctionStartAnalyzer.java:379-445): what must
    /// stand right before a match at `a`. Nothing where `a` starts its block or no memory lies
    /// before it. `function`: a function holds the byte before (getFunctionAbove) and `a` is
    /// not in it; `instruction`: an instruction does; `data`: defined data does; `ptr`: only
    /// plain data references come to `a` (pureDataReferencesOnly, :454-474); `defined`: an
    /// instruction before, and `a` not in the function above, or defined data before, or
    /// `ptr`'s test.
    fn check_after(&self, pr: &Program, a: u64, after: After) -> bool {
        if after == After::None || pr.img.block_of(a).is_none_or(|s| s.addr == a) {
            return true;
        }
        let before = self.instruction_containing(pr.owner, a - 1);
        // defined data: the bytes of a switch table (3) or of a pointer (4)
        let data = || a > self.code_lo && pr.owner.get((a - 1 - self.code_lo) as usize).is_some_and(|&b| b >= 3);
        let pure = || pr.pure_data.contains(&a) && !pr.flows.contains(&a);
        match after {
            After::None => true,
            After::Function => before
                .and_then(|b| self.body_owner.get(&b))
                .is_some_and(|f| self.function_containing(pr.owner, a) != Some(*f)),
            After::Instruction => before.is_some(),
            After::Data => data(),
            After::Ptr => pure(),
            After::Defined if before.is_some() => !self.in_function_above(pr.owner, a, &pr.flows),
            After::Defined => data() || pure(),
        }
    }

    /// FunctionStartAction.checkPreRequisites (FunctionStartAnalyzer.java:223-287) for a match
    /// at `a` in the block `s`: the name of the block (`section`), a function there
    /// (`validcode="function"`; without one the address is a breadcrumb for the function
    /// variant), what stands before (`after`), and the valid code behind (`validcode`,
    /// `validcodemax`), decoded with the context `ctx` the pattern sets
    /// (setDisassemblerContext) in a context of its own (PseudoDisassemblerContext).
    // lean: `validcode="true"` (a valid subroutine, no count) asks `valid_subroutine` and
    // leaves `validcodemax` out, and `contiguous="false"` is checked as `"true"`: no pattern
    // file of the repository has either, so neither was measured. Upgrade: the instruction
    // limit and the contiguous flag in `pseudo.rs`
    #[allow(clippy::too_many_arguments)]
    fn start_prerequisites(
        &self,
        pr: &Program,
        sl: &Sleigh,
        p: &mut Parse,
        s: &Section,
        a: u64,
        f: &FuncStart,
        ctx: &[(&str, u32)],
        hits: &mut StartHits,
    ) -> Prerequisites {
        if f.section.as_ref().is_some_and(|re| !re.matches(&s.name)) {
            return Prerequisites::NotMet;
        }
        if f.valid_function && !self.bodies.contains_key(&a) {
            hits.potential.insert(a);
            return Prerequisites::Failed;
        }
        if !self.check_after(pr, a, f.after) {
            return Prerequisites::Failed;
        }
        if f.validcode == 0 {
            return Prerequisites::Met;
        }
        let _trial = sl.trial_context();
        for &(name, value) in ctx {
            let _ = sl.set_context_at(a, name, value);
        }
        let valid = match (u32::try_from(f.validcode), u32::try_from(f.validcode_max)) {
            (Ok(min), max) => {
                let max = max.ok().filter(|&m| m > 0).unwrap_or(min);
                self.valid_code_run(pr.img, sl, p, pr.owner, a, max).is_some_and(|n| n >= min)
            }
            (Err(_), _) => self.valid_subroutine(pr.img, sl, p, pr.owner, &BTreeSet::new(), a, true, true),
        };
        if valid {
            Prerequisites::Met
        } else {
            Prerequisites::NotMet
        }
    }

    /// MemoryBytePatternSearcher.processMatch (MemoryBytePatternSearcher.java:118-136) for
    /// every pattern of `sets` that matches with its mark at the byte `o` of the block `s`: its
    /// actions in the file's order.
    /// - `<setcontext>` (ContextAction.apply, FunctionStartAnalyzer.java:722-743): at undefined
    ///   bytes the value joins the context of the match, which is stored at the address when
    ///   an action disassembles there, or after the actions unless a prerequisite failed
    ///   (setCurrentContext, postMatchApply :821-829).
    /// - `<codeboundary/>` (CodeBoundaryAction.apply, :169-185): undefined bytes are
    ///   disassembled; they and an instruction are code locations.
    /// - `<funcstart>` and `<possiblefuncstart>`: `start_prerequisites`, then applyActionToSet
    ///   (:289-348) at instruction alignment. Undefined bytes: disassemble, take, protect. An
    ///   instruction: protect, and take it where it is in no function and not
    ///   `in_function_above`. Defined data: nothing. In a function, `noreturn` marks it; the
    ///   label is made in any case.
    // lean: a pattern with `<setcontext>` is left out where the language keeps no context by
    // address (MIPS_BE_patterns.xml and MIPS_LE_patterns.xml: `ISA_MODE`, mips16, which is not
    // followed here either). Upgrade: with the MIPS modes.
    // lean: a match inside an instruction of no function takes nothing; Java asks
    // CreateFunctionCmd, which makes no function where no instruction starts.
    ///   `thunk="true"` makes the function a thunk (`pattern_thunk`, in `start_apply`).
    // lean: `noreturn` is the function's flag in the output;
    // the flow of its callers does not see it.
    fn start_at(&self, pr: &Program, sl: &Sleigh, p: &mut Parse, s: &Section, o: usize, hits: &mut StartHits) {
        let a = s.addr + o as u64;
        if a < self.code_lo || a >= self.code_hi || pr.img.in_header(a) {
            return;
        }
        let lang = pr.img.lang;
        // lean: Allegrex has `insn_align` 1 (its flows are not checked); its instructions lie
        // at multiples of `bad_step`. Upgrade: Allegrex's alignment in `insn_align`
        let align = u64::from(if lang.insn_align == 1 { lang.bad_step } else { lang.insn_align });
        let state = pr.owner[(a - self.code_lo) as usize];
        let store = |ctx: &mut Vec<(&str, u32)>| {
            for (name, value) in ctx.drain(..) {
                let _ = sl.set_context_at(a, name, value);
            }
        };
        // postreqFailedResult holds the address: no later match stores its context there
        let mut failed = false;
        for set in pr.sets.iter().filter(|x| x.matches_at(&s.data, o, s.addr)) {
            if !lang.context_by_address && set.sets_context() {
                continue;
            }
            let mut ctx: Vec<(&str, u32)> = Vec::new();
            for action in &set.actions {
                match action {
                    Action::SetContext { name, value } => {
                        if state == 0 {
                            ctx.push((name, *value));
                        }
                    }
                    Action::CodeBoundary => {
                        if state == 0 && a.is_multiple_of(align) {
                            store(&mut ctx);
                            hits.disassemble.insert(a);
                        }
                        if state < 3 {
                            hits.protected.insert(a);
                        }
                    }
                    Action::Func(f) => {
                        match self.start_prerequisites(pr, sl, p, s, a, f, &ctx, hits) {
                            Prerequisites::Failed => failed = true,
                            Prerequisites::NotMet => {}
                            Prerequisites::Met if !a.is_multiple_of(align) => {}
                            Prerequisites::Met => {
                                let func = self.function_containing(pr.owner, a);
                                let take = match state {
                                    0 => {
                                        store(&mut ctx);
                                        hits.disassemble.insert(a);
                                        true
                                    }
                                    1 => func.is_none() && !self.in_function_above(pr.owner, a, &pr.flows),
                                    _ => false,
                                };
                                if state < 3 {
                                    hits.protected.insert(a);
                                }
                                if take {
                                    let result = if f.possible { &mut hits.possible } else { &mut hits.funcs };
                                    result.insert(a);
                                }
                                if let (Some(func), true) = (func, f.noreturn) {
                                    hits.noreturn.insert(func);
                                }
                                if func == Some(a) && f.thunk {
                                    hits.thunks.insert(a);
                                }
                                if let Some(label) = &f.label {
                                    hits.labels.push((a, label.clone()));
                                }
                            }
                        }
                        // FunctionStartAction.apply drops the context it did not store
                        // (:213-220); PossibleFunctionStartAction.apply keeps it (:685-690)
                        if !f.possible {
                            ctx.clear();
                        }
                    }
                }
            }
            if !failed {
                store(&mut ctx);
            }
        }
    }

    /// The search of FunctionStartAnalyzer.added (FunctionStartAnalyzer.java:794-833) with the
    /// patterns `sets`: over the executable blocks (checkForExecuteBlock, the option's
    /// default), or with `marks` over those addresses only. Java's searcher reports a match
    /// whose mark lies in the set it was given, with the bytes of a prepattern taken from
    /// before the set and the rest of the pattern from behind it, inside the block
    /// (ProgramMemorySearcher.searchRange, BulkPatternSearcher.addMatchesFilteredByEffectiveStart).
    /// `pure_data`: `pure_data_refs`, or none where no analyzer has made a data reference yet.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn start_hits(
        &self,
        img: &Image,
        sl: &Sleigh,
        p: &mut Parse,
        owner: &[u8],
        sets: &[StartSet],
        marks: Option<&BTreeSet<u64>>,
        pure_data: &HashSet<u64>,
    ) -> StartHits {
        let mut flows: HashSet<u64> = self.tables.values().flatten().copied().collect();
        for i in self.insns.values() {
            flows.extend(i.target);
            flows.extend(self.computed_target(i));
            flows.extend(&i.rw);
        }
        flows.extend(self.jump_refs.values());
        flows.extend(self.jump_more.values());
        flows.extend(self.frame_refs.iter().filter(|r| r.2).map(|r| r.1));
        let pr = Program { img, owner, sets, flows, pure_data };
        let mut hits = StartHits::default();
        match marks {
            None => {
                for s in img.sections.iter().filter(|s| s.exec) {
                    for o in 0..s.data.len() {
                        self.start_at(&pr, sl, p, s, o, &mut hits);
                    }
                }
            }
            Some(marks) => {
                let mut sec: Option<&Section> = None;
                for &a in marks {
                    if sec.is_none_or(|s| a < s.addr || ((a - s.addr) as usize) >= s.data.len()) {
                        sec = img.block_of(a);
                    }
                    if let Some(s) = sec.filter(|s| s.exec) {
                        self.start_at(&pr, sl, p, s, (a - s.addr) as usize, &mut hits);
                    }
                }
            }
        }
        // potentialFuncResult.subtract(funcResult) (:850)
        hits.possible.retain(|a| !hits.funcs.contains(a));
        hits
    }

    /// The destinations of the plain data references (pureDataReferencesOnly,
    /// FunctionStartAnalyzer.java:454-474): of the instructions' constants that are no READ or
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

    /// What FunctionStartAnalyzer.added does with its search's results
    /// (FunctionStartAnalyzer.java:835-861): the function starts are disassembled, in address
    /// order, and made functions (by the caller's CreateFunctionCmd); the possible starts are
    /// disassembled and left in `possible_starts` for the delayed creator; the code locations
    /// are protected. The labels, the `noreturn` marks and the breadcrumbs of the function
    /// variant are kept.
    ///
    /// Both disassemblies are commands of the analysis manager's queue: the possible starts' at
    /// DISASSEMBLY (300), the function starts' at the priority of the analyzer less 2
    /// (getDisassemblyPriority). So the possible starts come first, but for Pre Search's (197).
    // lean: both inside the task; Java runs what lies between the two priorities on the code of the
    // first ahead of the second. Upgrade: background commands in the queue
    #[allow(clippy::too_many_arguments)]
    pub(super) fn start_apply(
        &mut self,
        img: &Image,
        sl: &Sleigh,
        p: &mut Parse,
        owner: &mut [u8],
        queue: &mut Vec<u64>,
        pass: StartPass,
        hits: StartHits,
    ) {
        self.protected.extend(&hits.protected);
        self.start_potential.extend(&hits.potential);
        self.start_noreturn.extend(&hits.noreturn);
        self.start_labels.extend(hits.labels);
        // CreateThunkFunctionCmd at these is the caller's: the driver tells the function analyzers of the
        // functions it makes and cuts, with the no-return marks of the bodies in place
        self.start_thunks.extend(&hits.thunks);
        self.funcs.extend(&hits.funcs);
        for definite in [pass == StartPass::Pre, pass != StartPass::Pre] {
            // `descend` takes the last first
            queue.extend(hits.disassemble.iter().rev().filter(|a| hits.funcs.contains(a) == definite));
            self.descend(img, sl, p, owner, queue, &mut Vec::new());
        }
        self.possible_starts = hits.possible;
    }

    /// One call of FunctionStartAnalyzer.added for the analyzer `pass`, on the set `added` of
    /// its kind the queue hands it; `whole`: the set is the whole program
    /// (AutoAnalysisManager.reAnalyzeAll tells every analyzer of all of memory first).
    /// - Pre Search and Function Start Search are byte analyzers: one search of the executable
    ///   blocks, each with its pattern list.
    /// - After Code: the whole program on its first call, then the instructions added.
    /// - After Data: the whole program on its first call. A later set is defined data, where
    ///   no action does anything (applyActionToSet, CodeBoundaryAction.apply).
    /// - The function variant (FunctionStartFuncAnalyzer.added): the functions added that an
    ///   earlier search left a breadcrumb at.
    ///
    /// The breadcrumbs of the addresses searched are dropped first (:809-811).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn start_task(
        &mut self,
        img: &Image,
        sl: &Sleigh,
        p: &mut Parse,
        owner: &mut [u8],
        queue: &mut Vec<u64>,
        pats: &StartPatterns,
        pass: StartPass,
        added: &BTreeSet<u64>,
        whole: bool,
    ) {
        // the possible starts are those of this call: the delayed creator is asked once for each
        self.possible_starts.clear();
        let sets = if pass == StartPass::Pre { &pats.pre } else { &pats.main };
        if sets.is_empty() {
            return;
        }
        let marks: Option<BTreeSet<u64>> = match pass {
            StartPass::Pre | StartPass::Search => None,
            StartPass::AfterCode | StartPass::AfterData if whole => None,
            StartPass::AfterCode => Some(added.clone()),
            StartPass::AfterData => return,
            StartPass::Functions => Some(added.intersection(&self.start_potential).copied().collect()),
        };
        match &marks {
            None => self.start_potential.clear(),
            Some(marks) if marks.is_empty() => return,
            Some(marks) => self.start_potential.retain(|a| !marks.contains(a)),
        }
        // no analyzer has made a data reference before the first two searches
        let pure = match pass {
            StartPass::Pre | StartPass::Search => HashSet::new(),
            _ => self.pure_data_refs(),
        };
        let hits = self.start_hits(img, sl, p, owner, sets, marks.as_ref(), &pure);
        self.start_apply(img, sl, p, owner, queue, pass, hits);
    }

    /// The function variant on the functions `made` an edit makes, which the analysis manager
    /// tells FunctionStartFuncAnalyzer of like any other: the label and the `noreturn` mark of
    /// the patterns that match at one. A pattern asks for the function at its match, so each
    /// gets its body here. Returns the functions a `thunk="true"` pattern matched at, where the thunk
    /// command ran.
    pub(crate) fn start_at_made(
        &mut self,
        img: &Image,
        sl: &Sleigh,
        made: &BTreeSet<u64>,
    ) -> Result<BTreeSet<u64>, String> {
        let added: BTreeSet<u64> = made.intersection(&self.start_potential).copied().collect();
        if added.is_empty() {
            return Ok(BTreeSet::new());
        }
        let pats = StartPatterns::of(img.lang)?;
        self.body_owner = self.bodies.iter().flat_map(|(&f, b)| b.iter().map(move |&a| (a, f))).collect();
        let had: Vec<(u64, bool, bool)> =
            added.iter().map(|&f| (f, self.start_labels.contains_key(&f), self.start_noreturn.contains(&f))).collect();
        // a body for each, the target of a thunk a pattern makes among them
        for &f in made.iter().filter(|f| self.funcs.contains(f) && self.insns.contains_key(f)) {
            let body = self.body_of(f);
            self.body_owner.extend(body.iter().map(|&a| (a, f)));
            self.bodies.insert(f, body);
        }
        let (mut p, mut owner, mut queue) = (sl.new_parse(), self.listing(img), Vec::new());
        self.start_task(img, sl, &mut p, &mut owner, &mut queue, &pats, StartPass::Functions, &added, false);
        let tried = std::mem::take(&mut self.start_thunks);
        for &f in &tried {
            self.pattern_thunk(img, f, &mut BTreeSet::new());
        }
        for (f, label, mark) in had {
            let new = (!label && self.start_labels.contains_key(&f), !mark && self.start_noreturn.contains(&f));
            self.start_made.insert(f, new);
        }
        self.body_owner = HashMap::new(); // as `run` leaves it
        Ok(tried)
    }
}

#[cfg(test)]
mod tests {
    use super::{StartHits, StartPass, StartPatterns};
    use crate::analysis::patterns::{self, StartSet};
    use crate::analysis::tests::bare;
    use crate::analysis::{Analysis, Flow, Image, Section};
    use crate::sleigh::Sleigh;
    use std::collections::{BTreeSet, HashSet};

    fn section(name: &str, data: Vec<u8>) -> Section {
        Section { name: name.into(), exec: true, readonly: true, zero_tail: 0, addr: 0, data }
    }

    fn list(body: &str) -> Vec<StartSet> {
        patterns::read(&format!("<patternlist>{body}</patternlist>")).unwrap()
    }

    fn x86() -> Sleigh {
        Sleigh::load(&Sleigh::sla_path("x86")).unwrap()
    }

    /// One search of all of `img`, with no data reference known.
    fn search(an: &Analysis, img: &Image, sl: &Sleigh, owner: &[u8], sets: &[StartSet]) -> StartHits {
        an.start_hits(img, sl, &mut sl.new_parse(), owner, sets, None, &HashSet::new())
    }

    fn ret(a: u64) -> (u64, Flow, Option<u64>) {
        (a, Flow::Return, None)
    }

    #[test]
    fn start_match_at_an_instruction_outside_every_function() {
        // 0x10 `RET` ends function 0x10; 0x11 is code in no function after it; 0x20 `NOP`
        // (in no function) falls into 0x21; 0x31 follows undefined bytes
        let insns = [ret(0x10), ret(0x11), (0x20, Flow::Fall, None), ret(0x21)];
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
        // x86win_patterns.xml: `C3` then `PUSH ESI : MOV ESI,[ESP + 8]` (`possiblefuncstart
        // after="defined"`) at an instruction, at undefined bytes after an instruction, and
        // after undefined bytes
        let mut data = vec![0u8; 0x40];
        data[0x10] = 0xc3;
        data[0x11..0x16].copy_from_slice(&[0x56, 0x8b, 0x74, 0x24, 0x08]);
        data[0x2f] = 0xc3;
        data[0x30..0x35].copy_from_slice(&[0x56, 0x8b, 0x74, 0x24, 0x08]);
        let img = Image { sections: vec![section(".text", data)], ..Image::default() };
        let pats = StartPatterns::of(img.lang).unwrap();
        assert!(pats.after_code && pats.after_data && pats.at_function && !pats.pre.is_empty());
        let sl = x86();
        let hits = search(&an, &img, &sl, &owner, &pats.main);
        assert_eq!((hits.funcs.len(), &hits.possible), (0, &BTreeSet::from([0x11])));
        owner[0x2f] = 1;
        let hits = search(&an, &img, &sl, &owner, &pats.main);
        assert_eq!(hits.possible, BTreeSet::from([0x11, 0x30]));
        assert_eq!(hits.disassemble, BTreeSet::from([0x30]));
        // a search of a set reports the matches whose mark lies in it
        let marks = BTreeSet::from([0x10, 0x11, 0x2f]);
        let hits = an.start_hits(&img, &sl, &mut sl.new_parse(), &owner, &pats.main, Some(&marks), &none);
        assert_eq!(hits.possible, BTreeSet::from([0x11]));
    }

    /// FunctionStartAction.checkAfterName: each `after`, at the start of the block (0x00),
    /// behind a function (0x11), behind an instruction of no function (0x21), behind defined
    /// data (0x31) and behind undefined bytes (0x39); then the block's name and the alignment
    /// of the pattern.
    #[test]
    fn what_must_stand_before_a_match() {
        let (mut an, _) = bare(&[ret(0x10), ret(0x20)], &[0x10]);
        an.code_hi = 0x40;
        let mut owner = [0u8; 0x40];
        (owner[0x10], owner[0x20], owner[0x30]) = (1, 1, 3);
        let mut data = vec![0u8; 0x40];
        [0x00, 0x11, 0x21, 0x31, 0x39].iter().for_each(|&o: &usize| data[o] = 0x56);
        let img = Image { sections: vec![section(".plt.sec", data)], ..Image::default() };
        let sl = x86();
        let hits = |attrs: &str, pure: &[u64]| {
            let sets = list(&format!("<pattern><data>0x56</data><funcstart {attrs}/></pattern>"));
            let pure = pure.iter().copied().collect();
            an.start_hits(&img, &sl, &mut sl.new_parse(), &owner, &sets, None, &pure).funcs
        };
        assert_eq!(hits("", &[]), BTreeSet::from([0x00, 0x11, 0x21, 0x31, 0x39]));
        assert_eq!(hits("after=\"function\"", &[]), BTreeSet::from([0x00, 0x11]));
        assert_eq!(hits("after=\"instruction\"", &[]), BTreeSet::from([0x00, 0x11, 0x21]));
        assert_eq!(hits("after=\"data\"", &[]), BTreeSet::from([0x00, 0x31]));
        assert_eq!(hits("after=\"ptr\"", &[]), BTreeSet::from([0x00]));
        assert_eq!(hits("after=\"ptr\"", &[0x39, 0x21]), BTreeSet::from([0x00, 0x21, 0x39]));
        assert_eq!(hits("after=\"defined\"", &[]), BTreeSet::from([0x00, 0x11, 0x21, 0x31]));
        assert_eq!(hits("after=\"defined\"", &[0x39]), BTreeSet::from([0x00, 0x11, 0x21, 0x31, 0x39]));
        // the name of the block
        assert_eq!(hits("section=\"(?i)(\\.plt(\\.sec)?)\"", &[]).len(), 5);
        assert_eq!(hits("section=\"(?i)(\\.plt)\"", &[]).len(), 0);
        // `<align>`: the start of the pattern at a multiple of 8
        let sets = list("<pattern><data>0x56</data><align mark=\"0\" bits=\"3\"/><funcstart/></pattern>");
        assert_eq!(search(&an, &img, &sl, &owner, &sets).funcs, BTreeSet::from([0x00]));
    }

    /// `validcode="N"`: that many instructions decode in a row from the match.
    #[test]
    fn valid_code_behind_a_match() {
        let (mut an, _) = bare(&[], &[]);
        an.code_hi = 0x40;
        let owner = [0u8; 0x40];
        let mut data = vec![0u8; 0x40];
        data[0x10..0x14].copy_from_slice(&[0x55, 0x8b, 0xec, 0xc3]); // PUSH EBP; MOV EBP,ESP; RET
        data[0x20..0x22].copy_from_slice(&[0x55, 0xc3]); // PUSH EBP; RET
        let img = Image { sections: vec![section(".text", data)], ..Image::default() };
        let sl = x86();
        let sets = list("<pattern><data>0x55</data><funcstart validcode=\"3\"/></pattern>");
        assert_eq!(search(&an, &img, &sl, &owner, &sets).funcs, BTreeSet::from([0x10]));
        let sets = list("<pattern><data>0x55</data><funcstart validcode=\"2\"/></pattern>");
        assert_eq!(search(&an, &img, &sl, &owner, &sets).funcs, BTreeSet::from([0x10, 0x20]));
    }

    /// PseudoDisassembler.MAX_REPEAT_BYTES_LIMIT: five instructions in a row of one repeated byte
    /// are no valid code, four are.
    #[test]
    fn a_run_of_one_repeated_byte_is_no_valid_code() {
        let (mut an, _) = bare(&[], &[]);
        an.code_hi = 0x40;
        let mut data = vec![0u8; 0x40];
        data[0x10..0x17].copy_from_slice(&[0x55, 0x90, 0x90, 0x90, 0x90, 0x90, 0xc3]); // PUSH EBP; NOP x5; RET
        data[0x20..0x27].copy_from_slice(&[0x55, 0x90, 0x90, 0x90, 0x90, 0x40, 0xc3]); // NOP x4; INC EAX
        data[0x30..0x37].copy_from_slice(&[0x55, 0x90, 0x90, 0x90, 0x40, 0x40, 0xc3]); // NOP x3; INC EAX x2
        let img = Image { sections: vec![section(".text", data)], ..Image::default() };
        let sets = list("<pattern><data>0x55</data><funcstart validcode=\"6\"/></pattern>");
        let sl = x86();
        assert_eq!(search(&an, &img, &sl, &[0u8; 0x40], &sets).funcs, BTreeSet::from([0x20, 0x30]));
    }

    /// A match inside an instruction of the function above is in that function
    /// (getFunctionContaining): it is not taken, and no protected location.
    #[test]
    fn a_match_inside_an_instruction_is_in_its_function() {
        let (mut an, _) = bare(&[ret(0x10)], &[0x10]);
        an.code_hi = 0x40;
        an.insns.get_mut(&0x10).unwrap().len = 2;
        let mut owner = [0u8; 0x40];
        owner[0x10..0x12].copy_from_slice(&[1, 2]);
        let mut data = vec![0u8; 0x40];
        data[0x11] = 0x56;
        let img = Image { sections: vec![section(".text", data)], ..Image::default() };
        let sl = x86();
        for after in ["function", "defined"] {
            let sets = list(&format!("<pattern><data>0x56</data><funcstart after=\"{after}\"/></pattern>"));
            assert_eq!(search(&an, &img, &sl, &owner, &sets), StartHits::default(), "{after}");
        }
    }

    /// FunctionStartAnalyzer.added (:835-845): the possible starts are disassembled at DISASSEMBLY
    /// (300), the definite ones at the task's priority less 2, which only after Pre Search (197)
    /// is ahead of it. The first of two starts that overlap gets its bytes.
    #[test]
    fn possible_starts_are_disassembled_ahead_of_definite_ones() {
        let mut data = vec![0u8; 0x40];
        // a definite start: MOV EAX,0x90c35690; RET. A possible one in its constant: PUSH ESI; RET
        data[0x10..0x16].copy_from_slice(&[0xb8, 0x90, 0x56, 0xc3, 0x90, 0xc3]);
        let img = Image { sections: vec![section(".text", data)], ..Image::default() };
        let sets = || {
            list(
                "<pattern><data>0xb890</data><funcstart/></pattern>\
                 <pattern><data>0x56c3</data><possiblefuncstart/></pattern>",
            )
        };
        let pats = StartPatterns { main: sets(), pre: sets(), ..StartPatterns::default() };
        let sl = x86();
        for (pass, code) in [
            (StartPass::Pre, [0x10, 0x15]),
            (StartPass::Search, [0x12, 0x13]),
            (StartPass::AfterCode, [0x12, 0x13]),
            (StartPass::AfterData, [0x12, 0x13]),
        ] {
            let (mut an, _) = bare(&[], &[]);
            an.code_hi = 0x40;
            let (mut p, mut owner) = (sl.new_parse(), [0u8; 0x40]);
            an.start_task(&img, &sl, &mut p, &mut owner, &mut Vec::new(), &pats, pass, &BTreeSet::new(), true);
            assert_eq!(an.insns.keys().copied().collect::<Vec<_>>(), code, "{pass:?}");
        }
    }

    /// AutoAnalysisManager.reAnalyzeAll: the first call of After Code has the whole program where
    /// the loader left an instruction, such as the `blrl` of an executable `.got` of PowerPC 32
    /// (PowerPC_ElfExtension.markupGotBLRL, findBLRL).
    #[test]
    fn a_blrl_in_the_got_is_code_at_load() {
        let blrl = 0x4e80_0021u32;
        for (name, exec, got, code) in [
            (".got", true, [1, 2, blrl, 0], true),
            (".got.plt", true, [1, 2, 3, blrl], true),
            (".got", false, [1, 2, blrl, 0], false),
            (".data", true, [1, 2, blrl, 0], false),
            // a word behind it, and the first word of the block
            (".got", true, [1, 2, blrl, 1], false),
            (".got", true, [blrl, 0, 0, 0], false),
        ] {
            let data = got.iter().flat_map(|w| w.to_be_bytes()).collect();
            let img = Image {
                sections: vec![Section { addr: 0x2000, exec: false, ..section(name, data) }],
                lang: &crate::lang::ppc::PPC32BE,
                segment_exec: [(0x2000, exec)].into(),
                ..Image::default()
            };
            assert_eq!(img.lang.elf_machine.unwrap().code_at_load(&img), code, "{name} {exec} {got:x?}");
        }
    }

    /// x86win_patterns.xml, `CC` with `validcode="function" label="__break" noreturn="true"`:
    /// at a function it labels and marks it; where no function is it leaves a breadcrumb, and
    /// the function variant comes back to it once a function is made there.
    #[test]
    fn a_function_pattern_waits_for_its_function() {
        let (mut an, _) = bare(&[ret(0x10), ret(0x20), ret(0x30)], &[0x10]);
        an.code_hi = 0x40;
        let mut owner = [0u8; 0x40];
        let mut data = vec![0x33u8; 0x40];
        for o in [0x10, 0x20, 0x30] {
            (owner[o], data[o]) = (1, 0xcc);
        }
        let img = Image { sections: vec![section(".text", data)], ..Image::default() };
        let pats = StartPatterns::of(img.lang).unwrap();
        let sl = x86();
        let hits = search(&an, &img, &sl, &owner, &pats.main);
        assert_eq!(hits.labels, [(0x10, "__break".to_string())]);
        assert_eq!((&hits.noreturn, &hits.protected), (&BTreeSet::from([0x10]), &BTreeSet::from([0x10])));
        assert_eq!(hits.potential, BTreeSet::from([0x20, 0x30]));
        assert!(hits.funcs.is_empty() && hits.possible.is_empty());
        let (mut p, mut queue) = (sl.new_parse(), Vec::new());
        an.start_apply(&img, &sl, &mut p, &mut owner, &mut queue, StartPass::Search, hits);
        // functions are made at 0x20 and 0x30; the breadcrumb of 0x30 was dropped meanwhile
        for f in [0x20, 0x30] {
            an.bodies.insert(f, vec![f]);
            an.body_owner.insert(f, f);
        }
        an.start_potential.remove(&0x30);
        let added = BTreeSet::from([0x20, 0x30]);
        an.start_task(&img, &sl, &mut p, &mut owner, &mut queue, &pats, StartPass::Functions, &added, false);
        assert_eq!(an.start_labels.keys().copied().collect::<Vec<_>>(), [0x10, 0x20]);
        assert_eq!(an.start_noreturn, BTreeSet::from([0x10, 0x20]));
        assert!(an.start_potential.is_empty() && an.protected.contains(&0x20) && !an.protected.contains(&0x30));
    }

    /// `<setcontext>`: undefined bytes a pattern matches at are disassembled in its mode.
    #[test]
    fn a_match_is_disassembled_with_its_context() {
        // Thumb `push {r4, lr}; bx lr`, twice; the second pattern sets no context
        let mut data = vec![0u8; 0x40];
        data[0x10..0x14].copy_from_slice(&[0x10, 0xb5, 0x70, 0x47]);
        let img = Image { sections: vec![section(".text", data)], lang: &crate::lang::arm::ARM, ..Image::default() };
        let mut sl = Sleigh::load(&crate::lang::arm::ARM.sla_path()).unwrap();
        sl.use_program_context();
        let (mut an, _) = bare(&[], &[]);
        an.code_hi = 0x40;
        let mut owner = [0u8; 0x40];
        let sets = list("<pattern><data>0x10b5</data><setcontext name=\"TMode\" value=\"1\"/><funcstart/></pattern>");
        let hits = search(&an, &img, &sl, &owner, &sets);
        assert_eq!(hits.funcs, BTreeSet::from([0x10]));
        an.start_apply(&img, &sl, &mut sl.new_parse(), &mut owner, &mut Vec::new(), StartPass::Search, hits);
        assert_eq!(an.insns.get(&0x10).map(|i| i.len), Some(2));
        assert_eq!(owner[0x10..0x14], [1, 2, 1, 2]);
    }

    /// FunctionStartAction.applyActionToSet and CodeBoundaryAction.apply: every accepted match is a
    /// protected location (`codeLocations`), at undefined bytes, at an instruction of a function
    /// and for a possible start too; defined data is none.
    #[test]
    fn every_accepted_match_is_a_protected_location() {
        // x86-32: `C3`, then a `<possiblefuncstart>` at a function and one at undefined bytes
        let mut data = vec![0u8; 0x40];
        for o in [0x10, 0x30] {
            data[o] = 0xc3;
            data[o + 1..o + 7].copy_from_slice(&[0x56, 0x8b, 0x74, 0x24, 0x08, 0xc3]);
        }
        let img = Image { sections: vec![section(".text", data)], ..Image::default() };
        let sl = x86();
        let (mut an, _) = bare(&[ret(0x10), ret(0x11), ret(0x30)], &[0x10, 0x11]);
        an.code_hi = 0x40;
        let mut owner = [0u8; 0x40];
        [0x10, 0x11, 0x30].iter().for_each(|&a: &usize| owner[a] = 1);
        let pats = StartPatterns::of(img.lang).unwrap();
        let none = BTreeSet::new();
        let mut p = sl.new_parse();
        an.start_task(&img, &sl, &mut p, &mut owner, &mut Vec::new(), &pats, StartPass::Search, &none, true);
        assert_eq!(an.protected, BTreeSet::from([0x11, 0x31]));

        // x86-64: RET NOP, then PUSH RBP; MOV RBP,RSP: at an instruction, and at undefined bytes
        let mut data = vec![0u8; 0x40];
        for o in [0x10, 0x30] {
            data[o..o + 7].copy_from_slice(&[0xc3, 0x90, 0x55, 0x48, 0x89, 0xe5, 0xc3]);
        }
        let img = Image { sections: vec![section(".text", data)], lang: &crate::lang::x86::X86_64, ..Image::default() };
        let sl = Sleigh::load(&Sleigh::sla_path("x86-64")).unwrap();
        let (mut an, _) = bare(&[ret(0x12)], &[0x12]);
        an.code_hi = 0x40;
        let mut owner = [0u8; 0x40];
        owner[0x12] = 1;
        let pats = StartPatterns::of(img.lang).unwrap();
        let mut p = sl.new_parse();
        an.start_task(&img, &sl, &mut p, &mut owner, &mut Vec::new(), &pats, StartPass::Search, &none, true);
        assert_eq!(an.protected, BTreeSet::from([0x12, 0x32]));

        // PowerPC: `stwu r1,-16(r1)` as a start, `mflr r0` as a possible one
        let sets = list(
            "<pattern><data>0x9421fff0</data><funcstart/></pattern>\
             <pattern><data>0x7c0802a6</data><possiblefuncstart/></pattern>",
        );
        let mut data = vec![0u8; 0x40];
        for (o, w) in [(0x10, 0x9421_fff0u32), (0x14, 0x4e80_0020), (0x20, 0x9421_fff0), (0x24, 0x4e80_0020)] {
            data[o..o + 4].copy_from_slice(&w.to_be_bytes());
        }
        for (o, w) in [(0x30, 0x7c08_02a6u32), (0x34, 0x4e80_0020)] {
            data[o..o + 4].copy_from_slice(&w.to_be_bytes());
        }
        let img =
            Image { sections: vec![section(".text", data)], lang: &crate::lang::ppc::PPC32BE, ..Image::default() };
        let sl = Sleigh::load(&crate::lang::ppc::PPC32BE.sla_path()).unwrap();
        let (mut an, _) = bare(&[ret(0x10)], &[0x10]);
        an.code_hi = 0x40;
        let mut owner = [0u8; 0x40];
        owner[0x10] = 1;
        let hits = search(&an, &img, &sl, &owner, &sets);
        an.start_apply(&img, &sl, &mut sl.new_parse(), &mut owner, &mut Vec::new(), StartPass::Search, hits);
        assert_eq!(an.protected, BTreeSet::from([0x10, 0x20, 0x30]));

        // the patterns of Ghidra: `stwu r1; mfspr r0,lr` has `<codeboundary/>` and a start that wants
        // defined bytes before it. Here it is code right behind a call
        let mut data = vec![0u8; 0x40];
        for (o, w) in [(0x10, 0x4800_0021u32), (0x14, 0x9421_fff0), (0x18, 0x7c08_02a6), (0x1c, 0x4e80_0020)] {
            data[o..o + 4].copy_from_slice(&w.to_be_bytes());
        }
        let img =
            Image { sections: vec![section(".text", data)], lang: &crate::lang::ppc::PPC32BE, ..Image::default() };
        let code = [(0x10, Flow::Call, Some(0x30)), (0x14, Flow::Fall, None), (0x18, Flow::Fall, None), ret(0x1c)];
        let (mut an, _) = bare(&code, &[0x10]);
        an.code_hi = 0x40;
        let mut owner = [0u8; 0x40];
        [0x10, 0x14, 0x18, 0x1c].iter().for_each(|&a: &usize| owner[a] = 1);
        let pats = StartPatterns::of(img.lang).unwrap();
        let mut p = sl.new_parse();
        an.start_task(&img, &sl, &mut p, &mut owner, &mut Vec::new(), &pats, StartPass::Search, &none, true);
        assert_eq!(an.protected, BTreeSet::from([0x14]));

        // AArch64 and ARM: a start and a boundary, each at an instruction of a function, at undefined
        // bytes and at defined data (a switch table's, 3, and a pointer's, 4), which is none
        let a64 = [0xa9bf_7bfdu32, 0xd503_233f, 0xd65f_03c0]; // STP x29,x30,[SP,#-16]!; PACIASP; RET
        let arm = [0xe92d_4010u32, 0xe1a0_c00d, 0xe12f_ff1e]; // PUSH {r4,lr}; MOV r12,sp; BX LR
        for (lang, [start, boundary, end]) in [(&crate::lang::aarch64::AARCH64, a64), (&crate::lang::arm::ARM, arm)] {
            let bytes = |w: u32| w.to_le_bytes().iter().fold(String::from("0x"), |s, b| s + &format!("{b:02x}"));
            let sets = list(&format!(
                "<pattern><data>{}</data><funcstart/></pattern><pattern><data>{}</data><codeboundary/></pattern>",
                bytes(start),
                bytes(boundary)
            ));
            let mut data = vec![0u8; 0x60];
            for o in [0x10, 0x20, 0x30] {
                for (n, w) in [start, end, boundary].into_iter().enumerate() {
                    data[o + 4 * n..o + 4 * n + 4].copy_from_slice(&w.to_le_bytes());
                }
            }
            let img = Image { sections: vec![section(".text", data)], lang, ..Image::default() };
            let sl = Sleigh::load(&lang.sla_path()).unwrap();
            let (mut an, _) = bare(&[(0x10, Flow::Fall, None), ret(0x14), (0x18, Flow::Fall, None)], &[0x10]);
            an.code_hi = 0x60;
            let mut owner = [0u8; 0x60];
            [0x10, 0x14, 0x18].iter().for_each(|&a: &usize| owner[a] = 1);
            owner[0x30..0x38].fill(3);
            owner[0x38..0x3c].fill(4);
            let hits = search(&an, &img, &sl, &owner, &sets);
            an.start_apply(&img, &sl, &mut sl.new_parse(), &mut owner, &mut Vec::new(), StartPass::Search, hits);
            assert_eq!(an.protected, BTreeSet::from([0x10, 0x18, 0x20, 0x28]), "{}", lang.sla_path().display());
        }
    }
}
