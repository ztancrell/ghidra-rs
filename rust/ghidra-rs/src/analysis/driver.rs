//! `Analysis::run`: the task queue (`queue.rs`) and the order the analyzers run in, as Ghidra's
//! auto-analysis orders them.

use super::constprop::Listing;
use super::noreturn::{listed_noreturn, ELF_NORETURN, PE_NORETURN};
use super::start_search::{StartPass, StartPatterns};
use super::thunks::Thunked;
use super::{ptr_value, repair, Analysis, Flow, Format, Image, Refs};
use crate::lang::CallRules;
use crate::queue::{priority, Analyzer, Kind, Manager};
use crate::sleigh::Sleigh;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

impl Analysis {
    /// Discover code and functions from exports, the entry point, RTTI vftables, call targets,
    /// prologue patterns and far jumps, then compute function bodies. `extra` entries are
    /// disassembled and made functions too; with `exact`, they are the whole function set.
    pub fn run(img: &Image, sl: &Sleigh, extra: &[u64], exact: bool) -> Result<Analysis, String> {
        // the code of a Mach-O file is `__TEXT,__text`; a raw or hex file has no `.text`: its first
        // executable block stands in (analysis/raw.rs)
        let text_name = if img.format == Format::MachO { "__text" } else { ".text" };
        let text = img.section(text_name).or_else(|| img.flat_text()).ok_or(format!("no {text_name} section"))?;
        let exec = || img.sections.iter().filter(|s| s.exec);
        let code_lo = exec().map(|s| s.addr).min().unwrap_or(0);
        let code_hi = exec().map(|s| s.addr + s.data.len() as u64).max().unwrap_or(0);
        // lean: `owner` and its kin keep a byte for each address from the first executable section
        // to the last, so the code may not span more than 4 GiB. Upgrade: a map per section
        if code_hi - code_lo > 1 << 32 {
            return Err(format!("the executable sections span more than 4 GiB ({code_lo:#x} to {code_hi:#x})"));
        }
        let mut an = Analysis {
            text_start: text.addr,
            text_end: text.addr + text.data.len() as u64,
            code_lo,
            code_hi,
            insns: BTreeMap::new(),
            tables: HashMap::new(),
            funcs: BTreeSet::new(),
            noreturn: HashSet::new(),
            fallthru: HashSet::new(),
            jump_refs: BTreeMap::new(),
            jump_more: BTreeMap::new(),
            start_thunks: BTreeSet::new(),
            start_made: BTreeMap::new(),
            import_slots: img.imports.keys().copied().collect(),
            delay_slot: img.lang.delay_slot,
            allowed: None,
            queued: true,
            pic_switch_misses: BTreeSet::new(),
            mips_switch_misses: BTreeSet::new(),
            aarch64_switch_misses: BTreeSet::new(),
            arm_switch_misses: BTreeSet::new(),
            computed_calls: BTreeSet::new(),
            call_refs: HashMap::new(),
            possible_starts: BTreeSet::new(),
            protected: BTreeSet::new(),
            conventions: None,
            decomp_switch: Default::default(),
            start_potential: BTreeSet::new(),
            start_labels: BTreeMap::new(),
            start_noreturn: BTreeSet::new(),
            bodies: BTreeMap::new(),
            table_slots: BTreeMap::new(),
            frame_refs: Vec::new(),
            vf_slots: BTreeMap::new(),
            rtti: Default::default(),
            fpu_ip: None,
            purge: HashMap::new(),
            callee_purges: HashMap::new(),
            fixups: HashMap::new(),
            reg_space: 0,
            width: 4,
            sp: 0x10,
            killed: vec![0, 4, 8],
            stackshift: None,
            overrides: HashMap::new(),
            fixed_bodies: BTreeMap::new(),
            thunks: HashMap::new(),
            thunk_of: BTreeMap::new(),
            ext_thunks: HashMap::new(),
            body_owner: HashMap::new(),
            warnings: Vec::new(),
            wide_flows: Default::default(),
        };
        let (rs, list) = sl.registers();
        an.fpu_ip = list.iter().find(|r| r.0 == "FPUInstructionPointer").map(|r| (rs, r.1));
        an.reg_space = rs;
        // what depends on the processor is the language's: its entry in the processor registry
        let lang = img.lang;
        an.conventions = match lang.constant_evaluator {
            Some(e) => Some(std::sync::Arc::new(super::constprop::Conventions::new(img, sl, e)?)),
            None => None,
        };
        let reg = |n: &str| list.iter().find(|r| r.0 == n).map(|r| r.1).ok_or(format!("no register {n}"));
        match lang.call_rules {
            // x86win.cspec's ESP, with EAX, ECX and EDX killed by a call: what `an` starts with
            CallRules::X86Win => {}
            // the fold of the language: registers of `reg_size` bytes (x86-64 and AArch64: 8;
            // ARM and PowerPC: 4), its stack pointer (RSP, `sp`, `r1`), and the `<killedbycall>`
            // registers of the default prototype of its compiler spec (x86-64-gcc.cspec;
            // AARCH64.cspec's `__cdecl` and ppc_32.cspec's `__stdcall`, both extrapop 0 and
            // stackshift 0; ARM.cspec)
            CallRules::Cspec(cspec) => {
                let name = lang.cspec;
                an.width = lang.reg_size;
                an.sp = reg(lang.sp)?;
                let root = crate::xml::parse(cspec).map_err(|e| format!("{name}: {e}"))?;
                let proto = root
                    .kid("default_proto")
                    .and_then(|d| d.kid("prototype"))
                    .ok_or(format!("{name}: no default prototype"))?;
                let killed =
                    proto.kid("killedbycall").map(|k| k.kids_named("register").collect::<Vec<_>>()).unwrap_or_default();
                an.stackshift = (proto.attr("extrapop") != Some("unknown"))
                    .then(|| proto.attr("stackshift").and_then(|s| s.parse().ok()))
                    .flatten();
                an.killed.clear();
                for r in killed {
                    let (off, size) = list
                        .iter()
                        .find(|x| Some(x.0) == r.attr("name"))
                        .map(|x| (x.1, x.2))
                        .ok_or(format!("{name}: unknown killedbycall register"))?;
                    // the vector registers lie past the integer ones the fold keeps (PowerPC: `f1`
                    // is 8 bytes, a float register)
                    if size == an.width {
                        an.killed.push(off);
                    }
                }
            }
            // the registers the entry names, with a stack shift of 0. MIPS32: `sp`, and the
            // `<killedbycall>` registers of the default prototype of ghidra-allegrex's
            // allegrex.cspec (`at`, `v0`, `v1`; its `f0` and `f1` are float registers, which hold
            // no address), whose extrapop and stackshift are 0.
            // lean: the names are written in the entry, not read from the cspec; then read them
            // from it as x86-64's are
            CallRules::Named(killed) => {
                an.sp = reg(lang.sp)?;
                an.killed = killed.iter().map(|&n| reg(n)).collect::<Result<_, _>>()?;
                an.stackshift = Some(0);
            }
        }
        if img.format == Format::Elf {
            // NoReturnFunctionAnalyzer with ElfFunctionsThatDoNotReturn: a symbol whose name,
            // leading '_'s stripped, is on the list (or starts with a name ending in '*')
            let names: Vec<&str> =
                ELF_NORETURN.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).collect();
            let listed = |n: &str| {
                let n = n.trim_start_matches('_');
                names.iter().any(|&l| l == n || l.strip_suffix('*').is_some_and(|p| n.starts_with(p)))
            };
            let named = img.imports.iter().map(|(&s, (_, n))| (s, n)).chain(img.elf_funcs.iter().map(|(a, n)| (*a, n)));
            an.noreturn.extend(named.filter(|(_, n)| listed(n)).map(|(a, _)| a).collect::<Vec<_>>());
        }
        an.warnings.extend(lang.not_ported.map(String::from));
        if img.format == Format::Elf && img.unapplied_relocs > 0 {
            an.warnings.push(format!("not ported: {} ELF dynamic relocations not applied", img.unapplied_relocs));
        }
        an.warnings.extend(img.elf_notes.iter().map(|n| format!("ELF loader: {n}")));
        an.warnings.extend(img.psp_notes.iter().map(|n| format!("PSP module tables: {n}")));
        an.warnings.extend(img.macho_notes.iter().map(|n| format!("Mach-O loader: {n}")));
        // not on a PRX: Java reads no import of one, so no stub is no-return there by its name
        for (slot, (_, name)) in img.imports.iter().filter(|_| img.format == Format::Pe) {
            // NoReturnFunctionAnalyzer with PEFunctionsThatDoNotReturn
            if listed_noreturn(PE_NORETURN, name) {
                an.noreturn.insert(*slot);
            }
        }
        // PowerPC, AArch64, RISC-V: the pointers the ELF loader made of the `.got*` entries are pointer data, and
        // GCC Exception Handlers' references to code are the listing's (Repair Flow Damage goes
        // by both); the analyzer's disassembly is its task below.
        // lean: not on the other languages, where Java has the same markup and analyzer
        // (`Language::eh_frame_refs`). Upgrade: there too; x86-64 was measured, and some samples lose
        let frames = if lang.eh_frame_refs { crate::gccexcept::frames(img) } else { Default::default() };
        // the pointers ElfDefaultGotPltMarkup made of the `.got*` entries, on every ELF
        an.table_slots.extend(img.elf_pointers.iter().copied());
        if lang.eh_frame_refs {
            let narrow = |&(from, to): &(u64, u64)| -> Option<(u64, u64)> {
                (img.in_reach(from) && img.in_reach(to)).then_some((from, to))
            };
            an.frame_refs.extend(frames.table.iter().filter_map(narrow).map(|(f, t)| (f, t, true)));
            an.frame_refs.extend(frames.pc_begins.iter().filter_map(narrow).map(|(f, t)| (f, t, false)));
            an.warnings.push(format!(
                "GCC Exception Handlers (GccExceptionAnalyzer): {} FDEs to disassemble at, {} entries in `.eh_frame_hdr`'s table, {} `.got*` pointers of the loader{}",
                frames.starts.len(),
                frames.table.len(),
                img.elf_pointers.len(),
                frames.stopped.as_ref().map(|e| format!("; the reading stopped: {e}")).unwrap_or_default()
            ));
        }
        // the functions of the PDB, and the ones it says do not return (PdbUniversalAnalyzer at
        // FORMAT_ANALYSIS.after(); here they come in with the entry points)
        let debug = img.pdb.iter().flat_map(|p| &p.functions);
        an.noreturn.extend(debug.clone().filter(|f| f.1.noreturn).map(|f| *f.0));
        let mut seeds: Vec<u64> = img
            .elf_funcs
            .iter()
            .chain(&img.exports)
            .map(|e| e.0)
            .chain(img.entry)
            .chain(extra.iter().copied())
            .chain(debug.map(|f| *f.0))
            .collect();
        seeds.retain(|&a| an.is_code(img, a));
        // the functions of the RTTI analyzer (599), once it has run (`rtti_analyzer`)
        let mut rtti = Vec::new();
        let mut p = sl.new_parse();
        // 1: instruction start, 2: inside an instruction, 3: switch table
        let mut owner = vec![0u8; (an.code_hi - an.code_lo) as usize];
        let mut queue: Vec<u64> = Vec::new();
        let mut tables_queue: Vec<u64> = Vec::new();
        // those of them a pointer with the low bit set names (`lang::Language::mode_bit`)
        let mut tables_modes: HashSet<u64> = HashSet::new();
        // Create Address Tables on x86-64 and MIPS (x86-32: `address_tables`, in its task):
        // runs of 2+ code pointers in data are disassembled after
        // everything else, without making functions. (Making functions of lone pointers or of
        // referenced tables matched Ghidra worse: more extra functions than found ones.)
        let w = img.ptr_size() as usize;
        for (_, data) in img.pointer_data() {
            // a table may start at any multiple of 4, for 8-byte pointers too (`tableAlignment`)
            let mut o = 0;
            while o + w <= data.len() {
                let run: Vec<u64> = data[o..]
                    .chunks_exact(w)
                    .map_while(|b| {
                        // in the byte order of the language (a PowerPC image's words are big endian)
                        let t = ptr_value(b, lang.big_endian).filter(|&t| img.in_reach(t))?;
                        // a code address with the low bit set is the other instruction set's (ARM:
                        // Thumb), at the address without it
                        let low = lang.mode_bit.is_some() && t & 1 == 1;
                        let t = if low { t & !1 } else { t };
                        let code = an.is_code(img, t);
                        if code && low {
                            tables_modes.insert(t);
                        }
                        code.then_some(t)
                    })
                    .collect();
                if run.len() >= 2 {
                    tables_queue.extend(&run);
                    o += run.len() * w;
                } else {
                    o += 4;
                }
            }
        }
        // the pattern files of Function Start Search for the language and its compiler spec
        let pats = StartPatterns::of(lang)?;
        // Discovery's analyzers, run by Ghidra's task queue at Ghidra's priorities. Disassembly is
        // `descend`, inside the analyzer that brings the code.
        #[derive(Clone, Copy)]
        enum Task {
            EhFrames,
            EntryPoints,
            EntryPointsLater,
            CreateThunks,
            NoReturn,
            ExternalEntries,
            SharedReturnJumps,
            SubroutineReferences,
            CreateFunctions,
            StartPreSearch,
            StartSearch,
            Rtti,
            AddressTables,
            StartSearchAfterData,
            StartSearchAfterCode,
            StartSearchFunc,
            SharedReturns,
            SlotJumps,
            Purge,
            StartDelayed,
            Constants,
            ConstantWalks,
            ComputedCalls,
            Reference,
        }
        let analyzer = |name, kind, priority, id| Analyzer { name, kind, priority, id };
        let mut analyzers = vec![
            // Function Start Search (402) and After Data (898) are Java's
            // (`Analysis::start_task`); After Data does nothing where no pattern must follow
            // data (Java has no such analyzer then).
            analyzer("Disassemble Entry Points", Kind::Byte, priority::BLOCK_ANALYSIS, Task::EntryPoints),
            // CreateThunkAnalyzer, FindNoReturnFunctionsAnalyzer (DISASSEMBLY.after().after()),
            // ExternalEntryFunctionAnalyzer, SharedReturnJumpAnalyzer (CODE_ANALYSIS.before().before())
            // and FunctionAnalyzer (CODE_ANALYSIS.before()): but for the entries on the instructions each task added
            analyzer("Create Thunks", Kind::Instruction, priority::BLOCK_ANALYSIS + 2, Task::CreateThunks),
            analyzer(
                "Non-Returning Functions - Discovered",
                Kind::Instruction,
                priority::DISASSEMBLY + 2,
                Task::NoReturn,
            ),
            analyzer("External Entry References", Kind::Byte, priority::CODE_ANALYSIS - 2, Task::ExternalEntries),
            analyzer("Shared Return Calls", Kind::Instruction, priority::CODE_ANALYSIS - 2, Task::SharedReturnJumps),
            analyzer(
                "Subroutine References",
                Kind::Instruction,
                priority::CODE_ANALYSIS - 1,
                Task::SubroutineReferences,
            ),
            analyzer("Function Start Search", Kind::Byte, priority::CODE_ANALYSIS + 2, Task::StartSearch),
            analyzer("RTTI Analyzer", Kind::Byte, priority::REFERENCE_ANALYSIS - 1, Task::Rtti),
            analyzer("Create Address Tables", Kind::Byte, priority::DATA_TYPE_PROPOGATION - 1, Task::AddressTables),
            analyzer(
                "Function Start Search After Data",
                Kind::Data,
                priority::DATA_TYPE_PROPOGATION - 2,
                Task::StartSearchAfterData,
            ),
            // CODE_ANALYSIS.before().before(): on each batch of functions added or with a changed body
            analyzer("Shared Return Calls", Kind::Function, priority::CODE_ANALYSIS - 2, Task::SharedReturns),
            analyzer("X86 Function Callee Purge", Kind::Function, priority::FUNCTION_ANALYSIS, Task::Purge),
            // the thunks the Reference analyzer makes of jumps through a pointer. Where the
            // constant analyzer is not ported, at its place, with its disassembly of their targets
            analyzer(
                "Reference, thunks through a pointer",
                Kind::Instruction,
                priority::REFERENCE_ANALYSIS - if an.conventions.is_some() { 0 } else { 4 },
                Task::SlotJumps,
            ),
            // PossibleDelayedFunctionCreator (DATA_ANALYSIS.after(), FunctionStartAnalyzer.java:
            // 986-1010), which a Function Start Search schedules once on its
            // `<possiblefuncstart/>` matches
            analyzer("Function Start Search delayed", Kind::OneTime, priority::DATA_ANALYSIS + 1, Task::StartDelayed),
        ];
        // FunctionStartPostAnalyzer (FunctionStartPostAnalyzer.java:28-49,
        // DATA_TYPE_PROPOGATION.before().before()): the search again, over the instructions
        // added. It runs where a pattern must follow code or data (canAnalyze,
        // hasCodeConstraints || hasDataConstraints); the instructions added are tracked for
        // it (`told`)
        let search_code = pats.after_code || pats.after_data;
        if search_code {
            analyzers.push(analyzer(
                "Function Start Search After Code",
                Kind::Instruction,
                priority::DATA_TYPE_PROPOGATION - 2,
                Task::StartSearchAfterCode,
            ));
        }
        // FunctionStartPreFuncAnalyzer (BLOCK_ANALYSIS.before(), FunctionStartPreFuncAnalyzer.java:
        // 44-49), where `prepatternconstraints.xml` names a file for the language
        if !pats.pre.is_empty() {
            let at = priority::BLOCK_ANALYSIS - 1;
            analyzers.push(analyzer("Function Start Pre Search", Kind::Byte, at, Task::StartPreSearch));
        }
        // FunctionStartFuncAnalyzer (FUNCTION_ANALYSIS.before().before(),
        // FunctionStartFuncAnalyzer.java:30-34), where a pattern stands at a function
        // (hasFunctionStartConstraints)
        if pats.at_function {
            let at = priority::FUNCTION_ANALYSIS - 2;
            analyzers.push(analyzer("Function Start Search, at functions", Kind::Function, at, Task::StartSearchFunc));
        }
        // x86-32, the language of X86 Function Callee Purge
        if lang.callee_purge {
            // OperandReferenceAnalyzer ("Reference", an INSTRUCTION_ANALYZER at
            // REFERENCE_ANALYSIS, OperandReferenceAnalyzer.java:133-138): on the instructions
            // each task added.
            // lean: not on x86-64, where the pass after the queue (`disassemble` with constants)
            // stands in. Upgrade: there too
            analyzers.push(analyzer("Reference", Kind::Instruction, priority::REFERENCE_ANALYSIS, Task::Reference));
        }
        // ConstantPropagationAnalyzer (an INSTRUCTION_ANALYZER at REFERENCE_ANALYSIS.before() x4) on
        // the instructions each task added, and what the Reference analyzer does at the computed
        // calls it found: Subroutine References again, which makes the functions
        // (OperandReferenceAnalyzer.java:274-284)
        let walks = an.conventions.is_some();
        if walks {
            let (at, kind) = (priority::REFERENCE_ANALYSIS, Kind::Instruction);
            analyzers.push(analyzer("Constant Reference Analyzer", kind, at - 4, Task::ConstantWalks));
            analyzers.push(analyzer("Reference, computed calls", kind, at, Task::ComputedCalls));
        }
        // the Reference task's: the references of the instructions it has seen, and the pointers
        // whose targets it has looked at
        let (mut op_refs, mut asked) = (Refs::default(), HashSet::new());
        // the instruction starts the instruction analyzers were told of (codeDefined)
        let mut told = vec![false; (an.code_hi - an.code_lo) as usize];
        if lang.constants.is_some() {
            // the processor's constant analyzer (ARM: a ConstantPropagationAnalyzer, at
            // REFERENCE_ANALYSIS.before() x4) with the Reference analyzers behind it, the
            // language's hook: on the instructions each task added
            analyzers.push(analyzer(
                "Constant Reference Analyzer of the language",
                Kind::Instruction,
                priority::REFERENCE_ANALYSIS - 4,
                Task::Constants,
            ));
        }
        if lang.const_analyzer {
            // the Reference and Data Reference analyzers (REFERENCE_ANALYSIS, after the constants
            // of the address analyzer): on each batch of functions
            analyzers.push(analyzer("Reference", Kind::Function, priority::REFERENCE_ANALYSIS, Task::Constants));
        }
        if lang.eh_frame_refs {
            // GccExceptionAnalyzer, a byte analyzer at FORMAT_ANALYSIS.after().after()
            // (GccExceptionAnalyzer.java:63-68)
            analyzers.push(analyzer(
                "GCC Exception Handlers",
                Kind::Byte,
                priority::FORMAT_ANALYSIS + 2,
                Task::EhFrames,
            ));
        }
        let mut mgr = Manager::new(analyzers);
        // ElfDefaultGotPltMarkup.processPLTSection at load: `.plt` past its first 16 bytes is
        // disassembled, following flows, from each byte no instruction covers yet; the first
        // address that decodes nothing ends it (processLinkageTable). No function is made.
        let plt = img.section(".plt").filter(|s| s.exec && s.data.len() > 16);
        if let (Some(plt), Some(skip)) = (plt, lang.plt_code) {
            // ARM: the whole section (processPLTSection: no pointers skipped for EM_ARM)
            let (mut a, end) = (plt.addr + u64::from(skip), plt.addr + plt.data.len() as u64);
            while a < end {
                queue.push(a);
                an.descend(img, sl, &mut p, &mut owner, &mut queue, &mut Vec::new());
                if owner[(a - an.code_lo) as usize] == 0 {
                    break;
                }
                while a < end && owner[(a - an.code_lo) as usize] != 0 {
                    a += 1;
                }
            }
        }
        // AARCH64 ELF PLT Thunks (a byte analyzer at FORMAT_ANALYSIS: the first to run)
        if let Some(plt_thunks) = lang.plt_thunks {
            let made = plt_thunks(&mut an, img)?;
            mgr.notify(Kind::Function, &made);
        }
        mgr.notify(Kind::Byte, &exec().map(|s| s.addr).collect());
        // AutoAnalysisManager.reAnalyzeAll (AutoAnalysisManager.java:325-348) tells the
        // instruction analyzers of the whole program where it has instructions by then (an ELF
        // whose `.plt` the loader disassembled; a PE has none), and the data analyzers where it
        // has defined data (the headers, in every format). Function Start Search After Code and
        // After Data are then queued from the start, in this order, and that first call has all
        // of memory; without it After Code's first call has the instructions added so far.
        // What a loader disassembles and this one does not (`ElfMachine::code_at_load`) counts.
        // Java's trace of mercs2: After Data's first set is 53,947,130 addresses, After Code's
        // 7,170,294, the instructions of the program by then (docs/ports/start-search.md)
        let elf = lang.elf_machine.filter(|_| img.format == Format::Elf);
        let code_at_load = !an.insns.is_empty() || elf.is_some_and(|m| m.code_at_load(img));
        if search_code {
            let all: BTreeSet<u64> = exec().map(|s| s.addr).collect();
            if code_at_load {
                mgr.notify(Kind::Instruction, &all);
            }
            mgr.notify(Kind::Data, &all);
        }
        // whether After Code and After Data had their call with the whole program
        let mut searched_after = (!code_at_load, false);
        // with `exact`, only the given functions are made (CreateFunctionCmd)
        let allowed: Option<std::sync::Arc<HashSet<u64>>> =
            exact.then(|| std::sync::Arc::new(extra.iter().copied().collect()));
        an.allowed = allowed.clone();
        // the non-returning functions the bodies go by (FindNoReturnFunctionsAnalyzer's side);
        // discovery's disassembly goes by `an.noreturn`, the imports'
        let mut body_noreturn = an.noreturn.clone();
        // the instructions the no-return analyzer looked at, and INT3 (checkNonReturningIndicators)
        let mut noreturn_seen = HashSet::new();
        let int3 = |a: u64| {
            lang.trap_byte.is_some_and(|t| img.block_of(a).is_some_and(|s| s.data[(a - s.addr) as usize] == t))
        };
        let mut repair = repair::RepairCounts::default();
        while let Some((task, set)) = mgr.next_task() {
            let mut data = BTreeSet::new();
            match task {
                Task::EntryPoints => {
                    // moveSuspectSymbolsToDoLaterSet: of more than one external entry point, those that are no
                    // valid subroutine wait. checkDoLaterSet keeps the ones still undefined that are one by
                    // the looser test, for a turn at REFERENCE_ANALYSIS.before() (processDoLaterSet).
                    // lean: on a PE; the ELF and Mach-O loaders make functions at theirs, which go ahead
                    // unchecked, and a raw file has one. An entry with a relocation (java:273) is not left
                    // out. Upgrade: the other loaders' labels
                    let entries: BTreeSet<u64> = img.exports.iter().map(|e| e.0).chain(img.entry).collect();
                    let mut later = BTreeSet::new();
                    if img.format == Format::Pe && entries.len() > 1 {
                        later.extend(seeds.iter().copied().filter(|s| entries.contains(s) && !extra.contains(s)));
                        later
                            .retain(|&s| !an.valid_subroutine(img, sl, &mut p, &owner, &op_refs.dests, s, false, true));
                        seeds.retain(|s| !later.contains(s));
                    }
                    // where the context goes with the flow (ARM's TMode): in address order, as
                    // EntryPointAnalyzer's set is disassembled, since the first flow to reach an
                    // address decides its mode (`descend` takes the last pushed first)
                    let mut seeds = seeds.clone();
                    if lang.context_by_address {
                        seeds.sort_unstable_by(|a, b| b.cmp(a));
                    }
                    for &s in &seeds {
                        an.funcs.insert(s);
                        queue.push(s);
                    }
                    an.descend(img, sl, &mut p, &mut owner, &mut queue, &mut Vec::new());
                    later.retain(|&s| {
                        owner[(s - an.code_lo) as usize] == 0
                            && an.valid_subroutine(img, sl, &mut p, &owner, &op_refs.dests, s, true, false)
                    });
                    mgr.schedule(priority::REFERENCE_ANALYSIS - 1, Task::EntryPointsLater, later);
                }
                Task::EntryPointsLater => {
                    queue.extend(set.iter().rev().filter(|&&s| owner[(s - an.code_lo) as usize] == 0));
                    an.descend(img, sl, &mut p, &mut owner, &mut queue, &mut Vec::new());
                }
                // FrameDescriptionEntry.create (467-477): AutoAnalysisManager.disassemble at each
                // FDE's PcBegin where the loader made no function. No function is made there
                // (Subroutine References makes one at each call of the new code).
                // lean: one descent over all of them; Java queues a DisassembleCommand an FDE,
                // run in `.eh_frame`'s order after the analyzer. Upgrade: background commands
                Task::EhFrames => {
                    let code = frames.starts.iter().copied();
                    let mut starts: Vec<u64> =
                        code.filter(|&a| an.is_code(img, a) && img.elf_funcs.iter().all(|f| f.0 != a)).collect();
                    // `descend` takes the last first
                    starts.reverse();
                    queue.append(&mut starts);
                    an.descend(img, sl, &mut p, &mut owner, &mut queue, &mut Vec::new());
                }
                Task::Rtti => {
                    // the checks go by every mark, the disassembly by the imports'
                    std::mem::swap(&mut an.noreturn, &mut body_noreturn);
                    rtti = an.rtti_analyzer(img, sl, &mut p, &mut owner);
                    std::mem::swap(&mut an.noreturn, &mut body_noreturn);
                    op_refs.dests.extend(an.vf_slots.values());
                    an.funcs.extend(&rtti);
                    // `descend` takes the last first
                    queue.extend(rtti.iter().rev());
                    an.descend(img, sl, &mut p, &mut owner, &mut queue, &mut Vec::new());
                    // Data Reference over the new data: a word it points to is a pointer too (the
                    // vftable of `type_info`), whose code is disassembled
                    // lean: here, where Java has it at 602, after the Reference analyzer's turn.
                    // Upgrade: a data analyzer of its own in the queue
                    let slots: BTreeSet<u64> = an.rtti_leads(img).collect();
                    if !slots.is_empty() {
                        std::mem::swap(&mut an.noreturn, &mut body_noreturn);
                        queue.extend(an.pointer_targets(img, sl, &mut p, &owner, &op_refs, &slots, &mut asked, true));
                        std::mem::swap(&mut an.noreturn, &mut body_noreturn);
                        an.descend(img, sl, &mut p, &mut owner, &mut queue, &mut Vec::new());
                    }
                }
                // x86-32: AddressTableAnalyzer.added and processAddressTable
                // (AddressTableAnalyzer.java:147-300) over every block: each table
                // (`address_tables`: AddressTable.getEntry, checkTable) becomes pointers, and
                // the entries of a table that is all valid code are disassembled
                // (getFunctionEntries, mgr.disassemble). The pointers are data the Data
                // Reference analyzer sees (DataOperandReferenceAnalyzer): the code one points
                // to is disassembled where isValidSubroutine(target, true) accepts it
                // (`pointer_targets`), so a table of name and function pairs reaches its
                // functions' code. No function is made at either ("Never make functions from
                // address tables"); the calls in the new code make theirs.
                // lean: one pass over all tables, then the disassembly; Java makes one table a
                // turn, queues its disassembly at 899 and comes back for the rest of its set
                // (scheduleOneTimeAnalysis), and Data Reference runs at 602 in between.
                // Upgrade: background commands in the queue, and one table a turn
                Task::AddressTables if lang.callee_purge => {
                    op_refs.dests.extend(an.table_slots.values());
                    // the checks go by every mark, the disassembly by the imports'
                    std::mem::swap(&mut an.noreturn, &mut body_noreturn);
                    let mut targets = an.address_tables(img, sl, &mut p, &mut owner, &mut op_refs);
                    targets.extend(an.pointer_targets(
                        img,
                        sl,
                        &mut p,
                        &owner,
                        &op_refs,
                        &BTreeSet::new(),
                        &mut asked,
                        false,
                    ));
                    std::mem::swap(&mut an.noreturn, &mut body_noreturn);
                    targets.retain(|&t| owner[(t - an.code_lo) as usize] == 0);
                    data.extend(&targets);
                    queue.append(&mut targets);
                    an.descend(img, sl, &mut p, &mut owner, &mut queue, &mut Vec::new());
                }
                // x86-64 and MIPS, not Java's (to port): the runs of 2+ code pointers. The
                // tables come after everything the seeds reach, so stray pointers cannot
                // claim their bytes
                Task::AddressTables => {
                    // PseudoDisassembler.setTargetContextForDisassembly: the mode of the low bit
                    if let Some(mode) = lang.mode_bit {
                        for &t in tables_queue.iter().filter(|t| tables_modes.contains(t)) {
                            if owner[(t - an.code_lo) as usize] == 0 {
                                let _ = sl.set_context_at(t, mode, 1);
                            }
                        }
                    }
                    data.extend(&tables_queue);
                    queue.append(&mut tables_queue);
                    an.descend(img, sl, &mut p, &mut owner, &mut queue, &mut Vec::new());
                }
                // Function Start Search (FunctionStartAnalyzer.added, `analysis/start_search.rs`)
                // on its five schedules: Pre Search (199, the prepattern files), the search
                // (402), After Code and After Data (898; After Data's first call has the whole
                // program, After Code's where the image has code at load) and the function
                // variant (498, at the functions made where an earlier search left a breadcrumb)
                Task::StartPreSearch
                | Task::StartSearch
                | Task::StartSearchAfterCode
                | Task::StartSearchAfterData
                | Task::StartSearchFunc => {
                    let (pass, whole) = match task {
                        Task::StartPreSearch => (StartPass::Pre, true),
                        Task::StartSearch => (StartPass::Search, true),
                        Task::StartSearchAfterCode => {
                            (StartPass::AfterCode, !std::mem::replace(&mut searched_after.0, true))
                        }
                        Task::StartSearchAfterData => {
                            (StartPass::AfterData, !std::mem::replace(&mut searched_after.1, true))
                        }
                        _ => (StartPass::Functions, false),
                    };
                    // FunctionStartDataPostAnalyzer.canAnalyze: a pattern must follow data
                    if pass != StartPass::AfterData || pats.after_data {
                        an.start_task(img, sl, &mut p, &mut owner, &mut queue, &pats, pass, &set, whole);
                        mgr.notify(Kind::OneTime, &an.possible_starts);
                    }
                }
                // ARM: the constant analyzer and the Reference analyzers behind it, the
                // language's hook (`analysis/arm.rs`); the data it defines goes to After Data
                Task::Constants if lang.constants.is_some() => {
                    if let Some(hook) = lang.constants {
                        data.extend(hook(&mut an, img, sl, &mut p, &mut owner, &mut queue, &mut body_noreturn));
                    }
                }
                // MIPS: the code Java disassembles at the code addresses instructions make
                // (`lui`/`addiu` pairs: callbacks) and at pointers in data, by `disassemble`'s
                // rules; no function is made there, but its calls make theirs. Then the functions
                // at the `jalr` targets the constants of the whole functions give.
                // lean: each turn runs `disassemble` and its constant propagation over the whole
                // program, not over the task's set; a few turns on BOOT.BIN. Upgrade: the walks
                // of `propagate` on the batch's functions only
                Task::Constants => {
                    an.disassemble(img, sl, &[], true);
                    for (&a, i) in &an.insns {
                        let o = (a - an.code_lo) as usize;
                        owner[o] = 1;
                        owner[o + 1..o + i.len as usize].fill(2);
                    }
                    for t in std::mem::take(&mut an.computed_calls) {
                        an.funcs.insert(t);
                        queue.push(t);
                    }
                    an.descend(img, sl, &mut p, &mut owner, &mut queue, &mut Vec::new());
                }
                // x86-32: OperandReferenceAnalyzer.added (OperandReferenceAnalyzer.java:
                // 236-520) over the instructions added. The code at a code constant is
                // disassembled where `operand_targets` accepts it; a data word an instruction
                // refers to is a pointer whose code is disassembled where `pointer_targets`
                // accepts it (checkForPointer, then DataOperandReferenceAnalyzer). No function
                // is made there (`createFunctions` does nothing); the calls in the new code
                // make theirs, and the new instructions come back to the instruction analyzers
                // (this one, After Code).
                // lean: Java queues the disassembly and the Data Reference analyzer at
                // REFERENCE_ANALYSIS.after().after(); both run inside this task, since the
                // queue has no background commands and no analyzer here lies between 600 and
                // 602. Upgrade: background commands
                Task::Reference => {
                    op_refs.dests.extend(an.table_slots.values());
                    let log: Vec<u64> = set.iter().copied().collect();
                    // the checks go by every mark, the disassembly by the imports'
                    std::mem::swap(&mut an.noreturn, &mut body_noreturn);
                    // checkedTargets is the call's own
                    let targets =
                        an.operand_targets(img, sl, &mut p, &mut owner, &mut op_refs, &mut HashSet::new(), &log);
                    // the first reference to a word decides (checkedTargets): none is taken for a
                    // pointer that was taken for code (`!disTargets.contains(target)`, java:467), nor
                    // through a jump or call where nothing reads or writes it (java:416-422)
                    let mut checked: HashSet<u64> = targets.iter().copied().collect();
                    let mut slots = BTreeSet::new();
                    for i in log.iter().filter_map(|a| an.insns.get(a)) {
                        let flows = !matches!(i.flow, Flow::Fall | Flow::Return);
                        for &t in i.refs.iter().chain(&i.code_imms) {
                            if checked.insert(t) && (!flows || op_refs.reads.contains(&t)) {
                                slots.insert(t);
                            }
                        }
                    }
                    // `descend` takes the last first: the code constants' targets in the order
                    // found, then the pointers' by address
                    queue.extend(an.pointer_targets(img, sl, &mut p, &owner, &op_refs, &slots, &mut asked, true));
                    queue.extend(targets.into_iter().rev());
                    std::mem::swap(&mut an.noreturn, &mut body_noreturn);
                    an.descend(img, sl, &mut p, &mut owner, &mut queue, &mut Vec::new());
                }
                Task::ConstantWalks => {
                    let mut cx = Listing {
                        p: &mut p,
                        owner: &mut owner,
                        refs: &mut op_refs,
                        noreturn: &body_noreturn,
                        log: Vec::new(),
                    };
                    an.constant_references(img, sl, &mut cx, &set);
                    an.slot_references(img, sl, &mut p, &mut owner, &set);
                }
                // OperandReferenceAnalyzer.java:274-284: scheduleOneTimeAnalysis of a FunctionAnalyzer
                Task::ComputedCalls => {
                    let calls = an.called_by_reference(&set);
                    mgr.schedule(priority::CODE_ANALYSIS - 1, Task::SubroutineReferences, calls);
                }
                Task::StartDelayed => {
                    // no function where a conditional reference comes in, or inside a function
                    let cond: HashSet<u64> =
                        an.insns.values().filter(|i| i.flow == Flow::CondJump).filter_map(|i| i.target).collect();
                    let new: Vec<u64> = set
                        .iter()
                        .copied()
                        .filter(|a| an.insns.contains_key(a) && !an.body_owner.contains_key(a) && !cond.contains(a))
                        .collect();
                    an.funcs.extend(new);
                }
                // SharedReturnAnalyzer takes "assume contiguous functions" from the language
                // (ARM's `.pspec`: off): without it no function is made at a jump's target
                Task::SharedReturns | Task::SharedReturnJumps if !lang.contiguous_functions => {}
                // checkIfCouldHaveFallThruTo reads the listing as the no-return analyzer left it
                Task::SharedReturns | Task::SharedReturnJumps => {
                    let set = if matches!(task, Task::SharedReturnJumps) { an.jumped_to(&set) } else { set.clone() };
                    if lang.shared_returns_noreturn {
                        std::mem::swap(&mut an.noreturn, &mut body_noreturn);
                    }
                    an.shared_returns(&set);
                    if lang.shared_returns_noreturn {
                        std::mem::swap(&mut an.noreturn, &mut body_noreturn);
                    }
                }
                Task::SlotJumps => {
                    if !walks {
                        an.slot_references(img, sl, &mut p, &mut owner, &set);
                    }
                }
                // X86FunctionPurgeAnalyzer.canAnalyze: 32-bit only
                Task::Purge if !lang.callee_purge => {}
                Task::Purge => an.callee_purge(img, &set, &body_noreturn),
                // they make functions only: below
                Task::CreateThunks
                | Task::NoReturn
                | Task::ExternalEntries
                | Task::SubroutineReferences
                | Task::CreateFunctions => {}
            }
            mgr.notify(Kind::Data, &data);
            // the priority of the CreateFunctionCmd a task queues (AutoAnalysisManager.getFunctionPriority)
            let at = mgr.active() - 1;
            // the functions made and the ones whose body was set (the purge sets none):
            // AutoAnalysisManager sends FUNCTION_ADDED and FUNCTION_BODY_CHANGED alike to functionDefined
            let mut defined = BTreeSet::new();
            if !matches!(task, Task::Purge) {
                let known = std::mem::replace(&mut an.noreturn, std::mem::take(&mut body_noreturn));
                // FunctionStartAnalyzer's CreateThunkFunctionCmd at a `thunk="true"` match (java:331-335): the
                // functions it makes and cuts are told to the function analyzers (`defined`)
                for f in std::mem::take(&mut an.start_thunks) {
                    an.pattern_thunk(img, f, &mut defined);
                }
                let make = |an: &mut Analysis, set: &BTreeSet<u64>, defined: &mut BTreeSet<u64>| {
                    for &f in set {
                        an.create_function(f, allowed.as_deref(), &mut Vec::new(), defined);
                    }
                };
                match task {
                    // EntryPointAnalyzer makes the functions at its entries itself, and RttiAnalyzer
                    // those of the vftables (createFunctionIfNeeded). lean: in address order, which is
                    // not Java's: an ELF's symbols have functions of one byte by then, and those get
                    // their bodies in the order of a HashSet (fixDummyFunctionBodies), so which of two
                    // functions gets the code they share can differ. Upgrade: that order
                    Task::EntryPoints => make(&mut an, &seeds.iter().copied().collect(), &mut defined),
                    // "listing.getFunctionContaining(addr) == null" (doDisassembly)
                    Task::EntryPointsLater => {
                        let free = set.iter().copied().filter(|f| !an.body_owner.contains_key(f)).collect();
                        make(&mut an, &free, &mut defined);
                    }
                    Task::Rtti => {
                        for &f in &rtti {
                            make(&mut an, &BTreeSet::from([f]), &mut defined);
                        }
                    }
                    Task::CreateFunctions => make(&mut an, &set, &mut defined),
                    // CreateThunkAnalyzer (FunctionAnalyzer with createOnlyThunks): ahead of the
                    // no-return analyzer, so a call that one looks at is in no other function yet, and
                    // any read or write of the code behind it is evidence (hasInconsistentRefsTo,
                    // "Data Reference after call")
                    Task::CreateThunks => {
                        let mut starts = an.called(&set, lang.const_analyzer);
                        starts.retain(|&f| an.is_thunk(f));
                        mgr.schedule(at, Task::CreateFunctions, starts);
                    }
                    Task::SubroutineReferences => {
                        let calls = an.called(&set, lang.const_analyzer);
                        if exact {
                            // functions to the tests of code, though the list has no body for them
                            an.funcs.extend(&calls);
                        }
                        mgr.schedule(at, Task::CreateFunctions, calls);
                    }
                    Task::ExternalEntries => {
                        let entries = img.exports.iter().map(|e| e.0).chain(img.entry);
                        mgr.schedule(at, Task::CreateFunctions, an.entry_starts(entries));
                    }
                    Task::SlotJumps => an.reference_thunks(img, &set, &mut defined),
                    Task::NoReturn => {
                        let mut found = an.find_noreturn(&mut defined, &mut noreturn_seen, &int3);
                        // Repair Flow Damage, and the no-return analyzer again on the instructions
                        // cleared, re-disassembled or handed to codeDefined
                        let mut cx = repair::Repair::new(
                            img,
                            sl,
                            &mut p,
                            &mut owner,
                            allowed.as_deref(),
                            &mut defined,
                            &mut repair,
                        );
                        while !found.is_empty() {
                            let again = an.repair_flow_damage(&mut cx, &found)?;
                            if again.is_empty() {
                                break;
                            }
                            noreturn_seen.retain(|a| !again.contains(a));
                            // codeDefined: every instruction analyzer has them again, also where the
                            // code is back before the task ends
                            for a in &again {
                                if let Some(t) = a.checked_sub(an.code_lo).and_then(|o| told.get_mut(o as usize)) {
                                    *t = false;
                                }
                            }
                            found = an.find_noreturn(cx.changed, &mut noreturn_seen, &int3);
                        }
                    }
                    _ => {}
                }
                body_noreturn = std::mem::replace(&mut an.noreturn, known);
                // the functions the task found are a CreateFunctionCmd's, behind the instruction analyzers
                // that go before it. One of no instruction makes none. Those a function list leaves out stay as
                // they are, since they get no body
                let wanted = |f: &u64| allowed.as_ref().is_none_or(|s| s.contains(f));
                let found: BTreeSet<u64> =
                    an.funcs.iter().copied().filter(|f| !an.bodies.contains_key(f) && wanted(f)).collect();
                an.funcs.retain(|f| !found.contains(f));
                mgr.schedule(at, Task::CreateFunctions, found);
            }
            // AutoAnalysisManager.codeDefined: the instructions the task added, ahead of its functions
            let brings_code = !matches!(
                task,
                Task::CreateThunks
                    | Task::ExternalEntries
                    | Task::SharedReturnJumps
                    | Task::SharedReturns
                    | Task::SubroutineReferences
                    | Task::CreateFunctions
                    | Task::ComputedCalls
                    | Task::StartDelayed
                    | Task::Purge
            );
            if brings_code {
                let mut added = BTreeSet::new();
                for (o, (&b, t)) in owner.iter().zip(told.iter_mut()).enumerate() {
                    if b == 1 && !*t {
                        added.insert(an.code_lo + o as u64);
                    }
                    *t = b == 1;
                }
                mgr.notify(Kind::Instruction, &added);
            }
            mgr.notify(Kind::Function, &defined);
        }
        an.queued = false;
        if exact {
            an.funcs = extra.iter().copied().filter(|a| an.insns.contains_key(a)).collect();
            an.bodies.retain(|f, _| an.funcs.contains(f));
        }
        an.noreturn = body_noreturn;
        if repair.runs > 0 {
            an.warnings.push(format!(
                "Repair Flow Damage (ClearFlowAndRepairCmd): {} runs, {} instructions cleared, {} functions removed, {} instructions disassembled again",
                repair.runs, repair.cleared, repair.removed, repair.redisassembled
            ));
        }
        if !repair.data.is_empty() {
            an.warnings.push(format!(
                "not ported: Repair Flow Damage clearing data (addDereferencedInstructionStarts): {} pointer data addresses (Create Address Tables, switch tables) only cleared code refers to, which Java clears",
                repair.data.len()
            ));
        }
        if !repair.data_refs.is_empty() {
            an.warnings.push(format!(
                "not modelled: Repair Flow Damage: {} addresses where a reference from a code pointer in data (outside Create Address Tables' runs; Java has it where it made pointer data) would change a prune, a dereferenced start or a block start",
                repair.data_refs.len()
            ));
        }
        if repair.unordered > 0 {
            an.warnings.push(format!(
                "not ported: Repair Flow Damage: {} subroutines whose new functions Java makes in a treeified HashSet bucket's order (address order here)",
                repair.unordered
            ));
        }
        if !repair.stale.is_empty() {
            an.warnings.push(format!(
                "Repair Flow Damage: {} function bodies keep the cleared bytes in Java (no repaired subroutine reaches them); here they lose them",
                repair.stale.len()
            ));
        }
        if repair.overlap > 0 {
            an.warnings.push(format!(
                "Repair Flow Damage: {} repaired bodies overlap another function and stay as they were (OverlappingFunctionException)",
                repair.overlap
            ));
        }
        if let Some((n, first)) = an.decomp_switch.failures() {
            an.warnings.push(format!(
                "Decompiler Switch Analysis (hooks::decompiler_switch): the decompiler gave no jump tables for {n} functions with an indirect jump, first {first}"
            ));
        }
        if !an.aarch64_switch_misses.is_empty() {
            an.warnings.push(format!(
                "not ported: the decompiler's jump-table recovery (DecompilerSwitchAnalyzer): {} switch jumps (`br` of a table offset added to an `adr`) whose table or bound the AArch64 pattern did not find, first at 0x{:x}",
                an.aarch64_switch_misses.len(),
                an.aarch64_switch_misses.first().copied().unwrap_or(0)
            ));
        }
        if !an.arm_switch_misses.is_empty() {
            an.warnings.push(format!(
                "not ported: the decompiler's jump-table recovery (DecompilerSwitchAnalyzer): {} `tbb`/`tbh` switch jumps whose bound (a `cmp` of the index among the eight instructions before) or cases the ARM pattern did not find, first at 0x{:x}",
                an.arm_switch_misses.len(),
                an.arm_switch_misses.first().copied().unwrap_or(0)
            ));
        }
        if !an.mips_switch_misses.is_empty() {
            an.warnings.push(format!(
                "not ported: the decompiler's jump-table recovery (DecompilerSwitchAnalyzer): {} computed jumps (`jr` of another register than ra) the MIPS table pattern did not resolve, first at 0x{:x}",
                an.mips_switch_misses.len(),
                an.mips_switch_misses.first().copied().unwrap_or(0)
            ));
        }
        if lang.delay_slot {
            // a branch and its delay slot are one unit (`decode_ops`): a flow into the slot is lost
            let inside = |t: &u64| an.insns.range(..t).next_back().is_some_and(|(&a, i)| a + i.len as u64 > *t);
            let into: BTreeSet<u64> = an.insns.values().filter_map(|i| i.target).filter(inside).collect();
            if !into.is_empty() {
                an.warnings.push(format!(
                    "not modelled: {} flow targets lie in the delay slot of a branch (Java has the slot instruction on its own), first at 0x{:x}",
                    into.len(),
                    into.first().copied().unwrap_or(0)
                ));
            }
        }
        if !an.pic_switch_misses.is_empty() {
            an.warnings.push(format!(
                "not ported: the decompiler's jump-table recovery (DecompilerSwitchAnalyzer): {} PIC switch jumps (MOVSXD of a table offset) whose table or bound the pattern did not find, first at 0x{:x}",
                an.pic_switch_misses.len(),
                an.pic_switch_misses.first().copied().unwrap_or(0)
            ));
        }
        an.allowed = None;
        an.body_owner = HashMap::new();
        an.call_refs = HashMap::new();
        // a thunk's purge is its thunked function's (FunctionDB.getStackPurgeSize)
        let thunked: Vec<(u64, u64)> = an.thunk_of.keys().map(|&f| (f, an.thunked_end(f))).collect();
        let long = thunked.iter().filter(|(_, t)| an.thunk_of.contains_key(t)).count();
        if long > 0 {
            an.warnings.push(format!("{long} thunk chains are longer than 16 thunks; their purge is cut short"));
        }
        for (f, t) in thunked {
            if let Some(&n) = an.callee_purges.get(&t) {
                an.callee_purges.insert(f, n);
            }
        }
        // two thunk definitions: the purges go by `thunk_of`, the facts' names and
        // `Project::thunked` by a body of one direct jump to a function
        let (only_made, only_one_jump) = an.bodies.iter().fold((0, 0), |(m, o), (&f, b)| {
            let target = an.thunk_jump(f, b).and_then(|i| match (i.flow, i.slot) {
                (Flow::Jump, _) => i.target,
                // through a pointer that holds a function's entry (the facts' SecuROM slots)
                (Flow::JumpInd, Some(s)) if !img.imports.contains_key(&s) => img.read_ptr(s),
                _ => None,
            });
            let one_jump = target.is_some_and(|t| t != f && an.funcs.contains(&t));
            match (an.thunk_of.contains_key(&f), one_jump) {
                // a thunk of more than one instruction is the facts' too (`thunked_addr`)
                (true, false) if an.thunked_addr(f, true) == an.thunk_of.get(&f).map(|&t| Thunked::At(t)) => (m, o),
                (true, false) => (m + 1, o),
                (false, true) => (m, o + 1),
                _ => (m, o),
            }
        });
        if only_made + only_one_jump > 0 {
            an.warnings.push(format!(
                "thunks disagree: {only_made} made by CreateFunctionCmd (thunk_of, the purges) are no one-jump body (the facts' names), {only_one_jump} one-jump bodies were not made thunks"
            ));
        }
        let wide = an.wide_flows.load(std::sync::atomic::Ordering::Relaxed);
        if wide > 0 {
            an.warnings
                .push(format!("{wide} decodes of a direct flow past 32 bits (out of the image): no target made"));
        }
        an.stack_purges(img);
        Ok(an)
    }
}
