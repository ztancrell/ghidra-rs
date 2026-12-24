//! `Analysis::run`: the task queue (`queue.rs`) and the order the analyzers run in, as Ghidra's
//! auto-analysis orders them.

use super::constprop::Listing;
use super::noreturn::{listed_noreturn, ELF_NORETURN, PE_NORETURN};
use super::start_search::start_patterns;
use super::{ptr_value, repair, Analysis, Flow, Format, Image, Refs};
use crate::lang::{CallRules, StartSearch};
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
            slot_jumps_inside: HashSet::new(),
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
            start_after_defined: BTreeSet::new(),
            bodies: BTreeMap::new(),
            table_slots: BTreeMap::new(),
            frame_refs: Vec::new(),
            vf_slots: BTreeMap::new(),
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
        // PowerPC and AArch64: the pointers the ELF loader made of the `.got*` entries are pointer data, and
        // GCC Exception Handlers' references to code are the listing's (Repair Flow Damage goes
        // by both); the analyzer's disassembly is its task below.
        // lean: not on x86-64, where Java has the same markup and analyzer. Upgrade: there too,
        // measured on its samples
        let frames = if lang.eh_frame_refs { crate::gccexcept::frames(img) } else { Default::default() };
        if lang.eh_frame_refs {
            an.table_slots.extend(img.elf_pointers.iter().copied());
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
        let mut seeds: Vec<u64> = img
            .elf_funcs
            .iter()
            .chain(&img.exports)
            .map(|e| e.0)
            .chain(img.entry)
            .chain(extra.iter().copied())
            .collect();
        seeds.retain(|&a| an.is_code(img, a));
        // RTTI vftable slots: the RTTI analyzer (599) makes a function of each
        // (`EHDataTypeUtilities.createFunctionIfNeeded`); MSVC's, so not on ELF
        let mut rtti = Vec::new();
        let tables = if img.format != Format::Pe { BTreeMap::new() } else { crate::scripts::vftables(img) };
        for &v in tables.keys() {
            for i in 0..4096 {
                match img.read_u32(v + 4 * i).map(u64::from) {
                    Some(t) if an.is_code(img, t) && (i == 0 || !tables.contains_key(&(v + 4 * i))) => rtti.push(t),
                    _ => break,
                }
            }
        }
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
        // Discovery's analyzers, run by Ghidra's task queue at Ghidra's priorities. Disassembly
        // and Subroutine References (a function at each call target) are `descend`, inside the
        // analyzer that brings the code.
        #[derive(Clone, Copy)]
        enum Task {
            EhFrames,
            EntryPoints,
            StartSearch,
            Rtti,
            AddressTables,
            StartSearchAfterData,
            StartSearchAfterCode,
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
            // Not Java's analyzers, the old discovery at their priorities (to port):
            // - Disassemble Entry Points: EntryPointAnalyzer's do-later set (suspect entries,
            //   REFERENCE_ANALYSIS.before()) is not modelled; all seeds go in at 200.
            // - Function Start Search (402): one search, disassembly inline, skipping covered
            //   bytes and repeating until nothing is new; Java searches once and queues
            //   DisassembleCommand and CreateFunctionCmd at priority - 2 and - 1.
            // - Function Start Search After Data (898): the same full sweep, ignoring its set;
            //   Java's FunctionStartDataPostAnalyzer searches only the added data for the
            //   after="data" patterns, and its notify set here is the table targets, not new data.
            // with External Entry References: the seeds
            analyzer("Disassemble Entry Points", Kind::Byte, priority::BLOCK_ANALYSIS, Task::EntryPoints),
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
                Kind::Function,
                priority::REFERENCE_ANALYSIS - if an.conventions.is_some() { 0 } else { 4 },
                Task::SlotJumps,
            ),
            // PossibleDelayedFunctionCreator (DATA_ANALYSIS.after(), FunctionStartAnalyzer.java:
            // 986-1010), which a Function Start Search schedules once on its
            // `<possiblefuncstart/>` matches (MIPS, and x86 with x86win_patterns.xml)
            analyzer("Function Start Search delayed", Kind::OneTime, priority::DATA_ANALYSIS + 1, Task::StartDelayed),
        ];
        // FunctionStartPostAnalyzer (FunctionStartPostAnalyzer.java:28-30,
        // DATA_TYPE_PROPOGATION.before().before()): the search again, over the instructions
        // added. It runs where a pattern must follow code (canAnalyze, hasCodeConstraints):
        // x86win_patterns.xml has `after="defined"`.
        // lean: not on x86-64, whose `<funcstart after="defined"/>` patterns are not applied
        // (`start_search_gcc64`). Upgrade: with those patterns
        let after_code = matches!(lang.start_search, StartSearch::X86Win);
        // AArch64: AARCH64_LE_patterns.xml has `after="defined"` too; the instructions added
        // are tracked for it (`told`), the x86-32 Reference analyzer below does not run
        let search_code = after_code || matches!(lang.start_search, StartSearch::Patterns(_));
        if search_code {
            analyzers.push(analyzer(
                "Function Start Search After Code",
                Kind::Instruction,
                priority::DATA_TYPE_PROPOGATION - 2,
                Task::StartSearchAfterCode,
            ));
        }
        if after_code {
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
        let told_code = search_code || walks;
        // the Reference task's: the references of the instructions it has seen, and the code
        // pointers in data it has asked about
        let (mut op_refs, mut asked) = (Refs::default(), HashSet::new());
        // the instruction starts the instruction analyzers were told of (codeDefined)
        let mut told = vec![false; if told_code { (an.code_hi - an.code_lo) as usize } else { 0 }];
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
        // AARCH64 ELF PLT Thunks (a byte analyzer at FORMAT_ANALYSIS: the first to run), and
        // the patterns of Function Start Search
        let pattern_sets = match lang.start_search {
            StartSearch::Patterns(xml) => start_patterns(xml)?,
            _ => Vec::new(),
        };
        if let Some(plt_thunks) = lang.plt_thunks {
            let made = plt_thunks(&mut an, img)?;
            mgr.notify(Kind::Function, &made);
        }
        mgr.notify(Kind::Byte, &exec().map(|s| s.addr).collect());
        // AutoAnalysisManager.reAnalyzeAll tells the instruction and the data task lists of the
        // whole program too: Function Start Search After Code and After Data are queued from the
        // start, in this order, and the first call of each has all of memory
        if matches!(lang.start_search, StartSearch::Patterns(_)) {
            let all: BTreeSet<u64> = exec().map(|s| s.addr).collect();
            mgr.notify(Kind::Instruction, &all);
            mgr.notify(Kind::Data, &all);
        }
        // whether After Code and After Data had their first call
        let mut searched_after = (false, false);
        // with `exact`, only the given functions are made (CreateFunctionCmd)
        let allowed: Option<HashSet<u64>> = exact.then(|| extra.iter().copied().collect());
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
            // (thunk, target) of SlotJumps: the target is made with the task's new functions
            let mut slot_thunks = Vec::new();
            match task {
                Task::EntryPoints => {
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
                    for &s in &rtti {
                        an.funcs.insert(s);
                        queue.push(s);
                    }
                    an.descend(img, sl, &mut p, &mut owner, &mut queue, &mut Vec::new());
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
                Task::AddressTables if after_code => {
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
                // ARM, ARM_LE_patterns.xml (`analysis/arm.rs`): the search of the executable
                // blocks (402), then again around the instructions (After Code) and the data
                // (After Data) each task added (898)
                Task::StartSearch | Task::StartSearchAfterCode | Task::StartSearchAfterData
                    if lang.mode_bit.is_some() && matches!(lang.start_search, StartSearch::Patterns(_)) =>
                {
                    let around = (!matches!(task, Task::StartSearch)).then_some(&set);
                    let hits = an.start_hits_arm(img, sl, &mut p, &owner, &pattern_sets, around);
                    an.start_apply(img, sl, &mut p, &mut owner, &mut queue, hits, false);
                    mgr.notify(Kind::OneTime, &an.possible_starts);
                }
                // AArch64, AARCH64_LE_patterns.xml: Function Start Search (402), After Code (898,
                // FunctionStartPostAnalyzer: the file has `after="defined"`) and After Data (898,
                // FunctionStartDataPostAnalyzer) are one search (FunctionStartAnalyzer.added) on
                // three schedules. The first call of each has the whole program, searched as the
                // program is then: After Code's takes the starts that the code and functions made
                // since allow, After Data's those right after the functions After Code's made (a
                // function above ends checkAlreadyInFunctionAbove's question of references). A
                // later call of After Code has the instructions added.
                // lean: a later call of After Data searches nothing: its set is the data added,
                // and no analyzer here defines data in an AArch64 executable block. Upgrade: the
                // data added, with a sample that has data in `.text`
                Task::StartSearch | Task::StartSearchAfterCode | Task::StartSearchAfterData
                    if matches!(lang.start_search, StartSearch::Patterns(_)) =>
                {
                    let first = match task {
                        Task::StartSearch => true,
                        Task::StartSearchAfterCode => !std::mem::replace(&mut searched_after.0, true),
                        _ => !std::mem::replace(&mut searched_after.1, true),
                    };
                    let addrs: Vec<u64> = match task {
                        _ if first => exec().flat_map(|s| s.addr..s.addr + s.data.len() as u64).collect(),
                        Task::StartSearchAfterCode => set.iter().copied().collect(),
                        _ => Vec::new(),
                    };
                    let pure = if matches!(task, Task::StartSearch) { HashSet::new() } else { an.pure_data_refs() };
                    let hits = an.start_hits_aarch64(img, sl, &mut p, &owner, &pattern_sets, addrs.into_iter(), &pure);
                    an.start_apply(img, sl, &mut p, &mut owner, &mut queue, hits, false);
                    mgr.notify(Kind::OneTime, &an.possible_starts);
                }
                // neither Allegrex_patterns.xml nor PPC_BE_patterns.xml has an after="data" pattern
                Task::StartSearchAfterData if matches!(lang.start_search, StartSearch::Pairs(_)) => {}
                // the `<patternpairs>` of the pattern file (`<possiblefuncstart/>`): Allegrex's, and
                // the two of PPC_BE_patterns.xml, whose `<pattern>`s are not applied
                // (`start_search_mips`)
                Task::StartSearch if matches!(lang.start_search, StartSearch::Pairs(_)) => {
                    if let StartSearch::Pairs(xml) = lang.start_search {
                        an.start_search_mips(xml, img, sl, &mut p, &mut owner, &mut queue)?;
                        mgr.notify(Kind::OneTime, &an.possible_starts);
                    }
                }
                // ARM: ARM_LE_patterns.xml is not ported
                Task::StartSearch | Task::StartSearchAfterData if matches!(lang.start_search, StartSearch::None) => {}
                // x86win_patterns.xml is the PE's, x86-64gcc_patterns.xml the ELF's
                Task::StartSearch | Task::StartSearchAfterData if matches!(lang.start_search, StartSearch::Gcc64) => {
                    an.start_search_gcc64(img, sl, &mut p, &mut owner, &mut queue)?
                }
                Task::StartSearchAfterCode if !after_code => {}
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
                    // not a word taken for code (`!disTargets.contains(target)`, java:472)
                    let slots: BTreeSet<u64> = log
                        .iter()
                        .filter_map(|a| an.insns.get(a))
                        .flat_map(|i| i.refs.iter().chain(&i.code_imms).copied())
                        .filter(|s| !targets.contains(s))
                        .collect();
                    // `descend` takes the last first: the code constants' targets in the order
                    // found, then the pointers'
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
                }
                Task::ComputedCalls => {
                    let called = an.called_by_reference(&set);
                    an.funcs.extend(called);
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
                // x86win_patterns.xml. Function Start Search: one search of the executable
                // blocks, as the program is before any of its matches is disassembled
                Task::StartSearch => {
                    let all = exec().flat_map(|s| s.addr..s.addr + s.data.len() as u64);
                    let hits = an.start_hits_x86(img, &owner, all, &HashSet::new());
                    an.start_apply(img, sl, &mut p, &mut owner, &mut queue, hits, true);
                    mgr.notify(Kind::OneTime, &an.possible_starts);
                }
                Task::StartSearchAfterCode => {
                    let hits = an.start_hits_x86(img, &owner, set.iter().copied(), &an.pure_data_refs());
                    an.start_apply(img, sl, &mut p, &mut owner, &mut queue, hits, false);
                    mgr.notify(Kind::OneTime, &an.possible_starts);
                }
                Task::StartSearchAfterData => an.start_search(img, sl, &mut p, &mut owner, &mut queue),
                // SharedReturnAnalyzer takes "assume contiguous functions" from the language
                // (ARM's `.pspec`: off): without it no function is made at a jump's target
                Task::SharedReturns if !lang.contiguous_functions => {}
                // checkIfCouldHaveFallThruTo reads the listing as the no-return analyzer left it
                Task::SharedReturns if lang.shared_returns_noreturn => {
                    std::mem::swap(&mut an.noreturn, &mut body_noreturn);
                    an.shared_returns(&set);
                    std::mem::swap(&mut an.noreturn, &mut body_noreturn);
                }
                Task::SharedReturns => an.shared_returns(&set),
                Task::SlotJumps => slot_thunks = an.slot_jumps(img, sl, &mut p, &mut owner, &set),
                // X86FunctionPurgeAnalyzer.canAnalyze: 32-bit only
                Task::Purge if !lang.callee_purge => {}
                Task::Purge => an.callee_purge(img, &set, &body_noreturn),
            }
            mgr.notify(Kind::Data, &data);
            // CreateFunctionCmd on the functions the task found, in address order, then the
            // no-return repairs. AutoAnalysisManager sends FUNCTION_ADDED and
            // FUNCTION_BODY_CHANGED alike to functionDefined: the function analyzers get the
            // functions made and the ones whose body was set (the purge sets none)
            if !matches!(task, Task::Purge) {
                let known = std::mem::replace(&mut an.noreturn, std::mem::take(&mut body_noreturn));
                let mut defined = BTreeSet::new();
                // EntryPointAnalyzer makes the functions at its entries itself, in address order (an
                // AddressSet), and RttiAnalyzer those of the vftables (createFunctionIfNeeded). Every other
                // function of the task is made after the no-return analyzer has had the task's
                // instructions: FindNoReturnFunctionsAnalyzer runs at DISASSEMBLY + 2, ahead of
                // Subroutine References and of a search's CreateFunctionCmd (CODE_ANALYSIS). So
                // a call it looks at is in no function yet, and any read or write of the code
                // behind it is evidence (hasInconsistentRefsTo, "Data Reference after call")
                {
                    let own: Vec<u64> = match task {
                        Task::EntryPoints => seeds.iter().copied().collect::<BTreeSet<u64>>().into_iter().collect(),
                        Task::Rtti => rtti.clone(),
                        _ => Vec::new(),
                    };
                    for f in own {
                        if an.create_function(f, allowed.as_ref(), &mut Vec::new(), &mut defined)
                            && !pattern_sets.is_empty()
                        {
                            an.pattern_thunk(img, &pattern_sets, f);
                        }
                    }
                }
                // CreateThunkAnalyzer ("Create Thunks", BLOCK_ANALYSIS + 2; FunctionAnalyzer with
                // createOnlyThunks): the target of a call that getThunkedAddr takes for a thunk
                // is made a function ahead of the no-return analyzer, and with it the function
                // it is a thunk of. An entry instruction without p-code is stepped over, as in
                // `thunked_addr` (the ENDBR64 of `.plt.sec`). A call of its own fallthrough is left
                // out (fallthroughCall).
                // lean: the targets of every call, where Java reads the calls of the
                // instructions added; a jump through a slot is a thunk here only at an import.
                // Upgrade: the task's instructions, and the references of a slot
                if an.funcs.iter().any(|f| !an.bodies.contains_key(f)) {
                    let called: HashSet<u64> = an
                        .insns
                        .iter()
                        .filter(|(a, i)| i.flow == Flow::Call && i.target != Some(**a + i.len as u64))
                        .filter_map(|(_, i)| i.target)
                        .collect();
                    let thunk = |f: u64| {
                        let import = |i: &super::Ins| {
                            i.flow == Flow::JumpInd && i.slot.is_some_and(|s| img.imports.contains_key(&s))
                        };
                        let first = an.insns.get(&f).and_then(|i| match i.nop {
                            true => an.insns.get(&(f + i.len as u64)),
                            false => Some(i),
                        });
                        an.thunked_addr(f).is_some() || first.is_some_and(import)
                    };
                    let early: Vec<u64> = an
                        .funcs
                        .iter()
                        .copied()
                        .filter(|f| !an.bodies.contains_key(f) && called.contains(f) && thunk(*f))
                        .collect();
                    for f in early {
                        if an.create_function(f, allowed.as_ref(), &mut Vec::new(), &mut defined)
                            && !pattern_sets.is_empty()
                        {
                            an.pattern_thunk(img, &pattern_sets, f);
                        }
                    }
                }
                let mut found = an.find_noreturn(&mut defined, &mut noreturn_seen, &int3);
                {
                    // Repair Flow Damage, then what its disassembly feeds: Subroutine References'
                    // functions at the new calls, the no-return analyzer on the instructions
                    // cleared, re-disassembled or handed to codeDefined
                    let mut cx =
                        repair::Repair::new(img, sl, &mut p, &mut owner, allowed.as_ref(), &mut defined, &mut repair);
                    while !found.is_empty() {
                        let before = an.funcs.clone();
                        let again = an.repair_flow_damage(&mut cx, &found)?;
                        if again.is_empty() {
                            break;
                        }
                        noreturn_seen.retain(|a| !again.contains(a));
                        // codeDefined: every instruction analyzer has them again, also where the code is
                        // back before the task ends
                        for a in &again {
                            if let Some(t) = a.checked_sub(an.code_lo).and_then(|o| told.get_mut(o as usize)) {
                                *t = false;
                            }
                        }
                        let new: Vec<u64> =
                            an.funcs.difference(&before).copied().filter(|f| !an.bodies.contains_key(f)).collect();
                        for f in new {
                            an.create_function(f, allowed.as_ref(), &mut Vec::new(), cx.changed);
                        }
                        found = an.find_noreturn(cx.changed, &mut noreturn_seen, &int3);
                    }
                }
                // a function whose entry the repair cleared is none: CreateFunctionCmd finds no
                // instruction there
                an.funcs.retain(|f| an.bodies.contains_key(f) || an.insns.contains_key(f));
                let new: Vec<u64> = an.funcs.iter().copied().filter(|f| !an.bodies.contains_key(f)).collect();
                // CreateFunctionCmd.resolveThunk on an entry the constant analyzer has had: its jump
                // through a pointer has a reference by then
                let had: BTreeSet<u64> =
                    new.iter().copied().filter(|f| an.insns.get(f).is_some_and(|i| i.walked)).collect();
                for f in new {
                    if an.create_function(f, allowed.as_ref(), &mut Vec::new(), &mut defined)
                        && !pattern_sets.is_empty()
                    {
                        an.pattern_thunk(img, &pattern_sets, f);
                    }
                }
                if !had.is_empty() {
                    slot_thunks.extend(an.slot_jumps(img, sl, &mut p, &mut owner, &had));
                    let ends: Vec<u64> = slot_thunks.iter().map(|t| t.1).collect();
                    for t in ends {
                        an.create_function(t, allowed.as_ref(), &mut Vec::new(), &mut defined);
                    }
                }
                // CreateFunctionCmd again on the function, now a thunk (functionDefined)
                for (f, t) in slot_thunks {
                    if an.bodies.contains_key(&t) && an.thunked_end(t) != f {
                        an.thunk_of.insert(f, t);
                        defined.insert(f);
                    }
                }
                body_noreturn = std::mem::replace(&mut an.noreturn, known);
                mgr.notify(Kind::Function, &defined);
            }
            // AutoAnalysisManager.codeDefined: the instructions the task added
            if told_code {
                let mut added = BTreeSet::new();
                for (o, (&b, t)) in owner.iter().zip(told.iter_mut()).enumerate() {
                    if b == 1 && !*t {
                        added.insert(an.code_lo + o as u64);
                    }
                    *t = b == 1;
                }
                mgr.notify(Kind::Instruction, &added);
            }
        }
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
        if !an.slot_jumps_inside.is_empty() {
            an.warnings.push(format!(
                "not ported: CreateThunkFunctionCmd.isThunk for a jump through a slot past the entry: {} such jumps, no thunk made here",
                an.slot_jumps_inside.len()
            ));
        }
        if !an.start_after_defined.is_empty() {
            an.warnings.push(format!(
                "not ported: Function Start Search's `after=\"defined\"` patterns (x86-64gcc_patterns.xml): {} matches at undefined bytes after something defined, no function made, first at 0x{:x}",
                an.start_after_defined.len(),
                an.start_after_defined.first().copied().unwrap_or(0)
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
                (true, false) if an.thunked_addr(f) == an.thunk_of.get(&f).copied() => (m, o),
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
