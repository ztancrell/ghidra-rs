# Function Start Search on every processor

Wave 2, item 1 of [the breadth plan](../plans/breadth.md) (section 4.2). Branch `w2-start-search`, on
`d51227a62b`; on master since 2026-12-24. Desktop, 2026-12-24.

Java: `FunctionStartAnalyzer.java` (1,037 lines) with `FunctionStartPreFuncAnalyzer`,
`FunctionStartPostAnalyzer`, `FunctionStartDataPostAnalyzer` and `FunctionStartFuncAnalyzer`; `Pattern`,
`PatternPairSet`, `DittedBitSequence`, `AlignRule`, `MemoryBytePatternSearcher`, `ProgramMemorySearcher`,
`BulkPatternSearcher`; `Patterns`, `DecisionTree`, `DecisionNode` and the three program constraints;
`AutoAnalysisManager.reAnalyzeAll`.

Before, each processor had its own search: four hand-written pattern pairs on the 32-bit PE, a sweep on
x86-64, the `<patternpairs>` only on MIPS and PowerPC, one function each for AArch64 and ARM, none on
RISC-V. Now one engine reads the pattern files Java reads and runs Java's five analyzers on every
processor.

## How it works

From the pattern file to a function:

1. **Which files.** `patterns::pattern_files` (`rust/ghidra-rs/src/analysis/patterns.rs:651`) walks the
   decision tree of the modules' `patternconstraints.xml` with the language id and the id of the compiler
   spec (`Language::compiler`: `windows`, `gcc`, `default`). The file of the deepest node that fits wins
   (`DecisionNode.populateDecisions`). With `pre` it walks `prepatternconstraints.xml`.
2. **What a file says.** `patterns::read` (`patterns.rs:332`) turns a file into sets. A set is one
   `<pattern>`, or one `<postpatterns>` block of a `<patternpairs>` with the pair's prepatterns: the bytes
   that end right before the match, the bytes that start at it, the `<align>` rules and the actions in the
   file's order.
3. **When it runs.** The queue of `Analysis::run` has the five analyzers (`driver.rs:523`); each calls
   `Analysis::start_task` (`start_search.rs:450`) with its pass and the addresses the queue hands it.
4. **What a match does.** `start_hits` (`start_search.rs:342`) goes over the addresses and `start_at`
   (`start_search.rs:251`) applies the actions of every set that matches there: `<setcontext>` gathers a
   context, `<codeboundary/>` disassembles and protects, a function action asks its prerequisites
   (`start_prerequisites`: the block's name, a function there, what stands before, valid code behind) and
   then takes the address or not, by what is there (undefined bytes, an instruction, defined data).
5. **What comes of it.** `start_apply` (`start_search.rs:414`) disassembles the possible starts and leaves
   them to the delayed creator, then disassembles the starts and hands them to `CreateFunctionCmd`, each in
   address order, and keeps the protected locations, the labels, the `noreturn` marks and the breadcrumbs.
   Java queues the first disassembly at `DISASSEMBLY` (300) and the second at the analyzer's priority less 2
   (FunctionStartAnalyzer.java:835-845), so only Pre Search (197) has them the other way round. Java's trace
   of mercs2 has it: events 443 and 444 queue the two, and the first code of the search (447) is the possible
   start 0x1fa29d0. Superseded: "the starts first" for every pass.

## The five analyzers

| analyzer | kind, priority | patterns | what it searches |
|---|---|---|---|
| Function Start Pre Search | byte, 199 | `prepatternconstraints.xml` | the executable blocks, once |
| Function Start Search | byte, 402 | `patternconstraints.xml` | the executable blocks, once |
| Function Start Search After Code | instruction, 898 | the same | the instructions added; the whole program first where the image has instructions at load |
| Function Start Search After Data | data, 898 | the same | the whole program on its first call |
| Function Start Search (the function variant) | function, 498 | the same | the functions added that have a breadcrumb |

After Code runs where a pattern must follow code or data, After Data where one must follow data, the
function variant where one has `validcode="function"` (their `canAnalyze`). The function variant has the
name of the byte analyzer in Java.

A search reports a match whose **mark** lies in the set it was given. The bytes of a prepattern come from
before the set and the rest of the pattern from behind it, inside the block
(`ProgramMemorySearcher.searchRange`, `BulkPatternSearcher.addMatchesFilteredByEffectiveStart`).
Superseded: "a match starts inside the set" with a reach of 32 bytes (`SEARCH_REACH`, `analysis/arm.rs`).

**The first call of After Code and After Data.** `AutoAnalysisManager.reAnalyzeAll`
(AutoAnalysisManager.java:325-348) tells the instruction analyzers of the whole program only where the
program has instructions by then, and the data analyzers where it has defined data. An ELF loader
disassembles `.plt`; a PE loader disassembles nothing; both define their headers. Java's trace of mercs2
(`rust/target/missing-funcs/jt/trace.log`, made by the agent of `w2-missing-funcs`) has:

- Function Start Pre Search 4 runs and Function Start Search 171: once the whole program, three small
  sets, and for the second name 167 runs of the function variant;
- After Code 20,005 runs, none of the whole program: its first set is 7,170,294 addresses, the
  instructions made by then;
- After Data 18,159 runs: its first set is 53,947,130 addresses, the whole program.

So the first After Code call has the whole program where `Analysis::insns` is not empty before the queue
starts (`driver.rs:415`), and After Data's first call always. An instruction Java's loader makes and this one
does not counts too (`ElfMachine::code_at_load`): the `blrl` at the end of an executable `.got*` of PowerPC 32,
which PowerPC_ElfExtension.markupGotBLRL (:155-212) disassembles at load (ElfProgramBuilder.java:177), before
`reAnalyzeAll` (HeadlessAnalyzer.java:1062). No sample has one, and the result would hardly show it: the starts of
`PPC_BE_patterns.xml` that want something defined before them have a `<codeboundary/>`, which disassembles
them wherever they match (the other two are 64-bit PLT stubs). So the test asks `code_at_load` only. Superseded: "the first call of each has the
whole program" ([aarch64.md](aarch64.md)); that holds on AArch64, whose `.plt` is code at load.

A later After Data call searches nothing: its set is defined data, where no action does anything.

## What is ported

| feature | Java | test |
|---|---|---|
| the constraint trees: `<language id>` with `*` fields, `<compiler id>`, equal constraints of two files as one node, the deepest file | `Patterns.findPatternFiles`, `DecisionNode` (:64-82), `LanguageConstraint` (:38-56) | `pattern_files_of_a_program` |
| every pattern file of the repository reads (53 files of 18 modules, 246 sets) | `Pattern.readPatterns` | `every_pattern_file_of_the_repository_reads` |
| ditted sequences: hex and bit words, `.`, `#` comments, the `*` mark; behind a bit word that starts with `0` a new word starts without a blank, as in the `01.01...0x..` of `ARM_BE_patterns.xml` (a bit byte, then a hex byte: `(48,d8)`, `(00,00)`) | `DittedBitSequence` (:365-460) | `ditted_sequences_read_as_java_reads_them` |
| `<patternpairs>`: `totalbits`, `postbits` (0 where missing, as `Hexagon_patterns.xml`), several `<postpatterns>` | `PatternPairSet` (:73-150) | `gcc64_patterns_read_as_java_reads_them`, `every_feature_of_a_pattern_reads` |
| `<pattern>` with a mark | `Pattern.restoreXml` | `every_feature_of_a_pattern_reads` |
| `<align>`, asked about the start of the pattern | `AlignRule`, `MemoryBytePatternSearcher.processMatch` | `every_feature_of_a_pattern_reads`, `what_must_stand_before_a_match` |
| `<setcontext>` | `ContextAction`, `setCurrentContext`, `postMatchApply` | `a_match_is_disassembled_with_its_context` |
| `<codeboundary/>` | `CodeBoundaryAction` | `every_accepted_match_is_a_protected_location` |
| `<funcstart>`, `<possiblefuncstart>`: undefined bytes, an instruction in no function, in a function, defined data | `applyActionToSet` (:289-348) | `start_match_at_an_instruction_outside_every_function` |
| `after="function"`, `"instruction"`, `"data"`, `"ptr"`, `"defined"` | `checkAfterName` (:379-445) | `what_must_stand_before_a_match` |
| a match inside an instruction of the function above is in that function: not taken, not protected | `checkAlreadyInFunctionAbove` (:485-502, `getFunctionContaining`) | `a_match_inside_an_instruction_is_in_its_function` |
| `validcode="N"`, `validcodemax` | `checkPreRequisites` (:256-284) | `valid_code_behind_a_match` |
| no valid code: more than four instructions in a row of one repeated byte | `PseudoDisassembler.MAX_REPEAT_BYTES_LIMIT` (:70, :879), `RepeatInstructionByteTracker` | `a_run_of_one_repeated_byte_is_no_valid_code` |
| the possible starts disassembled ahead of the definite ones | `added` (:835-845) | `possible_starts_are_disassembled_ahead_of_definite_ones` |
| the first call of After Code where only Java's loader makes code | `PowerPC_ElfExtension.markupGotBLRL` | `a_blrl_in_the_got_is_code_at_load` |
| `validcode="function"`, the breadcrumbs, the function variant | `checkPreRequisites` (:241-248), `FunctionStartFuncAnalyzer.added` | `a_function_pattern_waits_for_its_function` |
| `label`, `noreturn` | `setFunctionLabel`, `applyActionToSet` (:327-347) | `a_function_pattern_waits_for_its_function` |
| the same on the functions a project store makes, and a store that turns the mark off | `FunctionStartFuncAnalyzer.added`, `FunctionDB.setNoReturn` | `a_start_pattern_and_the_edits_of_a_store` |
| `section` | `checkPreRequisites` (:225-234) | `what_must_stand_before_a_match`, `every_feature_of_a_pattern_reads` |
| the protected locations | `codeLocations` (:167-182, :292-325) | `every_accepted_match_is_a_protected_location` |
| the search of a set by its marks | `ProgramMemorySearcher`, `BulkPatternSearcher` | `start_match_at_an_instruction_outside_every_function` |

The tests were written with the features. They were not each seen to fail first: the old functions they
would have run against are gone with this change. The reader test did fail on two files first
(`ARM_BE_patterns.xml`, `Hexagon_patterns.xml`), which is how those two readings of Java were found.
Superseded: the first of them, `01.01...0x..` as `(48,d8)` then `(4f,cf)`. A word that starts with `0` leaves
Java's mode at -1 (DittedBitSequence.java:389-409), so its `0x` starts a hex word. No sample has the file: the
unit test is the proof.

**Protected locations.** Java protects a match at undefined bytes or in an instruction, never in defined
data. The bytes of a pointer of an address table are defined data (owner state 4), so `state < 3` is
Java's test. The x86 and AArch64 searches tested `state != 3` and protected those bytes too; the one
engine tests `state < 3` everywhere.

**The edits of a project store.** `Store::apply` gives the functions the store makes to the function variant
(`start_at_made`, `start_search.rs:493`), as Java's analysis manager tells it of every function added: one at a
breadcrumb gets the label and the `noreturn` mark (`__break`, `__security_check_cookie`). This runs ahead of the store's
`noreturn` records, so an edit has the last word. `noreturn <addr> off` takes a mark a pattern made too
(`Analysis::set_noreturn`, `start_noreturn`). A `thunk` record does not: `flag_of_thunk` leaves the flag of the
function at its end, as FunctionDB.setThunkedFunction does.

## What a processor supplies

- `Language::compiler`: the id of its compiler spec. `x86:LE:32:default` is `windows` and
  `x86:LE:64:default` is `gcc` here, the two this build loads.
- `Language::insn_align`: a function action applies at instruction alignment only.
- `Language::context_by_address`: whether a `<setcontext>` can be stored (ARM).
- `Language::plt_slot`: the slot of a PLT stub, for `thunk="true"` (AArch64, ARM).

`Language::start_search` and `Language::pairs_in_code` are gone.

## Left out

| what | why | effect on the samples |
|---|---|---|
| `thunk="true"` at the match | Superseded (2026-12-27, built on `w2-thunks`, merged on `int-wave2` 2026-12-28 (Superseded: "not merged")): it is applied at the match, in the search and in the function variant, on every processor ([thunks.md](thunks.md)). It read: "thunks are item 3 of wave 2. `pattern_thunk` still applies it when the function is made, where the language has `plt_slot`" | none on AArch64 and ARM (439 / 439, 278 / 283 as before); on PowerPC and MIPS a stub a pattern finds is a plain function, as before |
| `noreturn` reaching the callers | the mark is the function's flag in the output; the flow of its callers does not see it, as before. Nor does a thunk of the function show it, where Java's has the flag of its end | not measured |
| a pattern with `<setcontext>` on a language without context by address | MIPS: `ISA_MODE` (mips16), which the disassembly does not follow either. The pattern is skipped | not measured: the three MIPS samples were not checked for mips16 code |
| `validcode="true"` or `"subroutine"`, `contiguous="false"` | no pattern file of the repository has one. They read; the first asks `valid_subroutine` without `validcodemax`, the second is checked as `"true"` | none |
| `<compiler name>`, `<executable_format>`, `<property>` constraints | no constraint file of the repository has one; reading one fails | none |
| regular expressions past `(?i)`, groups, `\|`, `?`, `*`, `+`, `.` | the two `section` values of the files need no more; reading another form fails | none |
| instructions past the `N` of `validcode="N"` | Java decodes `N` instructions from the start of each block (`pseudoDisassembleBlock`), so behind a call or a jump a bad one past the count refuses the code too; here only the `N` counted are looked at | not measured |
| what Java runs between the two disassemblies of a search | the possible starts' at 300 and the definite ones' at the analyzer's priority less 2 are commands of the queue, with the no-return analyzer and Subroutine References in between; here both are inside the task | not measured |
| a match inside an instruction of no function | Java asks `CreateFunctionCmd`, which makes nothing there | none |
| the later calls of the two byte analyzers | Java's trace of mercs2 has three small sets after the first call; where they come from was not traced | not measured |
| the pattern files of the families `ghidra-rs` cannot load | they read (the test above); 21 files are built in | none |

The compiler spec of a 32-bit x86 ELF and of a 64-bit PE: `ghidra-rs` has no language record for them, so
`x86gcc_patterns.xml` and `x86-64win_patterns.xml` are read by the test only.

## Results

Functions against Java 12.3 (`tools/start-search-check.sh`): in both / only Java / only `ghidra-rs`.

| sample | Java | before | after |
|---|---|---|---|
| mercs2 (x86-32 PE) | 30,411 | 30,246 / 165 / 319 | **30,341 / 70 / 333** |
| `ls` AArch64 | 439 | 439 / 0 / 0 | 439 / 0 / 0 |
| `ls` ARM | 283 | 278 / 5 / 8 | 278 / 5 / 8 |
| `ls` PowerPC | 433 | 414 / 19 / 10 | **420 / 13 / 17** |
| `ls` PowerPC 64 BE | 436 | 433 / 3 / 0 | 433 / 3 / 0 |
| `ls` PowerPC 64 LE | 285 | 274 / 11 / 1 | 274 / 11 / 1 |
| `ls` RISC-V 64 | 306 | 277 / 29 / 0 | **292 / 14 / 1** |
| Go `hello` RISC-V 64 | 1,720 | 1,717 / 3 / 0 | 1,717 / 3 / 0 |
| `t32.so`, `t64.so` RISC-V | 8, 8 | 8 / 0 / 0 each | the same |
| `ls` MIPS | 338 | 326 / 12 / 0 | **330 / 8 / 2** |
| `ls` mipsel | 325 | 312 / 13 / 0 | **316 / 9 / 4** |
| `ls` mips64el | 344 | 260 / 84 / 0 | **341 / 3 / 0** |
| `t1`, `t1-cet`, `t1-pie`, `t2`, `t2-cet`, `t2-pie` (x86-64) | 22, 19, 20, 24, 21, 22 | all in both | the same |

`ls` x86-64 has no kept Java result in `rust/target`: its functions were compared with the base build
only (below).

**The functions only `ghidra-rs` has now.** Each was traced to the pass and the pattern that took it:

- mercs2, 14 more: 11 are `PUSH EBP : MOV EBP,ESP` right behind a switch table
  (`<funcstart after="data"/>`), found by After Data's first call at undefined bytes (0x6dab90, 0x6dbd50
  and others); the other 3 follow from their code. **The cause at 0x6dab90**: `after="data"` counts the bytes
  of a switch table (owner state 3) as defined data (`check_after`, `start_search.rs:155`) as soon as the flow
  has reached the jump. In Java the table is data only once Decompiler Switch Analysis has made it: After
  Data's call with the whole program is event 89773 of the trace, and the table before 0x6dab90
  (0x6dab7c-0x6dab8f) is first told to the analyzers at 93748. After Data's call for it (93780) has the table
  only, not 0x6dab90. The code there came earlier, at a pointer in data (69910, `OperandReferenceAnalyzer`),
  and made no function. The fix is Decompiler Switch Analysis as a task of its own (wave 2, item 5): the
  search does what Java's does. 0x6dbd50 is probably the same; the other 9 of the 11 were not checked.
- `ls` PowerPC, 7 more (0x162e8, 0x19250 and others): `stwu r1 : mflr` behind something defined
  (`<possiblefuncstart after="defined"/>`), a prologue in the middle of a function. Java has these
  instructions and no function; at Java's search they were code already. Here the 56 bytes at 0x162e8
  were undefined until the pattern found them (they are in the base build's list of gaps).
- `ls` MIPS and mipsel, 2 and 4: `addiu sp : sw gp` with six valid instructions
  (`<funcstart validcode="6"/>`), at undefined bytes. Java has an instruction and no function at four of
  the six.
- `ls` RISC-V, 1 (0x106028): a `<possiblefuncstart/>` pair at undefined bytes where Java has code.

In each family the cause is code Java has before its search and `ghidra-rs` has not: GCC Exception
Handlers and the address analyzers are not ported on MIPS and RISC-V, and the flow leaves gaps on
PowerPC. The search itself does there what Java's would at undefined bytes.

## Final checks

On the tree `4a6694a08d`, before the fixes of the next section (desktop, 2026-12-24; the outputs are in
`rust/target/start-search/final.out` and `final/`):

- `cargo fmt --check` and `cargo clippy --release --all-targets -- -D warnings` are clean.
  `cargo test --release`: 373 passed, 0 failed, 1 ignored in 22 result lines.
- **mercs2**: 30,341 of Java's 30,411 functions, 70 only Java's, 333 only here (before: 30,246, 165, 319).
  References of Java's 225,248 (`tools/refs-diff.sh`): 214,108 in both, 13,382 only here (before: 213,973
  and 16,726). Its facts against Java's (`tools/facts-diff.sh`): `func` 29,173 equal, 1,362 different,
  96 missing, 139 extra of 30,631.
- The instructions of mercs2 were not compared with Java's: how the earlier notes counted them (12,536
  only Java's) was not found.
- **`ls` x86-64** (Java's list: `rust/target/constprop-ref/java/ls.funcs`): 174 of 176 functions, 19 only
  here (before: 173 and 18).
- **The facts of the 14 x86-64 samples**: 12 are byte for byte the base build's. `cpp3-clang` differs in 4
  lines and `cpp3-gcc` in 22. Against Java's facts: `cpp3-clang` base 191 of 377 equal `func` records, 4659 equal records in all; this build 192 of 377 equal `func` records, 4663 equal records in all;
  `cpp3-gcc` base 119 of 317 equal `func` records, 4768 equal records in all; this build 123 of 317 equal `func` records, 4786 equal records in all.
- One thread and many write the same purges and references on mercs2, `ls` x86-64 and `ls` AArch64.
- **Time** of the analysis of mercs2, the base build then this one, three times each: 129.4, 128.7 and
  128.7 s; 137.9, 139.5 and 137.2 s (+7%).
- **The 57 m8 bars** (`CORPORA=m8 tools/bars.sh`, with the reference build of the main checkout): the 57
  result lines are those of `rust/target/constprop-ref/bars.out`.
- **The fair C row was not run.** `tools/ghidra-diff.sh` refuses a `GHIDRA_REF` whose path has a component
  that starts with `.`, as this worktree's has, and nothing may be written outside the worktree. The facts
  it needs are `rust/target/facts/mercs2.facts` of this worktree.

## Seven fixes after the review

A review of `4a6694a08d` found seven differences from Java, fixed on 2026-12-24 (`b8ba872eba`, `dbc2b5b699`,
`edbca46881`). The tests of the table above failed on the old code, but for the one of the `.got`, which asks a
function the old code did not have. The outputs are in `rust/target/start-search/after/`, against a kept build
of `4a6694a08d`.

- **No function and no instruction changed**: not on mercs2, `ls` x86-64 or `ls` AArch64 (functions and
  instructions), nor on the 18 samples of `tools/start-search-check.sh` (functions). The facts of mercs2 are the
  same line for line, and so are the 57 m8 bars.
- Why, counted on mercs2: its one Function Start Search has 12,588 definite starts and 1 possible one to
  disassemble (Java's trace has the same two numbers), and the two do not meet; After Data has 2 and 53. One
  match lies inside an instruction of the function above (0x1eff2db). No match is refused for repeated bytes.
- **mercs2 against Java**: functions 30,341 in both, 70 only Java's, 333 only here; instructions 2,398,918 in
  both, 10,041 only Java's, 47,734 only here. Superseded: "the instructions of mercs2 were not compared".
- **C rows** (`print C` identical to Java's of the functions it finishes): 385 of 408 on the fair reference, 265
  and 261 of 499 on the project opened by 12.3 and 12.2, as before. Superseded: "the fair C row was not run".
- **A mercs2 store**: `noreturn 0x00407653 off` now takes the mark off `__break` there, and
  `edit create-function 0x402d53` (one `CC`) now gives `__break` with the mark, `FUN_00402d53` before. The
  `noreturn` record was written by hand: no `edit` command makes one for a mark of a pattern
  (`clear-false-noreturn` goes by `is_noreturn`). The other pattern with a label at
  a function, `__security_check_cookie`, has no match in mercs2: its function at 0x9eec5e has the bytes of an
  older compiler (`75 02 f3 c3`, the pattern wants `75 01 c3`) and its name from Function ID.
- One thread and many write the same purges and references on mercs2 and `ls` AArch64.
- Time of mercs2, the kept build then this one, twice each: 134.0 and 132.5 s; 131.8 and 132.3 s.
- `cargo fmt --check` and clippy are clean; `cargo test --release`: 378 passed, 0 failed, 1 ignored.

## How to check

```
cargo build --release
REF=/home/zpt/projects/ghidra-rs/rust/target MERCS2=<the PE> \
    rust/tools/start-search-check.sh rust/target/release/ghidra-rs rust/target/start-search/new
```

`REF` is where the samples and Java's results are (`corpus-*`, `*-ref`, `elf64`, `ghidra-ref-plain`); a
sample name after the two arguments runs that one only. The `.sla` files are build products: a fresh
worktree needs them built (`rust/build-sla.sh`) or linked from a checkout that has them.

## Open

- The 70 functions of mercs2 only Java has: 14 are `<funcstart>` matches of After Code (13 at code in no
  function here), 11 possible starts of After Code, and 45 have other causes (the classes of the agent of
  `w2-missing-funcs`). Superseded (2026-12-24): 58, since twelve of the 45 are made; see "The rows after the
  five fixes" in [plain-parity.md](plain-parity.md).
- The three small sets Java's byte analyzers get after their first call.
- `thunk="true"` in the search and in the function variant, with `CreateThunkFunctionCmd` (item 3). Superseded
  (2026-12-27): built on `w2-thunks`, merged on `int-wave2` 2026-12-28 (Superseded: "not merged") ([thunks.md](thunks.md)).
- A reference store for `pureDataReferencesOnly` (`pure_data_refs` is the fold's constants).

## Open: edits of thunks and marks

Superseded (2026-12-27): the six findings are closed on `w2-thunks`, merged on `int-wave2` 2026-12-28 (Superseded: "not merged"), with the fixes of a review
(`ac77c88bdb`, 2026-12-28). [thunks.md](thunks.md), "Edits of
thunks and marks in a store", says what each fix does. The findings as they were:

For wave 2, item 3 (thunks). They come from the reviews of `w2-plain-parity` and of the seven fixes above; each
was confirmed in the code, and the first two by a run through `Project`. Paths are under `rust/ghidra-rs/src`.

- **A thunk made onto a function that a pattern marked leaves an older `noreturn` record in charge**
  (`Project::set_thunk`, `store.rs`, with `flag_of_thunk`, `analysis/functions.rs`). No record is written
  there, and the replay applies the last one of the group to the new end. After `noreturn f off` and
  `thunk f __break`, `__break` is marked live and not on replay, and `finish` accepts the store: it compares
  `noreturn` and not `start_noreturn`. After `noreturn f on` it refuses the edits. Java keeps the mark of the
  end in both (`FunctionDB.isFunctionFlagSet`). No `edit` command gets there with one step: `edits.rs` calls
  `set_thunk` with no target only, and `create_function` makes a thunk only of a function removed before.
- **A function made live gets its pattern's label and mark on replay only** (`Project::create_function`;
  `Store::apply` alone calls `start_at_made`). A thunk made onto it in the same session reads a mark that is
  not there yet, and writes a record that takes the mark off on replay. `finish` compares neither
  `start_noreturn` nor `start_labels`.
- **The loop check of a live `set_thunk`** misses a loop where the function is a thunk already. No command
  reaches it.
- **Removing a function and making it again** leaves the `thunk g off` records of its thunks: they stay plain
  functions. Java's removal takes the first thunk only (`if (thunks.hasNext())`), which is open too.
- **A longer thunk, or a `JMP [slot]`, removed and made again** is a plain function.
- **Removing a function and making it again can make `finish` refuse** the edits with "bodies differ": the replay
  needs a `reflow` of it.
