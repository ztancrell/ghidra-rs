# Thunks and entries (wave 2, item 3)

Built on `w2-thunks`, merged on `int-wave2` 2026-12-28 (Superseded: "not merged"). The reference is Java Ghidra 12.3. Paths are under `rust/ghidra-rs/src`.

## What is ported

| Java | here | what it does |
|---|---|---|
| `CreateThunkFunctionCmd.getThunkedAddr` (java:548-649; Superseded: "java:634-760", wrong lines), `getSimpleFlow`, `getFlowingAddress` (java:940-981) | `Analysis::thunked_addr`, `flows_of`, `flowing_address` (`analysis/thunks.rs`) | Where a thunk goes: one instruction that flows to one address, or a walk of up to eight instructions that fall through, which ends at a jump (through a register or a pointer too) or at a call that does not return. With `checkForSideEffects` no instruction on the way may store, read a register none of them set, or set one that is not used. |
| `CreateThunkFunctionCmd.isThunk` | `is_thunk` | The function would be a thunk. |
| `CreateThunkFunctionCmd.getReferencedFunction` (java:293-383) | `known_target`, `referenced_function` | The function at the target, made where there is none; none where the target is the thunk itself, lies in a function's body, has no instruction, or is a thunk on the way. |
| `CreateThunkFunctionCmd.applyTo` on a function there is (java:193-213) | `rethunk` | The thunked function is set, then the body where one is given; a loop is refused. |
| `CreateFunctionCmd.resolveThunk` | `resolve_thunk` | A function made is a thunk where its code says so. |
| `CreateThunkAnalyzer` (202) | `Task::CreateThunks` (`analysis/driver.rs`) | On the instructions a task added: the call targets that are thunks get a function ahead of the others. |
| `FunctionAnalyzer`, "Subroutine References" (399) | `Task::SubroutineReferences` | A function at every call target of the instructions added. |
| `ExternalEntryFunctionAnalyzer`, "External Entry References" (398) | `Task::ExternalEntries`, `entry_starts` | A function at each external entry point that has an instruction nothing falls into. |
| `EntryPointAnalyzer.moveSuspectSymbolsToDoLaterSet`, `checkDoLaterSet`, `processDoLaterSet` (java:262-340) | `Task::EntryPoints`, `Task::EntryPointsLater` | Of more than one external entry point, those that are no valid subroutine wait. The ones still undefined that pass the looser test (existing code allowed, no need to end) are disassembled at `REFERENCE_ANALYSIS.before()`, and get a function where none holds them. |
| `OperandReferenceAnalyzer.added` at a computed jump (java:291-314) | `Task::SlotJumps`, `reference_thunks` | A function that holds a computed jump with a reference, and that `isThunk` takes, is made again as a thunk. |
| `FunctionStartAnalyzer`'s `thunk="true"` (java:331-335), in the search (402) and in the function variant (498) | `StartHits::thunks`, `pattern_thunk` | `CreateThunkFunctionCmd(addr, false)` on the function at the match: a thunk whatever its instructions do besides. |
| `ElfDefaultGotPltMarkup.processGOTSections`, `processGOT`, `createPointer` | `analysis/elf.rs`, `got_pointers` | Every entry of an initialized `.got*` block that is an address of the image is a pointer with a reference, on every ELF machine that has no `process_got_plt` of its own, whatever the load adjustment; ARM, MIPS and PowerPC keep theirs, which were not compared with Java here. Superseded: AArch64 only (`lang/aarch64.rs`); and "on every ELF machine", which was false for a RISC-V file loaded where it was linked until `84ce39f4a8`. |
| `FunctionManagerDB.doRemoveFunction` (java:396) | `first_thunk`, `Project::remove_function` (`store.rs`), `remove_function` (`analysis/repair.rs`) | Removing a function removes the first of its thunks; the others become plain functions. |

## Edits of thunks and marks in a store

The six findings of [start-search.md](start-search.md), "Open: edits of thunks and marks", are closed, and
`Project::finish` now compares the marks of start patterns, the labels and the thunks too. Superseded: "what a
live edit does and what a replay of the store gives are equal". A review found sessions that master saved and
this branch refused; `ac77c88bdb` fixes them ("After the first review", below). A difference still makes
`finish` refuse; none is saved.

- A thunk made onto a function a pattern marked writes `noreturn <addr> end <end>`, a new record: while the
  function is a thunk of that end, the records before it say nothing of the flag, which is the end's. A store
  without the record reads as before. Superseded: `noreturn <addr> end`, which a later thunk onto another
  function made wrong.
- A function made live gets its pattern's label, mark and thunk at once (`start_at_made`), as on replay.
- `set_thunk` refuses a loop also where the function is a thunk already; the thunk it was stays.
- Removing a function removes its first thunk, with a `function <addr> remove` record of its own. A store
  written before, which names the function alone, still removes that one alone.
- A thunk of more than one instruction that is removed and made again is a thunk again (`thunk_target`).
- A function made again writes a `body` record for itself and for the functions it cuts, and removing a function
  writes one for each function that flows into it: the bodies stay as the edit left them, as Java's do, whatever
  functions an edit removes later. Superseded: a `reflow` record, which the replay ran on the functions of the
  end.
- An `off` takes the mark of a start pattern on replay as it does live, whatever records come after it.
- A function an edit made at a start pattern and removed leaves no label and no mark of the pattern
  (`Analysis::start_made`); the function a `thunk="true"` pattern makes at its target has a record of its own,
  and an edit that takes the thunk off is not undone on replay.
- A function made at a `thunk="true"` pattern writes what the pattern's thunk command came to when it ran,
  `thunk <addr> <target>` or `thunk <addr> off`, and a `thunk` record for the function made at the target where
  its own code makes that one a thunk. Java's command runs once, when the function is added
  (`FunctionStartAnalyzer.java:331-335`); a replay finds every function of the edits there at once, so it goes
  by the record. A thunk of an import gets none, and a store without the record reads as before. No new form
  of record: both were there on master.
- A function made inside a body that a `body` record fixed takes its range out of that body
  (`CreateFunctionCmd.subtractBodyFromExisting`, java:407-460): from the new entry to the end of the new body
  where the owner's entry lies before it, up to the owner's entry where it lies behind. The record is written
  again with what is left. A thunk whose jump becomes a function stays the thunk it was, as on master.

## After the first review (2026-12-28)

An independent review of `9a643d19df` gave 13 findings; `84ce39f4a8` and `ac77c88bdb` answer them. The first
four are sessions that master saved and the branch refused (`Project::finish`: "the store does not reproduce the
edits"); none saved a wrong edit.

| # | finding | answer | test |
|---|---|---|---|
| 1 | The marks and labels of start patterns make `finish` refuse: `off` then `on`; a function made at a pattern and removed; a thunk onto a marked end, then a mark | fixed | `pattern_marks_and_labels_replay` |
| 2 | A function made again, then another removed: the replay's flow runs on the functions of the end | fixed: a `body` record | `a_function_made_again_keeps_its_body_when_another_goes`, `what_flows_into_a_removed_function_keeps_its_body` |
| 3 | A `thunk="true"` thunk an edit takes off comes back on replay | fixed | `a_pattern_thunk_an_edit_takes_off_stays_off_mips` |
| 4 | `noreturn <addr> end` is read at the function's last end | fixed: the record names the end | `no_return_facts_of_a_thunk_marked_before_it_was_one` (the record), `pattern_marks_and_labels_replay` |
| 5 | The function a pattern's thunk makes at its target has no record, and `Project::owners` misses its body | fixed | `a_pattern_thunk_an_edit_takes_off_stays_off_mips` |
| 6 | `first_thunk` misses a function of one jump that an edit made | left, as on master ("Left out") | none |
| 7 | RISC-V: no `.got` pointers in a file loaded where it was linked | fixed (`84ce39f4a8`) | `got_entries_are_pointers_in_a_static_file_riscv64` (`tests/riscv.rs`: a hand-made ELF through the loader) |
| 8 | `rethunk` makes the target before it checks that the body overlaps another function | fixed | `a_body_over_another_function_makes_no_thunk` |
| 9 | The thunks of start patterns: the functions made and cut reach no function analyzer, and they ran before the no-return marks of the bodies | fixed: the driver makes them | none: it needs an image where a `thunk="true"` pattern alone makes the function at its target, and where a function analyzer or a no-return mark changes that function in a way the result shows; not built |
| 10 | A jump through a pointer with two targets is a thunk | fixed (`jump_more`) | `a_jump_with_two_targets_is_no_thunk`; not the second target as the constant walk records it |
| 11 | An import thunk of more than one instruction shows as a plain function | left, as on master ("Left out") | none |
| 12 | A cleared jump through a pointer keeps its reference | fixed | `a_cleared_jump_loses_its_references` (`store.rs`) |
| 13 | A walk that went backwards could panic `pattern_thunk` | a guard | none: no input is known that gets there |

The reviewer's programs, on `ac77c88bdb` and on master's library: every sequence of 1, 2 and 3 edits (1,331,000
of length 3) and 250,000 random ones of 6 and 10, in one session and in one per edit. None is refused on the
branch that master saves (before: 32 of length 3), none differs silently, and 150,000 stores in master's format
read the same on both. A store written by `814cd864db` or `9a643d19df` with the three-field `noreturn <addr> end`
is an "unknown record" now, an error and no edit dropped (`an_end_record_without_its_end_is_an_error`); neither
commit was merged, so it has no reader.

## After the second review (2026-12-28)

A second independent review, of `4c1d066ab0`, gave five findings. Superseded: "None is refused on the branch
that master saves" (above): that held for the reviewer's x86 image, which has no `thunk="true"` pattern. On a
MIPS image with such a stub, 257 of the 3,101 sequences of up to three edits (make, remove, thunk off, reflow, on
the stub, its target and the function around it) were refused on `4c1d066ab0` and saved by master.

| # | finding | answer | test |
|---|---|---|---|
| 1 | A stub of a `thunk="true"` pattern made while its target lay in another function's body, then the target made a function: the replay made a thunk the live edit had not, and `finish` refused | fixed: a `thunk` record of what the command came to | `a_pattern_thunk_is_what_it_was_when_its_function_was_made_mips` |
| 2 | The function a pattern's thunk makes at its target is a thunk by its own code live, and a plain function on replay: refused | fixed: a `thunk` record for it | `the_target_of_a_pattern_thunk_is_a_thunk_by_its_code_mips` |
| 3 | A function made inside a body that a `body` record fixed did not cut it: an instruction in two bodies, saved without an error; master cut a body that removing a function had fixed (Superseded, 2026-12-28: "master cut it": measured only for a body fixed by removing a function; a body set by hand, `set_body`, was not cut on master either) | fixed: Java's rule on the fixed body | `a_function_made_inside_a_fixed_body_cuts_it` |
| 4 | A jump through a register with two constant targets is a thunk of the first | fixed: the second is kept (`jump_more`), and `known_target` gives no target then | `a_second_target_of_a_register_jump_is_kept`, `a_register_jump_with_two_targets_is_no_thunk`; not the guard in `known_target` |
| 5 | Function Start Search's flows and Repair Flow Damage's references read the first target of such a jump only | fixed | none |

The reviewers' programs on the fixed library (`rust/target/w2-thunks/review2/`), master -> `4c1d066ab0` -> now:

- The MIPS sequences above: 49 -> 257 -> 0 of 3,101 refused; master's 49 are "bodies differ".
- All 2,299,968 sequences of three edits on the x86 image, with clears, disassembles and functions made inside
  bodies: 213,723 -> 151,690 -> 151,690 refused, none of them saved by master; an instruction in two bodies at
  the end of 13 -> 390 -> 12; no flag or thunk that differs after a save, no panic.
- The first reviewer's sequences (1,331,000 of length 3 in one session and in one per edit, 250,000 random
  ones): 0 refused, the outputs those of `ac77c88bdb`.
- 187,652 stores that master's library wrote read the same on master and now: functions, thunks, flags, bodies.

Measured on `78737cdb32`, the commit of these fixes: `cargo test --release` 415 passed, 0 failed, 1 ignored (410
before, and the five tests of the table); fmt and clippy pass. The analysis without edits gives what
`4c1d066ab0` gave: the functions, instructions, references and purges of mercs2, `ls` and `ls-arm64` are the
same lists, and so are the start search samples and their thunks, the C rows (387 of 408 fair, 266 and 262 of
499), one thread against many and the 57 m8 bars. So the numbers under "Results" below stand.

Not fixed, and the same on master: `finish` refuses many sessions with an edit after a `clear` of code that a
function holds ("bodies differ"), and a function made whose entry is cleared afterwards ("no instruction
there"). These are most of the 151,690.

## Left out

Each has a `lean:` comment at the code.

- The registers the program context holds a value for at the entry, and the hidden ones, are not known to
  `thunked_addr`: a thunk that reads or sets one is none (`addSetRegisters`, java:793).
- A 16-bit address space wants the flags checked too (`allow8bitNonUse`); no such language is in.
- `resolveComputableFlow` takes the value the fold had when the jump was decoded, where Java runs constants over
  the block of the entry.
- A thunk whose target lies outside every block stays a plain function; Java makes an external function of the
  library `<EXTERNAL>` for it (`getExternalFunction`).
- A target without an instruction makes no function; Java makes one of a single byte.
- The do-later set is modelled on a PE only. The ELF and Mach-O loaders make functions at their entry points,
  which go ahead unchecked. An entry with a relocation (java:273) is not left out. Labels that are no external
  entry point (java:321) are not held, so none of them waits.
- `pattern_thunk` and the PLT stubs of `reference_thunks` read the import slot from the stub (`plt_slot`, or the
  last import slot an instruction up to the jump reads), where Java runs its `SymbolicPropogator`.
- `got_pointers` keeps no reference to an address outside the image that has a symbol, and does not make
  `processGOT`'s `_DYNAMIC` fix of a first entry without a relocation.
- `first_thunk` is the first by address; Java's thunk table is in the order the functions were made. A function
  of one jump that an edit made has no `thunk_of` entry, so it is never the first thunk and stays when its
  function goes.
- An import thunk of more than one instruction (`CMP; JMP [slot]`) is kept for the no-return flag only: the facts
  and `Project::thunked` show it as a plain function.
- Superseded: "a body an edit fixed in a `body` record stays until a `reflow`: a function made inside it later
  does not cut it". It is cut ("After the second review").
- The cut of a fixed body covers less than Java's (the check of the second review's fixes, 2026-12-28; no `lean:`
  comment at the code yet): only the functions that own the new entry are cut, where Java takes every function
  the new body overlaps (`CreateFunctionCmd.java:411`) and also reduces the new body (`java:456`), so a body set
  by hand over instructions of another function leaves them in two bodies; a body set by hand that does not hold
  its own entry is not refused.
- Making a stub at a `thunk="true"` pattern whose target does not return writes a `noreturn` record for the
  stub, and the record stays when the stub is removed.
- Of the targets the constants find at a computed jump, two are kept (`Ins::computed` or `jump_refs`, and
  `jump_more`); a third is dropped. More than one is no thunk, and the flows and references of a third are not
  seen.
- `thunk_target` wants the target to be a function already; Java makes it.

## Results (2026-12-28, `ac77c88bdb` against master `0f7747edaf`)

Measured once on the final code, on the desktop. `cargo fmt --check` and clippy `-D warnings` pass;
`cargo test --release`: 390 -> 410 passed, 0 failed, 1 ignored (407 on `ac77c88bdb`; three tests of the review fixes came after; 415 on `78737cdb32`, with the five tests of the second review). Superseded: the heading "2026-12-27,
`814cd864db`" and "390 -> 401 passed". Every number of mercs2 and of the samples below is the same on
`814cd864db` and on `ac77c88bdb`, and no function of mercs2 came or went between the two; the time is the one
that moved.

| mercs2 against Java 12.3 | master | `w2-thunks` |
|---|---|---|
| functions in both / only Java / only ghidra-rs | 30,353 / 58 / 331 | 30,367 / 44 / 348 |
| instructions only Java / only ghidra-rs | 7,280 / 16,589 | 7,613 / 16,059 |
| references shared, of Java's 225,248 | 214,336 | 214,310 |
| thunks that agree / only Java / only ghidra-rs / other target | 2,013 / 36 / 26 / 194 | 2,040 / 10 / 25 / 194 |
| C identical: fair / project 12.3 / project 12.2 | 386 of 408 / 266 / 262 of 499 | 387 of 408 / 266 / 262 of 499 |
| fair facts: functions in both / Java only / ghidra-rs only | 30,547 / 84 / 137 | 30,561 / 70 / 154 |
| `analyze`, in the sample check | 140.7 s | 119.1 s (one run each, the desktop shared with other runs; Superseded: 129.3 s, on `814cd864db`) |

- **Functions gained that Java has (16):** 0x482b00, 0x6859d0, 0x72dd10, 0x766e80, 0x772d90, 0x7ad7f0, 0x7adab0,
  0x7faff0, 0x842250, 0x890650, 0x8cdb00, 0x8ea110, 0x96dd30, 0x1b644f9, 0x1b6458e, 0x256af90.
- **Gained that Java has not (20):** 0x407480, 0x4e8870, 0x5f21c0, 0x60cf50, 0x60d580, 0x621800, 0x626bc0, 0x632070,
  0x672ca0, 0x693f80, 0x6b4b00, 0x74d4b1, 0x8ea710, 0x1b68331, 0x250d1b5, 0x250d4f9, 0x255ddda, 0x25600d0,
  0x256089a, 0x2568160. The cause of each is not traced.
- **Lost that Java has (2):** 0x1fa79c8 and 0x255f930.
  - 0x255f930 is a SecuROM stub: the function at 0x4e2620 is one `JMP [0x24d7f7c]`, the slot lies in the
    writable block `.securom`, and Java's constants give the jump a COMPUTED_JUMP reference, so the Reference
    analyzer makes the function a thunk and its target a function. Here the jump has the reference too when
    `reference_thunks` comes to it, and `is_thunk` holds, but there is no instruction at 0x255f930, so
    `referenced_function` makes no function, as Java's `getReferencedFunction` makes none where the target has
    no instruction (`CreateThunkFunctionCmd.java:361`). The constant walk does disassemble the target of a
    reference it makes, where nothing stands there (`take_references`), as Java does
    (`ConstantPropagationContextEvaluator.evaluateReference`, java:225-233, which asks `getUndefinedDataAt`).
    At that moment an instruction of three bytes at 0x255f92f covers the address: code that fell through
    from the bytes after `CALL 0x1b950a0` at 0x255f915, the dispatcher that does not return. Java has no
    instruction at 0x255f91a-0x255f92f, and the final listing here has none; the code at 0x255f930 comes once
    they are cleared, and nothing asks for the thunk again. So the cause is that of the instructions below:
    the fall-through after a call to the dispatcher, which stands here at a moment when Java's does not, and
    that order is not traced. No rule was changed: to disassemble over the instruction would be against
    Java's. Seen with prints in throwaway builds (`rust/target/w2-thunks/dbg.sh`, `dbg2.sh`). Master made the
    thunk from the slot's word, without the reference. Superseded: "for this one the walk makes no
    reference"; and, of `17c57f0271`, "the constant walk records the reference and does not disassemble its
    target" with "Not fixed: the code at the target of such a reference would have to be disassembled where
    the walk makes it".
  - 0x1fa79c8: the code is gone, not the function alone. The 22 instructions at 0x1fa79a6-0x1fa79fb are referred
    to from 0x256d0c2 and 0x256d0c8 only, in master's references and in Java's, and those two lie in the
    `.securom` run at 0x256d0a0, one of the runs lost below. Java makes the function with a `CreateFunctionCmd`
    of the queue after a turn of Subroutine References (`missing-funcs/jt1/trace.log`, line 35252).
- **Lost that Java has not (3):** 0x76f40d, 0x256af3a, 0x256bbc8.
- **Instructions:** 1,457 fewer (463 of them Java's) and 594 more (130 of them Java's), in 88 runs; Java's are
  down by 333 net. Of the 463, 423 lie at 0x2530000-0x256ffff, the stubs of SecuROM; 22 are the code of
  0x1fa79c8 above. 100 of the 463 are in the 30 runs that begin right after a `CALL` that stayed; the three
  looked at (0x2567ea5, 0x256d065, 0x255f935) are `PUSH <the address after the call>; CALL 0x1b950a0`, a thunk
  that Java, master and the branch all find not to return. The fall-through after such a call stays only where
  it was disassembled before the mark and Repair Flow Damage did not clear it: of the calls at
  0x2530000-0x256ffff, 106 of 277 have their fall-through on master, 61 of 264 on the branch and 65 of 257 in
  Java, so the count is nearer Java's and the set is another. Repair Flow Damage clears 54,351 instructions
  where master's cleared 53,863 (24 functions removed for 23, 413 instructions disassembled again for 41). Which
  of the new orders (the analyzers at Java's priorities and on Java's sets) moves the 463 is not traced; the
  other 363 are not traced to what led to them. Superseded: "the instructions are not traced to functions".
- **One thread against many** on mercs2: the references (227,561 lines) and the purges (30,715 lines) are equal.
- **The 57 m8 bars:** the same as master's.

| sample (`tools/start-search-check.sh`), functions in both / only Java / only ghidra-rs | master | `w2-thunks` |
|---|---|---|
| `ls` PowerPC 64 LE | 274 / 11 / 1 | 274 / 11 / 0 |
| `ls` MIPS64 LE | 341 / 3 / 0 | 341 / 3 / 2 |
| the other 16 samples, `ls` x86-64 and `ls` AArch64 | | the same |

The two more on MIPS64 came with `923c546059`; the cause is not traced.

| thunks that agree / only Java / only ghidra-rs / other target | master | `w2-thunks` |
|---|---|---|
| Go `hello` RISC-V | 0 / 5 / 14 / 0 | 5 / 0 / 15 / 0 |
| `ls` AArch64 | 5 / 1 / 0 / 223 | 5 / 0 / 0 / 224 |
| `ls` ARM | 4 / 0 / 0 / 109 | 4 / 1 / 0 / 108 |
| `ls` PowerPC | 1 / 240 / 0 / 0 | the same |
| `ls` MIPS, mipsel | 0 / 1 / 0 / 107, 0 / 1 / 0 / 101 | the same |

The rows "other target" and the 240 of PowerPC were not looked at in this work.

Each commit of the series compiles alone (`cargo check --release --all-targets`); the tests ran on the last one only. Not run: the samples other than mercs2 with the function variant on a store.
