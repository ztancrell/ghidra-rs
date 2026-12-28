# Thunks and entries (wave 2, item 3)

Built on `w2-thunks`, not merged. The reference is Java Ghidra 12.3. Paths are under `rust/ghidra-rs/src`.

## What is ported

| Java | here | what it does |
|---|---|---|
| `CreateThunkFunctionCmd.getThunkedAddr` (java:634-760), `getSimpleFlow`, `getFlowingAddress` (java:940-981) | `Analysis::thunked_addr`, `flows_of`, `flowing_address` (`analysis/thunks.rs`) | Where a thunk goes: one instruction that flows to one address, or a walk of up to eight instructions that fall through, which ends at a jump (through a register or a pointer too) or at a call that does not return. With `checkForSideEffects` no instruction on the way may store, read a register none of them set, or set one that is not used. |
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
| `ElfDefaultGotPltMarkup.processGOTSections`, `processGOT`, `createPointer` | `analysis/elf.rs`, `got_pointers` | Every entry of an initialized `.got*` block that is an address of the image is a pointer with a reference, on every ELF machine. Superseded: AArch64 only (`lang/aarch64.rs`). |
| `FunctionManagerDB.doRemoveFunction` (java:396) | `first_thunk`, `Project::remove_function` (`store.rs`), `remove_function` (`analysis/repair.rs`) | Removing a function removes the first of its thunks; the others become plain functions. |

## Edits of thunks and marks in a store

The six findings of [start-search.md](start-search.md), "Open: edits of thunks and marks", are closed. What a live
edit does and what a replay of the store gives are equal, and `Project::finish` now compares the marks of start
patterns, the labels and the thunks too.

- A thunk made onto a function a pattern marked writes `noreturn <addr> end`, a new record: the records before it
  say nothing of the flag, which is the end's. A store without the record reads as before.
- A function made live gets its pattern's label, mark and thunk at once (`start_at_made`), as on replay.
- `set_thunk` refuses a loop also where the function is a thunk already; the thunk it was stays.
- Removing a function removes its first thunk, with a `function <addr> remove` record of its own. A store
  written before, which names the function alone, still removes that one alone.
- A thunk of more than one instruction that is removed and made again is a thunk again (`thunk_target`).
- A function made again writes a `reflow` record for itself and for the functions it cuts, so the replay has the
  body the live edit made.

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
- `first_thunk` is the first by address; Java's thunk table is in the order the functions were made.
- `thunk_target` wants the target to be a function already; Java makes it.

## Results (2026-12-27, `814cd864db` against master `0f7747edaf`)

Measured once on the final code, on the desktop. `cargo fmt --check` and clippy `-D warnings` pass;
`cargo test --release`: 390 -> 401 passed, 0 failed, 1 ignored.

| mercs2 against Java 12.3 | master | `w2-thunks` |
|---|---|---|
| functions in both / only Java / only ghidra-rs | 30,353 / 58 / 331 | 30,367 / 44 / 348 |
| instructions only Java / only ghidra-rs | 7,280 / 16,589 | 7,613 / 16,059 |
| references shared, of Java's 225,248 | 214,336 | 214,310 |
| thunks that agree / only Java / only ghidra-rs / other target | 2,013 / 36 / 26 / 194 | 2,040 / 10 / 25 / 194 |
| C identical: fair / project 12.3 / project 12.2 | 386 of 408 / 266 / 262 of 499 | 387 of 408 / 266 / 262 of 499 |
| fair facts: functions in both / Java only / ghidra-rs only | 30,547 / 84 / 137 | 30,561 / 70 / 154 |
| `analyze`, in the sample check | 140.7 s | 129.3 s (one run each, the desktop shared with other runs) |

- **Functions gained that Java has (16):** 0x482b00, 0x6859d0, 0x72dd10, 0x766e80, 0x772d90, 0x7ad7f0, 0x7adab0,
  0x7faff0, 0x842250, 0x890650, 0x8cdb00, 0x8ea110, 0x96dd30, 0x1b644f9, 0x1b6458e, 0x256af90.
- **Gained that Java has not (20):** 0x407480, 0x4e8870, 0x5f21c0, 0x60cf50, 0x60d580, 0x621800, 0x626bc0, 0x632070,
  0x672ca0, 0x693f80, 0x6b4b00, 0x74d4b1, 0x8ea710, 0x1b68331, 0x250d1b5, 0x250d4f9, 0x255ddda, 0x25600d0,
  0x256089a, 0x2568160. The cause of each is not traced.
- **Lost that Java has (2):** 0x1fa79c8 and 0x255f930. Java makes 0x1fa79c8 with a `CreateFunctionCmd` of the queue
  after a turn of Subroutine References (`missing-funcs/jt1/trace.log`, line 35252); why no call here asks for it
  is not traced. 0x255f930 is a SecuROM stub: the function at 0x4e2620 is one `JMP [0x24d7f7c]`, the slot lies in
  the writable block `.securom`, and Java's constants give the jump a COMPUTED_JUMP reference, so the Reference
  analyzer makes the function a thunk and its target a function. Three stubs of the same kind came back with
  `10fadfbdb5` (the jump keeps the reference of the constant walk); for this one the walk makes no reference, the
  cause not traced.
- **Lost that Java has not (3):** 0x76f40d, 0x256af3a, 0x256bbc8.
- **Instructions:** 1,457 fewer (463 of them Java's) and 594 more (130 of them Java's). Java's are down by 333 net;
  the instructions are not traced to functions.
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
