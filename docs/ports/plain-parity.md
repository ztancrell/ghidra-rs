# Plain parity: ghidra-rs with no Java input against Java's own auto-analysis

Branch `w2-plain-parity` (2026-12-23), from `w2-constprop-queue` `87652961f2`. On master since 2026-12-24, merged
with `w2-start-search`.

The goal: `ghidra-rs analyze` with its own function discovery and its own facts prints the same C
for mercs2 as Java Ghidra 12.3 prints after its default auto-analysis. No function list, facts,
seeds or store of Java's go in. Ghidra's generic data does: the specs, the Function ID databases,
`win32.protos` (the data-type archives) and the `.exports` files.

## The fair reference

The rows of `rust/README.md` up to 2026-12-09 compare with the mercs2 Ghidra project. Its scripts
made 16,447 functions after auto-analysis, so a plain analysis cannot reach it: Java's own
analysis has a function it decompiles at 408 of M500's 500 addresses. The fair reference is a
fresh import:

```
export GHIDRA=$PWD/rust/target/java123/ghidra_12.3_DEV JAVA_HOME=/usr/lib/jvm/java-25-openjdk
export PATH=$JAVA_HOME/bin:$PATH GHIDRA_REF=$PWD/rust/target/ghidra-ref-plain
rust/tools/ghidra-plain-ref.sh           # proj/ (project mercs2), import.secs, purges.txt, mercs2.facts, java-funcs.csv
cp rust/target/ghidra-ref/win32.protos $GHIDRA_REF/     # the same file for 12.2 and 12.3
EXPORTS="$HOME/.config/ghidra/ghidra_12.3_DEV/symbols/win32 $GHIDRA/Ghidra/Features/Base/data/symbols/win32" \
    DIFF=0 rust/tools/facts-own.sh       # rust/target/facts/mercs2.facts: plain discovery, own facts
rust/tools/facts-diff.sh rust/target/facts/mercs2.facts $GHIDRA_REF/mercs2.facts
FACTS=$PWD/rust/target/facts/mercs2.facts rust/tools/ghidra-diff.sh m500    # the fair row (and m8)
FACTS=$GHIDRA_REF/mercs2.facts rust/tools/ghidra-diff.sh m500               # the ceiling: Java's own facts
```

- `ghidra-plain-ref.sh` runs `analyzeHeadless <proj> mercs2 -import <exe>` with the default
  analysis options and no script of mercs2's, then `DumpPurges.java` and `ghidra-facts.sh`.
  `ghidra-diff.sh` captures Java's C from that project; an address without a function there is
  left out of the row ("java finished 408 / 500").
- Java 12.3 (the build of this repository, `rust/target/java123`): 30,631 functions; import and
  analysis 618 s, of which the analysis is 610 s (desktop, 2026-12-23, through `heavy-run`).
  ghidra-rs: analysis 130.7 s and facts 14.0 s, 147 s in all, on the same desktop.
- The `.exports` directories are the ones that import read: the user's 12.3 directory (empty) and
  the install's (the `mfc` libraries only). So no import gets a purge from the loader here, as in
  Java. The project reference was imported with 12.1.2 and the four `.exports` of
  `rust/target/ghidra-ref/exports`.
- Function ID: `ghidra-rs` reads the databases of `/opt/ghidra` (12.2) unless `GHIDRA_RS_FID` names
  a directory. The five `_x86.fidbf` files of the 12.3 build are the same files byte for byte.
- The reference is stable at the function level: its 30,631 entries are the 30,631 of the 12.3
  list of 2026-12-22 (`rust/target/constprop-ref/java/mercs2.exe.funcs`).

## The rows at the start (`87652961f2`)

Desktop, 2026-12-23, `rust/target/plain/base/` of the worktree (`rows.out`, the `.miss` lists, the
facts and the `facts-diff.sh` outputs). M500 identical (loud, silent); M8 of 7.

| row | reference | M500 | M8 |
|---|---|---|---|
| ceiling: Java's own facts | fair, 12.3 | 405 / 408 (3, 0) | 7 / 7 |
| **own facts, plain (the fair row)** | fair, 12.3 | **362 / 408 (5, 41)** | 6 / 7 (0, 1) |
| own facts, plain | project, 12.3 | 270 / 499 (96, 133) | 2 / 7 (0, 5) |
| own facts, Java's list | project, 12.3 | 457 / 499 (5, 37) | 6 / 7 (0, 1) |
| Java's facts | project, 12.3 | 496 / 499 (3, 0) | 7 / 7 |
| own facts, plain | project, 12.2 | 266 / 499 (96, 137) | 2 / 7 (0, 5) |
| own facts, Java's list | project, 12.2 | 449 / 499 (5, 45) | 6 / 7 (0, 1) |
| Java's facts | project, 12.2 | 487 / 499 (3, 9) | 7 / 7 |

Functions of the fair row: 30,446 in both, 185 Java only, 179 ghidra-rs only. `facts-diff.sh`, own
plain facts against the fair reference:

| kind | equal | different | missing | extra |
|---|---|---|---|---|
| `func` | 28,710 | 1,736 | 185 | 179 |
| `body` | 29,777 | 669 | 185 | 179 |
| `data` | 262,228 | 8,014 | 24,621 | 4,731 |
| `label` | 205,388 | 917 | 7,845 | 4,013 |
| `override` | 4,359 | 0 | 1,093 | 156 |

What the rows say:

- The gap of plain discovery is 43 M500 functions (405 - 362), not 234. Of the old row's 96 loud
  misses, 91 were "no function at": functions mercs2's scripts make.
- **The project reference on the desktop is the 12.2 one.** `rust/target/ghidra-ref` has 671,558
  facts lines, `MSVCR80.DLL_malloc` labels and `register0x00000010` in 0x53d340: the marks of 12.2
  in "The 12.3 reference" of the README. So the recorded 265, 452 and 487 are against Java 12.2's C.
  The 12.3 reference of that section (`ref123`) is gone from the desktop; a copy from the Mac
  (`~/ghidra-rs-wt/m3-loud5/rust/target/ref123`) is `rust/target/plain-parity/ref-project123` now.
  Against it Java's facts give 496 / 499 with no silent miss.
- Against the 12.2 copy this commit gives 266 (recorded 265) and 449 with Java's list (recorded
  452, on branch `own-gap-both`). Which commit between them lost three is not traced.

## The MacBook

The rows also run on the MacBook Pro (`ssh mbp`), which has no Java 12.3: the captured C, the
facts, the protos and the `.exports` are copied there. Two things differ from the desktop and are
set by hand: the tools need GNU `awk` (`facts-diff.sh` calls `asort`), and there is no
`/opt/ghidra`, so `GHIDRA_RS_FID` must name a copy of the Function ID databases. Without them the
analysis names no library function (0 from 0 databases; the desktop names 1,562 from 5) and the
fair row reads 360 / 408. With them the facts file of `87652961f2` is the desktop's byte for byte
(md5 `eab68e6e…`) and the rows are equal. Speed figures are the desktop's only.

## Cause 1: thunks of more than one instruction (fixed)

**Cause.** SecuROM moved the first instruction of some functions away: `0x54ecc0: JMP 0x416076`,
`0x416076: CMP byte ptr [0x1213844],0; JMP 0x54ecc7`, and the function goes on at 0x54ecc7. Java
makes 0x416076 a thunk of `FUN_0054ecc7`, so 0x54ecc0 is `thunk_FUN_0054ecc7` and a caller prints
that name. ghidra-rs took only a jump at the entry for a thunk: 0x416076 was the plain
`FUN_00416076` and its thunks were `thunk_FUN_00416076`. On the whole program 63 of Java's thunks
were plain functions here, and 26 thunks had another name.

**Java's rule.** `CreateFunctionCmd.resolveThunk` asks `CreateThunkFunctionCmd.getThunkedAddr`
(`Ghidra/Features/Base/src/main/java/ghidra/app/cmd/function/CreateThunkFunctionCmd.java:548-649`).
A direct jump at the entry is a thunk (`getSimpleFlow`). Otherwise it walks up to eight
instructions while they fall through and reads their p-code (`addRegisterUsage`, java:865-913): a
STORE or a COPY into memory ends it, and so does a read of a register wider than one byte that
none of them set. A jump of at most 8 bytes is walked through (`isLocalBranch`). At the direct jump
that ends the walk, every register set must have been used (`getFlowingAddrFromFinalState`). A
compare only writes flags of one byte, so `CMP [mem],0; JMP f` is a thunk of `f`; `MOV ECX,1; JMP f`
is not.

**The port.** `Ins::regs` (`RegUse`, `rust/ghidra-rs/src/analysis.rs`) packs what the walk needs
of an instruction's p-code, made at decode time (`disasm.rs`). `Analysis::thunked_addr`
(`analysis/functions.rs`) is the walk; `resolve_thunk` and `fixup_body` ask it. The facts name such
a thunk by `thunk_of` (`factsout.rs`, `name_functions`), and `Project::thunked` answers with it
(`Analysis::stored_thunk`); a mark of the store wins. It stays a thunk when an edit clears its jump:
`FunctionDB.isThunk` reads a stored field (FunctionDB.java:107-124), which only `setThunkedFunction` and
the removal of a function take away (FunctionManagerDB.java:312, 392; the listing's clear does not touch
functions). Superseded (2026-12-24): a thunk only while its code said so. The jump that ends it keeps its
CALL_RETURN override, as in Java; the jump that is a thunk's whole body has none, as before.
Limits (`lean:` in the code): x86 only, where no register wider than a flag has a value at a
function's entry; a walk that ends at a jump through a pointer or a register is no thunk here;
an instruction with more than three register events counts as one that cannot be in a thunk.

**Tests.** `a_thunk_may_compare_before_its_jump` (`analysis/functions.rs`),
`a_thunk_of_the_facts_is_one_until_the_store_says_no` (`factsout.rs`),
`a_longer_thunk_has_a_thunked_function` (`tests/store.rs`).

**Rows** (MacBook, `rust/target/plain/{base2,thunk2}` there; copies of the lists in the
worktree's `rust/target/plain/thunk`).

| | before `a25103c01b` | after |
|---|---|---|
| fair row, M500 | 362 / 408 (5, 41) | 373 / 408 (5, 30) |
| fair row, M8 | 6 / 7 (0, 1) | 6 / 7 (0, 1) |
| `func` equal / different | 28,710 / 1,736 | 28,786 / 1,661 |
| `label` equal / different | 205,388 / 917 | 205,440 / 865 |
| `override` equal / missing | 4,359 / 1,093 | 4,360 / 1,092 |
| `undef` equal / different | 55,204 / 577 | 55,203 / 578 |
| functions both / Java only / ghidra-rs only | 30,446 / 185 / 179 | 30,447 / 184 / 179 |

Gained: 0x4296b0, 0x433830, 0x437dd0, 0x4c0070, 0x54ecc0, 0x5e1190, 0x72f360, 0x72fcc0, 0x730a80,
0x731795, 0x755e20. Lost: none. One `undef` record went from equal to different; not traced.
Thunks after the fix, functions in both: 2,203 agree, 40 are Java's only, 27 ghidra-rs's only.

## Cause 2: the no-return analyzer runs before the functions are made (fixed in part)

**Cause.** Java marks `FUN_00401740` (`FLD; FSQRT; RET`) as not returning: a false mark that
mercs2's `ClearFalseNoReturn.java` exists for. Its 455 calls end the flow, the code behind them
is cleared, and the callers lose parameters and locals. ghidra-rs never made the mark: no call
of 0x401740 was evidence in any of its passes (`GHIDRA_RS_NORETURN_DEBUG=401740`).

**How it was traced.** A copy of the 12.3 build with `FindNoReturnFunctionsAnalyzer` recompiled
into `Ghidra/patch` to print its reason list (`rust/target/plain-parity/ghidra123-dbg`,
`dbg-import.log`; 20,739 passes). One pass finds nine functions at once, 0x401740 among them, with
"Data Reference after call" at 0x457a8c, 0x4592f0 and 0x459688: SecuROM code at 0x232c7f5,
0x2327e14 and 0x232cb23 reads and writes those addresses, which lie behind calls of 0x401740.
That pass is over 6.1 million addresses from 0x401000 on (by its size, the disassembly
Function Start Search queued), and only 2,357 functions exist then: 1,344 thunks and 1,013
others.

**Java's rules.**

- `FindNoReturnFunctionsAnalyzer` is an instruction analyzer at `DISASSEMBLY.after().after()`.
  Subroutine References (`FunctionAnalyzer`, `CODE_ANALYSIS.before()`) and a search's
  `CreateFunctionCmd` (the analyzer's priority - 1, `AutoAnalysisManager.getFunctionPriority`) come
  later. So a call it looks at is in no function yet, and `hasInconsistentRefsTo` then takes any
  read or write of the code behind the call (`FindNoReturnFunctionsAnalyzer.java:666-711`).
- `CreateThunkAnalyzer` ("Create Thunks", `BLOCK_ANALYSIS.after().after()`,
  `Ghidra/Features/Base/src/main/java/ghidra/app/plugin/core/function/CreateThunkAnalyzer.java`)
  is `FunctionAnalyzer` with `createOnlyThunks`: the target of a call that `getThunkedAddr` takes
  for a thunk is made a function before the no-return analyzer runs.
- Only the references that exist then count: the operands' own addresses (DEFAULT references),
  and what Constant Propagation found on functions it has had. A folded address is none.
- `NoReturnFunctionAnalyzer` marks the imports named in `PEFunctionsThatDoNotReturn`, leading
  `_`s stripped. `longjmp` is on it; `_amsg_exit`, `RaiseException` and `FatalAppExitA` are not.
- `FunctionStartAnalyzer` hands its matches to the analysis manager as protected locations
  (`setProtectedLocations(codeLocations)`), which Repair Flow Damage does not clear.

**The port** (`rust/ghidra-rs/src/analysis/driver.rs`, the block after a task): the functions at
the entries (Disassemble Entry Points makes them itself; here in address order, which is not Java's, see
"Open, from the reviews") or of the vftables
(the RTTI analyzer, `EHDataTypeUtilities.createFunctionIfNeeded`), then Create Thunks (an entry
instruction without p-code is stepped over, as the ENDBR64 of `.plt.sec`), then
`find_noreturn` and the repair, then the task's other functions. Before, every function of the
task was made first. `find_noreturn` reads `Ins::rw` in place of `Ins::refs`, and of those only
the operands' own (`Ins::direct`, set at decode time) until Constant Propagation has had the
instruction; on a language whose Constant Propagation is not ported (`Analysis::conventions` is
None) every folded one counts, as no walk will confirm it. `noreturn_reason` returns Java's explanation, and
`GHIDRA_RS_NORETURN_DEBUG=<hex target>` prints the evidence against one function.
`listed_noreturn` reads `PEFunctionsThatDoNotReturn`, as the ELF path reads its file; the
hand-written list of nine names is gone. `Analysis::protected` holds every accepted match
of the start searches, as `codeLocations` does (possible starts and matches at existing code too, on
every processor; no defined data), and `repair_flow_damage` protects them. A `<codeboundary/>` protects
its address whatever else the pattern asks for (`CodeBoundaryAction.apply`). Superseded (2026-12-24): from
`50e856af4e` on ARM protected nothing, and PowerPC and MIPS left the boundaries out. Since
`w2-start-search` one engine tests `state < 3` on every processor: the bytes of an address-table pointer
(state 4) are defined data, as in Java, and no longer protected on x86 and AArch64
([start-search.md](start-search.md)).
Limits (`lean:` in the code): Create Thunks takes the targets of every call, not only of the
instructions added; of jumps through a slot only an import's is a thunk there. With a function
list (`--functions-from`) the functions are the entries, so the order does not change there.

**Tests.** `a_read_behind_a_call_is_evidence_outside_a_function` and
`known_noreturn_names_are_the_list_files` (`analysis/noreturn.rs`); the protected location in
`repair_flow_damage_clears_only_unreferenced_fallthroughs` (`analysis.rs`);
`every_accepted_match_is_a_protected_location` (`analysis/start_search.rs`);
`a_function_of_a_vftable_behind_a_no_return_call_stays`, `a_loop_around_abort_does_not_return` and
`functions_at_the_entries_are_made_in_address_order` (`tests/analysis.rs`).

**Rows** (desktop, `rust/target/plain/{base,noret4}`; "before" is the base commit, so the
thunks of cause 1 are in "after" too).

| | `87652961f2` | cause 1 | causes 1 and 2 |
|---|---|---|---|
| fair row, M500 | 362 / 408 (5, 41) | 373 / 408 (5, 30) | 385 / 408 (6, 17) |
| fair row, M8 | 6 / 7 (0, 1) | 6 / 7 (0, 1) | 6 / 7 (0, 1) |
| functions both / Java only / ghidra-rs only | 30,446 / 185 / 179 | 30,447 / 184 / 179 | 30,440 / 191 / 126 |
| `func` equal / different | 28,710 / 1,736 | 28,786 / 1,661 | 29,077 / 1,363 |
| `body` equal / different | 29,777 / 669 | 29,779 / 668 | 30,148 / 292 |
| `data` equal / different / missing / extra | 262,228 / 8,014 / 24,621 / 4,731 | 262,230 / 8,013 / 24,620 / 4,728 | 262,869 / 8,027 / 23,967 / 4,567 |
| `label` equal / different / missing / extra | 205,388 / 917 / 7,845 / 4,013 | 205,440 / 865 / 7,845 / 4,013 | 205,460 / 864 / 7,826 / 1,564 |
| `undef` equal / different / missing / extra | 55,204 / 577 / 2,171 / 2,921 | 55,203 / 578 / 2,171 / 2,921 | 55,774 / 524 / 1,654 / 2,695 |
| `override` equal / missing / extra | 4,359 / 1,093 / 156 | 4,360 / 1,092 / 156 | 4,823 / 629 / 147 |
| `extref` equal / different | 962 / 60 | 962 / 60 | 965 / 57 |
| Repair Flow Damage, instructions cleared | 7,384 | 7,384 | 53,863 |

Gained by cause 2: 0x401630, 0x40dc10, 0x41fca0, 0x424020, 0x446c10, 0x4615a0, 0x47f890,
0x4891e0, 0x48b8c0, 0x4eb450, 0x544cf0, 0x559790, 0x71af30 (13). **Lost: 0x740900**, loud now
("no function at"). It is one of ten functions Java has and this build no longer makes
(0x256af90, 0x482b00, 0x544850, 0x553920, 0x73df60, 0x7402c0, 0x740340, 0x7407f0, 0x740870,
0x740900). They were there until only the operands' own references counted as evidence, which
moves some marks to a later pass, as in Java. 0x73d79a calls 0x740900 in Java's listing, and
Subroutine References makes it there (Superseded 2026-12-24: "nothing refers to 0x740900 in Java's listing, so
Function Start Search finds it there"; the reference dump leaves direct calls out). Protecting every accepted
match (`50e856af4e`) brings none of the ten back. Six were traced (0x482b00, 0x544850, 0x73df60, 0x7402c0,
0x740900, 0x256af90), and none is a match of the patterns searched here; whether one of the patterns of
x86win_patterns.xml that are not ported (`start_hits_x86`) matches is not checked (Superseded 2026-12-24:
every pattern of the file is searched, [start-search.md](start-search.md)). The
search's task makes five of them functions from the code it brings, and its own repair clears 0x544850,
0x73df60, 0x7402c0 and 0x740900 at once; 0x482b00 and 0x256af90 are no functions any more after the
Reference analyzer's task. How Java keeps them is not found. Superseded (2026-12-24): found, and six of the ten are made again; see "The 165 functions only Java makes, by cause".

Still different after the fix, in the no-return marks of functions both have: 0x868230
(`luaD_throw`) is Java's only. Java finds it by `targetOnlyCallsNoReturn`: its call of the
`longjmp` thunk at 0x868251 already ends the block, since the thunk was a non-returning
function when the call was disassembled. Here the import is marked, the call of its thunk
still falls through. Nine SecuROM functions (0x1cdc4fc and others), `__break` twice and
0x9ef1dc are Java's only as before; 0x1cdc375 is ghidra-rs's only.

## The rows at the end (`d4ee02c8db`)

Desktop, 2026-12-23, one `heavy-run` (`rust/target/plain/final/` of the worktree, `final.out`).
M500 identical (loud, silent); M8 of 7.

| row | reference | start `87652961f2` | end `d4ee02c8db` | M8 start, end |
|---|---|---|---|---|
| ceiling: Java's own facts | fair, 12.3 | 405 / 408 (3, 0) | 405 / 408 (3, 0) | 7, 7 |
| **own facts, plain (the fair row)** | fair, 12.3 | 362 / 408 (5, 41) | **385 / 408 (6, 17)** | 6, 6 |
| own facts, Java's list | project, 12.3 | 457 / 499 (5, 37) | 462 / 499 (5, 32) | 6, 6 |
| own facts, plain | project, 12.3 | 270 / 499 (96, 133) | 265 / 499 (97, 137) | 2, 2 |
| Java's facts | project, 12.3 | 496 / 499 (3, 0) | 496 / 499 (3, 0) | 7, 7 |
| own facts, Java's list | project, 12.2 | 449 / 499 (5, 45) | 453 / 499 (5, 41) | 6, 6 |
| own facts, plain | project, 12.2 | 266 / 499 (96, 137) | 261 / 499 (97, 141) | 2, 2 |
| Java's facts | project, 12.2 | 487 / 499 (3, 9) | 487 / 499 (3, 9) | 7, 7 |

- Fair row: 24 gained (the 11 of cause 1, the 13 of cause 2), 0x740900 lost. The gap to the
  ceiling is 20 functions, 43 at the start.
- Java's list (project 12.3): gained 0x446c10, 0x47f890, 0x48b8c0, 0x544cf0, 0x559790; none lost.
  `func` equal 42,540 -> 42,840; no other kind of record gets worse. Java's facts: the same lists.
- Plain against the project: gained 0x559790; lost 0x401630, 0x41fca0, 0x424020, 0x4615a0,
  0x4eb450 and 0x740900. The first five call 0x401740, and each of them is gained in the fair
  row. In the project 0x401740 returns (its `func` record has no `noreturn`): mercs2's
  `ClearFalseNoReturn.java` cleared Java's mark there. So these five matched the project only
  while ghidra-rs missed Java's own mark; plain Java prints what ghidra-rs prints now. 0x740900
  is the function no longer made (cause 2).
- `CORPORA=m8 tools/bars.sh` with the prelude of this build (`cksum` 4097712392, 1,002,251
  bytes): the 57 result lines are those of `rust/target/constprop-ref/bars.out`, the base
  branch's run (49 lines 8 / 8, 8 lines 7 / 7, silent 0 in all).
- `cargo fmt --check` clean (desktop). `cargo test --release`: 334 passed, 0 failed in 22 result
  lines, and `cargo clippy --release --all-targets -- -D warnings` clean (MacBook, the same
  sources as the commit).
- Time of the plain analysis with its facts on the desktop: 2 min 27 s at the start, 2 min 31 s
  at the end; Java's import and analysis 618 s.

## After the merge of the constant propagation's fixes and the review fixes (`50e856af4e`)

Desktop, 2026-12-23, one `heavy-run`. "Merge" is `5f01107feb`: this branch with `w2-constprop-queue`
`8781e88e8e`. Master is `fb32d87776`, built in a target directory of its own.

| own discovery against Java 12.3 | master | `8781e88e8e` | merge | `50e856af4e` |
|---|---|---|---|---|
| mercs2, functions both / Java only / ghidra-rs only | 30,107 / 304 / 397 | 30,252 / 159 / 373 | 30,246 / 165 / 319 | the same |
| mercs2, instructions Java only / ghidra-rs only | 26,728 / 111,647 | 10,711 / 91,089 | 12,536 / 47,417 | the same |
| mercs2, instructions master has and this lacks | | 876 | 2,937 (699 of the 876) | the same |
| mercs2, references of 225,248, both / ghidra-rs only | 210,309 / 18,953 | 213,965 / 16,743 | 213,973 / 16,726 | the same |
| `ls` x86-64, functions both / Java only / ghidra-rs only | 169 / 7 / 6 | 173 / 3 / 6 | 173 / 3 / 6 | 173 / 3 / **18** |
| `ls` x86-64, instructions Java only / ghidra-rs only | 448 / 18 | 448 / 18 | 448 / 18 | 448 / 5 |

- The review fixes change nothing on mercs2 but a few records. The fair row (385 / 408, M8 6 / 7) and the
  rows against the project (265 / 499 for 12.3, 261 / 499 for 12.2) have the same functions as at
  `d4ee02c8db`. In the facts of the fair row 7 `label` and 8 `data` records more are equal, one `undef`
  record less, and one function less is ghidra-rs's only (125).
- **Worse: 12 functions more on `ls` x86-64 that Java does not have** (0x107a20, 0x11bbe0 and others), and
  against master 20 of its fact records are lost and 44 gained, where `8781e88e8e` had 1 and 33. The start
  search makes them; the repair used to clear them by accident, and protects them now, as Java protects a
  match. In Java they are code but no functions: each starts an FDE of `.eh_frame`, so GCC Exception
  Handlers had the code first, and a match there is "already in a function above". That analyzer is off
  on x86-64 (`Language::eh_frame_refs`). With it on no function is ghidra-rs's only, and 302 instructions
  Java's only in place of 448; it stays off, because other samples get worse (the next section).
- `ls` AArch64: 439 of 439 functions. ARM 278 of 283, PowerPC 414 of 433, MIPS (`mips-elf-ref`) 326 of 338, mipsel
  312 of 325 and mips64el 260 of 344: the same as master, so the folded evidence that counts there again
  changes none of them.
- `CORPORA=m8 tools/bars.sh`: the 57 lines of master. One thread and many write the same references and
  purges (mercs2, both `ls`) and the same facts (mercs2, `ls` x86-64; AArch64 has no facts).
- `cargo test --release`: 361 passed, 0 failed, 1 ignored; fmt and `clippy -D warnings` clean.
- Time of the analysis of mercs2, two runs each with nothing else running: master 82.5 and 82.1 s, here
  121.6 and 122.2 s (+48%). In a `perf` profile the first cost of both is the scan of `find_noreturn` over
  every instruction for those it has not seen (`analysis/noreturn.rs`, `let set`), once a task: 17% of
  the samples on master and 23% here, where the queue has more tasks.

## The 165 functions only Java makes, by cause (2026-12-24, on `2eb99d6bd2`)

**How it was traced.** Two runs of a 12.3 copy with trace classes in `Ghidra/patch`
(`rust/target/missing-funcs/ghidra123-mf`; the sources of the patch are made by `build-trace.sh` and
`build-trace2.sh` of the worktree's `rust/target/mf`): every function made or removed
(`FunctionManagerDB`), every clear (`CodeManager.clearCodeUnits`), every instruction set added, every
no-return mark, every analyzer's turn with its set (`AnalysisScheduler.runAnalyzer`), every disassembly or
function queued (`AutoAnalysisManager`), every target the Reference analyzers take for code, and the
pattern of a start search that matches one of the watched addresses; each line with the Java stack.
The logs are `rust/target/missing-funcs/jt1/trace.log` (297,832 lines) and `jt/trace.log` (412,841);
both runs end with 30,411 functions, as the reference. ghidra-rs printed the same for the watched
addresses with a debug patch that is not committed (`rust/target/missing-funcs/rs-trace-and-fix.patch`).

**How Java keeps the ten.** Not by protecting them: the repair for the false no-return mark of 0x401740
clears eight of them in Java too (`C 2986 00544850 00544a71`, from `ClearFlowAndRepairCmd.applyTo:210`),
with the code of their callers.

- 0x73df60, 0x7402c0, 0x740340, 0x7407f0, 0x740870 and 0x740900 come back by an accident of SecuROM's
  code. `XOR EAX,0x25ebdd3` at 0x25eb36c refers to four undefined bytes inside the executable block
  `.securom` (`b8 d6 73 00`, the start of a `MOV EAX,0x73d6`). `OperandReferenceAnalyzer.checkForPointer`
  (java:950-1030) reads them as the address 0x73d6b8, which lies in the code the repair cleared, and makes a
  pointer of them; the Data Reference analyzer then takes the pointer's target for code
  (`OperandReferenceAnalyzer.added:446`, `isValidSubroutine`) and queues its disassembly (java:508). 0x73d6b8
  is the last byte of the instruction at 0x73d6b5, so Java's listing has other instructions there
  (`ADC byte ptr [ESI-0x75],AH` and on) until they meet the real ones; the flow reaches the direct calls at
  0x73d79a, 0x73d7d7 and others, and Subroutine References makes the six functions (`F+ 35605` to `35610`
  of the first log). The caller's own start (0x73d260 to 0x73d6b7) stays cleared in Java.
- 0x544850 and 0x553920 come back the same way through another pointer: the Data Reference analyzer queues
  126 targets at once (`QD 81520` of the second log), each from a pointer inside `.securom`
  (0x255feaa, 0x256241a and others). Which of them reaches the callers at 0x54506c and 0x545025 was not
  traced, nor what made those pointers.
- 0x256af90 is the function a thunk refers to: `JMP [0x24d7308]` at 0x482b00, made a thunk by
  `OperandReferenceAnalyzer.added:310`, with `CreateThunkFunctionCmd.getReferencedFunction` making
  0x256af90 (`PUSH 0x256af9a; CALL 0x1b950a0`, ten bytes). Java never removes either: its two repairs for
  0x1b950a0 clear only the bytes between the stubs there (`C 30588` to `30590`), and print no "Removing
  function with bad body" in the whole run. Here the first repair for 0x1b950a0 clears the stub at
  0x256afb0 as well; the Reference task then disassembles the bytes before the stubs as Java does
  (`LOOP 0x256af90` at 0x256af3b, `JC 0x256afb4` at 0x256af42), the second repair disassembles 0x256afb4
  again as a flow into cleared bytes, and `repair_functions` finds 0x256af90 in that subroutine at no entry
  point and removes it with its thunk 0x482b00. In Java the stub at 0x256afb0 was never cleared, so no
  repaired subroutine holds 0x256af90. Open: why the first repair clears that stub here (the warning
  "not modelled: Repair Flow Damage: 14 addresses where a reference from a code pointer in data ..." names
  the likely reason: Java has pointer data at the stubs' slots).

**The causes.** "Start search" is the pattern and analyzer of the last match Java logged at the address.

| cause | functions | examples | Java class | state |
|---|---|---|---|---|
| a `<possiblefuncstart>` match of Function Start Search After Code, made by `PossibleDelayedFunctionCreator` (52) or by a queued `CreateFunctionCmd` (4) | 56 | 0x41b7b0, 0x5b2510, 0x66b2f0, 0x7768e0, 0x5f56e7; 0x1c6db00, 0x229c1a4 | `FunctionStartPostAnalyzer`, `FunctionStartAnalyzer.PossibleFunctionStartAction` | open: wave 2 item 1 (After Code). 55 of them have no instruction here |
| a `<funcstart>` match of Function Start Search After Code | 43 | 0x50e340, 0x7726cd, 0x77a315, 0x7875dd; 0x1b11a33, 0x1d3c902 | `FunctionStartPostAnalyzer`, `FunctionStartAnalyzer.FunctionStartAction` | open: wave 2 item 1. 38 of them are code here and no function |
| the function a thunk refers to, where the thunk is a short body that ends in a `JMP` (10: eight of 7 bytes as `LEA EBX,[EBX]; JMP` at 0x40a2b7, two of 8 bytes), a `JMP` of 5 bytes (0x37709b2), or the function is a thunk itself (0x7f8fe0). On 0x96dd30 and 0x772d90: Java makes the thunk before the function around the target exists (0x96dd20 comes 9,000 log lines later), so the target is in no body and becomes a function; here the function around the target is made first and holds it. By its place in the log the thunk is Shared Return Calls' (single queued functions, out of address order, between that analyzer's turn on the 6.1 million addresses and Subroutine References'); no stack says so | 12 | 0x772d90 (thunk 0x40e277), 0x96dd30 (0x40a2b7), 0x890650, 0x8ea110, 0x766e80, 0x7faff0 | `SharedReturnJumpAnalyzer` (an instruction analyzer at `CODE_ANALYSIS.before().before()`, ahead of Subroutine References), `CreateThunkFunctionCmd.getReferencedFunction` | open: `SharedReturnJumpAnalyzer` is not ported (the port is the function analyzer's turn alone), and the order needs Subroutine References as a task of its own: wave 2 item 3 |
| the function a thunk refers to, other | 3 | 0x404030 (thunk 0x6ed390; no instruction here), 0x2567940, 0x256af90 | `CreateThunkFunctionCmd.getReferencedFunction` | open; 0x256af90 is above |
| code Java reaches through a pointer in undefined bytes of an executable block | 8 | the eight of the ten above | `OperandReferenceAnalyzer.checkForPointer`, `DataOperandReferenceAnalyzer` | **6 fixed** (below); 0x544850 and 0x553920 open: a pointer of the Data Reference analyzer in `.securom` that no instruction refers to here |
| a queued `CreateFunctionCmd` with no start search match: a call target or a shared return target in code this build lacks (29 have no instruction here, 13 are code and no function, 0x482b00 is removed by the repair) | 43 | 0x4d67e0, 0xe82484, 0x1682494, 0x60e7e0, 0x6be940, 0x7ad7f0 | `FunctionAnalyzer` or `SharedReturnAnalysisCmd` (the trace does not say which: its stack ends at `AutoAnalysisManager.createFunction`) | **6 fixed** by the same fix (their code is reached now); 37 open, the caller not traced |

165 in all; 153 after the fix: 56, 43, 12, 3, 2 and 37.

**The fix.** `pointer_targets` (`rust/ghidra-rs/src/analysis/operands.rs`) took a referenced word for a
pointer only in a block that is not executable. Java asks only that no instruction holds the address
(`OperandReferenceAnalyzer.java:360`, `getInstructionContaining`) and that the pointer fits in undefined
bytes (`clearAllUndefined`, java:1024). The Reference task now looks at the code immediates of its
instructions too (`Ins::code_imms`), less the ones it took for code itself (`!disTargets.contains(target)`,
java:467), and accepts a word in an executable block where none of its four bytes is in an instruction.
Limit (`lean:` in the code): the Reference task only (x86-32); the pass after the queue on x86-64 keeps to
the blocks that are not executable, since Java takes only a word with a relocation in a relocatable program
(`isValidRelocationAddress`), which is ported for a PE and not for an ELF (Superseded: "which is not ported";
see "Five fixes after the review"). The word stays undefined bytes here, where Java has pointer data.

**Test.** `pointer_in_undefined_bytes_of_an_executable_block_x86_32` (`tests/analysis.rs`): failed before
the fix (the code behind the word was not disassembled), passes with it.

**Rows** (desktop, `rust/target/mf/{base,fix1,final}` of the worktree; the instruction lists come from the
build with the debug patch, the same sources otherwise).

| mercs2, own discovery against Java 12.3 | `2eb99d6bd2` | with the fix |
|---|---|---|
| functions both / Java only / ghidra-rs only | 30,246 / 165 / 319 | 30,258 / 153 / 318 |
| instructions Java only / ghidra-rs only | 12,536 / 47,417 | 9,829 / 16,437 |
| references of 225,248, both / Java only / ghidra-rs only | 213,979 / 11,269 / 13,369 | 214,204 / 11,044 / 13,354 |
| the ten | none | 0x73df60, 0x7402c0, 0x740340, 0x7407f0, 0x740870, 0x740900 |

Gained besides the six: 0x1ceb3db, 0x1ceb417, 0x1ceb44a, 0x1d3d9d7, 0x1d3dab0 and 0x2003d6c, SecuROM code
that had no instruction before (of the last row of the table). Lost: none. 0x3730bf6 is no longer
ghidra-rs's only, and no function is that was not before. (The base has 213,979 shared references where the
section above has 213,973: the base moved by `2eb99d6bd2`.)

**Checks on the final tree** (desktop, one `heavy-run`, `rust/target/mf/final.out` and `final2.out` of the
worktree).

- `cargo fmt --check` and `cargo clippy --release --all-targets -- -D warnings` clean; `cargo test --release`:
  368 passed, 0 failed, 1 ignored in 22 result lines.
- mercs2: the rows above (functions and references from the final tree; 130 s with its three output files,
  where the runs before the fix took 135 to 138 s with the debug output).
- `ls`, the functions of the build before the fix (`fin3`), file for file: AArch64 439 of 439, ARM 278 of
  283, PowerPC 414 of 433, MIPS 326 of 338, mipsel 312 of 325, mips64el 260 of 344. The fix is in the
  Reference task, which only x86-32 has.
- `ls` x86-64, one thread against many, the C rows, the 57 m8 bars and a timing were run later, on the merged
  and corrected branch: "The rows after the five fixes", below. (Superseded: "Not run".)

## Five fixes after the review of `dc6216af22` (2026-12-24)

A review of the fix above found five differences from Java. The tests failed on the code before each fix
("java" is `OperandReferenceAnalyzer.java`).

- **A relocatable PE has pointers only at its relocations** (`isValidRelocationAddress`, java:956 and
  1045-1056). The PE loader reads the base relocations now (`Image::relocations`, `analysis/pe.rs`), every entry
  as Java does (PeLoader.java:349-361), the padding of type 0 too. A directory at an
  address outside the image, or of a size with the top bit set, is skipped (DataDirectory.java:70-81,
  2026-12-27; test `a_base_relocation_directory_java_skips`). `Image::may_point` asks for one at the slot
  of a referenced word in any block (`pointer_targets`) and at each word of an address table (`table_entry`;
  AddressTable.java:1434-1445, with the option on in both callers). The facts ask it
  too (`reference_data`, `factsout.rs`, 2026-12-27; test
  `a_word_without_a_relocation_is_no_pointer_of_the_facts`). A program without one is as before, mercs2
  among them. Not for an ELF: Java calls one of type ET_DYN, ET_REL or ET_CORE relocatable and an ET_EXEC not
  (ElfProgramBuilder.java:406-435), `from_elf` keeps no list of its relocations, and the Reference task has no
  x86-32 ELF to look at. Test: `a_relocatable_pe_has_pointers_at_its_relocations` (`analysis/pe.rs`), a
  hand-made PE. The 592 DLLs of 30 KB to 1.5 MB in Wine's `i386-windows` have the same functions and
  references with the check and without it: their pointers all have a relocation.
- **The word a jump or call goes through is no pointer** (java:416-422, the rule of "Slots read only by a
  computed jump or call get no pointer" in `rust/README.md`), unless something reads or writes it. The
  Reference task took the references of jumps and calls as any other's. Java looks at each word once a call, by
  the first reference to it in address order (`checkedTargets`, java:326-329): `CALL [EAX + slot]; PUSH slot`
  makes no pointer, `PUSH slot; CALL [EAX + slot]` makes one. `Refs::reads` is `hasDataAccessReferences` now:
  what a memory operand reads or writes in any block, less the slot of a jump or call (INDIRECTION in Java). A load
  of any size counts, through a register too: SymbolicPropogator.java:927-947 makes its READ whatever the
  size, and Constant Propagation runs before Reference. (Superseded, 2026-12-27: the loads of a byte or word
  through a folded address were left out, as "no references of Java's listing". Java 12.3 lists
  `00401005 -> 00401020 READ` for `MOV ECX,0x401020; MOV AL,[ECX]` and does not disassemble 0x401020.) It held
  only addresses of code, and such slots too. Tests: `slot_of_a_call_is_no_pointer_x86_32` and
  `a_byte_loaded_through_a_register_is_a_read_x86_32` (`tests/analysis.rs`).
  Three of the 592 DLLs change, in code of no function: `msi.dll` loses 41 references at 33 instructions Java
  has no code at, `comctl32.dll` 114 at 65 instructions Java does have. There a call through 0x1009cc84 brought
  0x10007c20 early; Java has no reference to that word, and one to 0x1009cc80 from a `MOV`, the top of a table
  of name and function pairs. Here Create Address Tables brings 0x10007c20 later, and the window procedure at
  0x10007fc0 is refused by then, since its cases are code already. That Java makes the table at the `MOV`, and
  why this port does not, is not traced. `comctl32_v6.dll` (60 references) was not compared.
- **A string is no pointer.** `checkForAscii` and `checkForUnicode` come before `checkForPointer` (java:458-468),
  in any block. ASCII: 5 or more of 0x20 to 0x7e, tab, CR and LF, then a 0, within 1,000 bytes; a reference into
  it changes nothing (java:836-843). UTF-16: 4 or more of the same characters and a 0; none where a string from 8
  bytes before is longer by more than 2 (it is the end of that one, java:1112-1131), nor where a reference goes
  into its first bytes, as many as it has characters (java:866-869): there the pointer check goes on. The
  characters are read in the byte order of the program (getWStrLen, java:1224-1245; superseded, 2026-12-27:
  little endian on every program; tests `a_big_endian_string_is_no_pointer_mips` and
  `a_utf16_string_of_the_facts_in_both_byte_orders`). That the
  bytes might be code stops neither: `isValidInstruction` is always false. The two checks are the ones the facts
  had (`ascii_len` and `utf16_len`, `analysis/operands.rs`, from `factsout.rs`). On mercs2 only the UTF-16 one
  can matter: `A\0A\0` is 0x410041, four ASCII characters are past its end. Test:
  `a_string_is_no_pointer_x86_32`.
- **A target refused for one pointer is looked at again for the next one to it.** `asked` held the targets for
  the whole queue; it holds the slots now. That is what Java remembers: a word it made a pointer of is defined
  data, which it passes by from then on (java:343-354, 454), and Data Reference is told of new data only, with a
  `checkedTargets` of the call's own (java:235). So Java does not ask again for the *same* pointer when later
  code changes the answer, and neither does this. Limit (`lean:`): Java's pointer is there also where the target
  is code already; here such a slot is looked at again if a repair clears that code, as before. Test:
  `a_refused_target_is_asked_again_for_another_pointer_x86_32`: the target calls a function that is none yet at
  the first turn.
- **The code pointers lead to is disassembled by ascending address** (`createDisassemblyCommandsForAddress`,
  java:528-557, over an `AddressSet`), one target and all it flows to after the other. It went by the slots, the
  highest first. Where two targets' code overlaps, the first keeps its instructions. Test:
  `pointer_targets_are_disassembled_in_address_order_x86_32`. The targets of code constants come from the same
  Java loop and are still taken in the order found: open.

## The rows after the five fixes (2026-12-24)

Desktop, `rust/target/mf2/final.out` of the worktree. "Before" is master with Function Start Search
(`0a24c71c20`), "after" the branch with it and the fixes of both sections above.

| mercs2, own discovery against Java 12.3 | before | after |
|---|---|---|
| functions both / Java only / ghidra-rs only | 30,341 / 70 / 333 | 30,353 / 58 / 331 |
| instructions both / Java only / ghidra-rs only | 2,398,918 / 10,041 / 47,734 | 2,401,679 / 7,280 / 16,589 |
| references of 225,248, both / Java only / ghidra-rs only | 214,108 / 11,140 / 13,382 | 214,336 / 10,912 / 13,363 |
| C identical: fair / project 12.3 / project 12.2 | 385 of 408 / 265 / 261 of 499 | 386 of 408 / 266 / 262 of 499 |

- **Gained**: the twelve of "The fix" above (0x73df60, 0x7402c0, 0x740340, 0x7407f0, 0x740870, 0x740900,
  0x1ceb3db, 0x1ceb417, 0x1ceb44a, 0x1d3d9d7, 0x1d3dab0, 0x2003d6c). **Lost**: 0x3730bf6 and 0x475540, both
  ghidra-rs's only. The first goes with the fix of `dc6216af22`; the second with the order of the
  pointers' code: `OR EAX,0x2570531` at 0x475541 comes first now, as in Java, and no longer a `DEC` a byte
  before it.
- **What each of the five does on mercs2**: the relocations nothing, it has none; jumps and calls nothing; the
  strings take 3 references away that Java does not have; a second look at a refused target nothing; the order
  takes 0x475540 away and brings 2 references Java has. The twelve functions are the first fix's.
- **Of the 31,379 instructions lost Java has none**, 31,237 of them in the block at 0x3730000; of the 2,995
  gained it has 2,761.
- The C of one corpus function changes, in all three rows: 0x740900, a function again.
- `ls` x86-64 and `ls` AArch64: the same functions, instructions and references. The 18 samples of
  `tools/start-search-check.sh`: the same functions, purges and thunks. The 57 m8 bars are master's. One thread
  and many write the same references and purges (mercs2, `ls` x86-64).
- `cargo fmt --check` and `cargo clippy --release --all-targets -- -D warnings` clean; `cargo test --release`:
  386 passed, 0 failed, 1 ignored in 22 result lines.
- **Time of the analysis of mercs2**, master's build then this one, twice each, with a load of about 3 from the
  desktop: 142.8 and 139.1 s; 138.7 and 142.0 s. No difference shows. (A first try, with other programs busy,
  had 149.4 and 144.4 s against 184.6 and 151.5 s, and does not count.)

## The rows after the review of the five fixes (2026-12-27)

Desktop, `rust/target/mf3/final.out` of the worktree. "Before" is `b9da0359ab`, "after" the four code fixes of
2026-12-27 in the section "Five fixes after the review": loads of any size are reads, UTF-16 in the program's
byte order, the relocation check in the facts, and the relocation directories Java skips.

| mercs2, own discovery against Java 12.3 | before | after |
|---|---|---|
| functions both / Java only / ghidra-rs only | 30,353 / 58 / 331 | the same |
| instructions both / Java only / ghidra-rs only | 2,401,679 / 7,280 / 16,589 | the same |
| references of 225,248, both / Java only / ghidra-rs only | 214,336 / 10,912 / 13,363 | the same |
| C identical: fair / project 12.3 / project 12.2 | 386 of 408 / 266 / 262 of 499 | the same |

- **Nothing moves on mercs2**: no function is gained or lost, and the instructions, references, purges and both
  facts files are byte for byte those before. It has no base relocations and is little endian, so only the loads
  could matter there, and no code depends on them. The build does have the fixes: on small programs a byte or a
  word loaded through a register now keeps the code at its target undecoded (5 instructions before, 3 after, as
  in Java), and `PTR_DAT_00402020` is gone from the facts of a relocatable one.
- `ls` x86-64 and AArch64: the same functions, instructions and references. The 18 samples of
  `tools/start-search-check.sh`: the same functions, purges and thunks. The 57 m8 bars are master's. One thread
  and many write the same references and purges (mercs2).
- `cargo fmt --check` and `cargo clippy --release --all-targets -- -D warnings` clean; `cargo test --release`:
  390 passed, 0 failed, 1 ignored in 22 result lines.
- Not run again: the 592 DLLs of Wine.

## The rows after the trial merge of wave 2 (2026-12-28, `int-wave2`)

`m3-silent17` (`dfe5f7c883`), `w2-pe64` (`c2e8aed3e8`) and `w2-thunks` (`dec14df7c4`) merged in that order onto
master `0f7747edaf`, without a conflict; the merged code is `05b73264db`. MacBook: fmt, clippy and the tests;
desktop: `rust/target/int/all.sh` of the worktree (adapted from the three branches' scripts). The columns of the
branches are their own runs. Superseded as the current rows: "The rows after the review of the five fixes"
above, which are master's.

| mercs2 against Java 12.3 | master | `m3-silent17` | `w2-pe64` | `w2-thunks` | merged |
|---|---|---|---|---|---|
| tests passed (0 failed, 1 ignored) | 390 | 396 | 402 | 415 | 433 |
| functions both / Java only / ghidra-rs only | 30,353 / 58 / 331 | master's | master's | 30,367 / 44 / 348 | 30,367 / 44 / 348 |
| instructions both / Java only / ghidra-rs only | 2,401,679 / 7,280 / 16,589 | master's | master's | 2,401,346 / 7,613 / 16,059 | 2,401,346 / 7,613 / 16,059 |
| references of 225,248, both / Java only / ghidra-rs only | 214,336 / 10,912 / 13,363 | master's | master's | 214,310 / 10,938 / 13,251 | 214,310 / 10,938 / 13,251 |
| thunks agree / only Java / only ghidra-rs / other target | 2,013 / 36 / 26 / 194 | not run | not run | 2,040 / 10 / 25 / 194 | 2,040 / 10 / 25 / 194 |
| C identical, fair (of 408) | 386 | 388 | not run | 387 | 389 |
| C identical, project 12.3 / 12.2 (of 499) | 266 / 262 | 268 / 264 | not run | 266 / 262 | 268 / 264 |
| C identical with Java's facts (of 408; M8) | 405; 7 of 7 | 405; 7 of 7 | not run | not run | 405; 7 of 7 |
| fair facts: `func` equal of 30,631 | 29,186 | 29,203 | not run | 29,263 | 29,280 |
| fair facts: `data` equal of 294,863 | 262,797 | 262,831 | not run | 262,752 | 262,786 |

- **The merged code is `w2-thunks` on mercs2's discovery and `m3-silent17` on top in the facts.** The purges of
  mercs2, `ls` and `ls` AArch64 and the references of the two `ls` are byte for byte those of `w2-thunks`, and so
  are mercs2's references against a build of that branch. No function of mercs2 differs from `w2-thunks`.
- **C rows.** Fair 389 = master's 386, plus 0x40ad80 (`w2-thunks`) and 0x40ff50, 0x5cdfe0, 0x5dce80
  (`m3-silent17`), less 0x72fcc0 (`m3-silent17`, [c-silent.md](c-silent.md)). No function that is equal on
  `m3-silent17` differs; against `w2-thunks` only 0x72fcc0. The project rows gain 0x5cdfe0 and 0x5dce80 and lose
  none. Of the 79 functions outside M500 of `m3-silent17` none is worse than on master; 62 print Java's C.
- **`data` records.** 262,786 equal: 34 more than `w2-thunks`, as `m3-silent17` has 34 more than master; 45 fewer
  than `m3-silent17` alone, which is what `w2-thunks` has fewer than master (262,752 against 262,797). The cause
  of those 45 lies in `w2-thunks` and was not looked for. Of the sizes that change from `w2-thunks` to the merged
  code, 92 become Java's, 8 were Java's and 7 are neither: the numbers of `m3-silent17` against master.
- **Lost against master**, all known from the branches: the functions 0x255f930 and 0x1fa79c8 of Java and 463 of
  its instructions (`w2-thunks`, [thunks.md](thunks.md)); 0x72fcc0 on the fair row; one reference of the armhf
  `ls` and twelve of the RISC-V `hello-go` (`m3-silent17`). On the 15 other binaries the references differ from
  a build of `w2-thunks` by exactly those 13 lines.
- **The PE32+ and i386 samples** ([pe64.md](pe64.md)): the seven PE32+ files and the three i386 ELF files have
  the purges and references of a build of `w2-pe64`, byte for byte, and the same counts against Java
  (`hello-mingw.exe` 83 / 15 / 0, `MxGame2021.exe` 402 / 1 / 0, `winver.exe` 17 / 0 / 0, `msvcrt.dll`
  2,640 / 4 / 1, `shapes-mingw.dll` 60 / 13 / 0, `steam_api64.dll` 1,109 / 0 / 0, `ws2_32.dll` 367 / 3 / 1;
  19 / 8 / 0, 20 / 7 / 0 and 146 / 22 / 0). The thunk analyzers and the entry points held back change nothing
  on them. The two i386 files of the review have Java's bytes; the crafted files load or fail as on the branch.
- The 19 lines of `tools/start-search-check.sh` and the thunks of 13 samples are those of `w2-thunks`. The 57 m8
  bars are master's. One thread and many write the same references and purges (mercs2: 227,561 and 30,715
  lines).
- Not run on the merged code: the damaged files and the build with overflow checks of `w2-pe64`, its files with
  RELR, the 22 files against a build of master, the 592 DLLs of Wine, and the store sessions of `w2-thunks`
  beyond the tests.

## After the last review fixes (`2eb99d6bd2`)

Desktop, 2026-12-24. The fixes: one no-return flag for a function and its thunks, live and on replay of a
store ([constprop.md](constprop.md), "Thunks and marks of a store"); protected locations on ARM, and code
boundaries on PowerPC and MIPS; a thunk stays one when an edit clears its jump.

- **No number against Java moves.** The instructions, purges and references of mercs2, `ls` x86-64 and `ls`
  AArch64, the purges of `ls` on ARM, PowerPC, MIPS, mipsel and mips64el, and both facts files of mercs2 are
  byte for byte those of `50e856af4e`. So the C rows were not run again (385 / 408; 261 and 265 / 499). The
  facts of the 14 x86-64 samples and of `ls` have the same equal records.
- The 57 lines of `CORPORA=m8 tools/bars.sh` are master's. One thread and many write the same references
  and purges (mercs2, both `ls`) and facts (mercs2, `ls` x86-64).
- `cargo test --release`: 367 passed, 0 failed, 1 ignored; fmt and `clippy -D warnings` clean.
- **mercs2's edit commands**, in the order of "The store row" of the README on one fresh store: every
  command saves its store. `export-bindings --recover` makes 501 functions, `recover-functions` 15,946,
  the audit removes none, `fold-slot-fragments` removes 2,174 and refits 1,443, `add-relocated-entries`
  adds 35 and `clear-false-noreturn` clears 1 (0x401740, 458 call sites, 186,399 bytes). The store has
  24,573 records, and store and reports are those of `50e856af4e`. Alone on a fresh store
  `clear-false-noreturn` has the same store and report as there too (457 call sites, 843 records).
- **Time of the analysis of mercs2: no difference shows, on a desktop that was not idle.** In turns with last
  round's build: `50e856af4e` 132.8 and 129.7 s, here 129.7 and 141.9 s, the last with another analysis
  running beside it. On an idle desktop `50e856af4e` had 121.6 and 122.2 s; this build was not timed on one.

**GCC Exception Handlers on x86-64: measured, not turned on.** `Language::eh_frame_refs` for x86-64, facts
against Java's on every sample (records equal before and wrong with it / the other way):

| sample | lost / gained | what is lost |
|---|---|---|
| `ls` | 8 / 87 | 1 `func`, 1 `body`, 2 `data`, 1 `label`, 2 `undef`, 1 `tracked` |
| `t1`, `t1-pie` | 3 / 0 each | 1 `body`, 2 `override` |
| `t1-cet` | 5 / 0 | 1 `body`, 2 `override`, 2 `undef` |
| `t2`, `t2-pie` | 2 / 0 each | 1 `body`, 1 `override` |
| `t2-cet` | 3 / 0 | 1 `body`, 1 `override`, 1 `undef` |
| `cpp3-gcc` | 3 / 0 | 2 `data`, 1 `undef` |
| `cpp3-clang` | 1 / 0 | 1 `undef` |
| `cpp1`, `cpp2`, `cpp4`, clang and gcc | 0 / 0 | |

On `ls` the 18 functions Java does not have go away and the instructions only Java has fall from 448 to 302.
On `t1` two calls lose their CALL_RETURN (0x4010a0 in `main`, 0x401371), so the bodies run on into what is
behind them: the function at 0x401350 ends at 0x40137f and not at 0x401375, as in Java. On `cpp3-gcc` two pointers at 0x123558 and 0x123560 become undefined. Why is not traced.

## Open, from the reviews

- **The order of the functions at the entries.** An ELF's function symbols get their bodies in address order
  here, in the order of a `HashSet` in Java (`EntryPointAnalyzer.fixDummyFunctionBodies`). It decides which
  of two functions gets the code they share.
- **A `thunk` record of a store on a function that has a name** (an export, a symbol, a Function ID name) does
  not reach the facts: `name_functions` (`factsout.rs`) looks at the name first.
- **A function of a vftable made early** (`driver.rs`, the functions made ahead of the no-return analyzer) is
  not among the functions the slot-thunk step after a task looks at, so a `JMP [slot]` there becomes a thunk
  at `Task::SlotJumps` only.
- **`CALL [abort]` on x86-64.** The Stack walk goes on behind it (`propagate.rs`: `call_return` gives no
  override to a call through a slot there), while the facts write CALL_RETURN for it (`factsout.rs`,
  `call_return`).
- **Ten functions of mercs2 are lost** against master (0x740900 and the nine more under cause 2). Six were
  traced: none is a match of a start pattern ported here, and how Java keeps them is not found.
- **The analysis of mercs2 takes 48% longer than on master `fb32d87776`.** With Function Start Search it is about
  132 s against 82 s ([start-search.md](start-search.md)). The first cost of a profile is the scan of
  `find_noreturn` over every instruction once a task (17% on master, 23% here); the rest is not broken down.

## What is left

The 20 M500 functions between the fair row and its ceiling, and the one of M8, by cause.

| cause | functions | examples | Java class | state |
|---|---|---|---|---|
| the size of a `DAT_`, or a `_DAT_` that overlaps smaller symbols | 6 | 0x40ff50 (`DAT_0040fb97` in a code block), 0x4ceea0, 0x4ec930, 0x5c0a40, 0x5cdfe0, 0x5dce80 (both `DAT_00df8c00`) | `ConstantPropagationContextEvaluator.createData`: the order Java makes its data in | open; 0x5c0a40 and 0x4ec930 are in "The zero read from memory, and the two open groups traced" of the README |
| the function's own stack variables, `local_` against `Stack_` | 5 | 0x40ad80, 0x4324b0, 0x53dcf0, 0x6b21e0, 0x6c3cb0 | `FunctionStackAnalysisCmd` | open; 0x4324b0 is traced in the same README section (a call through a register that holds an import's slot) |
| a `JMP [slot]` function Java keeps plain, with the SecuROM stub in its body; here a thunk, and the stub a function | 3 | 0x48cc40, 0x4919f0 (its caller), 0x53c140 | `OperandReferenceAnalyzer` (java:293-315), `CreateThunkFunctionCmd.getReferencedFunction` | traced in part: 17 such functions at the base commit, with 16 or 32 bytes in Java (the jump and the stub; no function at the stub, checked on 0x48cc40). The Reference analyzer makes the thunk only where it has the jump among its instructions after the reference exists; the port goes by the functions added. How Java's body comes to hold the stub is not found |
| a body of one direct jump the facts name a thunk, where Java's function is none | 1 | 0x5d58c0 (callee 0x6b3010) | `CreateThunkFunctionCmd.getReferencedFunction`: the target lay in another function's body | open: `thunk_of` agrees with Java here and the facts name by the body's shape. Of the 10 bodies the warning "thunks disagree" counted at the base commit, 0x430e40 and 0x6b3010 are plain in Java; the others were not checked, so naming by `thunk_of` alone is not shown to be the fix |
| loud: a callee Function ID names with a C++ name | 2 | 0x75ff90, 0x7a54b0 | `FidAnalyzer`, `DemangledFunction.applyTo` | open, as before; at the base commit 502 functions both have carry another name that is no thunk's (`Swap`, `GetX`, `GRefCountBaseImpl` in Java), not all looked at |
| a vftable symbol here, `PTR_DAT_00b5b030` in Java | 1 | 0x42c340 | `RttiAnalyzer` | not traced |
| a callee Java has no function at (`func_0x00445750`) | 1 | 0x442c90 | `ClearFlowAndRepairCmd`: Java's listing has 0x445744-0x44586f undefined | not traced |
| a function this build no longer makes | 1 | 0x740900 | `ClearFlowAndRepairCmd` | made again in own discovery (2026-12-24, "The 165 functions only Java makes, by cause": Java reaches its caller through a pointer in `.securom`, and so does this build now). The fair row has it too since then (386 of 408) |
| M8: `___report_gsfailure` (0x9ef1dc) does not return in Java | 1 | 0x9eec5e | not traced: the name is not in `PEFunctionsThatDoNotReturn` | open |

Superseded (2026-12-28): the first row. Three of its six (0x40ff50, 0x5cdfe0, 0x5dce80) print Java's C
since `m3-silent17`: a sized `DAT_` keeps its size over a plain reference inside it. Every one of the 22 M500
functions that differed, loud and silent, has its cause in [c-silent.md](c-silent.md).

On the whole program the facts still differ in 1,363 `func` records (of 30,440 functions both
have), 292 bodies, 629 overrides Java has and 147 it has not, and 191 and 126 functions only
one side makes: 26 of the 126 are the stubs of the slot jumps above.

## For the user to decide

- **Java's false no-return of 0x401740 is the default now**, because it is Java's result. mercs2
  clears it with a script; a consumer that wants the cleared state runs
  `ghidra-rs edit … clear-false-noreturn` (the store row of the README), which had nothing to
  clear before. mercs2's shadow check will see this change in its baseline.
- **Which project reference the README's rows use.** The desktop's `rust/target/ghidra-ref` is
  12.2. A 12.3 copy is in `rust/target/plain-parity/ref-project123`; `ghidra-ref` was left as it is.
- **0x740900 and nine more functions** are lost to the rule that counts only the operands' own
  references as evidence. The rule is Java's and moves every other count toward Java; taking it
  back would bring the ten functions and the false mark of the import thunk 0xa74bec (133
  overrides) back.
  Superseded (2026-12-24): six of the ten are made again without taking the rule back (0x73df60, 0x7402c0,
  0x740340, 0x7407f0, 0x740870, 0x740900); 0x544850, 0x553920, 0x482b00 and 0x256af90 are open, each with
  its cause in "The 165 functions only Java makes, by cause".
- The "re-made owners" question of `DESIGN.md` was not touched.
