# Plain parity: ghidra-rs with no Java input against Java's own auto-analysis

Branch `w2-plain-parity` (2026-12-23), from `w2-constprop-queue` `87652961f2`.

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
a thunk by `thunk_of` (`factsout.rs`, `name_functions`), and the jump that ends it keeps its
CALL_RETURN override, as in Java; the jump that is a thunk's whole body has none, as before.
Limits (`lean:` in the code): x86 only, where no register wider than a flag has a value at a
function's entry; a walk that ends at a jump through a pointer or a register is no thunk here;
an instruction with more than three register events counts as one that cannot be in a thunk.

**Test.** `a_thunk_may_compare_before_its_jump` (`analysis/functions.rs`).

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
