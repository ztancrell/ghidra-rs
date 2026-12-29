# AArch64 (AARCH64:LE:64:v8A, ELF)

Step 4 (branch `aarch64-s4`, 2026-12-14): analysis parity with Java 12.3 on Debian's arm64
`ls`, and the decompiler printing C on AArch64. Steps 1 to 3 (decoding, the loader, function
discovery) are in `rust/README.md`: "AArch64, step 1", "AArch64, step 2", "AArch64, step 3".

Superseded by this step, in "AArch64, step 3" of `rust/README.md`:

- "The FDE rule is measured, not ported" and its 430 / 9 / 6: the cause is traced and ported
  (GCC Exception Handlers' INDIRECTION references, below). The registry column
  `eh_frame_code` and `gccexcept::pc_begins` are gone; AArch64 has `eh_frame_refs`, as PowerPC.
- "Function Start Search After Data does not run": it does, with the first call of each
  schedule on the whole program.
- "Still not ported on AArch64: ... the decompiler": `print C` runs (below). The facts are
  still not ported (`--facts` refuses the file).

## What was ported

Analysis (`analyze`), each traced in Java first with `rust/tools/ghidra/TraceCode.java`:

- **GCC Exception Handlers** (`GccExceptionAnalyzer`; `FrameDescriptionEntry.create`,
  FrameDescriptionEntry.java:467-477; `FdeTable.create`, FdeTable.java:155-166), the form
  PowerPC step 2 made: a task at FORMAT_ANALYSIS.after().after() disassembles at each FDE's
  PcBegin and makes no function; each entry of `.eh_frame_hdr`'s table is an INDIRECTION
  reference to its function, each PcBegin field a DATA reference. INDIRECTION is a flow type:
  Repair Flow Damage keeps the code it comes to, and Function Start Search takes a match there
  for code "already in a function above" (`checkAlreadyInFunctionAbove`,
  FunctionStartAnalyzer.java:491-530) until a function lies right above it. That is the cause
  step 3 measured as "39 starts Java does not make" and stood in for with the PcBegins.
- **The loader's `.got` pointers** (`ElfDefaultGotPltMarkup.processGOTSections`, `processGOT`,
  `createPointer`; `Aarch64Elf::process_got_plt`): every 8-byte entry of an initialized `.got*`
  block is a pointer and keeps its reference where the value is an address of the image. 148
  on the sample, as Java's 148 references from `.got`.
- **Function Start Search on three schedules** (`FunctionStartAnalyzer.added`,
  `FunctionStartPostAnalyzer`, `FunctionStartDataPostAnalyzer`): the first call of each of
  Function Start Search (402), After Code (898) and After Data (898) has the whole program
  (`AutoAnalysisManager.reAnalyzeAll` tells every task list of all of memory), searched as the
  program is then. After Code's first call takes the starts that the functions made since
  allow, After Data's the starts right after those. A later call of After Code has the
  instructions added; a later call of After Data searches nothing (`lean:`, no analyzer here
  defines data in an AArch64 executable block).
  Superseded (2026-12-24, `w2-start-search`): the search is every processor's (`Analysis::start_task`,
  [start-search.md](start-search.md)). After Code's first call has the whole program only where the
  image has instructions at load, as AArch64's `.plt`; on a PE it has the instructions made so far.
- **Shared Return Calls after the no-return analyzer** (`SharedReturnAnalysisCmd.createFunction`,
  `checkIfCouldHaveFallThruTo`): the task reads a call of a function the no-return analyzer
  has flagged as not falling through, as Java's listing has it (the registry column
  `shared_returns_noreturn`; `lean:` on for AArch64 only, the other languages are not measured
  with it).

The decompiler (`decompile`, the console, the MCP server):

- **The file.** The system's libbfd reads no AArch64 ELF, so the reference cannot `load file`
  one. `ghidra-rs elf-xml <elf> <out.xml>` writes the image as `analyze` loads it (a PIE at
  0x100000, relocations applied) as a `<binaryimage>` of arch `AARCH64:LE:64:v8A:default`, which
  both consoles load (`LoadImageXml`; `console::binaryimage`). ghidra-rs's `load file` takes the
  ELF itself too. `analyze --decomp-prelude` takes a file of a language with `decompiler` on.
- **The language.** `Sleigh::refuse_truncated` asks for the language id: AARCH64.sla is the
  ILP32 languages' too, whose `<truncate_space>` is not ported; AARCH64:LE:64:v8A has none.
- **AARCH64.cspec.**
  - `<prefersplit>` is read (`Architecture::decodePreferSplit`). `PreferSplitManager`
    (prefersplit.cc) is not ported: in heritage's pass 0 a varnode it may split stops the
    decompile loudly (`heritage::prefer_split_guard`, the opcode choice of `splitVarnode`
    without each case's test, so it stops at some varnodes the C++ leaves whole and passes
    none it splits).
  - The model rules (modelrules.cc): the filters `homogeneous-float-aggregate`, `float`,
    `struct` and `union` are accepted beside `any`. A locked prototype evaluates them (`locked.rs`)
    and stops with a message at a data-type that needs a homogeneous aggregate or one of the
    actions below; superseded (2026-12-29): "refuses a locked prototype of a model with
    rules". The actions
    `<join>` (`MultiSlotAssign`), `<join_per_primitive>` (`MultiMemberAssign`) and `<consume>`
    (`ConsumeAs`) with their `fillinOutputMap`, which `ParamListStandardOut::fillinMap` asks
    for the return value; the side effect `<consume_extra>` is decoded only.
- **AARCH64.pspec.** The `<volatile>` ranges are read (`Architecture::decodeVolatile`: the
  system registers). `Funcdata::replaceVolatile` is not ported: an op with a volatile varnode
  stops the decompile loudly (`action::varnode_props`).

## How it is wired

The registry entry `AARCH64` (`rust/ghidra-rs/src/lang/aarch64.rs`): `eh_frame_refs`,
`shared_returns_noreturn`, `decompiler` with `desc`, and `Aarch64Elf::process_got_plt`. Shared
files, each a small edit: `lang.rs` (the column `shared_returns_noreturn`; `eh_frame_code`
removed), `analysis.rs` (Superseded: split, now `analysis/driver.rs` and `analysis/start_search.rs`; the three schedules in the task loop, the INDIRECTION references in
`start_hits_aarch64`, the Shared Return task), `gccexcept.rs` (`pc_begins` removed), `main.rs`
(`elf-xml`, `--decomp-prelude` by `decompiler`), `console.rs` (the arch of a `<binaryimage>`),
`sleigh.rs` (`refuse_truncated` by id, `<volatile>` kept with the user-op elements),
`decomp/cspec.rs`, `decomp/fspec.rs`, `decomp/heritage.rs`, `decomp/action.rs`, `decomp/mod.rs`.
New: `rust/tools/aarch64-decomp.sh`, `rust/tools/corpus/arm64-ls100.txt`,
`rust/ghidra-rs/tests/aarch64.rs` with `tests/data/aarch64-add.xml` and `aarch64-add-c.txt`.

## Measurements

The sample is Debian's arm64 `ls` of "AArch64, step 1" (sha256
`0c062cc32ec13a8b0542c25659bd52faec0659f49b9efdd45eb383b26f1e10f5`). Java is headless Ghidra
12.3 DEV of "AArch64, step 2". All on the desktop.

### What Java does on this file (traced)

```sh
T=$PWD/target/aarch64-trace; mkdir -p $T
JAVA_HOME=/usr/lib/jvm/java-25-openjdk target/java123/ghidra_12.3_DEV/support/analyzeHeadless <project dir> p \
  -import target/corpus-arm64/x/usr/bin/ls -scriptPath $PWD/tools/ghidra \
  -preScript TraceCode.java $T/trace.log -postScript TraceCode.java $T/final.log final \
  -postScript DumpPurges.java $T/ls.java -postScript DumpInstructions.java $T/ls.java.insns
```

The traced run's functions and instructions are the reference's (`cmp` of both dumps).

| | |
|---|---|
| references GCC Exception Handlers makes | 318 INDIRECTION (the table's entries), 955 DATA |
| pointers the loader makes | 152 in `.got` (148 with a reference), 2 in the init and fini arrays |
| functions made, by the analyzer they follow | 257 Subroutine References, 115 AARCH64 ELF PLT Thunks, 22 Reference, 18 queued by Shared Return Calls (logged after Call-Fixup Installer), 8 Function Start Search After Code, 4 After Data, 5 in Non-Returning Functions - Discovered, 7 others |
| first call of After Code, then of After Data | each on all 164,549 addresses; After Code's makes 0x106bac, 0x108410, 0x10886c, 0x10eb44, 0x111288, 0x11732c, 0x118028, 0x119488, After Data's 0x108460, 0x1088a8, 0x111308, 0x1194b0, each right after one of those |
| references of the constant analyzer | 1,876 (1,050 READ, 572 PARAM, 157 WRITE, 97 DATA) |
| instructions cleared | 42 in Non-Returning Functions - Discovered, 34 after Call-Fixup Installer |

### Analysis against Java 12.3

```sh
GHIDRA=$PWD/target/java123/ghidra_12.3_DEV JAVA_HOME=/usr/lib/jvm/java-25-openjdk \
    PROJ=<a path with no component starting with "."> tools/aarch64-ref.sh target/corpus-arm64/x/usr/bin/ls
```

| | step 3 | the exception analyzer, `.got`, three schedules | and Shared Return (this branch) |
|---|---|---|---|
| Java functions | 439 | 439 | 439 |
| ghidra-rs functions | 436 | 437 | 438 |
| entry in both | 430 | 437 | 438 |
| only Java | 9 | 2 | 1 |
| only ghidra-rs | 6 | 0 | 0 |
| in both, the whole line identical | 257 | 266 | 267 |
| instructions, Java | 23,666 | 23,666 | 23,666 |
| instructions, ghidra-rs | 22,691 | 23,460 | 23,460 |
| Repair Flow Damage: instructions cleared, functions removed | 1,093, 1 | 116, 0 | 116, 0 |

The differences left, each with its cause:

- **Only Java, 1: 0x114fc0.** The Reference analyzer makes the pointer at 0x140250 that holds
  0x114fc0 (`R+ 00140250 00114fc0 DATA data in:Reference`), and the function follows once the
  analyzers queued before it have run (logged `after:Shared_Return_Calls`, 51 trace lines
  later). No branch of `.text` names 0x114fc0, so no jump or call makes it. The pointer is
  found from an instruction's reference to 0x140250, which the constant analyzer makes (an
  `adrp` pair); neither it nor the Reference analyzer runs on AArch64 here. The step from the
  pointer to the function is read from the order of the trace, not from a logged command.
- **Bodies, 3 lines.**
  - 0x1067c0 (776 bytes in Java, 288 here) and 0x115688 (6,452, 6,156): a switch `br` the
    pattern does not resolve (2 of the 4 the warning counts); Java has Decompiler Switch
    Analysis.
  - 0x108e40 (528 in Java, 600 here): the `bl 0x1043a0` at 0x10904c. Java's Non-Returning
    Functions - Discovered makes the function at 0x1043a0 itself (`F+ 001043a0
    in:Non-Returning_Functions_-_Discovered`), so each call of it loses its fallthrough. Here
    0x1043a0 is made at the call before the no-return analyzer runs, where it is only marked
    as a thunk of a non-returning import and its calls keep their fallthrough (the `ponytail:`
    on the analyzer's order in `find_noreturn`). The 72 bytes after the call, a function only a
    pointer reaches and in no function in Java, fall into the body.
- **Purge, 168 lines.** Each is a thunk of an import, 0 in Java and unknown here; the 61 other
  thunks are unknown in both. Read from the code, not traced per name:
  `ApplyFunctionSignatureCmd.updateStackPurgeSize` (ApplyFunctionSignatureCmd.java:310-327)
  sets 0 when Apply Data Archives gives the external function a prototype, and a thunk reads
  its thunked function's purge. Not ported for `--purges`.
- **Instructions, 206 fewer.** 196 are the cases of the two switches above (488 and 296
  bytes). The other 10, net, were not broken down: `analyze` has no instruction dump to set
  against `DumpInstructions.java`, and Repair Flow Damage clears 116 instructions here, 76 in
  Java.

### The decompiler against `decomp_dbg`

`tools/aarch64-decomp.sh <elf> [corpus]` writes the image (`elf-xml`) and the prelude
(`analyze --decomp-prelude` less its `adjust vma` line: the image is already where Ghidra
loads it) and runs `decomp-diff.sh` with `print C`. The corpus `tools/corpus/arm64-ls100.txt`
is 100 of the 210 functions of `ls` that are no thunks, 25 evenly spaced from each quarter
by body size (12 to 6,156 bytes).

```sh
DECOMP=<the built decomp_dbg> tools/aarch64-decomp.sh target/corpus-arm64/x/usr/bin/ls
```

| | functions |
|---|---|
| sampled | 100 |
| the reference finished | 100 |
| `print C` identical | 93 |
| loud | 7 |
| silent | 0 |

The 7 loud ones: 4 at the `PreferSplitManager` guard (0x104528, 0x104620, 0x1119cc, 0x117790:
a 16-byte `q` register loaded, stored or copied whole), 2 at the volatile guard (0x11a2c0,
0x11aca0: `mrs x0, fpcr`), 1 at `print C`'s long suffix of a constant (0x115688, not ported on
any processor). Before the volatile guard 0x11aca0 was the one silent miss: the reference
keeps the read (`xVar3 = fpcr;`), which ghidra-rs dropped as dead code.

Before this step `load file` refused the language ("the decompiler is not ported for
AARCH64:LE:64:v8A").

### No regressions

- Decoding: the whole `.text` of the sample against `rust/tools/sleigh_ref.cc`, text and p-code,
  with the commands of "AArch64, step 1": 23,973 words, 0 differing lines of 102,391.
- The x86 decompiler: `CORPORA=m8 tools/bars.sh` with this branch's binary and with a build of
  master `a677e2449d`, the same reference: 57 of 57 summary lines equal, and both binaries write
  the same prelude of `Mercenaries2.analysis.exe` (`cmp`). Summaries:
  `rust/target/bars/s4-master/summary.out` and `s4-mine/summary.out` of the branch's worktree.
- `cargo test --release`: 256 passed, 0 failed (254 before; new:
  `fde_code_becomes_functions_one_search_at_a_time` and `aarch64_print_c`, `tests/aarch64.rs`).
  `cargo fmt --check` and `cargo clippy --release --all-targets -- -D warnings` are clean.

## Not ported, not run

- The constant analyzer's references and computed calls, the decompiler's jump-table recovery
  in `analyze` (switch tables stay a pattern; 4 `br` unresolved on the sample), Apply Data
  Archives, GCC Exception Handlers' call sites and landing pads (the sample has no LSDA),
  Function ID, DWARF, the facts (`--facts`).
- `PreferSplitManager`, `Funcdata::replaceVolatile`, storage assigned by the rules
  other than `convert_to_ptr` and `hidden_return` (a locked prototype), `print C`'s long suffix.
- One file was measured, C, with no C++ exception tables; no big-endian or ILP32 file. The
  sample of 100 has no thunk and no function with a locked prototype. `analyze` on the other
  languages is covered by `cargo test` only: the changes are behind AArch64's registry columns,
  but for the first whole-program call of After Code and After Data, which runs for
  `StartSearch::Patterns` (AArch64 alone). Superseded (2026-12-24): every language with
  pattern files ([start-search.md](start-search.md)).
