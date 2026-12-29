# ARM (32-bit, ARM and Thumb), step 2

Branch `arm32-s2`, 2026-12-14. The language is `ARM:LE:32:v8` of `ARM.ldefs` (little endian,
`ARM8_le.sla`, `ARMt.pspec`, `ARM.cspec`), Ghidra's choice for an ARM ELF. Step 1 (load, decode,
functions by flow) is in `../../rust/README.md`, "ARM, step 1". This step ports the analyzers
Java gets this file's code from, and brings the decompiler up on ARM and Thumb code.

The sample is step 1's: `usr/bin/ls` of Debian's `coreutils_9.7-3_armhf.deb` (sha256 of the file
`7639f69d308082d352a87c5be7f1e49a2ca2367c91cde96fa7ec9ebeb5f7a1ee`), stripped, a PIE, mostly
Thumb-2 with ARM code in `.init`, `.plt` and `.fini`. It has no exception tables: `.eh_frame` is
4 bytes and `.ARM.exidx` 8.

## Results

| `analyze` against Java 12.3 | step 1 | this step |
|---|---|---|
| Java's functions (outside EXTERNAL) | 283 | 283 |
| ghidra-rs's functions | 198 | 286 |
| entry in both | 185 | 278 |
| only Java | 98 | 5 |
| only ghidra-rs | 13 | 8 |
| in both, the whole line identical | 94 | 195 |
| in both, the purge column alone differs | not counted | 77 |
| in both, the body differs | 71 | 6 |
| thunks (Java 113) | not counted | 114 |
| non-returning functions (Java 6) | 3 | 6, the same six |
| instructions (Java 21,404) | 9,771 | 23,509 |

| `print C` against `decomp_dbg`, 100 functions (12 ARM, 88 Thumb) | |
|---|---|
| the reference finishes | 88 |
| identical | 86 |
| loud (ghidra-rs stops with an error) | 2 |
| silent (different C) | 0 |
| the reference does not finish | 12 |

All 12 ARM functions of the sample are identical (`.init`, 9 PLT stubs, `call_weak_fn`, `.fini`).

## What Java does on this file (traced)

`rust/tools/ghidra/TraceCode.java` on the import, as "PowerPC, step 2" has it (the command is
below). Instructions by the analyzer that brought them, as ranges of code units added:

| analyzer the trace names | ranges | bytes |
|---|---|---|
| after Data Reference (the code a pointer in data names) | 852 | 19,242 |
| Decompiler Switch Analysis (switch cases) | 749 | 18,204 |
| after Function Start Search | 522 | 8,844 |
| in Subroutine References | 461 | 8,008 |
| after Function Start Search After Data | 86 | 1,826 |
| Disassemble Entry Points | 71 | 1,066 |
| after Reference | 54 | 716 |
| ARM Constant Reference Analyzer | 30 | 374 |

What the trace and the sources settled:

- **The loader leaves `.plt` undisassembled.** `ElfDefaultGotPltMarkup.processLinkageTable`
  (:487-489) skips the disassembly where `PseudoDisassembler.hasLowBitCodeModeInAddrValues`,
  and the trace has no instruction after the import. Step 1 had read `processPLTSection`
  alone and disassembled the section at load; that is taken out (`plt_code` is off).
- **`main` is reached through a pointer.** `.got` holds 7 pointers into `.text`, each with the
  Thumb bit (0x3ffd8 holds 0x126c5, `main`). Data Reference disassembles there; it makes no
  function ("don't ever create a function from a data pointer"). `main` becomes a function
  later, a possible start of Function Start Search After Code at an instruction in no function.
- **Shared Return Calls does not assume contiguous functions on ARM.** `ARMt.pspec` has
  `enableContiguousFunctionsOnly` false, so no function is made at a jump's target. Step 1's 8
  extra `bx pc` veneers came from that; Java keeps a veneer in the body of the function that
  jumps to it.
- **The repeated pattern search is given the set alone.** `MemoryBytePatternSearcher.search`
  hands the instructions or data a task added to `ProgramMemorySearcher`, so a match starts
  inside them.
- **Java does not resolve `main`'s switch.** The `tbh` at 0x127ae has 277 entries and 61
  distinct cases; 56 of them lie in 0x12e1c-0x135ea, where Java has no instruction (1,998
  bytes). Why its Decompiler Switch Analysis leaves them was not traced.

```sh
T=$PWD/target/arm-trace; mkdir -p $T
JAVA_HOME=/usr/lib/jvm/java-25-openjdk target/java123/ghidra_12.3_DEV/support/analyzeHeadless <project dir> p \
  -import target/corpus-armhf/x/usr/bin/ls -scriptPath $PWD/tools/ghidra \
  -preScript TraceCode.java $T/trace.log -postScript TraceCode.java $T/final.log final \
  -postScript DumpPurges.java $T/ls.java -postScript DumpInstructions.java $T/ls.java.insns
OUT=$T tools/arm-ref.sh target/corpus-armhf/x/usr/bin/ls     # reuses ls.java and ls.java.insns
```

## What is ported: the analysis

| what | Java source | where |
|---|---|---|
| Function Start Search with `ARM_LE_patterns.xml`: `<align>`, `<setcontext>` (TMode stored at a match before it is disassembled), `after="defined"`, `"data"`, `"ptr"`, `"function"`, `validcode` with `validcodemax`, the validity check in a context of its own | `FunctionStartAnalyzer` (:205-345, :395-440, :795-833), `PseudoDisassemblerContext` | `Analysis::start_at` (`analysis/start_search.rs`: every processor's since 2026-12-24, [start-search.md](start-search.md); Superseded: `Analysis::start_hits_arm` in `analysis/arm.rs`), the reader `patterns::read` (`analysis/patterns.rs`; Superseded: `start_patterns`), `Sleigh::trial_context` (`sleigh.rs`) |
| the PLT stubs as thunks of their external function: the thunk pattern, the slot from the stub's three words | `FunctionStartAction` (`thunk="true"`), `CreateThunkFunctionCmd` | `plt_slot` (`lang/arm.rs`), `Analysis::pattern_thunk` |
| the loader's `.got*` pointers | `ElfDefaultGotPltMarkup.processGOTSections` | `ArmElf::process_got_plt` (`lang/arm.rs`) |
| the code behind a pointer in data, Thumb where it has the low bit | `DataOperandReferenceAnalyzer`, `OperandReferenceAnalyzer` (:539), `PseudoDisassembler.setTargetContextForDisassembly` | `analysis::arm::constants`; the runs of pointers stay in the queue's Create Address Tables task (`analysis/driver.rs`, `analysis/address_tables.rs`) |
| of the ARM constant analyzer: the data its READ and WRITE references define (literal pools), `bx pc` veneers (ARM code at the next word; a veneer that is a function is a thunk of the stub's), a call through a register to an address a pointer in data names | `ArmAnalyzer.evaluateReference` (:180-217), `doArmThumbDisassembly`, `CreateFunctionCmd.resolveThunk` | `analysis::arm::constants`, a task at the analyzer's priority on the instructions each task added |
| no function at a jump's target | `SharedReturnAnalyzer` (:97-101), `ARMt.pspec` | the column `contiguous_functions` |
| the entry points in address order (inferred from Java's listing, where `call_weak_fn` is ARM code; `EntryPointAnalyzer` was not read) | `EntryPointAnalyzer` | `Analysis::run`, where the context goes with the flow |
| a PLT thunk of a non-returning import does not return | `CreateThunkFunctionCmd`, `ElfFunctionsThatDoNotReturn` | `Analysis::is_noreturn` |

Not Java's code, a stand-in: **the `tbb`/`tbh` tables by pattern** (`analysis::arm::switch`), as
AArch64 and MIPS have theirs. Java recovers switches with the decompiler.

The registry entry (`rust/ghidra-rs/src/lang/arm.rs`) turns on `start_search`, `plt_slot`,
`switch_table` with `switch_history`, and three columns this step adds to `Language`:
`mode_bit` (`TMode`: the context register the low bit of a code address stands for),
`constants` (the processor's constant analyzer as a hook of the queue) and
`contiguous_functions`. `eh_frame_refs` stays off: the sample has no FDE to measure it on.

Two deviations, both marked `lean:` in the code:

- **The repeated search reaches 32 bytes to each side of what a task added.** Java's starts
  inside the set. The reach makes up for the order of the tasks here. Measured: 274 of 283 in
  both and 9 only Java with the set alone, 278 and 5 with the reach.
- **One pass over every instruction** in `analysis::arm::constants`, with the local fold's
  references, where Java flows constants over the functions of the batch.

## What is ported: the decompiler

The system's libbfd reads no ARM ELF, so both engines load a `<binaryimage>` file, as MIPS does.

| what | C++ source | where |
|---|---|---|
| `ghidra-rs elf-xml <arm-elf> <out.xml>`: the image as `analyze` loads it, arch `ARM:LE:32:v8:default` | `LoadImageXml` | `main.rs`, `console::binaryimage` |
| `set context <name> <value> <start> <end>` | `IfcSetcontextrange`, `ContextDatabase::setVariableRegion` | `console.rs`, `Sleigh::set_context_region` |
| the prelude of such a file: `set context TMode 1` over the Thumb code the analysis decoded (22 regions on the sample), every function, the thunks by their import's name, `override flow .. callreturn` at a jump to another function (87), the function entries of the EXTERNAL block as `nocode` | Java's listing, which the console has none of | `console::image_prelude`, `analyze --decomp-prelude` |
| `<callotherfixup>` with its p-code in the spec (`setISAMode`): the user op is replaced where flow meets it, its COPYs marked incidental | `FlowInfo::injectUserOp`, `doInjection`, `PcodeOpBank::markIncidentalCopy`, `PcodeOp::isIncidentalCopy` at its six readers | `decomp/flow.rs`, `inject.rs`, `cspec.rs`, `coreaction.rs`, `op.rs` |
| the `<rule>`s of `ARM.cspec`'s prototypes: `<join/>` in the output fill-in; the kind of the filter, the qualifiers and the side effects are read over | `MultiSlotAssign::fillinOutputMap` (modelrules.cc:998-1045), `ModelRule::decode` | `decomp/fspec.rs` |
| a function symbol covers the instruction alignment (a Thumb function pointer, the entry plus 1, prints as `func + 1`) | `Architecture::min_funcsymbol_size` (architecture.cc:640) | `Arch::add_function` |
| the `<default_symbols>` of the processor spec as symbols of the global scope, of an unknown data-type and not locked (the constant 8 used as a pointer prints `&SupervisorCall`) | `SleighArchitecture::buildSymbols` (sleigh_arch.cc:265-319), `Scope::addSymbol`, `ActionConstantPtr::isPointer` | `Sleigh::default_symbols` (`sleigh.rs`), `Arch::default_symbol` (`decomp/mod.rs`), `global_target` (`decomp/infertypes.rs`), `query_symbol` (`decomp/facts.rs`) |
| the processor spec the language names (`ARMt.pspec`) | `SleighArchitecture` | `console::language` |

Marked `lean:`: a call fixup whose body the snippet compiler does not take (the six Thumb-1
switch helpers of `ARM.cspec`: `if .. goto`, labels, `goto [pc]`) is kept as its error and
fails where a call uses it, not at load; none is used on the sample. Assigning storage to a
locked prototype is ported for the rules `convert_to_ptr` and `hidden_return` only; the others stop
it with a message. The user ops are injected before the call fixups,
where the C++ has one list. The incidental mark is not carried to a cloned op
(funcdata_block.cc:987). A default symbol without a size takes 1 byte, the word size of the spaces
read here, and one with a `volatile` attribute stops the load loudly (the specs of the languages
the console takes have none). With facts the default symbols are not added: there the symbols
are those of Java's program.

## Measured: the analysis

```sh
cargo build --release
OUT=$PWD/target/arm-trace tools/arm-ref.sh target/corpus-armhf/x/usr/bin/ls
```

The 5 functions only Java has:

| function | cause |
|---|---|
| 0x2150c, 0x14e50 | targets of a call through a register (the ARM analyzer's COMPUTED_CALL reference, then Subroutine References). The fold has no value for the register; 0x14e50 Java disassembles in the analyzer itself. Needs the constant flow (`SymbolicPropogator`) |
| 0x1bbb8 | a possible start of Function Start Search After Code. Here its code is in the body of 0x1bce4, made first (order of the tasks) |
| 0x1b584, 0x2117c | made in Java with 0x1bbb8 and `main`, as possible starts. Where their code stands here was not examined |

The 8 only ghidra-rs has:

| function | cause |
|---|---|
| 0x148d8, 0x1a75c, 0x1f548, 0x21220, 0x21de8, 0x224e4, 0x22c9c | Java has no instruction at any of them, and its trace no reference to them. Three start with a `push` (0x1a75c, 0x21220, 0x224e4, read from the bytes). Checked: no call or jump names them in a Thumb sweep of `.text`, no word of the data sections holds their address, and six stay with the reach of the repeated search taken out (0x21220 comes with it). How ghidra-rs comes to disassemble them was not traced |
| 0x120fc | the PLT stub of `call_weak_fn`'s tail jump: in Java part of that function's body (40 bytes; here 28), here a function by the thunk pattern. Not traced |

The 6 bodies that differ: `main` 0x126c4 (Java 3,914 bytes, here 5,656: the switch cases), 0x142e8
(the stub above), 0x1bce4 (holds 0x1bbb8's code), 0x15e88 (350 / 526: Java clears 0x15fe6-0x16095,
176 bytes, in its Call-Fixup Installer, the trace's `C-` line, presumably the code after a call it
then knows not to return; here it stays), 0x1f200 (62 / 88: Java has no instruction in the last 26
bytes; not traced) and 0x21a60 (256 / 614, not examined).

The purge column: Java has 0 on 75 thunks of an external function and 2 thunks of a function,
where ghidra-rs has no purge for a thunk on ARM. What gives Java's externals a purge was not
traced.

Instructions: ghidra-rs holds 2,105 more than Java. `main`'s switch cases are 1,742 bytes of the
2,608 more body bytes; the rest was not broken down, and no listing of ghidra-rs's instructions
was compared line by line with Java's. Repair Flow Damage ran 3 times and cleared 3,506
instructions (Java: 8 ranges, 940 bytes); the code comes back through the later tasks, and what
it clears beyond Java's was not broken down.

## Measured: the decompiler

```sh
DECOMP=<the built decomp_dbg> tools/arm-decomp.sh target/corpus-armhf/x/usr/bin/ls
```

The script writes the image and the prelude, makes the sample (the first 10 and the last 2
functions outside the Thumb regions, 88 Thumb functions at even steps) and runs
`tools/decomp-diff.sh` with `print C`.

| function | result | cause |
|---|---|---|
| 0x126c4 (`main`) | loud | `jump table: an address made by a CALLOTHER (fail_callother) is not implemented` |
| 0x17b18 | loud | `heritage after dead-code removal in the ram space: the restart with a longer dead-code delay is not implemented` |
| 12 Thumb functions (0x1430c, 0x1873c, 0x1985c, 0x1a674, 0x1b074, 0x1b614, 0x1da48, 0x21960, 0x221c4, 0x2224c, 0x22d40, 0x22df8) | the reference does not finish | `Bytes at 0x00042... are not mapped` at `load function`: flow reaches the EXTERNAL block through a GOT slot. Java's decompiler warns of the same addresses in its log. Not traced further |

Superseded: 0x1f64c was a silent miss (identical 85, silent 1) until the `<default_symbols>` of
`ARMt.pspec` were read: the reference prints `&SupervisorCall` for the constant 8 at line 1028 of
its C, where ghidra-rs printed `(char *)0x8`.

## Not ported, not run

- **Analysis:** the ARM analyzer's constant flow (the mode of a `bx`/`blx` through a register,
  `ldr pc`, the LR-set calls, the flow overrides, its references to code as constants and
  parameters); the decompiler's jump-table recovery in `analyze` (Function Start Pre Search reads
  `ARM_switch_patterns.xml` since 2026-12-24; Superseded: "and `ARM_switch_patterns.xml`");
  the code an instruction's constant names (Reference analyzer, 54 ranges in Java); the GCC
  exception tables (nothing in the sample); Function ID; DWARF; the purge of external functions.
- **Decompiler:** the facts of an ARM file (`--facts`), the project store, the call fixups
  above, locked prototypes on ARM, a volatile default symbol.
- **Not run:** another ARM binary, a big-endian file, another ARM language (`ARM7_le`, Cortex),
  a file with `$a`/`$t` mapping symbols, C++ code with exception tables. The whole function
  list (286) was not decompiled, only the sample of 100. The x86 bars were run on `m8` only
  (below).
- `rust/README.md`'s "Usage" does not list `elf-xml` yet (this step edits only the status row
  there); `USAGE` in `main.rs` has it.

## Checks

- Decoding: the whole `.text` against `tools/sleigh_ref.cc`, text and p-code, as "ARM, step 1"
  has the commands: 0 differing lines of 136,987 (ARM sweep) and of 159,449 (Thumb sweep).
- Tests: `arm_patterns_read_with_their_context`, `tbb_table_with_its_bound`
  (`analysis/arm.rs`), `plt_slot_of_a_stub` (`lang/arm.rs`); `decomp::inject::tests::errors`
  now asks for the kept error; `default_symbols_of_a_processor_spec` (`sleigh.rs`) reads the
  `<symbol>` attributes.
- x86 decompiler gate: `CORPORA=m8 tools/bars.sh` with this branch's binary and with a build of master `a677e2449d`, the same scripts, reference and prelude: 57 of 57 summary lines equal.
- The `<default_symbols>` of the processor specs of the languages the console takes, by `<symbol>` count: x86.pspec 0 (0 volatile), x86-64.pspec 0 (0 volatile), allegrex.pspec 0 (0 volatile), ARMt.pspec 16 (0 volatile). The x86 gate above was run again with them read (57 of 57 equal); the PSP sample was not rerun.
- The other targets' analysis, `analyze --purges` with this branch's binary and with a build of master
  `a677e2449d`: the same functions and warnings on Debian's arm64 `ls` (436 functions, 22,691
  instructions) and on Debian ports' powerpc `ls` (413, 26,771), the same 30,504 lines on
  `Mercenaries2.analysis.exe`. The PSP sample was not rerun.
