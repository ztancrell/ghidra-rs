# PowerPC (PowerPC:BE:32:default), step 3

Branch `ppc-s3`, 2026-12-14. Steps 1 and 2 (the `.sla`, the ELF loader's machine, functions by
flow, GCC Exception Handlers, Repair Flow Damage) are in `rust/README.md`, "PowerPC, step 1"
and "PowerPC, step 2". This step brings the decompiler to PowerPC, which is its first
big-endian language, and gives `analyze` the cases of the `bctr` switches from the
decompiler's jump-table recovery, as Java has them.

The sample is the one of step 1: `usr/bin/ls` of Debian ports' `coreutils` 9.12-0.3 for
`powerpc` (sha256 `2aeb7bf1...955191e`; `rust/README.md`, "The sample").

| | before (step 2) | now |
|---|---|---|
| Java 12.3's functions found by `analyze` (of 433) | 406 | 414 |
| only Java | 27 | 19 |
| only ghidra-rs | 7 | 10 |
| identical lines (entry, thunk, body, no-return) | 152 | 159 |
| instructions (Java 31,630) | 26,771 | 31,613 |
| `print C` identical to `decomp_dbg`, 100-function sample | refused (big endian) | 94 of the 99 the reference finishes, 5 loud, 0 silent |
| `print C` identical, every function `analyze` finds (422) | refused | 412 of the 420 the reference finishes, 8 loud, 0 silent |

## What was ported

### The decompiler in a big-endian space

`Arch::new` no longer refuses a big-endian language. The C++ asks `AddrSpace::isBigEndian` at
each place where bytes are counted from the least significant end; every space of a big-endian
language is big endian but the constant space, whose order is the host's (space.cc:369-375,
440-465). Here that question is `Arch::big_endian(space)`, or `Funcdata::be(space)` where no
`Arch` is at hand (`Funcdata::big_endian`, set with `uniq` in `start_processing`), and a
parameter list keeps it as `ParamList::big_endian`. A little-endian language takes the branch it
took before at every one of these places.

| ghidra-rs | C++ | what changes in a big-endian space |
|---|---|---|
| `Varnode::overlap_in` (`varnode.rs`); `vn_overlap` (`coreaction.rs`) | `Varnode::overlap` (varnode.cc:176-229) | the less significant bytes are counted from the end of the range |
| `normalize_read_size`, `normalize_write_size`, `concat_pieces`, `split_pieces`, `guard_call_overlapping_input`, `guard_output_overlap`, `guard_returns_overlapping` (`heritage.rs`) | `Heritage::normalizeReadSize`, `normalizeWriteSize`, `concatPieces`, `splitPieces`, `guardCallOverlappingInput`, `guardOutputOverlap`, `guardReturnsOverlapping` | piece addresses, PIECE input order, SUBPIECE amounts |
| `ParamList::characterize`, `stack_justified`, `justified_contain`, `justified_in`, `check_join` (`fspec.rs`) | `ParamEntry::justifiedContain`, `Address::justifiedContain`, `ParamListStandard::checkJoin`, `Address::isContiguous` | an entry is right justified; the high piece lies at the lower address |
| `AssignAction::Join`, `Consume`, the meta-type filter, `pointermax` (`fspec.rs`) | `MultiSlotAssign`, `ConsumeAs` (their `decode` and `fillinOutputMap`), `MetaTypeFilter`, `ParamListStandard::decode` (modelrules.cc, fspec.cc:1497-1501) | the rules of `ppc_32.cspec`; a big-endian join takes the most significant bytes first (`ParamActive::join_most_sig_first`, read by `build_output_from_trials`) |
| `build_input_from_trials` (was ported), `adjust_input_varnodes`, `param_double` (`coreaction.rs`, `rules/double/mod.rs`) | `FuncCallSpecs::buildInputFromTrials`, `Funcdata::adjustInputVarnodes`, `ActionParamDouble::apply` | truncated parameters; the piece at a split trial's address is the most significant one |
| `join_range`, `merge_sequence`, `combine_input_varnodes` (`funcdata.rs`); `join_replacement` (`subflow.rs`) | `JoinRecord::getEquivalentAddress`, `AddrSpaceManager::renormalizeJoinAddress`, `JoinRecord::mergeSequence`, `Funcdata::combineInputVarnodes` | the bytes of a join run from its first piece |
| `image_value` (`emulate.rs`), used by `EmulateFunction`, the jump-table guards and the snippets; `varnode_props` (`action.rs`) | `EmulatePcodeOp::getLoadImageValue`, `EmulateSnippet::getLoadImageValue`, `Funcdata::fillinReadOnly` | the image is read most significant byte first |
| `build_subpiece`, `RulePullsubMulti`, `RulePullsubIndirect` (`rules/copy.rs`); `left_right` (`rules/bits.rs`); `shorten_extension` (`rules/subpiece.rs`); `RulePiecePathology` (`rules/piece.rs`) | the same rules (ruleaction.cc:798-812, 917, 985, 2051, 4467, 10606) | the address of a truncated varnode |
| `expand_load`, `convert_zext_to_piece` (`rules/typecleanup.rs`) | `RuleExpandLoad`, `RulePieceStructure::convertZextToPiece` | which bytes of the element a LOAD takes |
| `SubvariableFlow::replace_varnode` (`subflow.rs`); `create_var` (`transform.rs`); `build_store`, `build_load` (`lanedivide.rs`) | `SubvariableFlow::getReplacementAddress`, `TransformVar::createReplacement`, `LaneDivide::buildStore`, `buildLoad` | replacement addresses, lane order |
| `test_contiguous_pointers`, `is_addr_tied_contiguous`, `find_copies` (`rules/double/split.rs`); `double_store`, `do_input_join` (`rules/double/mod.rs`) | `SplitVarnode::testContiguousPointers`, `isAddrTiedContiguous`, `findCopies`, `RuleDoubleStore`, `FuncCallSpecs::doInputJoin` | the most significant half comes first |
| `is_read_active`, `gather_varnodes` (`mapstate.rs`); `piece_root`, `gather_pieces` (`merge.rs`; `mark_internal_copies` was ported); `partial_copy_shadow` (`variable.rs`); the join pieces of a local (`namevars.rs`) | `MapState::isReadActive`, `gatherVarnodes`, `PieceNode::findRoot`, `gatherPieces`, `Varnode::partialCopyShadow`, `Scope::addMap` | which PIECE input lies at the lower address |
| the PIECE and SUBPIECE offsets of `infertypes.rs` and `printc.rs`, `isSubpieceCastEndian` (`printc.rs`); `in_constants`, `in_subpieces` (`rules/split.rs`); `opCollapseIndirectsForCopy` (`rules/stackvars.rs`) | `TypeOpPiece::computeByteOffsetForComposite`, `TypeOpSubpiece::computeByteOffsetForComposite`, `CastStrategyC::isSubpieceCastEndian`, `SplitDatatype::buildInConstants`, `buildInSubpieces`, `Funcdata::opCollapseIndirectsForCopy` | byte offsets into a data-type |

Not big endian but needed by `ppc_32.cspec`: the p-code snippet of its call fixup reads
`inst_dest`. A compiled snippet now holds `inst_start`, `inst_next` and `inst_dest` as
placeholders (`ConstTpl::j_start`, `j_next`, `j_flowdest`; `inject.rs`), which `do_injection`
(`flow.rs`) gives the address of the call and the entry of the callee
(`FlowInfo::injectSubFunction`). The sample has no `__get_pc_thunk_lr`, so the fixup is read
and never injected here.

### Stops loudly in a big-endian space

Each of these is reached only on a big-endian language and ends the function with an error
that names it:

- `RuleDoubleLoad` when the most significant bytes of the first LOAD are discarded
  (double.cc:3466-3475: the pointer moves past them);
- `RuleAndStructure` (ruleaction.cc:7633, 7645);
- `SplitDatatype::generateConstants` and `buildOutConcats` (subflow.cc:2430-2452, 2565);
- a SUBPIECE that copies a piece of a stack variable onto itself and would print
  (`stack_piece_self_copy`, `merge.rs`): 8 functions of the sample's program, "A piece copied
  onto itself" below;
- `<join_dual_class>` in a big-endian list, refused when the spec is read (`MultiSlotDualAssign`);
- a locked prototype of a model with `<rule>`s, as before (`ModelRule::assignAddress`).

### Not ported, and silent

These C++ places ask `isBigEndian` and their ports were not read in this step. None is reached
by the sample's `print C` as far as its differences show; on another big-endian program each
can give a wrong result without an error.

- the justification of a locked prototype's storage in a model without rules (`locked.rs`:
  `ParamEntry::getAddrBySlot`, `Address::justifiedContain`) and `FuncCallSpecs::commitNewOutputs`
  (`lateres.rs`);
- `RulePieceStructure` and `SplitDatatype` beyond the two functions above (structured types);
- `StringSequence` and `HeapSequence` (`rules/constseq.rs`: the byte order of a constant copied
  into a string);
- `ParamEntry::resolveOverlap`'s extra checks, `ParamTrial::testShrink`,
  `Heritage::guardOutputOverlapStack`, `TypePointer::calcTruncate`, the bit-field code
  (bitfield.cc, expression.cc), `PreferSplitManager`: not looked for in the port.

### The console and the image

- `ghidra-rs elf-xml <elf> <out.xml>` writes an ELF as `analyze` loads it (a PIE linked at 0
  moved to 0x10000, relocations applied, Java's EXTERNAL block as zeros) as a `<binaryimage>` of arch `<language id>:default`.
  The system's libbfd reads no PowerPC ELF, so this is the image both engines load, as
  `prx-xml` is for the PSP.
- `load file` takes a `<binaryimage>` of arch `PowerPC:BE:32:default:default`
  (`console::PPC_ARCH`), and loads the language with its processor spec (`ppc_32.pspec`,
  `Language::load_sleigh`).

### The switch cases in `analyze`

`hooks::decompiler_switch` (`src/analysis/hooks.rs`) is PowerPC's `switch_table` hook. At a
`bctr` it asks the decompiler for the jump tables of the function (`decomp::jump_tables`:
`Funcdata::start_processing`, which follows the flow and recovers the tables), and the cases
of that jump are followed. This is where Java has them from (Decompiler Switch Analysis:
DecompilerSwitchAnalysisCmd decompiles the function and reads `HighFunction.getJumpTables`).
`lean:` Java's analyzer is a task of its own priority and works on function bodies; the hook
runs when the flow reaches the jump, and takes the function to start at the last FDE at or
before it. The decompiler's architecture is made once per analysis; a function it fails on
is counted in a warning (none on the sample).

## How it is wired

- `src/lang/ppc.rs`, the entry `PPC32BE`: `decompiler: true`, `desc` (the description of
  `ppc.ldefs`), `switch_table: Some(hooks::decompiler_switch)`.
- New files: `tools/ppc-decomp.sh` (the decompiler check), `tools/corpus/ppc-ls100.txt` (the
  sample), `ghidra-rs/tests/data/ppc-be.xml` and `ppc-be-c.txt`.
- Shared files touched: the decompiler sources of the table above; `console.rs` (the arch of a
  `<binaryimage>`, `load_sleigh`), `main.rs` (`elf-xml`, `USAGE`), `analysis.rs` (Superseded: split, the map is in `rust/README.md` "Layout"; the hook's
  state `decomp_switch` and its warning).

## Measurements (2026-12-14)

All on the desktop, with the reference `decomp_dbg` of the main checkout
(`rust/target/decomp-build`, built by `tools/decomp-ref.sh`) and Java 12.3's output of step 1
(`rust/target/ppc-ref/ls.java`).

### Decoding

The whole `.text` against `tools/sleigh_ref.cc`, as in "PowerPC, step 1": 34,248 words,
161,289 lines of text and p-code, identical.

### Analysis against Java 12.3

```sh
OUT=$PWD/target/ppc-ref PROCESSOR=PowerPC:BE:32:default tools/aarch64-ref.sh target/corpus-ppc/x/usr/bin/ls
```

`ls: java 433, ghidra-rs 424, entries in both 414, only java 19, only ghidra-rs 10, identical
lines 159; instructions: java 31630, ghidra-rs 31613`.

Since 2026-12-22 `.plt` is read-only, as in Java, and the decompiler has Java's EXTERNAL block, where a
PLT call stub's pointer leads ([elf-loader.md](elf-loader.md)): the numbers are these again, and so
are those of `print C`. (Superseded: 421 functions and 31,172 instructions without the block.)

The 19 only Java has:

| count | what | cause |
|---|---|---|
| 7 | 0x173f0, 0x291e0, 0x29290, 0x294d0, 0x2b9e0, 0x2fab0, 0x2fc90 | traced: Java makes each "after Shared Return Calls" (`ppc-trace/trace.log`, lines 14565-14577). No `b` names them; a `.got2` pointer does, so the jump Shared Return Calls sees is the computed one of a `bctr`, whose reference the PowerPC address analyzer makes. That analyzer is not ported. Superseded: "the command was not traced" |
| 5 | 0x17360, 0x19070, 0x26980, 0x2f610, 0x31510 | as in step 2: only the `<pattern>` with `after="defined"` matches (`stwu r1; mfspr r0,LR` after a `bl` that does not return); it is not applied |
| 4 | 0x173a0, 0x254b0, 0x2fba0, 0x2fd80 | as in step 2: a pattern pair right after a function Java makes late; the search runs once here |
| 3 | 0x177a0, 0x18c90, 0x1d380 | Java's Subroutine References makes them right after Decompiler Switch Analysis (trace lines 10197-10199): each is called from switch-case code. Every table is recovered here (the hook's warning counts no failure), and ghidra-rs holds 17 instructions fewer than Java. Which ones was not broken down: the repair clears 134 instructions against Java's 50 |

Found now, of step 2's 11 "only reached through a switch": 0x2c260, 0x307d0 and the PLT call
stubs 0x34380, 0x34510, 0x347c0, 0x34850, 0x34e50, 0x34e80.

The 10 only ghidra-rs has (0x16420, 0x17450, 0x197b0, 0x19e50, 0x19f60, 0x1a040, 0x1a2a0 as in
step 2; 0x16a10, 0x31020, 0x31f90 new with the switch code): Java has code at each and no
function. All are made by the Shared Return Calls port, at the target of unconditional `b`s.
What the trace of this step adds, for 0x16420:

- Java has the `b 0x16420` instructions too (0x16774, 0x167b4, 0x16800, 0x16850 and, in
  switch-case code, 0x1ae94, 0x1af84, 0x1b088, 0x1b188), and no instruction at the padding
  before the target, so `checkIfCouldHaveFallThruTo` is not what stops it.
- 0x16260, 0x16340 and 0x16420 are three functions of one shape, 0xdc bytes each. Java makes
  the second one itself in a late run of Shared Return Calls, after the switch code is there
  (trace line 10211), and never the third.
- Not found: which state of Java's scan (the scan set of a run, its cached function before
  and after a source) keeps the jumps to 0x16420 from making a function. The port follows
  SharedReturnAnalysisCmd line by line, so the difference is in what exists when it runs.

### The decompiler against `decomp_dbg`

```sh
DECOMP_REF=<decomp_dbg> tools/ppc-decomp.sh target/corpus-ppc/x/usr/bin/ls tools/corpus/ppc-ls100.txt
DECOMP_REF=<decomp_dbg> tools/ppc-decomp.sh target/corpus-ppc/x/usr/bin/ls      # every function
```

The sample `tools/corpus/ppc-ls100.txt`: 100 of the functions both Java and ghidra-rs find
that are no thunk in Java (no PLT call stub), evenly spaced by address. The prelude maps every
function `analyze` finds, without names.

| | 100-function sample | every function |
|---|---|---|
| the reference finishes | 99 | 420 of 422 |
| identical `print C` | 94 | 412 |
| ghidra-rs stops loudly | 5 | 8 |
| silent difference | 0 | 0 |

The functions the reference does not finish: 0x33760 (in the sample) and 0x33320, both with
`Low-level ERROR: Divide by 0`.

The way there, on the sample: 79 identical at the first run (7 loud, 13 silent); 94 with
`RuleExpandLoad`'s big-endian branch (9 of the 13 silent ones printed `(char)p[1]` for the
reference's `*(char *)(p + 1)`: the first byte of a word is its most significant one), the
PIECE inputs set in slot order, the trial split of `ActionParamDouble` and `RuleDoubleStore`. The 5
that were left differ in one way, and stop loudly now (below).

#### A piece copied onto itself: 8 functions stop loudly

0x1ea60, 0x24e00, 0x2c180, 0x2c260, 0x2eed0, 0x2f080, 0x2f3c0 and 0x2f530 (the sample holds
0x1ea60, 0x24e00, 0x2c180, 0x2eed0 and 0x2f3c0) end with

    Low-level ERROR: big endian: a SUBPIECE copies a piece of a stack variable onto itself and
    would print (Merge::markInternalCopies, merge.cc:1517: no VariablePiece group joins the
    two). The reference has no such copy: it writes the CONCAT of the adjacent pieces at their
    address. Open: which step decides where that whole is written (docs/ports/ppc.md)

Superseded (2026-12-14, the commit after `1993795b66`): until then these 8 printed C that
differed from the reference's, without an error. What they printed, with the numbering of the
variables taken out (0x2f530):

    reference:  xStack_18c = CONCAT44(xStack_18c._0_4_,xStack_18c._4_4_);
    ghidra-rs:  xVar1 = CONCAT44(xStack_18c._0_4_,xStack_18c._4_4_);
                ...
                xStack_18c = xVar1;
                xStack_18c._0_4_ = (xunknown4)((uint8)xStack_18c >> 0x20);
                xStack_18c._4_4_ = (xunknown4)xVar1;

The reference writes the whole of adjacent pieces of a stack variable at their address.
ghidra-rs gives the CONCAT a temporary, copies it to the variable and splits it back onto the
pieces: one more variable, and copies of the pieces onto themselves
(`uStack_408._0_1_ = (char)(uStack_408 >> 0x18);` in 0x1ea60). 0x2eed0 was 828 lines for the
reference's 470.

The guard is `stack_piece_self_copy` (`src/decomp/merge.rs`), called from
`mark_internal_copies` in a big-endian space only. It tests for exactly that last statement: a
SUBPIECE (seen through the right shift that `RuleSubRight` puts under it) that takes bytes of
a variable of the stack and writes them onto those same bytes, and which
`Merge::markInternalCopies` leaves printing because no `VariablePiece`
group joins the two (merge.cc:1517, the SUBPIECE case). That this is the family and nothing
else was counted on the printed C of every function: the reference has no statement of the
form `X._a_b_ = (type)(X >> n)`, with the same `X` on both sides, in any of them, and
ghidra-rs had them in exactly these 8 (1 to 92 per function). Superseded: "the reference
prints such a copy too (3 in 0x2c180)": those 3 lines give a piece another value.

Open, and not chased further: which step of the C++ decides that the whole of the adjacent
pieces is written at their address, so that nothing is copied back onto the pieces. Read side
by side and equal in both byte orders: `Merge::markInternalCopies` and
`Varnode::partialCopyShadow`. `tools/decomp-bisect.sh` on 0x24e00 found the raw p-code
identical at the start of each of the 19 actions it stops at, through the first pass of the
main loop.

### No regression on little endian

- `CORPORA=m8 tools/bars.sh` with this branch's binary and with the binary of master
  `a677e2449d` (built from `git archive`): the same 57 summary lines (49 of them
  `identical 8 / 8` with nothing loud or silent). Run again after the stop for a piece copied
  onto itself, against the 57 lines kept from master's binary: the same.
- `cargo test --release`: 255 passed, 0 failed. `cargo fmt --check` and
  `cargo clippy --release --all-targets -- -D warnings`: clean.

## Tests

- `ppc_big_endian_print_c` (`tests/console.rs`): two hand-made functions from
  `tests/data/ppc-be.xml` with `decomp_dbg`'s C. One returns 8 bytes loaded as two words, one
  returns the low byte of a word it stored on the stack.
- The stop for a piece copied onto itself has no test of its own: the run over every function
  above is its check (8 loud, the 412 others identical).

## What was not run

- One file, C, stripped, no types: no structured data-type reaches the decompiler, so the
  struct and union paths were not exercised on big endian. No other PowerPC file, no
  little-endian or 64-bit PowerPC, no other big-endian language.
- `--facts`, `--decomp-prelude`, `--store`, the MCP server and locked prototypes on PowerPC.
- The decompiler's output was compared with `decomp_dbg` only, not with Java's C.
- `m500` and the other corpora of `bars.sh`; only `m8` ran.

## Noticed

- `decomp_dbg` prints `return CONCAT44(param_1[1],*param_1);` for a function that returns
  `r3:r4` loaded from `p[0]` and `p[1]`: `ActionReturnRecovery::buildReturnOutput` takes the
  trials least significant first and does not read `isJoinMostSigFirst`, which only
  `buildOutputFromTrials` does. ghidra-rs prints the same (`ppc_big_endian_print_c`).
- `rust/README.md`, "Usage", has no line for `elf-xml` (`USAGE` in `main.rs` has it).
- `tools/decomp-bisect.sh` reports a difference at `break start start` on PowerPC: the
  reference prints the ops there, ghidra-rs has none yet. Leaving `start` out of `ACTIONS` works.
- Function ID still runs on PowerPC with the x86 databases, and Create Address Tables still
  reads words little endian (`lean:` in `lang/ppc.rs` and `analysis.rs`), as before.
  Superseded (2026-12-29): "with the x86 databases". Function ID opens the databases that have
  the program's language, as Java does, and none has PowerPC's ([fid64.md](fid64.md)); the
  `lean:` comment in `lang/ppc.rs` still says otherwise.
- `tools/ppc-decomp.sh` leaves `<OUT>/<name>.functions` in place.
