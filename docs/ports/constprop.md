# Constant propagation (ConstantPropagationAnalyzer): x86, x86-64 and AArch64

Branch `w2-constprop`, 2026-12-22: wave 2 item 2 of `../plans/breadth.md` (section 4.2), first
slice, on master since `44f9ab39aa`; second slice, the run in the task queue, on
master since 2026-12-24 (branch `w2-constprop-queue`).
The analyzer follows the constants of a function over its flows and makes the references
they form. `analyze --references` writes ghidra-rs's references, to compare with Java's.

## What was ported

| Java class | here |
|---|---|
| `SymbolicPropogator.flowConstants`, `applyPcode`, `handleFunctionSideEffects`, `makeReference`, `addLoadStoreReference`, `addParamReferences`, `addReturnReferences`, `addStoredReferences` | `Walk::run`, `apply`, `call_effects`, `make`, `access`, `held`, `speculative` |
| `VarnodeContext`: values by byte, suspect constants, symbolic spaces, saved states, `lastSet` | `Val`, `Sp`, `Journal`, `value`, `put`, `add`, `subtract`, `and`, `or`, `extend` |
| `ConstantPropagationContextEvaluator`: `evaluateConstant`, `evaluateReference`, `evaluatePureDataRef` | `plausible`, `make`, `pure_data` |
| `ConstantPropagationAnalyzer`: `added`, `findLocationsRemoveFunctionBodies`, `analyzeSet` | `Analysis::constant_references` |
| `X86Analyzer`: `LEA`, flow references outside memory | `X86` |

All of it is in `rust/ghidra-rs/src/analysis/constprop.rs`. `Language::constant_evaluator` names a
processor's `Evaluator`: `X86` for x86 and x86-64, `Basic` for AArch64, which no Java analyzer
claims. A processor without one keeps the older walk of `analysis/propagate.rs`.

## The run in the task queue

Java's analyzer is an INSTRUCTION_ANALYZER at `REFERENCE_ANALYSIS.before()` x4 = 596. Here it is
`Task::ConstantWalks` of `analysis/driver.rs`, on the processors with an `Evaluator`.

- **What triggers it.** Instructions. After each task of the queue, the instructions it added are
  handed to every instruction analyzer (`told`), so also to this one: once for each batch, not once
  for the program.
- **Which set it gets.** The new instructions. Java's `added` order: the functions whose body meets
  the set (the whole body is walked), then the call destinations and starts of ranges outside a
  body (walked without a bound), then what no walk reached.
- **What a walk may do.** When it makes a call or jump reference to undefined bytes it stops, the
  target is decoded, and the walk starts again (`Seen`): Java decodes in the middle of
  the walk (`evaluateReference`). An address that the walk had looked up before that decode stays
  "no instruction" for it, as the misses in Java's `instructionAtCache` do. Without this rule the
  walk goes on into the new code and marks the SecuROM dispatcher 0x1b7d771 non-returning, which
  costs 48,527 instructions.
- **What it adds back to the queue.** The decoded code: new instructions, so the no-return analyzer
  (302), this one (596) and the Reference analyzer (600) run on it. The computed calls: at 600
  `Task::ComputedCalls` makes the functions behind them (`OperandReferenceAnalyzer` schedules
  "Subroutine References" there), and new functions start the function analyzers. It reads the
  references its instructions have at that moment (`Analysis::call_refs`, every target of a call), so
  a call of an earlier batch that a later walk resolved counts, and one that Repair Flow Damage
  cleared does not.
- **What the walks know.** The purges (500) and the non-returning functions (302) found so far, and
  the call fixups the Call-Fixup Installer (301) has set by then: `factsout::early_fixups`, from
  names of the loader and of thunks. A name from Function ID (799) comes too late.
- **What it feeds.** An indirect call or jump has no computed destination for the other analyzers (the
  no-return analyzer, Repair Flow Damage, Function Start Search) until a walk had it:
  `Analysis::computed_target`, by `Ins::walked`. Code a walk brings has the references of its own
  operands (`Ins::own_refs`), but was not walked. Superseded: one flag for both.
- **After a store.** `Store::apply` computes the purge of the functions it made or changed, and clears
  `walked` on what it edited and on the instructions that flow to a function it made, removed or marked
  (`walk_again`), also through a pointer (`CALL [global]`). The next pass walks every function whose body
  holds one: bodies a store set may share code. References already made stay, as in Java.
- **Thunks and marks of a store.** A `thunk` record sets `thunk_of` (`Analysis::set_thunk`), so the purges, the
  flags and the walks go by it. A function and its thunks have one no-return flag, that of the function at
  the end (FunctionDB.java:1160-1173). An edit and the replay of its record set it with the same function,
  `Analysis::set_noreturn`, for the whole group (`flag_group`), and what refers to any of them gets a new
  body in both. `Project::set_noreturn` writes a `noreturn` record for each function whose mark changed; in a
  store made by hand one record is enough, and the last one for any function of a group holds. The marks of
  the thunks stay in the analysis, because `call_return` derives the override of a call from the mark of the
  address it calls: a call of a thunk marked before it was one keeps its override. Limits: a function that is
  a thunk no more keeps the last flag, where Java's has its own back; a `code` record of a hand-made store
  sees only the marks of the functions it names.
  A thunk of no function and a loop of thunks are errors (FunctionManagerDB.java:301-346). Removing a function
  makes its thunks plain functions (`thunk ... off`; Java removes them too), and a function removed and made
  again gets a record of the thunk its code makes it. `edit clear-false-noreturn` takes a function with its
  thunks: the calls of the thunks are cleared, decoded and their callers fixed up as well, where Java's
  script leaves the CALL_RETURN override on them.

`Task::SlotJumps` keeps only the thunk step, now at 600 (Java's Reference analyzer); the
decode of the slots' targets is the walk's. On the other processors it stays whole, at 596.
`Task::Constants` (After Data's stand-in for the later references) stays: it decodes the targets of
code constants, pointers and address tables. It no longer walks the program again, only code that
no walk had (`walk_new`).

## Not ported

- Java's order inside one batch: two threads take the functions as they come. Here the walks of a
  batch see one state of the program, and what they found is decoded after all of them.
- The code that `disassemble` finds after the queue (targets of code constants, pointers, address
  tables) is walked, but no function analyzer runs on it.
- Superseded (2026-12-23): "Instructions cleared by Repair Flow Damage and decoded again are walked after
  the queue only". What the repair hands to codeDefined (the cleared code that is back, and the
  instructions with a data reference into it) goes to every instruction analyzer again, as in Java. Before,
  one the analyzers had been told of stayed out: code only such a reference reaches was lost, and so was
  a function at a computed call in it. Test: `repaired_code_goes_to_the_analyzers_again`.
- Superseded (2026-12-22): "the walks run once, after the queue"; "functions behind computed calls
  are not made"; "code found after the walks is not walked"; "call fixups do not run".
- The evaluators of the other processors (ARM, MIPS, PowerPC, RISC-V and the rest).
- Signatures of callees (parameters on the stack), operand indexes, the creation of data at a
  reference, a target outside memory that something refers to already (`hasReferencesTo`).
- `Ins` holds one computed target for an instruction and no target outside the image. A call
  through a register to an import, and a reference to the EXTERNAL block of an ELF, are dropped.
- The facts' stack slots and access sizes, which come from the older walk ("The facts").
- `getKnownFlowToAddresses` after a call with an unknown purge. Java files its list under the
  source of a flow, not the target, so it finds only the address the walk began at.

## Against Java 12.3

`tools/ghidra/DumpReferences.java` writes Java's references of every instruction but the direct
flows; `tools/refs-diff.sh <java> <ghidra-rs>` compares source, target and class (RW, DATA, CALL,
JUMP; a PARAM counts as DATA). ghidra-rs got Java's function list with `--functions-from`.
"Before" is master `37ba02980a` with only the dump added.

```sh
ghidra-rs analyze <file> --sla <x86.sla> --functions-from <java entries> --references out.refs
tools/refs-diff.sh java.refs out.refs
```

| sample | Java | both, before | both, after | only ghidra-rs, before | after |
|---|---|---|---|---|---|
| mercs2 (x86 PE) | 225,248 | 202,939 | 210,309 | 19,059 | 18,953 |
| - RW | 98,918 | 91,813 | 93,445 | 3,507 | 3,001 |
| - DATA | 109,945 | 98,466 | 104,194 | 8,707 | 9,230 |
| - CALL | 10,761 | 7,399 | 7,404 | 280 | 149 |
| - JUMP | 5,624 | 5,261 | 5,266 | 6,565 | 6,573 |
| `ls` (x86-64 ELF) | 3,856 | 3,278 | 3,652 | 93 | 80 |
| - RW | 1,909 | 1,743 | 1,855 | 13 | 0 |
| - DATA | 978 | 684 | 946 | 0 | 0 |
| `ls` (AArch64 ELF) | 2,225 | 776 | 1,756 | 2,096 | 2,088 |

What is left on mercs2, mostly not the walk's:

- Only Java, 5,295 RW and 773 DATA to addresses outside the image, and 2,750 calls of imports:
  `Ins` has no place for them.
- Only Java, 4,890 DATA inside the SecuROM sections.
- Only ghidra-rs, 8,315 at instructions Java does not have, and 6,298 jumps at instructions
  it has: cases of switches Java's run did not recover (0x8669b2).
- Only ghidra-rs, DATA of an operand's constant (`[EAX*4+0x16ce1e8]` at 0x4d1626,
  `OR EBP,0xffffff` at 0x81eae3): the decode of the instruction makes them, not the walk.

What got worse on mercs2, 29 references Java has that the older walk had too:

- 14 RW in one run of hash-table inserts (0x4d1276 to 0x4d1c7b), outside every function. Java's
  are those of walks over pieces of this code, as while it is being found (inferred, its run was
  not traced). Here one walk goes through all of it, so
  the slot an earlier insert wrote is known, the probe's branch (0x4d126e) is known taken, and
  the saved fallthrough is dropped as already followed. The same walk started at 0x4d124c,
  0x4d134d or 0x4d1b0d makes exactly Java's three references at each store.
- 13 DATA in the SecuROM sections. Three were traced: `evaluatePureDataRef` refuses the target, as
  on the finished program it is code. 0x1b12e29 (from 0x1b12e01) is inside a function's body;
  0x1b14305 (from 0x1b142d7) and 0x1b42149 (from 0x1b42125) lie in the middle of an instruction
  here and start one in Java. Java's
  reference is probably from before that code was disassembled.
- 2 RW at 0x1ce84d6, not traced.

A body can hold instructions the walk from its entry does not reach: 41 bodies on mercs2, 8,901
instructions, past a jump into a SecuROM thunk (0x76f412: 4,788 instructions, 184 bytes in
Java). They are walked with the code outside functions, which is where Java has them. Superseded:
the first commit left them without a walk, and lost 18 references Java has, 6 of them calls.

New references only ghidra-rs has, 1,079 (1,185 went away). Of the 739 DATA in the SecuROM
sections, 223 point at the start of an instruction in Java's program and 512 at none. 63 are RW
in the game's code; the one traced, 0x6b391e, gets its ECX from a walk of code outside every
function that starts at 0x294e035.

Function counts do not change: mercs2 37,926, and `--purges` is byte for byte the same on `ls`,
two small x86-64 programs, and `ls` for AArch64 (438 of Java's 439), ARM (278, 5 and 8) and
PowerPC (414, 19 and 10).

`--abi-callers` on mercs2 gains two rows and loses none: the calls of 0x4c07be from 0x672e30 and
of 0x4c08b3 from 0x6774c0, both `unknown`, as in Java's list. A third row changes only its reason,
as the function 0x6774c0 now has a caller. Against Java's list: same 56,128 before and 56,130
after, differ 121 both, only Java 126 and 124, only ghidra-rs 758 both.

The decompiler checks (`CORPORA=m8 tools/bars.sh`) print the same 57 lines as master. On mercs2 the
analysis decodes 2,526,871 instructions, 2,507,425 before.

### The run in the queue, against Java 12.3

The tables above are the first slice's. "Before" is that slice, master `44f9ab39aa`; both sides were measured
again on 2026-12-23 with master `cf73193837` merged. The first slice, that master and `fb32d87776` (Mach-O chained
fixups) decode the same on mercs2.
ghidra-rs's own discovery (no function list), entries of functions and starts of instructions:

| sample | Java | both, before | both, after | only Java, before | after | only ghidra-rs, before | after |
|---|---|---|---|---|---|---|---|
| mercs2, functions | 30,411 | 30,107 | 30,252 | 304 | 159 | 397 | 373 |
| mercs2, instructions | 2,408,959 | 2,382,231 | 2,398,248 | 26,728 | 10,711 | 111,647 | 91,045 |
| `ls` x86-64, functions | 176 | 169 | 173 | 7 | 3 | 6 | 6 |
| `ls` x86-64, instructions | 23,282 | 22,834 | 22,834 | 448 | 448 | 18 | 18 |
| `ls` AArch64, functions | 439 | 438 | 439 | 1 | 0 | 0 | 0 |
| `ls` AArch64, instructions | 23,666 | 23,453 | 23,453 | 213 | 213 | 7 | 7 |
| `t1`, `t2`, PIE of both, functions | 88 | 88 | 88 | 0 | 0 | 0 | 0 |

The review fixes (`8781e88e8e`) move only ghidra-rs's extra instructions on mercs2: 91,089.

New in `ls`: 0x115400, 0x115480, 0x115670, 0x117e60; for AArch64: 0x114fc0.

References on mercs2 with Java's function list (both `ls` do not change), "after" with the review fixes
(`8781e88e8e`; superseded: 213,792 in both and 16,677 extra at `e4e034a549`):

| class | both, before | both, after | only ghidra-rs, before | after |
|---|---|---|---|---|
| all | 210,309 | 213,965 | 18,953 | 16,743 |
| RW | 93,445 | 93,484 | 3,001 | 2,887 |
| DATA | 104,194 | 107,632 | 9,230 | 7,138 |
| CALL | 7,404 | 7,448 | 149 | 135 |
| JUMP | 5,266 | 5,401 | 6,573 | 6,583 |

`--facts` of mercs2, records with ghidra-rs's functions (with Java's), at `e4e034a549`; not measured again
after the review fixes:

| record | equal on master, wrong now | wrong on master, equal now |
|---|---|---|
| `func` | 12 (2) | 169 (144) |
| `body` | 1 (0) | 152 (5) |
| `data` | 201 (213) | 2,143 (1,376) |
| `label` | 214 (197) | 1,379 (1,005) |
| `string` | 3 (2) | 14 (12) |
| `undef` | 8 (4) | 41 (23) |
| `tracked` | 1 (0) | 147 (5) |
| `override` | 24 (16) | 32 (23) |
| `comments` | 0 (0) | 2 (0) |

`--abi-callers` of mercs2: verdicts `ok` 18,565 and `violation` 640 do not change. Against Java's
list: same 56,130 before and 56,132 after, differ 121 both, only Java 124 and 122, only ghidra-rs
758 and 743. Five functions lose rows; Java's list has none of them: 0x59f770 (call at 0x5b2405, in
code no longer decoded), 0x73cdc0, 0x73db50, 0x741300 and 0x7413b0 (calls at 0xbd304c to 0xbd3114, not
traced) and two outputs of 0x84af20 (0x620968, 0x6209cb, not traced). 0x741300 and 0x7413b0 get
a row without a call instead, which Java has too. The output row of 0x412ce0 (`ok`) no longer
names `X87#0`, not traced.

What got worse on mercs2:

- One function that Java and the first slice have is missing, 0x1fa79c8 (see the no-return marks below). It is
  back where `w2-plain-parity` is merged (`5f01107feb`).
  Superseded: 8 were (0x5f91b0, 0x82d7f0 and
  others around 0x5f9c80). Code at 0x20fcc0b that Java refuses was decoded here, and a constant in it
  pointed into 0x5f9c80's body. `valid_subroutine` takes the targets in Java's order now
  (PseudoDisassembler.getNextTarget): one inside an instruction of the body is not walked and makes
  the subroutine invalid. Before, the bytes there were decoded over the instruction (`JMP 0x20fcd01`
  into the one at 0x20fccfd).
- Superseded: the no-return marks of 0x2ab0000 and 0x2ab0028, which Java has, were missing. 0x1b950a0 is
  marked before the thunk step (600) makes it a thunk of 0x2ab0000. A thunk has the flag of the function at
  its end (`FunctionDB.isFunctionFlagSet`; `is_noreturn`): a call seen before the thunk was made keeps its
  override, a new one falls through until the end is marked (`find_noreturn`), and gives evidence for it. ELF
  names are marked before anything is disassembled (NoReturnFunctionAnalyzer, a byte analyzer at
  FORMAT_ANALYSIS.before() x3), so before any thunk is made: they are such marks. The purge behind a jump
  (`call_purge`) and the facts ask `is_noreturn` too, and the facts' overrides and the Stack analyzer's walk
  respect `fallthru`. The checks of a possible subroutine go by every mark, not only the names of imports,
  also for the pointers of Create Address Tables and on ARM. 0x1fa79c8, a function of
  Java's, is no longer found with this rule on this branch alone; 0x255f930 and 0x2562450 are. Not traced.
- `func`: superseded: 115 functions had other
  locals (0x784260), as the walk that finds the stack slots kept ESP past a call through a pointer in
  writable memory. Java's Stack analyzer takes no value from there: run alone on 0x784260, with the
  callee's purge set to 8 and with or without its COMPUTED_CALL reference, it makes Java's three locals
  only. `decode_ops` has the rule now (`trusted`; VarnodeContext.java:543-558): 119 `func` records
  became equal and none was lost.
- The repaired code that goes to the analyzers again brings none of the 876 instructions below back: the same
  876 are lost at `8781e88e8e`.
- `label`, `data` and `override`: 876 instructions of Java's and the first slice's, in 70 pieces, most in the SecuROM
  sections. The labels are gone with the code; the overrides are `JMP`s to a function in it.
- `undef` (4) and `string` (2). Not traced.

The first slice's losses, counted before the no-return rule for thunks and not again since: its 19
facts records are all still wrong. Of its 29 references one is back;
the 14 RW from 0x4d1276 on, the 2 RW at 0x1ce84d6 and 12 DATA are still missing. The run in the queue is
not what these lack.

x86-64 facts: 11 of the 14 programs of `tools/elf64-facts.sh` are master's. `cpp2-clang`, `cpp3-clang`, `cpp3-gcc`
and `ls` gain 2, 1, 28 and 19 records equal to Java's. Only `cpp2-clang` loses one, `undef` at 0x10170b: the
padding before 0x101710, a function now, as in Java; not traced. Superseded: "lose no record".
(0x106ff0 of `cpp3-gcc`, called by
`CALL RAX` at 0x11b60e, is a function now, as in Java). ARM (278, 5 and 8), PowerPC (414, 19 and 10) and
the 57 result lines of `CORPORA=m8 tools/bars.sh` do not change.

Time of the plain analysis of mercs2, two runs of each build in turn, on a shared desktop: 92.4 and 87.6 s
before, 128.6 and 130.8 s after (+44%). With Java's function list: 73.4 s and 112.0 s, one run each, so the
added time is there also when no function has to be found. No time by task was taken.

## The facts

`--facts` takes its data references, code constants and computed targets from this pass. Stack
slots and the sizes of data accesses still come from the older walk. (Superseded: "read stack slots
and data accesses from the older walk", without the references.)

A LOAD of another size than a pointer goes into `Ins::rw` and `Ins::load` only, not `Ins::refs`, as
in `decode_ops`. Of the references the Reference analyzer goes by (`Refs`) it joins the reads, as in Java, and
not the destinations (superseded, 2026-12-27: neither). `--references` writes both lists, so it still has the reference. Records equal to
Java's, by `tools/facts-diff.sh`, on mercs2 with ghidra-rs's functions (and with Java's):

| build | equal on master, wrong now | wrong on master, equal now |
|---|---|---|
| every LOAD in `refs` (first commit) | 36 (38) | 4,171 (4,192) |
| only LOADs of a pointer's size | 19 (21) | 4,045 (4,066) |

No `func`, `body`, `comments`, `type` or `tracked` record changes. The 19 are 7 `data`, 2 `string`
and 10 `undef` records. The new references found beside them (0x5efa1d to 0xdf8c01 splits an
`undefined4`, 0x57752d to 0x577960 takes the place of a pointer) are all in Java's list too, which
points to Java making its data first; that order was not traced. The string at 0xbab6b8 has no new reference; its cause is not known.

On x86-64 the facts of 13 of the 14 programs of `tools/elf64-facts.sh` are master's. The other,
`cpp3-gcc`, and `ls` lose no record equal to Java's and gain 7 and 21.
