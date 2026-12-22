# Constant propagation (ConstantPropagationAnalyzer): x86, x86-64 and AArch64

Branch `w2-constprop`, 2026-12-22: wave 2 item 2 of `../plans/breadth.md` (section 4.2), first
slice, on master since `295fcdad1c`; second slice on `w2-constprop-queue`, the run in the task queue.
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
  (`walk_again`). The next pass walks them; references already made stay, as in Java.

`Task::SlotJumps` keeps only the thunk step, now at 600 (Java's Reference analyzer); the
decode of the slots' targets is the walk's. On the other processors it stays whole, at 596.
`Task::Constants` (After Data's stand-in for the later references) stays: it decodes the targets of
code constants, pointers and address tables. It no longer walks the program again, only code that
no walk had (`walk_new`).

## Not ported

- Java's order inside one batch: two threads take the functions as they come. Here the walks of a
  batch see one state of the program, and what they found is decoded after all of them.
- The code that `disassemble` finds after the queue (targets of code constants, pointers, address
  tables) is walked, but no function analyzer runs on it. Instructions cleared by Repair Flow
  Damage and decoded again are walked after the queue only.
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
"Before" is master `32bf6ca49b` with only the dump added.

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

The tables above are the first slice's. "Before" is that slice, master `295fcdad1c`.
ghidra-rs's own discovery (no function list), entries of functions and starts of instructions:

| sample | Java | both, before | both, after | only Java, before | after | only ghidra-rs, before | after |
|---|---|---|---|---|---|---|---|
| mercs2, functions | 30,411 | 30,107 | 30,242 | 304 | 169 | 397 | 429 |
| mercs2, instructions | 2,408,959 | 2,382,231 | 2,397,022 | 26,728 | 11,937 | 111,647 | 111,963 |
| `ls` x86-64, functions | 176 | 169 | 173 | 7 | 3 | 6 | 6 |
| `ls` x86-64, instructions | 23,282 | 22,834 | 22,834 | 448 | 448 | 18 | 18 |
| `ls` AArch64, functions | 439 | 438 | 439 | 1 | 0 | 0 | 0 |
| `ls` AArch64, instructions | 23,666 | 23,453 | 23,453 | 213 | 213 | 7 | 7 |
| `t1`, `t2`, PIE of both, functions | 88 | 88 | 88 | 0 | 0 | 0 | 0 |

New in `ls`: 0x115400, 0x115480, 0x115670, 0x117e60; for AArch64: 0x114fc0.

References on mercs2 with Java's function list (both `ls` do not change):

| class | both, before | both, after | only ghidra-rs, before | after |
|---|---|---|---|---|
| all | 210,309 | 213,689 | 18,953 | 18,995 |
| RW | 93,445 | 93,486 | 3,001 | 3,045 |
| DATA | 104,194 | 107,370 | 9,230 | 9,161 |
| CALL | 7,404 | 7,443 | 149 | 160 |
| JUMP | 5,266 | 5,390 | 6,573 | 6,629 |

`--facts` of mercs2, records with ghidra-rs's functions (with Java's):

| record | equal on master, wrong now | wrong on master, equal now |
|---|---|---|
| `func` | 132 (118) | 159 (138) |
| `body` | 5 (0) | 148 (8) |
| `data` | 293 (289) | 1,708 (989) |
| `label` | 288 (264) | 1,258 (938) |
| `string` | 3 (5) | 3 (3) |
| `undef` | 36 (6) | 20 (11) |
| `tracked` | 6 (0) | 145 (7) |
| `override` | 24 (23) | 28 (21) |

`--abi-callers` of mercs2: verdicts `ok` 18,565 and `violation` 640 do not change. Against Java's
list: same 56,130 before and 56,132 after, differ 121 both, only Java 124 and 122, only ghidra-rs
758 and 745. Five functions lose rows; Java's list has none of them: 0x59f770 (call at 0x5b2405, in
code no longer decoded), 0x73cdc0, 0x73db50, 0x741300 and 0x7413b0 (calls at 0xbd304c to 0xbd3114, not
traced) and two outputs of 0x84af20 (0x620968, 0x6209cb, not traced). 0x741300 and 0x7413b0 get
a row without a call instead, which Java has too. The output row of 0x412ce0 (`ok`) no longer
names `X87#0`, not traced.

What got worse on mercs2:

- 8 functions that Java and the first slice have: 0x444b10, 0x506940, 0x5f91b0, 0x5f92a0, 0x605d40,
  0x82d7f0, 0x82d870, 0x2566940. Traced for the group around 0x5f9c80, which only the pointer at
  0xbbb738 brings: `valid_subroutine` refuses it, as a DATA reference from 0x20fcc3d points into an
  instruction there (0x5f9da5). That reference comes from code at 0x20fcc0b, which is decoded here
  through the DATA reference 0x20fca71 and not in Java, which has the same reference. Why Java
  does not decode it is not known.
- 0x255f930, which the first version of the queue had. Not traced.
- 32 more functions only ghidra-rs has, 16 of them in 0x25xxxxx. Not traced.
- The no-return marks of 0x2ab0000 and 0x2ab0028, which Java has. 0x1b950a0 is marked before the
  thunk step (600) makes it a thunk of 0x2ab0000. Java's order was not traced.
- `func`, 114 of the 118: other locals, mostly more of them. Traced for 0x784260: it calls
  0x77c370 through a register, and the purge of 0x77c370 is now known (8, as in Java; unknown before),
  so the older walk that finds
  the stack slots keeps ESP past the call. Java has no locals after it. By its source, the
  stack analyzer's evaluator does not read a pointer more than 4,096 bytes away
  (`ContextEvaluatorAdapter.allowAccess` is false, `VarnodeContext` line 555), so it would not know
  the callee; that was read, not traced. Three others (0x646940, 0x82d7f0, 0x82d870) lose
  their purge, cause unknown, and 0x7fabd0 has a local of 4 bytes in place of 1.
- `label`, `data` and `override`: 1,300 instructions in the lost pieces, most in the SecuROM sections
  (0x1b4602e, 0x1b19da3 to 0x1b19e3d). The labels are gone with the code; the 23 overrides are
  `JMP`s to a function in it. Of the 23 references that brought the pieces, 18 are still made
  (0x1b34e90 to 0x1b77f7d) and their target is not decoded; the check that refuses them was not traced.
- `undef` (6) and `string` (5), such as 0xbdf893 and 0xbdf884: strings one or more bytes longer
  than Java's. Not traced.

The first slice's losses: its 19 facts records are all still wrong. Of its 29 references one is back;
the 14 RW from 0x4d1276 on, the 2 RW at 0x1ce84d6 and 12 DATA are still missing. The run in the queue is
not what these lack.

x86-64 facts: 12 of the 14 programs of `tools/elf64-facts.sh` are master's. `cpp2-clang`, `cpp3-gcc` and
`ls` lose no record equal to Java's and gain 2, 28 and 19 (0x106ff0 of `cpp3-gcc`, called by
`CALL RAX` at 0x11b60e, is a function now, as in Java). ARM (278, 5 and 8), PowerPC (414, 19 and 10) and
the 57 result lines of `CORPORA=m8 tools/bars.sh` do not change.

Time of the plain analysis of mercs2: 85.3 s before, 132.2 s after, builds without trace code, on a
shared desktop.

## The facts

`--facts` takes its data references, code constants and computed targets from this pass. Stack
slots and the sizes of data accesses still come from the older walk. (Superseded: "read stack slots
and data accesses from the older walk", without the references.)

A LOAD of another size than a pointer goes into `Ins::rw` and `Ins::load` only, not `Ins::refs`, as
in `decode_ops`. `--references` writes both lists, so it still has the reference. Records equal to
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
