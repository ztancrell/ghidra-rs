# Constant propagation (ConstantPropagationAnalyzer): x86, x86-64 and AArch64

Branch `w2-constprop`, 2026-12-22: wave 2 item 2 of `../plans/breadth.md` (section 4.2), first
slice. The analyzer follows the constants of a function over its flows and makes the references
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

## Not ported

- The run inside the task queue at priority 596. The walks run once, on the finished program, so
  the functions behind their computed calls are not made, and what Java finds while a program is
  still half disassembled is not found.
- The evaluators of the other processors (ARM, MIPS, PowerPC, RISC-V and the rest).
- Signatures of callees (parameters on the stack), operand indexes, the creation of data at a
  reference, a target outside memory that something refers to already (`hasReferencesTo`).
- `Ins` holds one computed target for an instruction and no target outside the image. A call
  through a register to an import, and a reference to the EXTERNAL block of an ELF, are dropped.
- The facts (`--facts`) read stack slots and data accesses from the older walk.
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
| mercs2 (x86 PE) | 225,248 | 202,939 | 210,281 | 19,059 | 18,952 |
| - RW | 98,918 | 91,813 | 93,433 | 3,507 | 3,000 |
| - DATA | 109,945 | 98,466 | 104,184 | 8,707 | 9,230 |
| - CALL | 10,761 | 7,399 | 7,398 | 280 | 149 |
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

What got worse on mercs2, 47 references Java has that the older walk had too:

- 18 between 0x76d000 and 0x770000 (0x76e210): the body ghidra-rs gives the function
  0x76f412 (4,788 instructions, 184 bytes in Java) holds them, but the walk from its entry does
  not reach them, as jumps into SecuROM thunks end its paths. 41 bodies have such instructions,
  8,901 in all. The older pass left them the straight-line fold's references.
- 14 RW elsewhere in the game's code; the six sampled are the first pass of a hash probe loop
  (0x4d127d to 0x16cdf70): the walk knows the loop's condition
  true and takes the branch first; the saved fallthrough of the first pass is then dropped as
  already followed. Java's code does the same on one walk; which of its walks made the reference
  was not traced.
- 13 DATA and 2 RW in the SecuROM sections (0x1b12e01), not traced.

New references only ghidra-rs has, 1,079 (1,186 went away). Of the 739 DATA in the SecuROM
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
analysis decodes 2,526,870 instructions, 2,507,425 before.
