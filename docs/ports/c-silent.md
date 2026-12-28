# The 22 functions of M500 whose C differs from Java's, by cause

Branch `m3-silent17`, on master `0f7747edaf`. Desktop, 2026-12-27. The row is the fair one of
[plain-parity.md](plain-parity.md): ghidra-rs prints C from its own analysis of mercs2, Java 12.3 from its
own auto-analysis (`rust/target/ghidra-ref-plain`), 408 of the 500 functions of M500 exist in Java.

Before: 386 of 408 identical (5 loud, 17 silent). Now: 390 of 408 (5 loud, 13 silent).

## The cause of each

"Facts" means the analysis differs (functions, thunks, references, data, names); "decompiler" means the C
differs with Java's own facts too (the ceiling row, 405 of 408).

| address | kind | first line that differs (Java, then ghidra-rs) | cause | Java or C++ class | group | state |
|---|---|---|---|---|---|---|
| 0x40ff50 | silent | `DAT_0040fb97`, `_DAT_0040fb97` | facts, data: a 4-byte read with another reference (0x40fb98) inside got one byte | `ConstantPropagationContextEvaluator.createData` (java:292-362) | data size | **fixed** |
| 0x5c0a40 | silent | `DAT_00ed9f80 = local_10`, `_DAT_00ed9f80 = local_10` | the same: 0xed9f81 and 0xed9f82 are referenced inside `DAT_00ed9f80` | the same | data size | **fixed** |
| 0x5cdfe0 | silent | `DAT_00df8c00`, `_DAT_00df8c00` | the same: 0xdf8c01 inside `DAT_00df8c00` | the same | data size | **fixed** |
| 0x5dce80 | silent | `DAT_00df8c00`, `_DAT_00df8c00` | the same | the same | data size | **fixed** |
| 0x4ceea0 | silent | `DAT_012466ac = DAT_012466ac & uVar5`, `DAT_012466ac._0_2_ = ...` | facts, data, two causes. `DAT_012466ac` is 2 bytes in Java and 4 here: seven instructions name it, six with 2 bytes and `MOV EDX,[0x12466ac]` at 0x5eb01a with 4; Java's last `createData` was a 2-byte one, here the 4-byte one comes last (which walk brings it last was not found). And `PUSH 0x24d45f9` at 0x4d618e has a reference and `DAT_024d45f9` in Java, none here | `createData` (the last access wins at one address); the reference of the pushed constant was not traced to a class | data size | open |
| 0x4ec930 | silent | `(&DAT_00ed2900)[iVar1]`, `*(undefined4 *)(&DAT_00ed2900 + iVar1 * 4)` | facts, data: `DAT_00ed2900` is 4 bytes in Java, 1 here. `XOR EAX,EAX` at 0x6cf61e, then `MOV [EAX*4 + 0xed2900],EBX` at 0x6cf637 stores 4 bytes there with EAX 0. That code is in no function body, in Java or here, and outside bodies only direct accesses are sized here (the `lean:` note at the instruction loop of `factsout.rs`) | `ConstantPropagationAnalyzer.analyzeSet`, `SymbolicPropogator` | data size | open: needs Java's flow starts outside functions |
| 0x40ad80 | silent | `undefined1 local_res0`, `undefined1 uStack00000000` | facts, function body: Java's body is `40ad80-40ad8a` and `730ce0-730d10`, here `40ad80-40ad8a` only (both label 0x730ce0 `LAB_00730ce0`), so the stack reference in the far chunk is missing | `CreateFunctionCmd` (the body follows the jump) | function bodies | left: function creation is the thunks agent's |
| 0x4324b0 | silent | `int *local_c`, `int *piStack_c` | facts, stack variables: Java has `local_c`, `local_14` and more, here they are missing or elsewhere. Traced before (README, "The zero read from memory, and the two open groups traced"): a call through a register that holds an import's slot | `NewFunctionStackAnalysisCmd`, `SymbolicPropogator` | stack variables | open |
| 0x53dcf0 | silent | `undefined4 *local_130`, `undefined4 *puStack_130` | facts, stack variables: Java has ten more 4-byte variables from `local_13c` up. The names, purges and no-return marks of every direct callee are equal; the function makes 10 calls through a register or a pointer | the same | stack variables | open, not traced to the instruction |
| 0x6b21e0 | silent | `undefined2 local_15a`, `undefined2 uStack_15a` | facts, stack variables: Java has `local_15a` (2 bytes) and `local_48`, here `local_15c`, `local_158`, `local_154` (4 bytes each) instead. Direct callees equal; 5 calls through a register or a pointer | the same | stack variables | open, not traced to the instruction |
| 0x6c3cb0 | silent | `int iStack_c4`, `int local_c4` | facts, stack variables: `LEA ESI,[ESP + 0x14]` at 0x6c3e2f makes `local_c4` here and nothing in Java, though both make `local_c5` from `CMP byte ptr [ESP + 0x13],0` three instructions before. No call through a register comes before it | `NewFunctionStackAnalysisCmd.defineFuncVariable` | stack variables | unknown |
| 0x48cc40 | silent | `void FUN_0048cc40(void)`, `void thunk_FUN_02566b90(void)` | facts, thunks: a `JMP [slot]` function Java keeps plain with the SecuROM stub in its body | `OperandReferenceAnalyzer` (java:293-315), `CreateThunkFunctionCmd` | thunks | left: the thunks agent's (`w2-thunks`) |
| 0x4919f0 | silent | `FUN_0048cc40(...)`, `thunk_FUN_02566b90(...)` | the caller of 0x48cc40 | the same | thunks | left |
| 0x53c140 | silent | `void FUN_0053c140(void)`, `void thunk_FUN_02568e70(void)` | as 0x48cc40 | the same | thunks | left |
| 0x5d58c0 | silent | `FUN_006b3010()`, `thunk_FUN_004ea2a0()` | facts, thunks: 0x6b3010 is one direct jump the facts name a thunk; Java's function there is none | `CreateThunkFunctionCmd.getReferencedFunction` | thunks | left |
| 0x42c340 | silent | `&PTR_DAT_00b5b030`, `hkpAllCdPointCollector::vftable` | facts, functions: the word at 0xb5b030 is 0x4242a0. Java has no code there (`DAT_004242a0`), so `RttiUtil.getVfTableCount` counts no entry and Java makes no vftable (622 `vftable` symbols in Java, 624 here). Here 0x4242a0 is a function (`4242a0-424328`) | `RttiUtil.getVfTableCount` (the rule is ported; the function is the difference) | functions only ghidra-rs makes | left: function creation |
| 0x442c90 | silent | `func_0x00445750(param_2)`, `FUN_00445750(param_2)` | facts, functions: here 0x445750 is a function (`445750-445862`); Java's listing is undefined there | `ClearFlowAndRepairCmd` | functions only ghidra-rs makes | left: function creation |
| 0x4098c0 | loud | `a piece of a union (getExactPiece): not implemented in ghidra-rs yet` | decompiler | `TypeUnion`, `Funcdata::getExactPiece` (C++) | not implemented | open |
| 0x60e680 | loud | `type propagation into an array, struct, union or enum (downChain): not implemented in ghidra-rs yet` | decompiler | `TypeOpPtrsub`, `Datatype::downChain` (C++) | not implemented | open |
| 0x75f610 | loud | `facts: the function at 0x75f610 are not derived` | facts, names: Function ID gives it a C++ name in Java (`GRefCountBaseImpl::GRefCountBaseImpl`). Loud with Java's facts too (`a prototype with only its inputs or only its output`), so the name alone does not finish it | `FidAnalyzer`, `DemangledFunction.applyTo` | Function ID names | open |
| 0x75ff90 | loud | the same message, 0x75ff90 | the same (`GMatrix2D::GetXScale`) | the same | Function ID names | open |
| 0x7a54b0 | loud | the same message, for its callee 0x75fcb0 | the same, in a callee | the same | Function ID names | open |

By group: data size 6 (4 fixed), stack variables 4, thunks 4, functions only ghidra-rs makes 2, function
bodies 1, Function ID names 3 (loud), not implemented in the decompiler 2 (loud).

## The fix: sized data over a reference inside

`createData` asks only whether the data that starts at the address is undefined, and makes the sized data
with `CLEAR_ALL_UNDEFINED_CONFLICT_DATA`: undefined data that starts inside is cleared, and a later
`createData` at an address inside finds no data starting there (`getDataAt` is null) and does nothing. So
with two overlapping accesses the lower address has the data whatever the order.

The facts gave a sized `DAT_` one byte as soon as any reference target lay inside it. Now the size holds
when everything inside is a plain reference; an instruction, a data type (a pointer, a string, a vftable)
or the end of the block inside still leaves one undefined byte, as the exception of
`DataUtilities.createData` does in Java. The targets inside get no `data` record (they are offcut).

- `rust/ghidra-rs/src/factsout.rs`, the closure `room` in the data loop of `write`.
- Test: `a_sized_read_keeps_its_size_over_a_reference_inside` (failed before).

Not Java's rule in two cases, marked `lean:` in the code: three sized accesses that overlap in a chain, and
one address read with two sizes (0x4ceea0 above). Both need the order Java walked the accesses in.

## Results

Desktop, `heavy-run`, on `65baee9669` against master `0f7747edaf` (the "before" numbers are the last
measurement of this row, `mf3/final.out` on `8234b74587`; master differs from it by docs only).

| check | before | now |
|---|---|---|
| `cargo fmt --check`, `cargo clippy --release --all-targets -- -D warnings` | clean | clean |
| `cargo test --release` | 390 passed, 0 failed, 1 ignored | 391 passed, 0 failed, 1 ignored |
| fair, M500 | 386 / 408 (loud 5, silent 17) | 390 / 408 (loud 5, silent 13) |
| fair, M8 | 6 / 7 (loud 0, silent 1) | 6 / 7 (loud 0, silent 1) |
| against the project (12.3), M500 | 266 / 499 (loud 96, silent 137) | 269 / 499 (loud 96, silent 134) |
| against the project (12.2), M500 | 262 / 499 (loud 96, silent 141) | 265 / 499 (loud 96, silent 138) |
| against the project, M8 (12.3 and 12.2) | 2 / 7 (loud 0, silent 5) | 2 / 7 (loud 0, silent 5) |
| with Java's facts, M500 and M8 | 405 / 408, 7 / 7 | 405 / 408 (loud 3: 0x4098c0, 0x60e680, 0x75f610), 7 / 7 |
| fair facts, `data` equal / different / missing / extra | 262,797 / 8,013 / 24,053 / 4,530 | 262,824 / 7,981 / 24,058 / 4,484 |
| fair facts, `undef` equal / different | 55,813 / 510 | 55,821 / 505 |
| fair facts, `func` equal | 29,186 | 29,186 |
| the 57 m8 bars | as master | the same 57 lines as `rust/target/bars/master.out` |

Gained: 0x40ff50, 0x5c0a40, 0x5cdfe0, 0x5dce80 on the fair row; 0x5c0a40, 0x5cdfe0, 0x5dce80 on both
project rows. No function went from equal to different on any of the six rows.

Not run: mercs2's function counts (30,353 / 58 / 331) and the references, as the analysis did not change
(only `factsout.rs`). Which `data` records make up the 5 more missing ones was not looked at.


## Silent differences that could be detected

- **A function body that is one direct jump, named a thunk by the facts while `thunk_of` says it is none**
  (0x5d58c0): the analysis already counts these ("thunks disagree"); the facts could mark the callers
  not derived. Not done: it is a thunk question and belongs with `w2-thunks`.
- **A sized access through a register outside every function body** (0x4ec930): the facts know which
  instructions lie outside bodies and index memory with a register, so the data symbols at those bases
  could be marked not derived. Not done: it would turn many equal functions loud.
- The stack-variable group has no general sign: the facts cannot tell that Java's walk saw another depth.
