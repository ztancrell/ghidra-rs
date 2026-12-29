# The 22 functions of M500 whose C differs from Java's, by cause

Branch `m3-silent17`, on master `0f7747edaf`. Desktop, 2026-12-27. The row is the fair one of
[plain-parity.md](plain-parity.md): ghidra-rs prints C from its own analysis of mercs2, Java 12.3 from its
own auto-analysis (`rust/target/ghidra-ref-plain`), 408 of the 500 functions of M500 exist in Java.

Before: 386 of 408 identical (5 loud, 17 silent). Now: 388 of 408 (5 loud, 15 silent); 390 after the first
fix, see "After the review" for what the review changed.

## The cause of each

"Facts" means the analysis differs (functions, thunks, references, data, names); "decompiler" means the C
differs with Java's own facts too (the ceiling row, 405 of 408).

| address | kind | first line that differs (Java, then ghidra-rs) | cause | Java or C++ class | group | state |
|---|---|---|---|---|---|---|
| 0x40ff50 | silent | `DAT_0040fb97`, `_DAT_0040fb97` | facts, data: a 4-byte read with another reference (0x40fb98) inside got one byte | `ConstantPropagationContextEvaluator.createData` (java:292-362) | data size | **fixed** |
| 0x5c0a40 | silent | `DAT_00ed9f80 = local_10`, `_DAT_00ed9f80 = local_10` | the same: 0xed9f81 and 0xed9f82 are referenced inside `DAT_00ed9f80` | the same | data size | fixed, then open again: `DAT_00ed9f84` is read with 2 and 4 bytes and 0xed9f87 lies inside; see "After the review" |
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
or the end of the block inside still leaves one undefined byte. For an instruction and the end of the block that is the exception of
`DataUtilities.createData`. A pointer or a string is made later by the Reference analyzer, which clears the sized
data again (`OperandReferenceAnalyzer.clearAllUndefined`, java:890-921): the same single byte, for another reason.
Superseded: "as the exception of `DataUtilities.createData` does in Java" for all of them. The targets inside get
no `data` record (they are offcut).

- `rust/ghidra-rs/src/factsout.rs`, the closure `room` in the data loop of `write`.
- Test: `a_sized_read_keeps_its_size_over_a_reference_inside` (failed before).

Not Java's rule in two cases, marked `lean:` in the code: three sized accesses that overlap in a chain, and
one address read with two sizes (0x4ceea0 above). Both need the order Java walked the accesses in.
Superseded (2026-12-28): "one address read with two sizes" as a case without a rule. Several sizes at one address
have a rule of their own since `93539fc391` and `f269adb85d` ("After the review", "After the second review"); it is
still not the order of Java's walks.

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

## After the review (2026-12-28)

An independent review of `0f7747edaf..5011629bf3` found that the first fix trusted the size kept at an
address, and that size is the last one in the order of the facts, not of Java's walks. Five `data` records
Java has went missing, and nine functions outside M500 moved away from the C printed with Java's facts
(0x5317b0: `DAT_00ed8718` got 8 bytes, Java has 1). Three commits answer it.

- **Several sizes at one address** (`93539fc391`, `factsout.rs`, `Target::sized` and the `lean:` note in the
  data loop). One size seen: as before. Several: the last one seen that ends before the next reference.
  0xb93b78 and 0xdfbc00 (4 and 8 bytes) are `undefined4` with their neighbors, as in Java. Not Java's rule:
  Java keeps the size of the last access its walk reaches.
- **An import's slot inside the size** (the same commit): no sized data over it, with or without a
  reference between.
- **A zero read back from the stack** (`cb132458d1`, `analysis/disasm.rs`, the `load` closure of the fold).
  The 8 bytes at 0xed8718 came from `XOR EBP,EBP`, `MOV [ESP + 0x18],EBP` at 0x5317c2 and a read of that
  slot at 0x53188c: the fold took the 0 as the index of `[EDX + 0xed8718]`. Java's
  `VarnodeContext.getValue` returns null for a constant 0 or -1 loaded from a symbolic space.
  Superseded: "or -1" for every size. Java compares the offset, a 64-bit value, so only an 8-byte -1 is dropped
  ("After the second review").
- The 4 bytes at 0xb6695c came from `REP MOVSD` at 0x9c318f after 1-byte reads at 0x9c314e and 0x9c3170 in
  the same function (0x9c3090); with the rule for several sizes it is 1 byte, as in Java. Why Java's walk
  sizes none of them was not traced.

Tests: `two_sizes_at_one_address_leave_the_reference_behind_them`,
`a_sized_read_does_not_reach_over_an_import_slot`, `a_zero_from_a_stack_slot_sizes_no_data`.

| check, on `cb132458d1` | master `0f7747edaf` | first fix `5011629bf3` | now |
|---|---|---|---|
| `cargo test --release` | 390 passed | 391 | 394 passed, 0 failed, 1 ignored |
| fair, M500 | 386 / 408 (5, 17) | 390 / 408 (5, 13) | 388 / 408 (5, 15) |
| project 12.3 / 12.2, M500 | 266, 262 / 499 | 269, 265 | 268, 264 |
| with Java's facts | 405 / 408, 7 / 7 | the same | the same |
| M8, fair and project | 6 / 7, 2 / 7 | the same | the same |
| fair `data` equal / different / missing / extra | 262,797 / 8,013 / 24,053 / 4,530 | 262,824 / 7,981 / 24,058 / 4,484 | 262,806 / 7,992 / 24,065 / 4,476 |
| fair `func` equal (stack variables) | 29,186 | 29,186 | 29,203 |
| fair `undef` equal / different | 55,813 / 510 | 55,821 / 505 | 55,825 / 501 |
| mercs2 references and purges (`analyze`), one thread against many | | | byte-identical to master's (227,699 and 30,684 lines); one thread the same |
| the 57 m8 bars, fmt, clippy | | | the same as master's; clean |

Of the five records the review named, four are back (0xb93b7c, 0xdfbc04, 0xed871c, 0xb6695d). 0x2175642 is
still missing: 0x2175641 is 4 bytes here and 1 in Java. The instructions that name it (0x1b1d8f4, 0x1b1eb99,
0x1b219bd, 0x1b3cb6b) are in no function body on either side, and only 4-byte accesses are seen here; the
1-byte `MOVZX` at 0x1b1eb99 that Java walks last was not traced.

C outside M500, printed by ghidra-rs on the facts of master, of this build and of Java (`rust/target/m3-silent/cmp`):
129 `data` sizes differ from master's; 90 are Java's now, 32 were Java's before and are not now, 7 are Java's
in neither. Of the 162 functions that use one of those addresses, the reviewer's 19 and a sample of 60 more
were decompiled: 19: 8 better, 0 worse, 11 the same (none that was equal differs); 60: 52 better, 0 worse,
8 the same.

**Lost against the first fix, and open:**

Superseded (second review): three statements of this list. "Java makes that reference, so it has the zero by
another way there": Java makes no reference to address 4 in 0x72fcc0. "The 32 sizes ... the same cause as
0x72fcc0": the 24 tables were lost to the -1 half of the rule and are back; the cause of the others is unknown.
"Both follow from `cb132458d1`": only for the tables and 0x72fcc0. See "After the second review".

- **0x5c0a40** differs again (`_DAT_00ed9f84`): `DAT_00ed9f84` is read with 2 and 4 bytes, 0xed9f87 lies
  inside, and the rule for several sizes takes the 2 that fits; Java has 4. The rule that gives 4 here gives
  4 at 0xb6695c too, where Java has 1: the order of Java's walks decides, and it is not known here.
- **0x72fcc0 was equal on master and differs now** (`&DAT_00000004` in Java, `0x4` here): the reference to
  address 4 came from a zero read back from the stack. Java makes that reference, so it has the zero by
  another way there (not traced).
- **The 32 sizes**: 24 are tables at 0x14153c0 to 0x1427..., 4 bytes in Java and on master, 1 byte now;
  7 records are gone (0x10014944, 0x10014948, 0x1001494c, 0x22d9cd0, 0x427d70, address 4 and 0x2175642).
  Except 0x2175642 they are taken to be the same cause as 0x72fcc0, by the kind of change; not traced.

Both follow from `cb132458d1`. Without it, 0x5317b0 and the eight functions beside it differ from the C with
Java's facts again; with it, 0x72fcc0 differs and the `func` records gain 17. Decided 2026-12-28: the zero rule stays, as Java has it (Superseded: "Which to keep is open").

## After the second review (2026-12-28)

A second independent review of `5011629bf3..8443cad4b2` ran Java 12.3 on the open cases (the references to
each address, from the project of the fair reference). One commit, `f269adb85d`, answers it.

- **-1 read back from the stack** (`analysis/disasm.rs`, the `load` closure). The port dropped all-ones at the
  width of the load. Java tests `lvalue.getOffset() == -1` on a long (`VarnodeContext.java:515-516`); constants
  are stored by byte and put together unsigned (java:700-745, 773-806), so a 4-byte 0xffffffff is a value and
  only an 8-byte -1 is dropped. mercs2's 0x4891e0: `MOV EAX,[0xd29e60]` (the image holds ffffffff),
  `MOV [ESP + 0x20],EAX`, a read of that slot at 0x489c30, `SHL EAX,5`, `FSTP [EAX + 0x14153e0]`; Java has that
  WRITE reference to 0x14153c0. The 24 tables at 0x14153c0 to 0x14273d4 are `undefined4` again.
  Test: `all_ones_in_four_bytes_from_a_stack_slot_is_a_value`.
- **Several sizes, none of which ends before the next reference** (`factsout.rs`, the data loop): the last one
  seen that has room stays, as one size does; it fell to one byte. Java's `createData` never leaves one byte
  there. mercs2's 0x179b800 (4 and 8 bytes, 0x179b801 referenced) is `undefined8` as in Java, and 0x179b801 and
  0x179b804 have no record, as in Java. These three are all the records the fallback changes on mercs2.
  Test: `two_sizes_that_both_reach_over_a_reference_keep_the_last`.
- **0x72fcc0 still differs** (`0x4` here, `&DAT_00000004` in Java), and the zero rule is not the reason Java
  differs from it: Java drops the zero of this function too (`XOR EDI,EDI` at 0x72fd33, `MOV [ESP + 0x14],EDI`
  at 0x72fdc3, the read at 0x72fde1) and makes no reference to address 4 here. Java's two references to
  address 4 are `MOV EDX,dword ptr [EBX]` at 0x1c6f88e and 0x229df32 (functions 0x1c6f4f0 and 0x229db94); the
  symbol they make is what Java's C of 0x72fcc0 prints. Unknown: how EBX is 4 there, and which reference gave
  master its record at address 4.

| check, on `f269adb85d` | master `0f7747edaf` | first fix `5011629bf3` | `cb132458d1` | now |
|---|---|---|---|---|
| fmt, clippy, tests (MacBook) | 390 passed | 391 | 394 | clean; 396 passed, 0 failed, 1 ignored |
| fair, M500 | 386 / 408 (5, 17) | 390 / 408 (5, 13) | 388 / 408 (5, 15) | 388 / 408 (5, 15) |
| project 12.3 / 12.2, M500 | 266, 262 / 499 | 269, 265 | 268, 264 | 268, 264 |
| with Java's facts; M8, fair and project | 405 / 408, 7 / 7; 6 / 7, 2 / 7 | the same | the same | the same |
| fair `data` equal / different / missing / extra | 262,797 / 8,013 / 24,053 / 4,530 | 262,824 / 7,981 / 24,058 / 4,484 | 262,806 / 7,992 / 24,065 / 4,476 | 262,831 / 7,967 / 24,065 / 4,475 |
| fair `func` equal; `undef` equal / different | 29,186; 55,813 / 510 | 29,186; 55,821 / 505 | 29,203; 55,825 / 501 | 29,203; 55,825 / 501 |
| `data` sizes changed against master: Java's now / Java's before / neither | | | 129: 90 / 32 / 7 | 107: 92 / 8 / 7 |
| mercs2 references and purges (`analyze`) | | | as master's | as master's (227,699 and 30,684 lines) |
| the 57 m8 bars | | | as master's | as master's |

No function of the six rows moved against `cb132458d1`. Against master the fair row gains 0x40ff50, 0x5cdfe0 and
0x5dce80 and loses 0x72fcc0; the project rows gain 0x5cdfe0 and 0x5dce80 and lose none. Of the 79 functions
outside M500 (the same 19 and 60): 8 and 52 better than master, none worse, 11 and 8 the same; one moved
against `cb132458d1`, 0x516140, from 4 different lines to none.

**Still away from Java, cause unknown:**

- Eight of the 32 sizes: no record at 0x10014944, 0x10014948, 0x1001494c, 0x22d9cd0, 0x427d70, address 4 and
  0x2175642, and 0x2175641 is 4 bytes (1 in Java). Master had each of them. In Java 0x22d9cd0 and 0x427d70 are
  DATA references of the operand (`MOV DL,byte ptr [EDX + 0x22d9cd0]` at 0x1ce4f59, `[EDX + 0x427d70]` at
  0x23de70d), and 0x10014944 has two direct writes (0x22e156f, 0x23386a3) and `[ECX*0x8 + 0x10014944]`. Why
  there is no record here once the zero is dropped was not traced.
- The 7 in neither: 0x240cc7c, 0x240cca0, 0x240ccc4, 0x240cce4 and 0x911abc have no record (1 byte in Java,
  4 on master); 0xd88e90 is 4 bytes (8 in Java) and 0xed9f84 is 2 (4 in Java, so 0x5c0a40 still differs): the
  order of Java's walks.
- **Other processors**, `analyze --references` and `--purges` against a build of master, on the `ls` of arm64,
  armhf, mips, mipsel, mips64el, ppc, ppc64, ppc64el and riscv64, `elf64` t1, t1-pie and t2, and `riscv`
  hello-go, t32.so and t64.so: the purges and the Function Start Search counts are the same on all; the
  references differ on two.
  - armhf `ls` loses `000182aa 00040118`, a reference Java makes (DATA, by the ARM constant reference
    analyzer). The index of `ldr.w r2,[r3,#0xc0]` there comes through `ands` and `lsrs #31` from values that
    include a read of `[sp,#0x1c]`. Which value Java has there is unknown.
  - `riscv/hello-go` loses 12 references. Java 12.3 (a fresh import, default analysis) makes nine of them, as
    DATA references (from 0x350b6, 0x3f7e6, 0x3f810, 0x3f8b2, 0x3f8cc, 0x3f94c, 0x3f966, 0x4888c and 0x59030),
    and not the other three (0x22420 to 0x168ad8 and 0x168ae0, 0x3e700 to 0x160668).
  - Both are the zero half of the rule, as master has them and the -1 fix does not bring them back. In Java
    all ten are DATA references, not READ or WRITE, so Java does not get them from a known index; from what it
    does get them is unknown. Tried and taken out: a dropped zero as a symbol of its own, as the register an
    unknown value is put in gets a space of its own (`VarnodeContext.putValue`, java:966-978). It changed no
    reference of these two binaries and no `data` count of mercs2.
