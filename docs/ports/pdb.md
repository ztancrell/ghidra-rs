# PDB files

`analyze` reads the Microsoft PDB of a 32-bit Windows program and applies it as Java's "PDB
Universal" analyzer does: names, functions, prototypes, types and typed data, in the facts
(`--facts`) and in the printed C, for 32 and 64 bits. Superseded: "Of a 64-bit program's PDB it takes the functions,
their names and which of them do not return". Branch `w5-pdb` (2026-12-28), merged to master (Superseded: "not merged").
The reference is Java 12.3 headless, with its default options.

## Use

```
ghidra-rs analyze <pe> [--pdb <file>] --facts <out>
ghidra-rs pdb <pdb> <out>        # the records of a PDB file, as text
```

- Without `--pdb`, the PDB beside the program is taken when the GUID and the age are those of the
  program's CodeView entry (`RSDS`). Names tried: the one in the entry, `<program>.pdb`, and the
  program's name with `.pdb` for its extension. There is no other search, and none over a network.
  When the first that matches is damaged the program is analyzed without a PDB, as in Java
  (`PdbPlugin.java:259`).
- `--pdb <file>` applies that file. When it is another program's, a warning says so, and that it was
  applied because it was named.
- `GHIDRA_RS_PDB_DUMP=<out>` writes what was applied, in the form of `tools/ghidra/DumpPdb.java`.
- Only `analyze` takes a PDB: not `edit`, `export` or the MCP server. With `--store` the PDB beside the
  program is not loaded, and a line says so; `--pdb` with `--store` is an error. The edits of a store replay on
  the analysis they were made on, and `edit` has no PDB.
- `--functions` and `--decomp-prelude` have the PDB's names, with their namespaces.

## How it works

1. `pdb/msf.rs` opens the container, `pdb/mod.rs` the streams in it, `pdb/types.rs` and
   `pdb/symbols.rs` the records. The identity is read and compared before the rest.
2. `pdb/program.rs` (`apply`) makes data types in the archive of the `.gdt` reader, and lists of
   functions and data by address. The types are made in phases, each a loop over the records, as Java's
   `MultiphaseDataTypeResolver` has it:
   - `Records::read`: what the records say; a forward reference and its definition become one;
   - `Types::name_all`: every class, structure, union and enumeration has its id and name. Two of one name
     with other contents are `State` and `State.conflict`;
   - `Types::make_all`: pointers, arrays and function definitions, from the ids of the types they lead to;
   - `Types::fill_all`: the members, each structure after those it holds by value. `pdb/layout.rs` lays them out.

   Superseded: until `2a5da37760` one recursion made each type with all it leads to. A pointer to a
   structure still in progress became `undefined`, two types of one name overwrote each other, and chains of
   more than 200 types were cut.
3. `pdb/applied.rs` finds the file (`find`) and turns the result into names, signatures and type
   records (`Applied`), which the program's image carries (`Image::pdb`).
4. The function search starts at the PDB's functions too; `factsout.rs` writes the names,
   prototypes with their call fixups (`<inject>`), and types; `load facts` gives them to the decompiler.

**With RTTI.** A program can have both ([rtti.md](rtti.md)). In Java the PDB analyzer comes first (priority
101), then the RTTI analyzer (599), then the demangler (897).

- **Data**: the RTTI analyzer clears what is in its way (`DataApplyOptions.clearDefinedData`), so its type stays
  and typed data of the PDB under it goes; that data keeps its name. What the code read there sizes nothing, as the
  PDB's type still lay there when constant propagation (596) ran: a single undefined byte is left.
- **Names**: the RTTI analyzer makes its own symbol the primary one, and the demangler then the one of a mangled
  public symbol (`DemangledVariable.applyTo` always does): ``Api::`vftable'`` and not `Api::vftable`, also where a
  global or a C symbol has the same address. Without a mangled symbol the RTTI analyzer's name stays, but for two:
  - the zero word behind a vftable, where the analyzer makes a pointer and no symbol: any name of the PDB stays;
  - a type descriptor whose name in the PDB is in the namespace of the class (``Root::`RTTI Type Descriptor'``).
    ``Root `RTTI Type Descriptor'``, with a space, is no such name, and the analyzer's wins.
- **Pointers** to RTTI data are named after the name it ends with: ``PTR_`vftable'_004021f4``.
- Seen in Java 12.3 on `rtti`, a program for this (`tools/corpus/pdb/rtti.cpp`; `rtti.sed` moves some of its symbols
  onto RTTI data, which no C++ source does). All 59 records of `.rdata` and `.data` have Java's name, size and type
  but one, a pointer that Java names `.rdata$h`: the PDB's section groups (`S_COFFGROUP`) are not ported. Java has
  two more, the debug directory and what it points to (see "What differs"). 18 of 19 functions print Java's C; the
  other has `shape::Box` in the name of a pointer, for Java's `shape__Box`. Superseded: until then the names were
  read from Java's source only, and a C symbol, a global or a constant at RTTI data gave another name than Java's.
- What is left out: where RTTI structures overlap, the PDB's type under one that a later one took away stays; Java
  had cleared it (`under_rtti` in `factsout.rs`). Not seen in a program.
  Two mangled public symbols at one address, as where the linker folds two equal vftables: only the first is used
  (`Data::mangled` in `pdb/program.rs`). By Java's source it applies each, and the last one that demangles to a new
  name is the primary one. Not seen in a program.

## Limits

A PDB cannot make more than its size stands for. What a limit cuts is counted and reported
(`<n> skipped: ...`), and the rest is applied.

| limit | value | where |
|---|---|---|
| bytes read from all streams together | twice the file | `pdb/msf.rs` |
| modules of one stream | the first | `pdb/mod.rs` |
| members and padding of all structures | 1,000,000 and a quarter of the bytes of the type records | `Room` in `pdb/program.rs` |
| parameters of all function types | 1,000,000 and the bytes of the type records | the same |
| text of made names | 16 MB and 4 times the type records; one name 4,096 characters, then a hash | the same, `MADE_NAME` |
| pointers and arrays in one another | 64 | `NEST` |
| text of the types in the facts | 64 MB and 16 times the file | `pdb/applied.rs` |

No limit is on how many structures lead to one another or hold one another. No limit was reached on the
samples below.

## What is ported

Paths under `Ghidra/Features/PDB/src/main/java/ghidra/app/util/`:

| Rust | Java |
|---|---|
| `pdb/msf.rs` | `bin/format/pdb2/pdbreader/msf/AbstractMsf.java:342`, both page formats |
| `pdb/mod.rs` | `AbstractPdb.java:171`, `PdbDebugInfo.java:115`, the global, public and module symbol streams, sections, OMAP, C13 lines |
| `pdb/types.rs`, `pdb/symbols.rs` | the records of `pdbreader/type` and `pdbreader/symbol` as enums, not class by class |
| `pdb/program.rs` | `pdb/pdbapplicator/DefaultPdbApplicator.java`: types (`:496`), publics (`:1774`), globals (`:1831`), typedefs (`:1921`), modules (`:1735`); `ComplexTypeMapper.java:68`; `MultiphaseDataTypeResolver.java`; the `*TypeApplier` and `*SymbolApplier` classes |
| `pdb/layout.rs` | `DefaultCompositeMember.java:1352`, and `CppCompositeType.java:39` with the default layout (members only) |
| `pdb/applied.rs` | `PdbAnalyzerCommon.java:123` (`findPdb`), `SameDirSymbolStore.java:151`, `SymbolFileInfo.java:253` |

The decompiler could not follow a pointer into a structure, so most functions with the PDB's
types failed by name. Ported for it, from `Ghidra/Features/Decompiler/src/decompile/cpp/`:

- `TypePointer::downChain`, `TypePointerRel` as propagation makes it, `getExactPiece`,
  `nearestArrayedComponent` of structures (type.cc);
- `RulePtrArith` and `RuleStructOffset0` on structures (ruleaction.cc);
- the names of enumeration constants (printc.cc);
- a join of two registers: `splitJoinRead`, `splitJoinWrite` (heritage.cc). Before, a call returning
  a `long long` by a known prototype lost its result and printed `extraout_EAX`, without an error;
- `TypeCode::compareBasic` as far as a prototype comes before none, and `resolveIncompleteTypedefs` (type.cc);
- a type is found by its name and the id of its record (`findByIdLocal`), a typedef has the prototype and the
  bitfields of its type (`Datatype::clone`), a pointer made before the fields of its structure is the one made
  after them (`recalcPointerSubmeta`, type.cc). Superseded: until `981f1b9947` two structures of one name and
  size, such as `a::Item` and `b::Item`, could become one, and a member had the name of the other's;
- `createReplaceVarnode` (funcdata_block.cc): a value moved out of a removed block keeps its data-type.

## Results

The samples are C (`c1`) and C++ (`cc1`, and `cc2` of two modules), each without and with optimization
(`-o`), built for 32 and 64 bits by `tools/pdb-samples.sh` from `tools/corpus/pdb/` with clang and lld-link.
One more program, `rtti`, is for RTTI (see "With RTTI"). Its 64-bit build, `rtti-64`, also has a function for each way to
pass a value.

**Reader** (`tools/pdb-check.sh`, against `llvm-pdbutil dump`): every record and field is the same
on the 8 samples of `c1` and `cc1`, 235 to 478 records each; none unknown, none damaged.

The reader on a PDB of Microsoft's tools (2026-12-29, `52a86ae593`): the stripped one of an Unreal Engine 5.6
game for x86-64, 205 MB. Read in 1.5 s: 1,289,410 symbol records (1,001,032 `S_PUB32`; 96,126 each of
`S_LPROC32`, `S_END` and `S_LPROCREF`), none unknown, none damaged. All are those of `llvm-pdbutil` but 90 names
that end in `_NULL_THUNK_DATA`: they start with the character 0x7f, which the dump writes as `_` on purpose.
`tools/pdb-check.sh` ran records together from symbol offset 100000 on until then, which no sample reaches.

**Applied, 32-bit**, the same as Java / Java's, before (no PDB on both sides) and after:

| | c1 | c1-o | cc1 | cc1-o |
|---|---|---|---|---|
| functions with their prototypes, before | 0 / 9 | 0 / 4 | 0 / 21 | 0 / 2 |
| after | 12 / 12 | 12 / 12 | 27 / 28 | 5 / 6 |
| labels, before | 21 / 23 | 21 / 22 | 29 / 36 | 3 / 5 |
| after | 24 / 25 | 28 / 29 | 37 / 37 | 6 / 6 |
| data, before | 100 / 137 | 122 / 177 | 112 / 192 | 96 / 124 |
| after | 98 / 134 | 99 / 151 | 125 / 189 | 96 / 123 |
| types in the facts, after | 13 / 25 | 13 / 25 | 17 / 31 | 10 / 24 |
| types and layouts applied, after | 22 / 22 | 22 / 22 | 41 / 44 | 32 / 35 |
| `print C`, before | 2 / 9 | 0 / 4 | 4 / 21 | 1 / 2 |
| `print C`, after | 7 / 12 | 6 / 12 | 26 / 28 | 4 / 6 |

No prototype matches before, because Java's Decompiler Parameter ID was not ported then (Superseded: it is since W64-7, [pe64.md](pe64.md); not measured again here). `print C` after:
43 of 58, 11 fail by name, 4 print other C.

**64-bit programs.** Prototypes, types and data of the PDB are in the facts, as in 32 bits. Records that are the same as
Java 12.3's / Java's, with the PDB, and the functions with Java's C:

| | c1-64 | c1-o-64 | cc1-64 | cc1-o-64 | cc2-64 | cc2-o-64 | rtti-64 |
|---|---|---|---|---|---|---|---|
| `func` | 12 / 12 | 12 / 12 | 27 / 28 | 5 / 6 | 12 / 12 | 12 / 12 | 25 / 25 |
| `data` | 102 / 113 | 101 / 112 | 127 / 156 | 99 / 117 | 99 / 110 | 99 / 110 | 147 / 187 |
| `label` | 24 / 25 | 28 / 29 | 37 / 37 | 6 / 6 | 15 / 15 | 15 / 15 | 27 / 27 |
| `type` | 13 / 25 | 13 / 25 | 17 / 31 | 10 / 24 | 18 / 31 | 18 / 31 | 26 / 37 |
| `print C` | 9 / 12 | 8 / 12 | 26 / 28 | 4 / 6 | 10 / 12 | 10 / 12 | 20 / 25 |

- Places of parameters (`Target::Win64` in `gdt/protos.rs`; x86-64-win.cspec): by position, `XMM0` to `XMM3` or `RCX`,
  `RDX`, `R8`, `R9`, then the stack from 0x28. A type over 8 bytes, or a structure of 3, 5, 6 or 7, goes by a pointer
  and comes back through `__return_storage_ptr__`; `__thiscall` has no rule for the small ones. `rtti-64` has
  a function for each case.
- The prototype that differs, one each in `cc1-64` and `cc1-o-64`, is of the thunk of a virtual call, as in 32 bits. An
  `underived` record names it, so its C fails by name.
- Types missing: those of the PE headers and the debug directory. In `cc1` also the member pointers, whose name has a
  hash in Java; in `cc2` one type differs by the `_padding_` below.
- Data missing: the headers, the debug directory, the relocation table (`WORD`) and, in `rtti-64`, `.CRT$XCU`. Data that
  differs: a string where Java has a section header; the table of virtual bases and two member pointers in
  `cc1-64`; in `rtti-64` a pointer that Java names `.rdata$h` and we `PTR_140002210`.
- One `LAB_` label is missing in `c1-64`.
- C that differs without a message, all of kinds that 32-bit samples have too: bitfields as masks or a number where Java
  prints `INSERT` (`c1-64` at `1400010a0`, `c1-o-64` at `140001260`); the size of the table of virtual bases (`cc1-64`
  at `140001400`); the first line of an inlined function (one each in `cc2-64` and `cc2-o-64`); `PTR_struct_shape::Box`
  for Java's `PTR_struct_shape__Box` (`rtti-64` at `140001040`).

Superseded: "The prototypes, types and data are read and reach no output", with a warning; before that "`--facts` takes
no 64-bit PE". Without the PDB Java finds 9 of the 12 functions of `c1-64` and 21 of the 28 of `cc1-64`.

**What differs in 32 bits**, largest group first:

- Data and types in the facts: Java types the PE headers, the debug directory and the relocation
  table (`IMAGE_DOS_HEADER` and others); here they are missing, with or without a PDB. In their
  place are 3 strings, the section names in the headers. The other differences: the size of a table of
  virtual bases (Java: `undefined8`) and data typed as a member pointer, whose name differs (next line).
- Applied types: Java names the structure of a member pointer by a hash of the type's text
  (`pmf_0dbd763d`), here by the number of its record; and a table shape's members are `pointer`
  in Java, `undefined *` here.
- Padding: Java can lay out a structure before one it holds has its members (`struct B { char c; A a; }`,
  where `A` has a `B *`), and then takes 1 for the alignment of `A`: it has one more `_padding_` before `a`.
  Offsets, size and alignment are the same.
- A function with a call fixup starts with `/* WARNING: This is an inlined function */` in Java's C, not here
  (with or without a PDB).
- The one function whose prototype differs is the thunk of a virtual call
  (``circle::`vcall'{0,{flat}}'``): Java takes its signature from the mangled name.
- `print C` that fails by name: a pointer to a union (2); a call through a pointer to a function type
  (2); a stack read that is not exactly one parameter, such as half of a `long long` (3); a member of a
  structure returned in registers (1); the thunk above (2); a one-member structure (1).
- `print C` that is other C: bitfields, printed as masks where Java prints `INSERT` (1); the order of
  two variables' numbers (1); a loop variable merged with the parameter it starts from (1); the
  size of the table of virtual bases (1).

**`cc2`**: all 12 functions, 25 of 26 types and 15 of 15 labels are Java's in both builds (the other type is the
padding above), and `print C` is Java's for 10 of 12: one has the missing first line above, one fails by name
(`state2`, a split of a structure).

**A larger program**: 267 modules of C++ from this machine, 15.5 MB of PDB: 17,351 functions, 20,362 data,
3,117 types, no record skipped, 10 s for `analyze` with the facts. Against Java:
functions with their prototypes 17,356 of 17,401, labels 50,590 of 51,147, types in the facts 596 of 610. Java
finds 50 functions more that the PDB has not. Of the types applied, 2,633 of 3,088 are Java's but for the numbers
in made names. Most others are types local to a function: Java has the scope of the mangled name in their path
(``Owner/`2'/<unnamed-type-local>``). Of the data records 21,533 of 109,151 are Java's: of the 86,979 that are
missing 79,780 are the `word` entries of the relocation table.

`print C` of 435 of its functions (each 40th), as Java's:

| | same | differ | fail by name |
|---|---|---|---|
| with the facts of `analyze` | 327 | 88 | 20 |
| with Java's facts | 410 | 5 | 20 |

- Of the 88 that differ, 83 do because the facts lack something the analysis of Java finds; 82 of them are Java's with
  Java's facts. In 78 it is a label (`DAT_`, `LAB_`, `PTR_`): a number or another name stands in its place, often
  with the warning on overlapping globals missing too. In 2 it is that warning alone, in 2 a `DAT_` label only we
  have, in 1 a function's label.
- The other 5 are the decompiler's: a string copy printed as single characters (1), a loop variable merged with a
  parameter (2), a structure copied in one piece where Java has its elements (1), a `SUB42` printed as a cast (1).
- None of the 88 means something else than Java's C.
- Of the 20 that fail, 19 do with Java's facts too: a piece of a locked stack parameter (13), a string copy
  operation (2), a union (2), a hidden return parameter (1), a read at address 0 (1). The other calls a function
  that `analyze` does not find.

**Damaged files**: 15,000 variants of 2 PDBs (cut short, or a byte changed), read and applied: no
panic, the longest 14 ms (on `2a5da37760`). `cargo test` runs 1,000 (`PDB_DAMAGE=<n>` for more). Of `cc2`, 245
variants were analyzed, and the facts loaded and 2 functions printed: no panic, no error.

**Small files that stand for much** (names that double, 12,000 modules of one stream, 200,000 pointers in one
another, 2,000 structures of one long member list, chains of 20,000 structures): `analyze` takes 0.5 to 0.8 s and
at most 244 MB. On `2a5da37760` three of them ran out of memory, of stack, or of 60 s.

**Without a PDB** nothing changes in what `analyze` writes: mercs2 (`analyze --gdt windows_vs12_32.gdt`)
gives the same functions (23,334 in `.text`, 30,684 in all), 227,849 lines of references and 647,135 lines of
facts as master `0f7747edaf`.
Superseded: "23,335 functions"; that was the lines of the file, with its heading.

The decompiler changes on mercs2, against `0f7747edaf`: with Java's facts 406 of 408 functions print Java's C (405
before), with ghidra-rs's own 387 (386), and the 57 bars are the same. Of 2,553 other functions with Java's facts,
46 that failed now print Java's C, and 3 that differed do. 12 that printed C other than Java's now fail by name
(`forceSet`, below): `(code *)0x0` for `(FARPROC)0x0` in 11, `undefined4` for `int` in 1. With the own facts it is
11 now printing (6 as Java), 3 now as Java, and 10 now failing by name. None that printed Java's C changed.
The types by record id (`efb96c824d`) change none of the 2,553, with either facts.

After the merge with `master` (2026-12-29, `52a86ae593` against `2c31fb5d56`):

| mercs2, C identical to Java's | `master` | merged |
|---|---|---|
| fair, of 408 | 389 | 390 |
| with Java's facts, of 408 | 405 | 406 |
| project 12.3 / 12.2, of 499 | 268 / 264 | 269 / 265 |

The one function more is 0x60e680 in every row; no other changes but 0x4098c0, which fails by name with another
message. Without a PDB the functions (23,359 in `.text`, 30,715 in all), 227,740 lines of references, 646,596 lines
of facts and the purges are the same files, and so are the functions, purges and references of the seven PE32+
samples of [pe64.md](pe64.md). The 57 bars and the 435 functions of the large program are as before the merge.
Superseded as the current numbers: the two paragraphs above.

## Not ported

- Parameter names and local variables of the PDB. Java leaves them out too: its option "Apply
  Function Variables" is off by default (`PdbApplicatorOptions.java:117`). They print as `param_1` and
  `local_8`. The reader has the records.
- Virtual tables, base tables and base classes in the layout (`pdb/classtype/`): Java's default layout
  has the members only.
- Source lines in the program: they are read and dumped, but not applied (Java's default applies them).
- Bitfields in the decompiler: they are in the type records, and an access prints as a mask or fails by
  name.
- Padding of 3, 5, 6 or 7 bytes as one integer (`lean:` in `pdb/layout.rs`). Superseded: "64-bit programs: prototypes,
  types and data in the facts, which take no 64-bit PE".
- 16-bit type records, the debug headers of Visual C++ 4 and 5, and `NB10` entries. A record that is
  not known is counted and reported.
- **Next, 1**: a call through a pointer to a function type with a prototype (`forceSet` in `ActionDeindirect`): it fails by
  name. Superseded: until `2a5da37760` mercs2 functions with Java's facts could print
  `(code *)0x0` where Java prints `(FARPROC)0x0`, on master too.
- **Next, 2**: a piece of a locked stack parameter or local, such as half of a `long long`: it fails by name.
- A structure whose record in the facts has a form that is not ported (a display format, a pointer with an address
  space): a function fails by name where its C depends on the members, in these cases:
  - It takes a member, or has a value of the type (with one field it prints otherwise, `needsResolution`).
  - It casts a pointer to it to a pointer to another type: it is `&p->field` if that is the first field
    (`testStructOffset0`). This fails too for a type larger than the structure, which no field can be.
  - It ranks a pointer to it against another type, and one field that fills the structure would change the answer
    (`Datatype::compare`): `w == t` has the cast on `t` or on `w`, where `t` points to another structure.
  - A stored prototype (`proto` in a store) has it by value: the function and its callers fail, as its alignment, and
    so where the parameters are, is not known.

  Others print, also those that pass a pointer to it, compare it with a `void *`, or cast it to or from a number.
  A script goes on after a function that fails, and `decompile -i` exits 1 at its end (`rust/README.md`, "A function
  that fails in a script"); Ghidra's console stops at the first error.
  Superseded: until `981f1b9947` such a structure could be empty without a word, until `34e84dee15` one
  with a single field printed as a number, and at `27aefcf9ef` a pointer to it failed wherever it was printed or
  cast, and one such stored prototype failed every function. At `34f817b7bf` a pointer to it always ranked as one to
  a structure of several fields, so `w == t` could have the cast on the wrong side without an error, and a script
  ended at the function with the stored prototype.
- `TypeFactory::compare` (`decomp/types.rs`) says two structures of one size are equal, where
  `TypeStruct::compare` (`type.cc:1894`) goes on to the fields.
- PDB functions enter with the entry points, not at Java's priority 101.

## Not checked

- Type records and lines from Microsoft's compiler: the one PDB of its tools that was read is stripped, with
  0 types and 0 lines, and `analyze --pdb` was not run on its program. The samples are of clang and lld-link.
  Superseded: "No PDB written by Microsoft's own linker was available".
- The small container (Visual C++ 6) is tested on a file made by hand, OMAP on none.
- The record kinds `0x160b` and `0x160c` are tested on records made by hand.
