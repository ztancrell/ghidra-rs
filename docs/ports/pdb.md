# PDB files

`analyze` reads the Microsoft PDB of a 32-bit Windows program and applies it as Java's "PDB
Universal" analyzer does: names, functions, prototypes, types and typed data, in the facts
(`--facts`) and in the printed C. Branch `w5-pdb` (2026-12-28), from master `0f7747edaf`, not merged.
The reference is Java 12.3 headless, with its default options.

## Use

```
ghidra-rs analyze <pe32> [--pdb <file>] --facts <out>
ghidra-rs pdb <pdb> <out>        # the records of a PDB file, as text
```

- Without `--pdb`, the PDB beside the program is taken when the GUID and the age are those of the
  program's CodeView entry (`RSDS`). Names tried: the one in the entry, `<program>.pdb`, and the
  program's name with `.pdb` for its extension. There is no other search, and none over a network.
- `--pdb <file>` applies that file. When it is another program's, a warning says so.
- `GHIDRA_RS_PDB_DUMP=<out>` writes what was applied, in the form of `tools/ghidra/DumpPdb.java`.
- Only `analyze` takes a PDB: not `edit`, `export` or the MCP server.

## How it works

1. `pdb/msf.rs` opens the container, `pdb/mod.rs` the streams in it, `pdb/types.rs` and
   `pdb/symbols.rs` the records.
2. `pdb/program.rs` (`apply`) makes data types in the archive of the `.gdt` reader, and lists of
   functions and data by address. `pdb/layout.rs` lays out classes and structures.
3. `pdb/applied.rs` finds the file (`find`) and turns the result into names, signatures and type
   records (`Applied`), which the program's image carries (`Image::pdb`).
4. The function search starts at the PDB's functions too; `factsout.rs` writes the names,
   prototypes and types; `load facts` gives them to the decompiler.

## What is ported

Paths under `Ghidra/Features/PDB/src/main/java/ghidra/app/util/`:

| Rust | Java |
|---|---|
| `pdb/msf.rs` | `bin/format/pdb2/pdbreader/msf/AbstractMsf.java:342`, both page formats |
| `pdb/mod.rs` | `AbstractPdb.java:171`, `PdbDebugInfo.java:115`, the global, public and module symbol streams, sections, OMAP, C13 lines |
| `pdb/types.rs`, `pdb/symbols.rs` | the records of `pdbreader/type` and `pdbreader/symbol` as enums, not class by class |
| `pdb/program.rs` | `pdb/pdbapplicator/DefaultPdbApplicator.java`: types (`:496`), publics (`:1774`), globals (`:1831`), typedefs (`:1921`), modules (`:1735`); `ComplexTypeMapper.java:68`; the `*TypeApplier` and `*SymbolApplier` classes |
| `pdb/layout.rs` | `DefaultCompositeMember.java:1352`, and `CppCompositeType.java:39` with the default layout (members only) |
| `pdb/applied.rs` | `PdbAnalyzerCommon.java:123` (`findPdb`), `SameDirSymbolStore.java:151`, `SymbolFileInfo.java:253` |

The decompiler could not follow a pointer into a structure, so most functions with the PDB's
types failed by name. Ported for it, from `Ghidra/Features/Decompiler/src/decompile/cpp/`:

- `TypePointer::downChain`, `TypePointerRel` as propagation makes it, `getExactPiece`,
  `nearestArrayedComponent` of structures (type.cc);
- `RulePtrArith` and `RuleStructOffset0` on structures (ruleaction.cc);
- the names of enumeration constants (printc.cc);
- a join of two registers: `splitJoinRead`, `splitJoinWrite` (heritage.cc). Before, a call returning
  a `long long` by a known prototype lost its result and printed `extraout_EAX`, without an error.

## Results

The samples are C (`c1`) and C++ (`cc1`), each without and with optimization (`-o`), built for 32
and 64 bits by `tools/pdb-samples.sh` from `tools/corpus/pdb/` with clang and lld-link.

**Reader** (`tools/pdb-check.sh`, against `llvm-pdbutil dump`): every record and field is the same
on the 8 samples, 235 to 478 records each; none unknown, none damaged.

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

No prototype matches before, because Java's Decompiler Parameter ID is not ported. `print C` after:
43 of 58, 11 fail by name, 4 print other C.

**What differs**, largest group first:

- Data and types in the facts: Java types the PE headers, the debug directory and the relocation
  table (`IMAGE_DOS_HEADER` and others); here they are missing, with or without a PDB. In their
  place are 3 strings, the section names in the headers. The other differences: the size of a table of
  virtual bases (Java: `undefined8`) and data typed as a member pointer, whose name differs (next line).
- Applied types: Java names the structure of a member pointer by a hash of the type's text
  (`pmf_0dbd763d`), here by the number of its record; and a table shape's members are `pointer`
  in Java, `undefined *` here.
- The one function whose prototype differs is the thunk of a virtual call
  (``circle::`vcall'{0,{flat}}'``): Java takes its signature from the mangled name.
- `print C` that fails by name: a pointer to a union (2); a call through a pointer to a function type
  (2); a stack read that is not exactly one parameter, such as half of a `long long` (3); a member of a
  structure returned in registers (1); the thunk above (2); a one-member structure (1).
- `print C` that is other C: bitfields, printed as masks where Java prints `INSERT` (1); the order of
  two variables' numbers (1); a loop variable merged with the parameter it starts from (1); the
  size of the table of virtual bases (1).

**Damaged files**: 15,000 variants of 2 PDBs (cut short, or a byte changed), read and applied: no
panic, the longest 14 ms. `cargo test` runs 1,000 (`PDB_DAMAGE=<n>` for more).

**Without a PDB** nothing changes: mercs2 (`analyze --gdt windows_vs12_32.gdt`) gives the same 23,335
functions, 227,849 references and 647,135 lines of facts as master `0f7747edaf`, and so do the four samples
without theirs. Of 100 mercs2 functions printed with those facts by both binaries, 95 print the same C, 4
fail in the same way, and 1 that failed on master prints.

## Not ported

- Parameter names and local variables of the PDB. Java leaves them out too: its option "Apply
  Function Variables" is off by default (`PdbApplicatorOptions.java:117`). They print as `param_1` and
  `local_8`. The reader has the records.
- Virtual tables, base tables and base classes in the layout (`pdb/classtype/`): Java's default layout
  has the members only.
- Source lines in the program: they are read and dumped, but not applied (Java's default applies them).
- Bitfields in the decompiler: they are in the type records, and an access prints as a mask or fails by
  name.
- 64-bit programs: the reader takes their PDBs; `analyze` on master takes 32-bit PE only.
- 16-bit type records, the debug headers of Visual C++ 4 and 5, and `NB10` entries. A record that is
  not known is counted and reported.
- PDB functions enter with the entry points, not at Java's priority 101.

## Not checked

- No PDB written by Microsoft's own linker was available: all samples are of clang and lld-link.
  The small container (Visual C++ 6) is tested on a file made by hand, OMAP on none.
- No program larger than the samples was analyzed with a PDB.
