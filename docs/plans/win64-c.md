# C for 64-bit Windows programs

Written 2026-12-29 on master `46c4358dd6`, for the user's decision of 2026-12-28
([DESIGN.md](../../DESIGN.md), Decided): the `windows` compiler spec in the decompiler, then the
facts of a PE32+, then the C against Java's on real programs. Nothing is built here.

Where things stand is in [pe64.md](../ports/pe64.md) ("Not ported", "Results against Java 12.3"),
[pdb.md](../ports/pdb.md) ("64-bit programs") and [rtti.md](../ports/rtti.md). In this file, **run**
means a program showed it, **read** means the source says so, **assumed** means neither. A claim
without a mark is read. Paths like `decomp/fspec.rs` are under `rust/ghidra-rs/src/`; `fspec.cc`,
`modelrules.cc` and the other `.cc` files under `Ghidra/Features/Decompiler/src/decompile/cpp/`.

## Goal, and what "done" means

Today `analyze --facts` refuses a 64-bit Windows program (run). Superseded: "`decompile` and
`analyze --facts` refuse"; `decompile` takes one since W64-1. Done is:

1. `ghidra-rs decompile` prints C for a PE32+ of the `windows` spec, and against the C++ reference
   (`decomp_dbg`) **no function differs silently** (silent: other C and no error message).
2. `analyze --facts` writes the facts of a PE32+, with its PDB and C++ classes where it has them.
3. The C of two real Visual Studio programs is compared with Java 12.3's, function by function, in
   two rows. The bars are decided (choice 1 below):

| row | what it measures | bar | mercs2 today (`rust/README.md:34`) |
|---|---|---|---|
| Java's facts, our decompiler | the decompiler alone | 99% the same C | 405 / 408 |
| our facts, our decompiler | the whole program | 90% the same C | 387 / 408 |

A function counts as the same when its `print C` equals Java's text, as in `rust/tools/pdb-c.sh`.
The rest are listed as **loud** (fails with a message) or **silent**.

## What a `<group>` is

On Windows x64 the first four parameters have four positions, and each position has two registers:
RCX or XMM0, RDX or XMM1, R8 or XMM2, R9 or XMM3. An integer takes the first of the pair, a float
the second, and **the other one is then used up**. `f(int, double)` has its double in XMM1, not
XMM0. A `<group>` in `x86-64-win.cspec` says "these two registers are one position". On Linux the
integer and the float registers are two separate lists, so our reader never needed groups before
W64-1: it treated every register as its own position.

## The slices

Each is one reviewed merge.

| slice | needs | can run beside |
|---|---|---|
| W64-0 names above 4 GB | nothing | W64-1, W64-3 |
| W64-1 the compiler spec | W64-0 for its check | W64-3 |
| W64-2 known prototypes | W64-1 (same files) | W64-3, W64-4 |
| W64-3 the facts | nothing | W64-0, W64-1, W64-2 |
| W64-4 PDB and C++ class facts | W64-3 (same file) | W64-2 |
| W64-5 Function ID in 64 bits | nothing for the names; W64-3 to write them | W64-2, W64-4 |
| W64-7 Decompiler Parameter ID | W64-1, W64-2, W64-3 | W64-4 |
| W64-6 the C against Java's | all of them | |

W64-1 and W64-3 share only one entry of `lang/x86.rs` (`WIN64`, :106): each adds one line to it.

### W64-0: the names of functions above 4 GB

- **Why:** this is the "Unknown function name" of pe64.md. The reference pads an address above
  4 GB to 12 digits (`AddrSpace::printRaw`, space.cc:219), we to 8. Run on `winver.exe`:
  `load function func_0x140001280` fails, `func_0x000140001280` decompiles. Our ELF tests lie
  below 4 GB, where both give the same name.
- **Does:** one helper that writes an address as `printRaw` does, used where a name or a comment of
  the C has an address.
- **Files:** `console.rs:524` and `:541`; the two name lines of `rust/tools/decomp-diff.sh` (:104,
  :109); any other place in the C printer that writes `0x` and 8 digits (not searched for yet).
- **Check:** `rust/tools/decomp-diff.sh` with `BIN=<hello-mingw.exe>` no longer reports "Unknown
  function name" on any function. (The C itself may differ there: choice 2.)

### W64-1: the `windows` compiler spec in the decompiler

- **Built (2026-12-29).** `winver.exe` 17 / 17 functions the same, `ws2_32.dll` 367 / 368, one
  loud (`HeapSequence::transform`, constseq.cc, not ported), silent 0. One miss was not in the
  table below: a call through an import slot that an INDIRECT writes (`ActionDeindirect`). The
  "ours" column and the line numbers of `decomp/` in this section are those before the slice.
  `thisbeforeretpointer` and the size list are kept for W64-2, which is the first to use them.
- **Does:** reads all of `x86-64-win.cspec` and recovers parameters by position. What the reader
  does not take today, in the order the errors would come:

| in the spec | C++ | ours |
|---|---|---|
| `<group>` (:47-78, :137-168) | `ParamListStandard::parseGroup`, fspec.cc:1245; `parsePentry`, :1212 | `ParamList::decode`, `decomp/fspec.rs:441` refuses it; the order check at :452 would refuse a group's float, general, float, general |
| `sizes="3,5,6,7"` (:84, :97) | `SizeRestrictedFilter::initFromSizeList`, modelrules.cc:294 | `decomp/fspec.rs:333` refuses it |
| `<modelalias>` (:214-215) | architecture.cc:1299, `createModelAlias` :1139 | `decomp/cspec.rs:285` refuses it; `is_compatible`, `decomp/fspec.rs:698`, says no spec has one |
| `thisbeforeretpointer` (:136) | fspec.cc:1459 | ignored without a message |
| the sizes of `wchar_t`, `long` and others in `<data_organization>` | type.cc | only the alignment map is read (`decomp/cspec.rs:206`) |

- **Then the code that takes one register for one position:** `group` (`decomp/fspec.rs:1230`)
  must return the stored group. These follow it and need a look each: `tiles` :480,
  `first_in_class` :488, `trial_order` :1214, `get_slot` :1822, `resource_start` :1842,
  `select_unreference_entry` :1870, `build_trial_map` :1891, `mark_group_no_use` :1966,
  `mark_best_inactive` :1980, `force_exclusion_group` :2013, `force_no_use` :2042,
  `force_inactive_chain` :2067. `resource_start` and `tiles` need the C++ rule for groups, not
  only the number.
- **Opens the gate:** `decompiler: true` in `WIN64`. `decompile` stops there today (run; the check
  is `console.rs:207`), before it reads the spec. The same flag lets `--decomp-prelude` through
  (`main.rs:806`).
- **Already taken:** `call [RAX]` in the call fixup (`decomp/inject.rs:466`), `pointermax`,
  `<convert_to_ptr>`, `<hidden_return>`, `<localrange>`.
- **Check:** `decomp-diff.sh` against `decomp_dbg` on every function of `winver.exe` and
  `ws2_32.dll`: silent 0, and the loud ones listed by message. Plus a unit test that
  `(int, double, int, double)` lands in RCX, XMM1, R8, XMM3.

### W64-2: storage for prototypes that are already known

- **Built (2026-12-29).** `rust/tools/corpus/pe64/locked-prototypes.txt`: 41 decompiles with a known
  prototype, on the function itself or on one it calls; 40 the same C, loud 0, silent 1. The line
  numbers of `decomp/locked.rs` in this section are those before the slice.
  - **The two struct rules are ported (2026-12-29).** `Datatype::isPrimitiveWhole` of a struct or
    array (type.cc:383) is `TypeFactory::is_primitive_whole` (`decomp/types.rs`), the one copy: the
    double-precision rules and heritage both call it. `TypeStruct::findTruncation` of a SUBPIECE of
    a struct (type.cc:1803, typeop.cc:2280) is in `output_token` (`decomp/cast.rs`), on
    `TypeFactory::field_at`, which the C printer shares. A SUBPIECE of a union keeps its error
    (unionresolve.cc is not ported).
  - **Six decompiles added** for the branches the 35 did not reach: a piece smaller than its field
    (`swap2`), the second field of a struct (`high`), and a parameter of `trace` that is a struct
    around one 8-byte field, around another struct, around an array, and a union. `high` calls
    `trace`, and with the union as the first parameter of `trace` that call stops at "setcasts: a
    data-type needing resolution", so `trace` gets `s8` again before `high`.
  - **Silent, 1 (open):** the second decompile of `quote_caller` in the session. The reference prints
    `&uRam0000000180017060` where we print the constant `0x180017060`. Its first decompile of the
    function prints the constant too, and alone in a fresh session both engines do. So an earlier
    decompile of the session changes a later one in the reference only. It also happens across
    functions: with `high` decompiled before them, the four `trace` cases get
    `&uRam0000000180017120` in the reference only, which is why `high` is last. The cause,
    checked on the reference: `print C globals` is empty before the first decompile of
    `quote_caller` and prints `uint1 uRam0000000180017060;` after it. The global symbol that
    decompile made stays in the global scope, and the second decompile prints the constant as a
    pointer to it (by our reading in `ActionConstantPtr`, coreaction.cc; that part was not run).
    It is older than the struct rules: the master build shows the same one-line difference with no
    prototype and no struct (load `quote_caller`, decompile, print C, twice). The error of the
    struct rule only hid it in this check. Superseded: "A guess, not proven".
  - **Still loud with a struct of 8 bytes, where the function uses the value:** a struct of one
    field, or around one array, stops at "SplitDatatype: a data-type that needs resolution" or
    "setcasts: a data-type needing resolution" (unionresolve.cc). W64-4 meets them if a PDB has
    such a struct by value.
  - **Still loud with a struct that holds bitfields** (its own, or those of a field that is a
    struct; not through an array or a union, as in type.cc:2061 and :1747). The facts leave
    bitfields out of the fields (`facts.rs`, `read_fields`), and the rules that read and write
    them do nothing here (`bitfield_transform`, `decomp/rules/bitfield.rs`; bitfield.cc). Where
    master stopped for every struct, such a struct still stops:
    - as a parameter of the function's own locked prototype, with double precision on, and as a
      type-locked whole in the double-precision marking: "double precision: a type-locked
      structure that holds bitfields" (`decomp/rules/double/mod.rs`);
    - as the input of a SUBPIECE at the casts, a whole plain field included: "setcasts: a
      SUBPIECE of a structure that holds bitfields" (`subpiece_field`, `decomp/cast.rs`).
      Superseded: "that is not exactly one of its plain fields stops".
  - **Open, as on master:** a struct with bitfields that reaches none of these places (a value
    that is no locked parameter, read by shifts and masks only) decompiles without the bitfield
    names, and nothing says so.
  - Superseded: "35 decompiles [...]; 31 the same C, silent 0. The 4 loud all have a struct of 8
    bytes by value and stop after the storage is assigned: `Datatype::isPrimitiveWhole` of a struct
    in the double-precision rules (`decomp/rules/double/mod.rs:115`), 3 times, and `findTruncation`
    of a SUBPIECE of a struct (`decomp/cast.rs:653`), once. Still to port before W64-4, whose
    prototypes have such structs."
- **Why:** a PDB or the Windows type archive gives a function its prototype, and the decompiler
  must work out the register of each parameter. `lock_prototype` refuses any calling convention
  that has rules (`decomp/locked.rs:161`). On Windows x64 all have one: `pointermax="8"` makes a
  rule. So **every function with a known prototype would fail**, and every caller of one.
- **Does:** ports `ModelRule::assignAddress` (modelrules.cc:1795), `ConvertToPointer` (:821: a
  struct over 8 bytes goes as a pointer) and `HiddenReturnAssign` (:1524: a large return value
  goes through a hidden first parameter), tried first as in fspec.cc:778-782. `assign`
  (`decomp/locked.rs:129`) counts used positions by group. The other rule kinds keep a message.
- **Files:** `decomp/locked.rs`, `decomp/fspec.rs`.
- **Check:** one console script of `parse line extern` prototypes (integers, floats, both mixed, a
  struct of 8 and of 12 bytes, a struct returned, `this`) through `decomp-diff.sh --script`: the
  same output from both engines.

### W64-3: the facts of a PE32+

- **Does:** `--facts` takes a PE32+ of the `windows` and `clangwindows` specs. `factsout.rs` takes
  every file that is no ELF for a 32-bit PE:

| what | where in `factsout.rs` | Java on a 64-bit PE |
|---|---|---|
| core types | :21, :25, :1824, :1911 | a third list: `long` is 4 bytes, `wchar_t` 2. Taken from an export, as the other two |
| the TEB (Windows' per-thread block): address, fields, types | :34, :57, :73, :164, :1966, :1995, :2592, :2656 | at 0xff00000000, 0x1850 bytes, with other offsets (TEBAnalyzer.java:64, ThreadEnvironmentBlock.java:859) |
| every address from the TEB up is writable | :732 | only the block itself |
| the register that holds the TEB | :2012 (`FS_OFFSET`) | `GS_OFFSET` (ThreadEnvironmentBlock.java:821) |
| name rules `_name`, `@name@4` | :281, `named` below it | 32-bit decoration; Java's rule for 64 bits is to be read |
| bytes a function pops off the stack | :846 (`unknown`), :1781, :1788 | 8, the spec's; Java's purge analyzer does not run on 64 bits |
| prototypes of imports | :802 | from another archive, next bullet |

- **The type archive:** Java applies `windows_vs12_64` to a 64-bit PE (DataTypeArchiveUtility.java,
  `getArchiveList`); the file is in the tree. `main.rs:1061` opens an archive for an ELF only.
  `gdt/protos.rs` knows two targets, `Win32` and `Elf64` (:141), and needs a third that counts
  positions and takes floats.
- **Files:** `factsout.rs`, `main.rs`, `gdt/protos.rs`, `lang/x86.rs`, one new core-types file.
- **Check:** `rust/tools/facts-diff.sh` against Java 12.3 (`tools/ghidra/ExportFacts.java`) on
  `winver.exe`, `ws2_32.dll` and `MxGame2021.exe`: every kind of record that differs is fixed or
  named in the port's note.

### W64-4: PDB and C++ class facts in 64 bits

- **Built** (2026-12-30): the prototypes, types and data of a 64-bit PDB, and the class data of rtti.md, are in the
  facts. Superseded: "read today and reach no output". Numbers and differences: [pdb.md](../ports/pdb.md).
- **Still loud**: the C of a function with a hidden return parameter (`facts.rs`): one that returns more than 8
  bytes, or a structure of 3, 5, 6 or 7.
- **Follow-ups**, from the 107 functions of the seven samples: 6 have different C without a message (bitfields twice, the
  size of a table of virtual bases, the first line of an inlined function twice, `::` for `__` in a name) and 14 stop
  with an error. Addresses: [pdb.md](../ports/pdb.md), "64-bit programs".

### W64-5: Function ID in 64 bits (choice 3)

- **Does:** names library functions by their bytes, as Java does by default. Ghidra ships five
  `_x64.fidbf` files; `fid.rs:26` keeps `_x86.fidbf` only.
- **Files:** `fid.rs`, `lang/x86.rs`.
- **Check:** the names against Java's on `MxGame2021.exe` and `steam_api64.dll`.

### W64-7: Decompiler Parameter ID (comes before W64-6)

- **Built (2026-12-30).** Equal `func` records of Java 12.3, before → after: `MxGame2021.exe` 0 → 161 of 403,
  `steam_api64.dll` 1 → 602 of 1,109. How it works and its limits: pe64.md, "Decompiler Parameter ID".
  The records that still differ, by cause:

  | cause | `MxGame2021.exe` | `steam_api64.dll` |
  |---|---|---|
  | no prototype saved: the decompile failed (108 and 177), or the record is not derived (a C++ name of Function ID) | 176 | 222 |
  | saved, but it calls, directly or not, a function whose decompile failed | 40 | 140 |
  | Java has the signature of a library function | 9 | 8 |
  | saved, and a function it calls differs | 0 | 7 |
  | a thunk | 12 | 19 |
  | only the name differs | 1 | 107 |
  | Java saved nothing | 0 | 0 |
  | other, not all traced | 4 | 4 |

  Nearly all failed decompiles meet an import whose prototype the facts do not derive. That is the next cause to fix.
- Superseded: "Files: a new module of `analysis/`, `factsout.rs`; to be settled when it starts". It also needed
  prototypes with locked parameters and a free return value in the decompiler (`Locked::output_locked`).
- **Follow-ups** of the last review, all without a message; no program that meets one is known:
  - A `__thiscall` is saved as the default model where the compiler spec has none (`x86-64-gcc.cspec`, whose PE files have
    no facts yet). Java makes it an alias of the default model (`BasicCompilerSpec.java:710`). To add: that alias.
  - A parameter whose size is not a multiple of its alignment (3 or 10 bytes) can be saved as custom storage: the storage
    here has the aligned size (`addr_by_slot` in `decomp/locked.rs`), Java's the plain one (`ParameterPieces.java:76`).
  - A `float` or `double` found in `ST0` would count as the model's storage; Java's model gives all 10 bytes. Read only; not
    known to happen.

- **Why:** on a program under 2 MB Java runs the decompiler over each function and saves the
  parameters it finds (`DecompilerFunctionAnalyzer.java:37`, `:87`). Both programs of the bar are
  under 2 MB. Without it 0 of the 403 `func` records of `MxGame2021.exe` equal Java's (run,
  W64-3), so the 90% of the second row is not expected without this slice.
- **Does:** ports the analyzer: which functions it takes and in what order, and what it saves in
  the facts. mercs2 is over 2 MB and must not change.
- **Files:** `analysis/param_id.rs`, `decomp/params.rs`, `decomp/locked.rs`, `decomp/facts.rs`, `factsout.rs` (`export_analyzed`).
- **Check:** `facts-diff.sh` on both programs: the `func` records that differ, each with a cause.

### W64-6: the C against Java's

- **Does:** a script on the model of `pdb-c.sh` for a program without a PDB: one Java run per
  program, kept; then the two rows of "done". Fixes what the misses show, largest group first, and
  updates pe64.md and `rust/README.md` with the numbers.
- **Check:** the two rows meet the bar.

## Test programs

| program | here? | used by |
|---|---|---|
| `/usr/lib/wine/x86_64-windows/winver.exe` (17 functions) | yes | W64-1, W64-3 |
| `ws2_32.dll` (368), `msvcrt.dll` (2,641), same folder | yes | W64-1, W64-3 |
| `MxGame2021.exe` (403, Visual Studio): `/run/media/zpt/Extra Storage/SteamLibrary/steamapps/common/MX vs ATV Legends/` | yes, 285,184 bytes | W64-3, W64-5, W64-6 |
| `steam_api64.dll` (1,109, Visual Studio): same `common/` folder, `Zero Mass/` | yes, 319,128 bytes; pe64.md does not say which copy it measured | W64-5, W64-6 |
| `hello-mingw.exe`, `shapes-mingw.dll` | rebuilt with `rust/tools/corpus/pe64/build.sh <dir>` (run) | W64-0 |
| `{c1,cc1,cc2}{,-o}-64.exe` with a PDB | not on disk; `rust/tools/pdb-samples.sh` builds them (clang and lld-link are installed; not run) | W64-4 |

- The counts of the Wine files are ours (run); those of the two game files are pe64.md's.
- Steam updates its files, so W64-3 first copies the two game files into `rust/target/` and notes
  their SHA-1.
- One real game here ships its PDB: `StarshipTroopers_UBW-Win64-Shipping.exe` (161 MB) and `.pdb`
  (205 MB), in `StarshipTroopers_UltimateBugWar/StarshipTroopers_UBW/Binaries/Win64/` of the same
  `common/` folder. Not opened or run yet. It is no part of a check above, but the natural program
  for option B of choice 1.

**What must not change** (run by each slice, before and after):

- 32-bit PE: `CORPORA=m8 rust/tools/bars.sh` gives the same lines, and `analyze --facts` on
  `~/projects/mercs/mercs2-decomp/orig/Mercenaries2.analysis.exe` the same bytes.
- ELF x86-64: `rust/tools/elf64-decomp.sh` gives the counts of a build of master (815 functions,
  807 identical, 6 loud, 0 silent when last written down at `rust/README.md:7988`), and
  `analyze --facts` on its binaries the same bytes.

## Your choices (decided 2026-12-29)

All three are decided as recommended (DESIGN.md, Decided): 1 A, 2 later, 3 port it.

1. **Which programs are the bar, and how high?** (before W64-6)
   - A: `MxGame2021.exe` and `steam_api64.dll`, at 99% and 90%. B: also a large game program.
     C: only the samples built here.
   - **Recommended: A.** Both are real Visual Studio programs, small enough to compare every
     function, and were measured before. The percentages are near what mercs2 has. B is a good
     next step, once A shows what is missing.
2. **MinGW programs (gcc for Windows): now or later?** (before W64-6)
   - Java uses gcc's spec for them. The C++ reference uses the `windows` spec for every 64-bit PE
     (bfd_arch.cc:98), and naming gcc's spec on `load file` fails (run). So a fair comparison
     needs a change to our patch of the reference first.
   - **Recommended: later**, as a slice of its own. `--facts` keeps refusing them until then.
3. **Function ID: port it, or switch it off in Java for the comparison?** (before W64-5)
   - **Recommended: port it.** Off, the comparison is not with what a Ghidra user sees. The engine
     is there for 32 bits. How many names it gives on the two programs is not known; the Java
     run of W64-3 on `MxGame2021.exe` shows it for that one.

## Risks

- **Groups touch the code that every x86 program uses.** The two guards above are for this.
- **The wrong Ghidra:** `/opt/ghidra` is 12.2 and is the default of `pe64-ref.sh` and
  `elf64-facts.sh`. Every Java run here sets `GHIDRA` to the 12.3 build
  (`rust/target/java123/ghidra_12.3_DEV` in the README).
- **The reference stops with an assertion when started by a relative path** (run: it aborts as
  `target/decomp-build/decomp_dbg` and works by its full path). `decomp-diff.sh` uses the full
  path.
- **Switch tables:** `analyze` leaves 2 unrecovered in `ws2_32.dll` and 26 in `msvcrt.dll` (run).
  Whether they cost C is not known; W64-6 counts them.
- **Exception handling** on x64 is in tables, not code. Java's C mostly does not show it (assumed).

## Left out

- MinGW (choice 2), Go programs and ARM64EC files: they need another spec or loader work (pe64.md).
- `--store`, `--abi-callers`, `edit` and `export` on a PE32+.
- `__vectorcall`: `x86-64-win.cspec` has no such convention.
- The references of the unwind info and the types of the headers, unless W64-6 shows they change C.
