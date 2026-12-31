# Microsoft RTTI: classes, their bases and their vftables

Wave 5, item 2 of [the breadth plan](../plans/breadth.md), its RTTI part. Branch `w5-rtti`, on
`0f7747edaf`, with `master` (the PDB of `w5-pdb`) merged in. Desktop, 2026-12-28.

Java: the "Windows x86 PE RTTI Analyzer" (`RttiAnalyzer.java`, MicrosoftCodeAnalyzer), with
`ghidra/app/cmd/data/rtti` (`RttiUtil`, `Rtti1Model` .. `Rtti4Model`, `CreateRtti1BackgroundCmd` ..
`CreateRtti4BackgroundCmd`, `VfTableModel`, `CreateVfTableBackgroundCmd`), `TypeDescriptorModel`,
`CreateTypeDescriptorBackgroundCmd` and `EHDataTypeUtilities`.

Before, only the vftables and their names were made (branch `own-gap`), from a scan of the file before
the analysis. Now `analysis/rtti.rs` is the analyzer.

## How it works

1. **The vftable of `type_info`** (`type_info_vftable`; `RttiUtil.findTypeInfoVftableAddress`). Each class's
   name (`.?A...`) in the `.data` blocks has a pointer to it two words before. The value that keeps
   coming wins.
2. **The type descriptors** (RTTI 0): every aligned pointer to that vftable in `.data` that passes the
   check of a type descriptor. Each gets its data, its symbol and its plate comment.
3. **The complete object locators** (RTTI 4): each place in `.rdata`, `.data` or `.text` that holds a
   descriptor's address, 12 bytes on, if everything behind it is valid: the class hierarchy (RTTI 3), its
   array (RTTI 2) and every base class (RTTI 1). For the array Java multiplies the length by the entries once
   more, so an array of `n` words needs room for `4 * n * n` bytes to the end of its block, without an
   instruction in them (`Program::room`; `AbstractCreateDataTypeModel.java:221-227`, `:329-338`). The block is
   the section rounded up to the section alignment, or to the file alignment where the virtual size is 0
   (`SectionHeader.getAlignedVirtualSize`); the block of the headers is as the loader
   makes it (`load` in `analysis/pe.rs`): `SizeOfHeaders`, or up to the end of the section table where that is
   more, rounded up to the file alignment and cut at the end of the file (`PeLoader.getHeaderSize`). A deep
   hierarchy in a small file has no RTTI for that reason.
   Superseded: until `f997e6d9ec` the check asked for the `4 * n` bytes of the array.
4. **The data**: the locator, then what it leads to, class after class (`Maker::make_rtti4` .. `make_rtti0`).
   A structure that stands there already is not followed again. An address inside data of the same type
   leaves that data and is followed (`Maker::lay`; `DataUtilities.isExistingNonDynamicType`), and other data
   in the way is cleared, so structures that overlap can lead to each other without an end. `Maker::visit`
   and `MAX_CHAIN` end the analyzer then.
   Superseded: until `067b51ed6d` data of the same type was cleared too, and this file said that the walk
   always ends where a structure stands already.
5. **The vftables**: behind each pointer to a locator. Its length is the number of words that are functions
   (`vf_table_count`, by the code found so far). Each slot gets a function. Structures in an executable block
   are defined data by then (`Analysis::mark_rtti`), so none is taken for a function.

The symbols are in the namespace of the class. A second type descriptor of the same name gets
`<name>_<address>`.

```
Analysis::run, 599 -> rtti_analyzer -> Rtti::find -> Analysis::rtti     -> factsout: data, ns, type, string
                      (vftables.rs)    (rtti.rs)     Analysis::vf_slots -> references
                                                     functions          -> create_function
```

## What is ported

| Java | here |
|---|---|
| `RttiAnalyzer.canAnalyze`, `PEUtil.isVisualStudioOrClangPe`, `PeLoader.CompilerOpinion.getOpinion` | `rtti::visual_studio_or_clang`, `pe::compiler`, `pe::is_cli` |
| `RttiAnalyzer.added`, `locatePotentialRTTI0Entries`, `processRtti0` | `Rtti::find` |
| `RttiUtil.findTypeInfoVftableAddress`, `CommonRTTIMatchCounter`, `createTypeInfoVftableSymbol` | `type_info_vftable`, `Rtti::find` |
| `AbstractCreateDataTypeModel.doValidate` | `Program::fits` |
| `TypeDescriptorModel` (validation; `getDescriptorAsNamespace`, java:605-641) | `Program::descriptor`; `Maker::namespace` |
| `Rtti1Model` .. `Rtti4Model` | `Rtti1` .. `Rtti4` |
| `AbstractCreateDataBackgroundCmd.doApplyTo`, `CreateRtti1..4BackgroundCmd`, `CreateTypeDescriptorBackgroundCmd` | `Maker::make_rtti0` .. `make_rtti4` |
| `CreateRtti4BackgroundCmd.createAssociatedVfTables`, `VfTableModel`, `CreateVfTableBackgroundCmd` | `Maker::vftables`, `Maker::make_vftable` |
| `RttiUtil.getVfTableCount` | `Analysis::vf_table_count` |
| `RttiUtil.createSymbolFromDemangledType`, `EHDataTypeUtilities` (symbols, plate comments, functions) | `Maker::symbol`, `Maker::plate`, `Analysis::rtti_analyzer` |
| `MicrosoftDemangler.demangleType` with pointers and references to a class | `mdmang::microsoft_demangle_type` |

The models are for both pointer sizes: in a 64-bit program the fields are 4-byte offsets from the image
base. `analyze` takes 64-bit PE files too ([pe64.md](pe64.md)), so both reach the analyzer.
Superseded: before the merge of `master` at `af33d5198d` it took 32-bit ones only.

After the analyzer's turn, a word its data points to is taken for a pointer, and the code behind it is
disassembled (`Analysis::rtti_leads`): Java's Data Reference analyzer does this for all new data. It
reaches the functions of `type_info`'s own vftable, which no locator leads to.

## As text

`analyze --classes <txt>` writes one block for each type descriptor, by address. This is ghidra-rs's own;
Java has the structures only. From the built sample with virtual bases:

```
class Bottom
  type 00403080, hierarchy 00402144, multiple, virtual
  base Left +0x0
    base Root virtual, vbptr +0x4, vbtable +0x4
  base Right +0xc
    base Root virtual, vbptr +0x4, vbtable +0x4
  vftable 00402118 +0x0, 1 function
    00401200 FUN_00401200
```

- `type` and `hierarchy` are the addresses of RTTI 0 and RTTI 3; `multiple` and `virtual` are the
  hierarchy's own flags.
- A base has its offset in the object. A virtual one has the offset of the pointer to the vbtable and its
  place in that table; a plain base of a virtual one has its offset there and `in a virtual one`. Bases of
  a base are behind it, two spaces in. ` private` is a private or protected base: the file has one bit for both.
- A vftable has the offset of the part of the object it is for, then its functions.
- A type descriptor without a hierarchy (a type that is thrown, an enum) has its `type` only.

`analyze --rtti <txt>` lists every structure: address, size, data-type, symbol with its namespace, plate
comment, end-of-line comment, then the error bookmarks and, where the analyzer ended early, a line `ended`
with the address and the reason. `tools/ghidra/DumpRtti.java` writes the same from
Java, so the two files can be compared as they are.

## Results against Java 12.3

On `e591095a7a`, which holds `master` at `2c31fb5d56`, desktop, through `heavy-run`. The two tables of mercs2 marked
`338cf32643` are of the branch before that merge; there "before" is `0f7747edaf`.

**The structures.** `--rtti` against `DumpRtti.java`: address, size, data-type, symbol, namespace, both
comments and the bookmarks.

| program | lines of Java | equal | what differs |
|---|---|---|---|
| mercs2 | 2,622 | 2,622 | |
| `single.exe`: single and multiple inheritance | 54 | 53 | `type_info`'s vftable |
| `virt.exe`: virtual bases | 76 | 75 | the same |
| `names.exe`: templates, namespaces, a local class | 81 | 80 | the same |
| `throws.exe`: thrown classes, pointers, an enum | 31 | 30 | the same |
| `lib.dll`: an exported class | 19 | 17 | the same, and the name of the exported vftable |
| `deep12.exe`: a chain of 13 classes | 118 | 117 | `type_info`'s vftable |
| `deep24.exe`: a chain of 25, of which Java takes 19 | 184 | 183 | the same |
| 64-bit `single.exe`, `virt.exe`, `names.exe`, `throws.exe` | 57, 82, 78, 30 | 56, 81, 77, 29 | the same |
| 64-bit `deep24.exe`, `lib.dll` | 201, 19 | 200, 17 | the same, and in `lib.dll` the name |
| 64-bit `MxGame2021.exe`, built by Visual Studio | 32 | 32 | |
| 64-bit `steam_api64.dll` | 0 | 0 | |

The pointer at `type_info`'s vftable is Data Reference's in Java, so it is no line of `--rtti`; the code
behind it is found here too. Functions and references are Java's in all of the built samples but the two `throws.exe`. In the 32-bit one Java
has `00401130` as well, an unwind funclet that only the exception data names, and three references to the
thread's block (`ffdff000`); in the 64-bit one 15 references, none from a structure of the analyzer:
most belong to the jump table of a `switch`, whose entries are offsets from the table.
`steam_api64.dll` has 15 class names, but its DOS stub is overwritten ("VLV"), so its compiler is not known and
Java's analyzer does not run.

**mercs2's facts** (`338cf32643`), `data` records with the same symbol, size and data-type:

| kind | before | after | Java |
|---|---|---|---|
| type descriptors | 0 | 325 | 325 |
| complete object locators | 0 | 309 | 309 |
| class hierarchies | 0 | 325 | 325 |
| base class arrays | 0 | 325 | 325 |
| base class descriptors | 0 | 350 | 350 |
| vftables, and as many meta pointers | 308 of its 309 | 308 | 308 |

None is missing, extra or different, and all 2,250 have Java's full namespace path.

**With `master`**, against a build of `2c31fb5d56`:

| mercs2, plain | `master` | with RTTI |
|---|---|---|
| functions: both / only Java / only ghidra-rs | 30,367 / 44 / 348 | 30,367 / 44 / 346 |
| instructions: only Java / only ghidra-rs | 7,613 / 16,059 | 7,612 / 16,015 |
| references: both, only ghidra-rs | 214,310, 13,251 | 214,310, 13,246 |
| C equal to Java's, m500 | 389 of 408 | 390 of 408 (`0x42c340`) |
| C equal to Java's, m8 | 6 of 7 | 6 of 7 |

Of the seven 64-bit samples of [pe64.md](pe64.md) one differs from `master`: `MxGame2021.exe` has the function
`1400025fc`, which only Java had, so its 403 are Java's. The functions and references of the others are the same.

| mercs2, plain (`338cf32643`) | before | after |
|---|---|---|
| functions: both / only Java / only ghidra-rs | 30,353 / 58 / 331 | 30,353 / 58 / 329 |
| references both have, of Java's 225,248 | 214,336 | 214,336 |
| references only ghidra-rs has | 13,363 | 13,358 |
| facts, `data`: equal / different / missing / extra | 262,797 / 8,013 / 24,053 / 4,530 | 264,808 / 6,840 / 23,215 / 3,511 |
| facts, `ns` equal, of Java's 730 | 271 | 325 |
| facts, `type` equal, of Java's 366 | 265 | 274 |
| C equal to Java's, m500 (loud, silent) | 386 of 408 (5, 17) | 387 of 408 (5, 16) |
| C equal to Java's, m8 | 6 of 7 | 6 of 7 |

- The function that became equal is `0x42c340`; none became different. Before, its C had
  `in_EAX[0x24] = hkpAllCdPointCollector::vftable;`, now `&PTR_DAT_00b5b030` as Java. Java finds no
  function in that table at the analyzer's turn and leaves the bookmark "No vfTable found"; the scan of the
  file named it.
- The two functions that are gone, `004242a0` and `00444954`, are not in Java.
- One thread and many give the same functions, references, structures and classes. `--abi-callers` on
  mercs2's project is byte for byte master's (57,695 lines, 661 `violation`).
- The 57 bars of m8 are the same as master's.
- Time: 117 s, as `master`, one run each: no clear change.
- Tests: 448 passed, 0 failed, 1 ignored.

**With the PDB support merged in** (`4b1d7e775d`, against a build of `master` at `7886251f8d`; 2026-12-29): C equal to
Java's 391 of 408 on m500 (`master` 390; `0x42c340` again, no other C differs) and 6 of 7 on m8, the 57 bars the
same, 491 tests passed. Six PDB samples have the same functions and facts as on `master`; none of them has RTTI.

**A program with a PDB and RTTI** (`rtti`, 2026-12-29): the data has Java's names, sizes and types where both meet
([pdb.md](pdb.md), "With RTTI"). The facts of mercs2, which has no PDB, are the same as before that change, all
646,312 lines.

**Edge cases and hostile files** of an independent review, `--rtti` against Java's listing. Each takes about 0.5 s
and 230 MB, most of it for the `.sla`, where nothing else is said:

| file | lines of Java | equal | functions only here |
|---|---|---|---|
| `edge.exe`: private, virtual and ambiguous bases | 39 | 38 (`type_info`'s vftable) | |
| `edgem.exe`: the same with `/MERGE:.rdata=.text` | 37 | 37 | `004011c0`, on master too |
| `virtm.exe`: `virt.exe` with `/MERGE` | 73 | 73 | `00401300`, on master too |
| `clr.exe`: mixed C++/CLI | 54 | 53 (`type_info`'s vftable) | |
| `overlap2.exe`: structures over each other | 9 | 9 | |
| `tables10000.exe`: 10,000 pointers to a locator in `.text` | 7 | 7 | |
| `locators5000_16000.exe`: 5,000 locators, a name of 16,000 characters | 2 | 1 (the name, below) | |

- In `locators5000_16000.exe` Java lists the type descriptor only and none of the locators, and so does
  ghidra-rs: the array of 1,000 bases asks for 4 MB in a block of 110,592 bytes. The line that differs is the name of
  the descriptor, of which Java keeps the last 100 characters too.
  Superseded: "The reason is not known", with 5,005 structures here at `f997e6d9ec`.
- Damaged files, on `338cf32643`: 1,200 copies of `edge.exe` and `virt.exe`, with changed words, structures copied over others and
  shifted ones. No panic, no error and none over the limit of 20 s; the slowest took 1.6 s, and in 32 the analyzer
  ended early and said so.

## What is left out

- **The name of an exported vftable** (`??_7Api@@6B@` in `lib.dll`). Java's primary symbol stays the
  demangler's, ``Api::`vftable'``; here it is `Api::vftable` (`lean:` at `Maker::symbol`). Data and comments
  are the same.
- **The names of a PDB in `--rtti` and `--classes`**: they have the analyzer's own names, for the same reason. The
  facts have Java's ([pdb.md](pdb.md), "With RTTI").
- **The compiler** is what the loader's rules say (`pe::compiler`), asked with the "Headers" block and the names
  of the blocks, as Java asks the program. A CLI program is left out as in Java (`pe::is_cli`,
  `OptionalHeader.isCLI`): only one of IL code alone, without a managed native header. Superseded: until
  `067b51ed6d` every program with a COM descriptor was left out, and with it mixed C++/CLI; until the merge
  of `master` the analyzer had a short form of the rules of its own.
- **The analyzer ends early** where an array holds no pointer (Java's IndexOutOfBoundsException), where more
  than 500 class hierarchies lead from one to the next (`lean:` at `MAX_CHAIN`; Java ends where its stack
  does), and where more base classes are visited than the file has words (`lean:` at `Maker::visit`; Java
  has no such limit). The vftables are missing then. The report of `analyze` says so in a line of its own,
  apart from Java's error bookmarks, and `--rtti` has the line `ended`.
  Superseded: until `067b51ed6d` a longer chain was not followed and the rest went on.
- **A lone pointer of the analyzer in an executable block** (a meta pointer, a terminator) has the mark of an
  address table (4), and `fallthroughs_into` (`repair.rs`) stops at the mark of a table only (3): it looks past
  such a pointer for the instruction in front.
- **A name of more than 2,000 characters**: Java keeps the first 1,000 and the last 100, with `...` between
  them; `factsout::ensure_name_length` leaves out the last 100.
- **The turn of the Data Reference step** is the RTTI analyzer's (599), not 602 (`lean:` in `driver.rs`).
- The facts have the RTTI data for 32 and 64 bits (`RTTI_TYPES`, `RTTI_TYPES64`). Superseded: "The facts are 32-bit only". Plate and end-of-line
  comments are in `--rtti`, not in the facts, whose records have no comments.
- **Exception data** (`PEExceptionAnalyzer`, `cmd/data/exceptionhandling`) is not ported: the second half of
  the RTTI and exceptions item.
- **GCC's RTTI** has no analyzer in Java, only the script `RecoverClassesFromRTTIScript`: out of scope.
- **Wine's own DLLs** get no RTTI from Java either: their DOS stub says "Wine builtin DLL", which is no
  compiler Java knows. 24 of them have class names; `msvcp140.dll` was run through Java.

## How to check

```
cd rust && cargo test --release --lib -- rtti
rust/target/release/ghidra-rs analyze <pe32> --rtti ours.rtti
analyzeHeadless <dir> <project> -import <pe32> -scriptPath rust/tools/ghidra -postScript DumpRtti.java java.rtti
diff <(sort ours.rtti) <(sort java.rtti)
```

Java's list may have one line more, the pointer at `type_info`'s vftable, which another analyzer makes.
