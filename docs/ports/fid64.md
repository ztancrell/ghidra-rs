# Function ID for 64-bit Windows programs

Slice W64-5 of the plan for C on 64-bit Windows programs (2026-12-29, on master `46c4358dd6`).
`ghidra-rs` names the library functions of a PE32+ of Visual Studio by their bytes, as Java 12.3's
Function ID analyzer does with its default options. The engine was there for 32 bits
(`rust/README.md`, "Function ID"); this note has what 64 bits needed, what the comparison with
Java showed to be wrong for both sizes, the results, and what is left out.

Java sources: `Ghidra/Features/FunctionID/src/main/java/ghidra/feature/fid/` (`F/` below) and
`Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/app/plugin/processors/sleigh/` (`S/`).

## What is ported

| rule | Java | here |
|---|---|---|
| **The databases of a program.** A database is opened when one of its libraries has the program's language id, the variant apart, and the compiler spec ids of that language's libraries hold the program's. No id at the first library is every compiler spec. Ghidra's ten databases each have one language and the compiler spec `windows`: five are for `x86:LE:32:default`, five for `x86:LE:64:default`. So a PE32+ of clang (`clangwindows`) or of gcc gets none, as in Java. The language version of a library is not looked at | `F/db/FidFilter.java:79-113` (`addLibrary`), `:154-186` (`test`), `:248-268` (`ProcessorSizeComparator`); `F/db/LibraryRecord.java:113-147`; `F/db/FidQueryService.java:44-52` | `fid.rs`: `can_process`, `FidDb::open_for`, `apply_default`; `lang/x86.rs`: `fid: true` on `WIN64` |
| **A relocation at a constant.** A constant whose bytes have a relocation is "present, not used" in the specific hash and is not counted. A PE's table has every base relocation | `F/hash/MessageDigestFidHasher.java:58-78` (`hasRelocation`), `:147-150`; `PeLoader.java:330-361` | `fid.rs`: `has_relocation`, with `Image::relocations` |
| **A constant that is an address.** The whole constant of an operand with a reference is not counted. An address is 64 bits wide: `LEA RDX,[RIP+x]` has the constant `0x14001e150`, which was cut to 32 bits before | `MessageDigestFidHasher.java:151-158`; `InstructionDB.java:373-391` | `fid.rs`: `hash` (`address_mask`) |
| **A call for the count of code units.** `FlowType.isCall`: also an instruction whose p-code calls and then returns. `INT3` is `call [swi]; return`, and Visual Studio puts one behind a call that does not come back. A `JMP` to a function is a call (Shared Return Calls), but not the jump that is the entry of a function itself (a thunk) and not one to the entry of its own function. The children and parents go by the same calls | `MessageDigestFidHasher.java:126-128`; `ia.sinc` (`:INT3`); `Ghidra/Features/Base/src/main/java/ghidra/app/cmd/analysis/SharedReturnAnalysisCmd.java:443-457` | `fid.rs`: `calls`, `hash_insns`, `relations` |
| **The instruction mask of a decision.** The bits a decision node tests go into the mask as a `PatternBlock`, which keeps its leading zero bytes as an offset of its own; the logger places the block without that offset. Bits of a later byte count at the first byte of the decision. It shows where the matched pattern does not test them again: `INC` and `DEC` of memory (`FF /0`, `FF /1`) on x86-64 | `S/DecisionNode.java:113-121`; `S/SleighDebugLogger.java:1187-1205` (`InstructionBitPattern.getMask`) | `sleigh.rs`: `resolve_decision` |
| **A pattern whose context fails.** Its instruction bits do not join the mask | `S/pattern/CombinePattern.java:122-143`; `S/SleighDebugLogger.java:828-836` | `sleigh.rs`: `pat_match` |
| **Children and parents through thunks.** A child that is a thunk is the function its thunks end at. Who calls a thunk of a function is a parent of that function | `F/service/FidProgramSeeker.java:81-108` (`getChildren`), `:142-185` (`getParents`) | `fid.rs`: `relations` |
| **One hash, one relation.** The children, and the parents, of a function are unique by their full hash: two children with the same code count once | `F/service/HashFamily.java:42-50` | `fid.rs`: `family` |
| **A thunk is not marked** | `F/cmd/ApplyFidEntriesCommand.java:85-87` | `fid.rs`: `apply` |
| **The entry of a 64-bit program is not marked.** The loader names it `entry`, an imported symbol, as it names the exports. Of a 32-bit PE the entry is still marked: its facts have no `entry` label, so it would go from its library name to `FUN_<address>` (`lean:` at `loader_names`) | `ApplyFidEntriesCommand.java:247-249`, `:276-286` (`hasUserOrImportedSymbols`) | `analysis/pe.rs`: `loader_names`; `fid.rs`: `loader_named` |
| **A TLS callback is not marked.** The loader labels the callbacks of the TLS directory `tls_callback_<i>`, imported symbols too: the pointers at AddressOfCallBacks up to a null, 20 at most. In both sizes | `Ghidra/Features/Base/src/main/java/ghidra/app/util/bin/format/pe/TLSDataDirectory.java:73-88` (the label: `:86-87`) | `analysis/pe.rs`: `tls_callbacks`, `loader_names`; `fid.rs`: `loader_named` |
| **A file that is no database.** A `.fidbf` that cannot be opened is logged and left out: its filter is empty. Here it is a warning that names the file, also for a file damaged inside its tables, which gives an error and no panic. A database that is for the program and cannot be read stops the run: Java's command gives up there and names nothing | `F/db/FidFile.java:58-74` (`isValidFile`), `:202-211`; `F/cmd/ApplyFidEntriesCommand.java:102-105` | `fid.rs`: `open_all`, `apply_default`, `BufferFile::node` |
| **A name that a later function gets alone.** A function with several names loses the one a later function matches alone; with one name left it has no `FID_conflict:` name | `ApplyFidEntriesCommand.java:325-344` (`removeConflictSymbols`), `:304-320` (`deleteSymbol`), `:385-426` (`applyConflictLabels`); `SymbolManager.java:596-631` | `fid.rs`: `apply` (`marked`) |

Not 32-bit only, and unchanged: the thresholds (14.6, and 30 for several names;
`F/service/FidService.java:45-48`), the instructions that are skipped
(`X86InstructionSkipper`, one list for the processor `x86`), the score
(`FidProgramSeeker.java:314-374`), the choice among several names (`MatchNameAnalysis`), and the
demangler for the names, which Function ID calls without the program
(`DemanglerUtil.java:101-115`). REX prefixes and operands relative to RIP need no rule: the masks
and the operand objects come from `x86-64.sla`.

## How the names reach the facts

`fid::apply_default(&img, &an, &sl)` is the entry point, and `main.rs:1003` calls it for
`--functions`, `--prelude` and `--facts` already. It opens the databases of the image's
language and compiler spec. `--facts` takes a PE32+ of Visual Studio since W64-3a, and writes the
names from the map it gets.

`mcp.rs:201` calls it too, so the prelude of a PE32+ opened over MCP has the names now.

The CSV of `--functions` has them as well (249 and 142 on the two programs). Its names go
through `scripts::demangle`, which takes the size of the program now: a C name such as
`_initterm` keeps its `_` in a 64-bit program and loses it in a 32-bit one (`MDObjectC`), where
it lost it in both before.

The names Function ID keeps off are written by `analysis/pe.rs`: `loader_names`: `tls_callback_<i>` in
both sizes and the `entry` of a 64-bit PE. The facts, the CSV and the prelude take them from there
(`factsout.rs`: `loader_labels`, `symbol_names`). Which name an address has is Java's order, where the
first label made is the primary one (`SymbolManager.createLabel`, SymbolManager.java:3249):

1. a symbol of the PDB with a signature, a namespace or a mangled name
   (`DefaultPdbApplicator.createSymbolInternal`); a public C name of the PDB is not ahead of the loader's;
2. a symbol of the COFF symbol table (PeLoader.java:152), which Java makes primary (`setPrimary`,
   `AbstractPeDebugLoader.processDebugCoffSymbol`) unless it is a section's name. Its name is not ported: no
   `tls_callback_<i>` or `entry` stands there, and Function ID still keeps off (`analysis/pe.rs`:
   `coff_symbols`). `lean:` an export there still has its own name;
3. `tls_callback_<i>`, made with the data directories (PeLoader.java:140); of two callbacks at one
   address the first;
4. an export (PeLoader.java:144); one behind a callback still gives the calling convention of its name;
5. `entry` (PeLoader.java:154, :769);
6. Function ID.

A callback or an entry that is only a jump is a thunk with that name, and a thunk of it takes the name too.
Where the PDB has a public name there that the demangler takes for a C function, it is a function of its own
(`DemangledFunction.applyTo`, `shouldThunkBePreserved`). The label of a start pattern is ahead of 3 to 6, but
where the loader's label, the export or the PDB's public name has it in its own name
(`FunctionStartAnalyzer.setFunctionLabel`).

## Results against Java 12.3

The two programs of the plan, copied to `rust/target/fid64/bin/`:

| program | bytes | SHA-1 |
|---|---|---|
| `MxGame2021.exe` (`MX vs ATV Legends/`) | 285,184 | `5f2764eef6a63a24ea29c998e61f18fc455c785b` |
| `steam_api64.dll` (`Zero Mass/`) | 319,128 | `05ea59cc2b15a10c66277659d5d0b51750460d28` |

```
cd rust && cargo build --release --example fid_dump
GHIDRA=$PWD/target/java123/ghidra_12.3_DEV tools/fid-ref.sh \
    $PWD/target/fid64/bin/MxGame2021.exe $PWD/target/fid64/bin/steam_api64.dll
```

`tools/fid-ref.sh` runs Java once per program (`tools/ghidra/DumpFid.java`, a post-script) and
keeps its dump, runs the example `fid_dump`, which does the analysis of `analyze --facts` and
then `fid::apply_default`, and compares function by function. "Same" is: both mark the function,
Java has our name among the symbols at its entry, and Java's plate comment begins with ours.

| | `MxGame2021.exe` | `steam_api64.dll` |
|---|---|---|
| functions: Java, here, both | 403, 403, 403 | 1,109, 1,109, 1,109 |
| of those with the same body | 397 | 1,106 |
| marked by Function ID: Java, here | 250, 249 | 142, 142 |
| **same** | **249** | **142** |
| different name or comment | 0 | 0 |
| only Java | 1 | 0 |
| only here | 0 | 0 |
| instructions both have, the same for the hasher | 17,243, 17,243 | 45,656, 45,655 |

On the first build, which had the databases, the relocations, the 64-bit addresses and the thunks
and none of the other rules, the same dumps gave: 248 the same, 1 with another name, 3 only here
and 1 only Java on `MxGame2021.exe`; 141, 1, 1 and 0 on `steam_api64.dll`; and 17,186 and 45,551
instructions the same.

What is left:

- **`0x140006324` of `MxGame2021.exe`, only Java** (`?exit_or_terminate_process@@YAXI@Z`). Not a
  miss of Function ID: the function has another body when Java's Function ID runs. It ends in
  `CALL [ExitProcess]; INT3`, and at that time Java still has the `INT3` in the body; later it
  cuts the body behind the call, to the 73 addresses both have at the end. Checked: the hash of
  our body with the byte `cc` at `0x14000636d` added is the record's (14 code units, full hash
  `e257550d44e0d52d`); without it, it is the hash Java's dump has
  after analysis (`2ab0fa8890579d53`), which no record has. `ghidra-rs` hashes the bodies as
  they are at the end of the analysis.
- **One instruction** is not the same for the hasher: `0x13b427cfb` in `steam_api64.dll` is a
  `JMP` that is a call in Java and none here. Its function, `0x13b427cf8`, has 8 bytes and no
  hash, so no result depends on it. Not traced.
- **Functions with another body** (6 and 3) are the analysis's, not Function ID's: none of them
  is marked on either side.

## The 32-bit results

The rules above are Java's for both sizes, so the 32-bit results were measured again:
`ghidra-rs analyze Mercenaries2.analysis.exe --facts <out>` (SHA-1
`22a47d4ee4d2d91fd0fc4ddd5405174f0cd70c4f`), once with a build of master `46c4358dd6` and once
with this change, then `diff` of the two files.

- Function ID names 1,583 functions from 5 databases; master names 1,586.
- **The facts are not the same bytes.** They differ in 15 lines, all of three functions:
  `0x22a7f21`, `0x232cdb2` and `0x23968be` were `__unlock_fhandle` ("Single Match", with a plate
  comment) and have no Function ID name now.
- Java names none of the three: its facts of the same program
  (`rust/target/ghidra-ref-plain/mercs2.facts` and `rust/target/ghidra-ref/mercs2.facts` of the
  main tree) have `FUN_022a7f21`, `FUN_0232cdb2` and `FUN_023968be`. So the three are now as in
  Java, and nothing else changed.
- The rule that takes them out is "one hash, one relation" (`F/service/HashFamily.java:42-50`).
  Traced on `0x22a7f21`: its record has 9 code units, and its two parents, `0x22a5f1b` and
  `0x22a6182`, have the same full hash and 3 code units each. Counted twice they gave 15.0,
  over the 14.6 of the threshold; counted once they give 12.
- The CSV of `--functions`, written in the same runs, is the same bytes as master's: a 32-bit
  program is demangled as before, and the three functions are not among its 23,357 rows, which
  are the functions of `.text`.

## Not ported

- **The body of a function as it is when Function ID runs.** Java runs the analyzer between
  others, and one function above shows it. The analysis keeps no history of a body.
- **The source languages of a program** (`Program.getSourceLanguageIDs`, new in 12.3). A
  database that names source languages and passes the rest of the filter stops with `not
  ported`. None of Ghidra's ten does.
- **The operand a reference is at.** A constant counts as an address when its value is an
  address the instruction refers to (`lean:` at `HashInsn`), as in 32 bits.
- **The order of the parents.** Where two parents have one full hash and not the same count of
  calls, Java keeps the one whose call comes last by address, `fid.rs` the one with the higher
  entry (`lean:` at `family`).
- **The options of the analyzer**: "Ignore Database Filters", "Always Apply FID Labels" and the
  two thresholds are Java's defaults.
- **The entry of a 32-bit PE** stays marked (see the table).
- **The TLS directory in the file.** The callbacks are read through the loaded image (`lean:`
  at `tls_callbacks`); Java reads the directory at its offset in the file.
  Superseded (2026-12-29): "The names of the TLS callbacks" and "The name `entry` in the CSV and in the
  console prelude" at the end of this list. Both are written now, see "How the names reach the facts".
- **Four rare cases of the loader's names**, found in review by reading Java's source; no program at hand
  shows one, and nothing warns:
  - a 32-bit callback that is exported under a plain name does not get the calling convention of its public
    name in the PDB (Java demangles every symbol of the address);
  - the COFF symbols of the debug directory (`AbstractPeDebugLoader.processDebugCOFF`), in old Microsoft
    programs, are not read, so `tls_callback_<i>` or `entry` stands where Java has the symbol;
  - the label of a start pattern is compared with one export of the address and with no COFF symbol, where
    Java looks at every symbol, so it can rename a function that Java leaves;
  - a COFF symbol whose name Java rejects (a zero byte or a space inside) can take the loader's name away.

## Checks

- `cargo test --release -p ghidra-rs --test fid`: 6 tests. `fid_damaged_database` gives
  `open_all` five files that are no database, one of them a table that is its own child, and
  expects five warnings and the databases of the program. `fid_hash_x64` hashes
  `__vcrt_initialize_locks` as linked into `MxGame2021.exe` and expects the four values Java's
  dump has; it fails without the mask of a decision, with an address cut to 32 bits, or with a
  relocation counted at the wrong bytes. `fid_database_filter` has the rules of the filter.
  `fid_db_record_x64` finds the record in the databases opened for `x86:LE:64:default` and
  `windows`, and none for `clangwindows`.
- `cargo test --release -p ghidra-rs --lib -- fid::tests scripts::tests the_tls_callbacks
  the_names_of_the_loader a_coff_symbol a_public_c_name a_start_label`: 7 tests: the entry of a
  32-bit and of a 64-bit PE and the TLS callbacks in `loader_named`, the TLS callbacks of a damaged PE,
  `_initterm` in 32 and 64 bits, the names of the loader in the facts, the CSV and the prelude,
  a COFF symbol ahead of them, a public C name behind the label of a jump, and the label of a start pattern.
- The tests read `Ghidra/Processors/x86/data/languages/x86.sla` and `x86-64.sla`
  (`rust/build-sla.sh`).
