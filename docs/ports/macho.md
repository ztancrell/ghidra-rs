# Mach-O loader, first slice (x86-64 and arm64 executables and objects)

Branch `w1-macho`, 2026-12-14. Wave 1 item 4 of `../plans/breadth.md` (4.1): the first slice
of Java's Mach-O loader. `analyze` takes a Mach-O file; `disasm` takes an arm64 one with the
language Java gives it, and a universal file by the slice Java loads.

The slice is what Java's import runs through on the samples: the header and the load
commands, the memory blocks, the entry point, the symbols, the stubs, the undefined symbols,
the bindings of `LC_DYLD_INFO`, the relocations of an object for the two machines, and the
slice of a universal file. The whole format is 21,051 Java lines (the plan); what is left is
under "Not ported".

On every sample the program ghidra-rs loads is Java 12.3's import, line for line and byte for
byte (`rust/tools/macho-ref.sh`, "Measurements"):

| | Go `darwin/amd64` | Go `darwin/arm64` | clang x86-64 object | clang arm64 object |
|---|---|---|---|---|
| language (Java's and ghidra-rs's) | x86:LE:64:default | AARCH64:LE:64:AppleSilicon | x86:LE:64:default | AARCH64:LE:64:AppleSilicon |
| memory blocks: name, start, size, permissions, initialized, checksum of the bytes | 26 / 26 | 26 / 26 | 9 / 9 | 8 / 8 |
| label and function symbols: address, kind, primary, entry point, name | 2,432 / 2,432 | 2,241 / 2,241 | 19 / 19 | 26 / 26 |
| external locations | 55 / 55 | 58 / 58 | 3 / 3 | 3 / 3 |
| external entry points | 1 / 1 | 1 / 1 | 12 / 12 | 12 / 12 |
| functions of the loader (`entry`, the stubs) with what they are thunks of | 56 / 56 | 117 / 117 | 0 / 0 | 0 / 0 |
| relocation table: address, status, type, bytes written, target | 55 / 55 | 58 / 58 | 19 / 19 | 33 / 33 |
| bytes of the initialized blocks after the fixups | 2,160,350, identical | 2,070,917, identical | 1,144, identical | 1,136, identical |
| functions after `analyze` (Java's auto-analysis / ghidra-rs) | 1,773 / 1,082 | 1,803 / 977 | 4 / 3 | 4 / 4 |
| `disasm` of `__TEXT,__text` against `sleigh_ref`, text and p-code | 158,451 lines, 0 differ | 136,393 lines, 0 differ | not run | not run |

The two universal files of the objects load as Java loads them: the first slice of the fat
header, x86-64 in one file and arm64 in the other, each identical to its thin object in every
row above.

## The samples

`rust/tools/corpus/macho/build.sh` builds them into `rust/target/macho` from `main.go` and
`t.c` beside it (go 1.27.5 linux/amd64, clang 23.1.5, llvm-lipo):

| file | what | bytes | sha256 |
|---|---|---|---|
| `hello-amd64` | `GOOS=darwin GOARCH=amd64 go build -trimpath -buildvcs=false`: an executable with `LC_UNIXTHREAD`, `LC_DYLD_INFO_ONLY` (binds), stubs, a `__DWARF` segment without memory | 2,167,232 | `af0466a6a45d9ef1550c3114487999a836b8e7e79f61eb46bf63747346942bbd` |
| `hello-arm64` | the same for `GOARCH=arm64`: `LC_MAIN`, linked at 0x100000000 | 2,081,666 | `1ed04e9ba2e2d5a5695f84f93cec52dd3843d35b90e9ca462583a7c5c1f18717` |
| `t-x86_64.o` | `clang --target=x86_64-apple-macos -O1 -c t.c` | 1,768 | `8a23f247f7122bd387a456b5d446980f365b0fa66249f5a5eedbf6a79791c290` |
| `t-arm64.o` | `clang --target=arm64-apple-macos -O1 -c t.c` | 2,096 | `bff56dc8916ea5440e1a62c2fcf83d2afcbe60c5ae54e89b0adfc277939d2844` |
| `t-fat-x86first.o` | `llvm-lipo -create` of the two objects: x86-64 first | 18,480 | `ddd7d2f7425492ed42ebd22e71eeade7926295f3ddbc1bb27601073d922a7ef3` |
| `t-fat-armfirst.o` | the same file with the two entries of its fat header swapped: arm64 first | 18,480 | `587f541fe7e728a22ee1eb01c0e78a46db854410ecd1417d9785446a767b335d` |

- `llvm-lipo` puts arm64 last whatever order it is given, so the arm64-first file is made by
  swapping the two 20-byte entries.
- `-buildvcs=false` keeps the commit of this repository out of the build info, which Go stamps
  by default. Two builds without it, from two directories of this worktree, were not the same
  file.
- No sample of this table has chained fixups or an export trie (those of "Chained fixups" have both). None has absolute symbols, a lazy pointer section or
  an entry of `LC_DYSYMTAB`'s relocation lists.

## Chained fixups

Branch `w2-macho-fixups`, 2026-12-22 (`../plans/breadth.md`, section 4.2, "Queued first", item 2).
Current linkers write the pointers of a file's data as links of chains, which dyld replaces with
addresses. `rust/ghidra-rs/src/analysis/macho/chained.rs` ports how Java does that at import:

| ghidra-rs | Java | what |
|---|---|---|
| `Chained::parse` | `DyldChainedFixupHeader`, `DyldChainedStartsInImage`, `DyldChainedStartsInSegment`, `DyldChainedImport(s)` | the tables of `LC_DYLD_CHAINED_FIXUPS`; the import formats 1 (plain), 2 (addend), 3 (64-bit addend) |
| `Format::of`, `Format::link` | `DyldChainedPtr` | the 13 pointer formats |
| `Walk::chain`, `Walk::command` | `DyldChainedFixups.getChainedFixups`, `DyldChainedFixupsCommand.getChainedFixups` | the links of a page, what each will hold |
| `Builder::chain_starts`, `thread_starts`, `Walk::thread_chain` | `MachoProgramBuilder.processChainedFixups` (808-868), `DyldChainedStartsOffsets`, `processPointerChain` | the chains of `__TEXT,__chain_starts` and `__TEXT,__thread_starts`, for a file without the command |
| `Builder::apply` | `DyldChainedFixups.fixupChainedPointers` | the bytes, the relocation table (type 0x8888), the symbols the symbol table lacks |
| `hash_order` | `java.util.HashSet`, `DyldFixup.hashCode` | the order of the fixups, which picks the addresses of those symbols |

What Java does, kept as it is:

- **A bound slot holds a small number**, as with the bind tables ("What Java does", 2), plus the
  addend of the link. The addend of the import table (formats 2 and 3) is read and not added.
- **A weak import is bound like any other.**
- **A symbol the symbol table lacks** gets 8 bytes at the end of the EXTERNAL block per bind, with a
  label and a thunk. Java moves its external location to the library of the bind, so a second bind
  of the name makes a second location.
- **`DYLD_CHAINED_PTR_START_MULTI` is not known to Java**: the start of such a page is taken as an
  offset, which here as there finds no chain or a wrong one. Only 32-bit formats need more than one
  chain in a page.
- **Compressed names are not decompressed**: they are read as they are. Here a note says so.
- **A chain that runs out of memory** is dropped, with the later pages of its segment.
- An ordinal past the import table leaves the link as it is, status UNSUPPORTED.

Where this port differs, for files no linker writes:

- A pointer format Java does not know (`DYLD_CHAINED_PTR_TYPE_UNKNOWN`) makes its loop go on a byte
  at a time without an end (read in the code, not run). Here its chains are left out, with a note.
- A second `LC_DYLD_CHAINED_FIXUPS` is a corrupt command. Tables that overlap to more page starts or
  names than the file has bytes for make the command corrupt. Chains with more links than there are
  bytes, and more than 256 MiB of names of missing symbols, fail the load.
- `hash_order` does not follow Java's tree buckets (8 entries or more in one), which can change the
  order of missing symbols.

In `Image::from_macho`:

- An image moved down has the pointers its chained fixups wrote moved with it where they lead into
  the file: rebases, and binds to a symbol the file defines (a weak definition), with their addends.
  The top byte a rebase carries (`high8`) is set aside for that and written back unchanged; before
  (2026-12-22) such a pointer was not moved. In a chain of `__thread_starts` the top byte of a
  negative address, as a kernel's, is a part of the address and is not set aside (2026-12-23).
  The closing note counts the pointers that were not moved.
  The number of an external location stays. Java has no such move at import, and its `setImageBase`
  changes no byte. Superseded (2026-12-22): "the pointers of its chained rebases" only.
- A bound entry of `__got` that does not lead into the file is an import (`Image::imports`).
  Superseded (2026-12-22): every bound entry of `__got`.
- No code is disassembled in the bytes of the header and the load commands (`Image::in_header`),
  where Java has structures. The header is at the segment that starts the file, whatever symbol is
  named `MACH_HEADER`. The range ends at the smallest of three: the end of the last command walked
  whose bytes are in the file, `sizeofcmds`, and the offset of the first section with bytes in the
  file. So one wrong size does not hide code. Superseded (2026-12-22): the end of the last command
  walked alone, whatever `sizeofcmds` says. Which commands are read, and which are corrupt, is Java's.
  The padding after them is searched for code. On `hello-amd64` this takes away one instruction, at
  the header itself (0x1000000). Superseded (2026-12-22): the whole block up to the first section.
- **The number of an external location is an address in a library linked at 0**, and Java looks for
  code there. The measured addresses agree with the rule of `PseudoDisassembler.checkPseudoBody`: no
  other pointer leads into the middle of an instruction. Which analyzer asks was not traced (Data
  Reference is the likely one). On `imports-arm64.dylib`, with 6,000 numbers, Java disassembles
  one instruction, at 6,000; on `imports-x86_64.dylib` 1,750, all but one of a single byte. Here a slot is left out of the
  pointer search (`Image::no_pointers`) where another number or pointer leads into the shortest
  instruction at its value: 4 bytes on arm64, 1 on x86-64, which leaves out none there. The rest of
  the rule needs Data Reference on 64-bit images (`../plans/breadth.md`, wave 2 item 4).

### Its samples

`rust/tools/corpus/macho/build-fixups.sh` builds them with clang and `ld64.lld` 23.1.7, without a
macOS SDK (`libext.tbd` stands in for the library). `cargo test --release --test macho --
--ignored` writes the hand-made ones, `hand-*`. `llvm-objdump --macho --chained-fixups` shows the
tables of the `fx` files.

| files | what | identical to Java's import |
|---|---|---|
| `fx-`, `fx32-`, `fx64-` `x86_64`, `arm64` | executables, import formats 1, 2 and 3; rebases over up to 7 pages, an addend, a weak import, an export trie | all rows; 118 or 119 fixups each |
| `fx-x86_64.dylib`, `fx-arm64.dylib` | the same code linked at 0 | all rows; 118 fixups each |
| `fx-x86_64-gone`, `fx-arm64-gone` | `fx-` with 20 names changed in the import table only | all rows; 40 of the 118 fixups make their symbol |
| `weak-x86_64`, `weak-arm64` | a weak function and a weak table the file defines, bound by name from `__got` and from data, one with an addend | all rows; 4 binds each |
| `imports-x86_64.dylib`, `imports-arm64.dylib` | libraries linked at 0 with 6,000 binds in `__data` | all rows |
| `cs-1`, `2`, `4`, `6`, `8`, `9`, `10`, `12`, `13` `.dylib` | `__chain_starts` with hand-written links, one pointer format each | all rows |
| `ts.dylib` | `__thread_starts` with hand-written links | all rows |
| `hand-1`, `2`, `6`, `7`, `9`, `11`, `12` | hand-made commands: signed pointers, binds, addends, an ordinal out of range | all rows |
| `hand-multi`, `hand-leaves` | a page with the multi-start flag; a chain that leaves the memory | all rows |

"All rows" are the rows of the table at the top and every byte of the initialized blocks.

After auto-analysis, on the `fx` executables and libraries, the addresses of the instructions are
Java's (compared address by address on six of the ten: 94 on x86-64, 109 on arm64). The functions:

| | Java | ghidra-rs | not found |
|---|---|---|---|
| x86-64 | 6 | 5 | `_twice` |
| arm64 | 6 | 4 | `_twice`, `_thrice` |
| `-gone` | 46 | 5 and 4 | the same, and the 40 thunks in the EXTERNAL block, which `Image` does not have |
| `weak-` | 4 | 4 | |
| `imports-` | 0 | 1 | (`_f`, the export, is not a function in Java; why was not traced) |

- Only pointers in data lead to `_twice` and `_thrice`. The code is disassembled here; no function
  is made of it. Which of Java's analyzers makes them was not traced.
- The instructions of the two `weak-` files are Java's: 31 on x86-64, 35 on arm64.
- On `imports-x86_64.dylib` there are 3,514 instructions here, Java's 1,750 among them. On
  `imports-arm64.dylib` there is one on each side: `_f` here, the one at 6,000 in Java (a single
  pointer to code is no table here).
- The purge of the `printf` stub is 0 in Java and unknown here.

lld writes `DYLD_CHAINED_PTR_64` only: the other formats are measured on hand-written links. The
formats 3 (`PTR_32`) and 5 (`PTR_32_FIRMWARE`) have a unit test and no run of Java. No file linked
by Apple's linker was there to load.

## What was ported

All of it is `rust/ghidra-rs/src/analysis/macho.rs`, but for the chained fixups (above). The
Java sources are
`Ghidra/Features/Base/src/main/java/ghidra/app/util/opinion/` (`MachoLoader`,
`MachoProgramBuilder`), `.../util/bin/format/macho/` and `.../util/bin/format/ubi/FatHeader`,
and the two relocation handlers in `Ghidra/Processors/x86` and `Ghidra/Processors/AARCH64`
(`.../macho/relocation/`).

| ghidra-rs | Java | what |
|---|---|---|
| `Header::parse`, `parse_commands` | `MachHeader` (113-198, 475-496), `LoadCommandFactory.getLoadCommand`, `SegmentCommand`, `Section`, `RelocationInfo`, `SymbolTableCommand`, `NList`, `DynamicSymbolTableCommand`, `ThreadCommand`, `EntryPointCommand`, `DyldInfoCommand` | the header; the load commands, segments first; the names made valid (`__INVALID.0` is the unnamed segment of an object) |
| `bind_table`, `export_trie` | `commands/dyld/BindingTable`, `commands/ExportTrie` | the bind opcodes; the export trie, breadth first |
| `thin` | `MachoLoader.findSupportedLoadSpecs`, `matchUniversalBinaryProvider`, `FatHeader` | the slice of a universal file |
| `memory_blocks`, `create_block`, `split` | `processMemoryBlocks`, `createMemoryBlock` (215-382) | a block per segment and per section |
| `entry_point` | `processEntryPoint` (482-528) | `LC_MAIN`, then `LC_UNIXTHREAD`, then `LC_THREAD`: the first is `entry`, a label, an entry point and a one-byte function |
| `exports` | `processExports` (530-581) | a label and an entry point per export of a trie |
| `symbol_tables` | `processSymbolTables` (583-651) | a label per defined symbol; an entry point per external one unless a trie gave them |
| `stubs`, `one_byte_function` | `processStubs` (653-704), `createOneByteFunction` | a function per stub, named by its indirect symbol, a thunk of the external function |
| `undefined_symbols`, `absolute_symbols` | `processUndefinedSymbols`, `processAbsoluteSymbols` (706-806), `MemoryBlockUtils.addExternalBlock` | the EXTERNAL block (0x100 bytes a symbol) and the ABSOLUTE block |
| `dyld_info`, `first_named` | `processDyldInfo`, `processBindings` (870-976) | the bind, lazy bind and weak bind tables |
| `relocations`, `perform`, `target` | `processSectionRelocations`, `processExternalRelocations`, `processLocalRelocations`, `performRelocations` (1198-1263, 1366-1427), `MachoRelocation` | the relocations of the sections and of `LC_DYSYMTAB` |
| `relocate_x86_64` | `X86_64_MachoRelocationHandler.relocate` | UNSIGNED, SIGNED, BRANCH, GOT_LOAD, GOT, SUBTRACTOR, SIGNED_1, SIGNED_2, SIGNED_4 |
| `relocate_arm64` | `AARCH64_MachoRelocationHandler.relocate` | UNSIGNED, SUBTRACTOR, BRANCH26, PAGE21, PAGEOFF12, GOT_LOAD_PAGE21, GOT_LOAD_PAGEOFF12, POINTER_TO_GOT, ADDEND, AUTHENTICATED_POINTER |
| `header_markup` | `setupHeaderAddr`, `markupHeaders` (978-1122) | the label `MACH_HEADER`, and the HEADER block of a file whose first segment does not start it |
| `Image::from_macho` | | the program as an `Image` |

A load command the end of the file cuts short is `Command::Corrupt`: Java skips it with a line
in its log and loads the rest (`CorruptLoadCommand`). A command without its 8-byte head, or
more than 32,768 commands, fails the load, as in Java. `rust/ghidra-rs/tests/macho.rs` has
both, and the blocks of a small hand-made segment.

## What Java does, kept as it is

Each of these was first ported as the code reads at a glance, then corrected against Java's
output.

1. **A section's block runs to the next section.** `createMemoryBlock` cuts the segment's
   block at the start of a section. The part before keeps its name; the section takes all
   that follows, its padding too. A second cut at the section's end is made only where the
   section starts a block, and what is left then keeps the segment's name. So `__text` of
   `hello-amd64` is 0x8bc20 bytes for a section of 0x8bc11, `__gopclntab` runs to the end of
   `__TEXT`, and the 8 bytes after `__go_fipsinfo`, which starts a block, are a block `__DATA`.
2. **A bound slot holds a small number.** A binding writes the address of the first symbol
   of its name. Java 12.3 keeps an external location in the global namespace, and its index
   of names goes by the low 32 bits of the address key (`SymbolDatabaseAdapterV6`, 298-310,
   536-547). The external location of the import comes before its stub, and its address is
   its number in the EXTERNAL space: the `__got` of the Go samples holds 1, 2, 3 and so on,
   not the addresses of the stubs. The binding's addend is not added.
3. **A relocation that names an undefined symbol fails.** Its target is looked up by name
   and address, then by name alone where exactly one symbol has the name. An undefined symbol
   has two: its label in the EXTERNAL block and its external location. Java logs "Relocation
   target not found" and leaves the bytes: 3 of the 19 entries of the x86-64 object, 4 of the
   33 of the arm64 one.
4. **A relocation that names a section is skipped.** The bytes already hold the address.
5. **The GOT relocations point at the symbol.** Java makes no GOT for an object.
6. **`X86_64_RELOC_SUBTRACTOR` and `ARM64_RELOC_SUBTRACTOR`** subtract in the order the
   stored addend picks (`addend > 0` or not). Kept as written; the 6 pairs of the objects
   come out as Java's.
7. **A segment with file bytes and no size in memory is an overlay.** The `__DWARF` segment
   of a Go executable is a block of its own address space, cut into its sections. `Image`
   has no such space: `Macho::load` has these blocks (`Block::space`), `Image::from_macho`
   leaves them out.
8. **The first slice of a universal file.** Each slice is asked for its language in the
   order of the fat header, and the import takes the first answer. Measured in both orders.
9. **`__PAGEZERO` is no block.** The header of an executable is the start of its `__TEXT`
   block; that of an object is an overlay block `HEADER`.

## The image below 4 GiB

Superseded (2026-12-14): "`Image` keeps 32-bit addresses until wave 1 item 2 widens them". It keeps
64-bit ones now; `from_macho` moves the image down still, because lifting that moves every
measured address: a follow-up. `hello-arm64` is linked at
0x100000000, as every arm64 and every clang x86-64 executable is. `Image::from_macho` moves
such an image down as Java's `Program.setImageBase` moves one: every block, symbol and entry
by the same amount, no byte changed. The new base is 0x10000000 (`macho::REBASED`); the
amount is in `Image::macho_rebase` and in a warning of `analyze`.

- The limit: a pointer in the data of a moved image still holds the address of the file,
  which is no address of the moved image, unless a chained rebase wrote it: those are moved too
  where they lead into the image (2026-12-22). Code references are relative on both machines and
  stay right.
- `Macho::load` is not moved: it has the file's own 64-bit addresses, and that is what is
  compared with Java.
- `hello-amd64` is linked at 0x1000000 (Go's own layout for amd64) and is not moved; the
  objects are at 0.
- The upgrade is 64-bit addresses in `Image`. Then the move goes.

## How it is wired

- `rust/ghidra-rs/src/analysis/macho.rs` (new): `Macho::load`, `Image::from_macho`, `thin`,
  `is_macho`, `parse_commands`.
- The registry (`rust/ghidra-rs/src/lang.rs`): a column `Language::macho_cpu`, the CPU type
  of the language's Mach-O files as Java's opinion file has it, with `for_macho` and
  `for_macho_cpu`. `x86::X86_64` has 0x01000007. A new entry `aarch64::AARCH64_APPLE`,
  AARCH64:LE:64:AppleSilicon, has 0x0100000c: Java's language for an arm64 Mach-O file, with
  its own `.sla` (`AARCH64_AppleSilicon.sla`, now in the list of `rust/build-sla.sh`),
  `AARCH64.pspec` and `AARCH64_apple.cspec`. Its other columns are v8A's.
- `rust/ghidra-rs/src/main.rs`: `analyze` takes a file with a Mach-O magic; `disasm` takes
  the slice of a universal file and the Mach-O language of the CPU type.
- `rust/ghidra-rs/src/analysis.rs` (Superseded: split, now `analysis/image.rs` and `analysis/driver.rs`): `Format::MachO`; `Image::macho_rebase` and
  `Image::macho_notes` (the loader's log, shown as warnings); the code section of a Mach-O
  file is `__text` where the analysis asks for `.text`; the loader's functions go in
  `Image::elf_funcs`. `rust/ghidra-rs/src/mcp.rs`: the name of the format.
- `rust/tools/sleigh_ref.cc`: `AARCH64_AppleSilicon.sla` takes the context defaults of
  `AARCH64.pspec`.
- The check: `rust/tools/ghidra/DumpLoad.java` (a pre-script: Java's import before
  auto-analysis), the example `rust/ghidra-rs/examples/macho_load.rs` (the same lines from
  `Macho::load`), `rust/tools/macho-ref.sh` (both, compared).

## Measurements

Java is the 12.3 build of `rust/README.md`, "The 12.3 reference". In a worktree under
`.claude/`, `PROJ` names a directory without a component that starts with `.`.

```sh
cd rust
tools/corpus/macho/build.sh
cargo build --release --bins --examples
export GHIDRA=$PWD/target/java123/ghidra_12.3_DEV JAVA_HOME=/usr/lib/jvm/java-25-openjdk
for f in hello-amd64 hello-arm64 t-x86_64.o t-arm64.o t-fat-x86first.o t-fat-armfirst.o; do
    OUT=$PWD/target/macho/ref tools/macho-ref.sh target/macho/$f
done
```

The loader's rows are in the table at the top. `macho-ref.sh` sorts the lines of both sides
and counts the identical ones, and compares the bytes of the initialized blocks with `cmp`.
The compiler spec is not compared (see "Not ported").

The relocation table of the objects, Java's and ghidra-rs's alike:

| | applied | failed (an undefined symbol) | skipped (a section) |
|---|---|---|---|
| x86-64, 19 entries | 14: UNSIGNED 2, SIGNED 6, BRANCH 1, SUBTRACTOR pairs 3, SIGNED_1 1, SIGNED_4 1 | 3: UNSIGNED, BRANCH, GOT_LOAD | 2: UNSIGNED, SIGNED |
| arm64, 33 entries | 25: UNSIGNED 3, SUBTRACTOR pairs 3, ADDEND pairs 2, BRANCH26 1, PAGE21 8, PAGEOFF12 8 | 4: UNSIGNED, BRANCH26, GOT_LOAD_PAGE21, GOT_LOAD_PAGEOFF12 | 4: UNSIGNED |

The relocation table of the Go samples is their bindings: 55 and 58, all applied.

`analyze` runs on each sample. Its functions next to those of Java's auto-analysis
(`DumpPurges.java`, external functions left out). Matching is not the bar of this slice:

| | Java functions | ghidra-rs functions | Java instructions | ghidra-rs instructions |
|---|---|---|---|---|
| `hello-amd64` | 1,773 | 1,082 | 129,995 | 100,026 |
| `hello-arm64` (moved to 0x10000000) | 1,803 | 977 | 132,953 | 75,629 |
| `t-x86_64.o` | 4 | 3 | 63 | 63 |
| `t-arm64.o` | 4 | 4 | 71 | 71 |

- Java names the functions of a Go file from its `pclntab` (the Golang analyzers); ghidra-rs
  has the entry, the stubs and what the flow and the start patterns reach.
- On `hello-arm64` the summary line of `analyze` says 977 functions and `--purges`
  writes 919 lines. Not looked into.
- The x86-64 object's missing function is `_twice` at address 0, which only a pointer in
  `__data` reaches: a loaded 0 is no address for the analysis.

`disasm` against the C++ engine, as "Verifying against the C++ engine" of `rust/README.md`
has it, on the whole `__TEXT,__text` of each Go sample (the section starts with the build ID,
which is no code: the words that do not decode are the same on both sides):

| | `.sla` | start | bytes | lines (decoded + bad) | p-code lines | differing |
|---|---|---|---|---|---|---|
| `hello-amd64` | `x86-64.sla` | 0x1001000 | 572,433 | 158,451 (158,439 + 12) | 820,997 | 0 |
| `hello-arm64` | `AARCH64_AppleSilicon.sla` | 0x100001000 | 545,572 | 136,393 (136,366 + 27) | 542,054 | 0 |

```sh
llvm-objcopy --dump-section=__TEXT,__text=text.raw target/macho/hello-arm64 copy
target/sleigh_ref ../Ghidra/Processors/AARCH64/data/languages/AARCH64_AppleSilicon.sla text.raw 100001000 pcode > ref.txt
target/release/ghidra-rs disasm target/macho/hello-arm64 --addr 100001000 --count 1000000000 --pcode \
  | sed -E 's/^([0-9a-f]{16})  ([0-9a-f]{2} ?)+ +/\1  /; s/^([0-9a-f]{16})  \(bad.*/\1  (bad)/; s/    <no p-code.*/    <no p-code>/' > rs.txt
diff rs.txt ref.txt
```

`cargo test --release`: 263 tests pass, 0 fail (16 test binaries; `tests/macho.rs` has 2). `cargo fmt --check` and
`cargo clippy --all-targets -- -D warnings`: clean.

## Not ported

Refused with an error that names it:

- the threaded bindings of arm64e (`BIND_OPCODE_THREADED` in `LC_DYLD_INFO`). Superseded (2026-12-22):
  "chained fixups (`LC_DYLD_CHAINED_FIXUPS`, `__TEXT,__chain_starts`, `__TEXT,__thread_starts`)", now
  ported ("Chained fixups").
- a file of another CPU type (x86, ARM, PowerPC, ARM64_32): no language of the registry has
  its `macho_cpu`.
- a prelinked kernel or a file set (`MachoPrelinkProgramBuilder`). Told by the file type
  `MH_FILESET` or a `__PRELINK_INFO` segment with file bytes, which is not Java's own test.
- a universal file whose first slice of a CPU type Java has a language for is not x86-64 or
  arm64, and one with an archive as a slice.

Left out, the load goes on:

- the compiler spec Java picks by the file: `golang` for a Go file (`AARCH64_golang.cspec`),
  where the arm64 entry has `AARCH64_apple.cspec` and x86-64 has `x86-64-gcc.cspec` (Java's
  too, `gcc`). `macho-ref.sh` leaves the column out.
- the libraries (`processLibraries`) and the library of an import (`fixupExternalLibrary`):
  an external location has a name only.
- the markup: the data types of the header, of the load commands and of the sections
  (strings, pointers), the labels of a lazy pointer section (`processLazyPointerSection`) and
  of `__program_vars`, the Go build info, the program tree, the bookmarks, the program's
  properties.
- the rebase table and `LC_DYSYMTAB`'s tables of contents, of modules and of references are
  not read. Java reads them and makes nothing of them at import; a broken one makes its
  command corrupt there and not here.
- the load commands this slice makes nothing of (libraries, UUID, versions, code signature,
  function starts, data in code) are only checked to lie in the file.
- Java's checks of a symbol's name beyond the replaced characters.
- the dyld cache, the Objective-C, Swift and Golang analyzers, `LC_FUNCTION_STARTS` as
  function starts: later waves (`../plans/breadth.md`, waves 5 and 7).
- in `Image`: the import names (`Image::imports` has the chained binds of `__got` only), the labels (only the entry points
  and the loader's functions are kept), the EXTERNAL block. `--facts`, `--store`,
  `--abi-callers` and `--decomp-prelude` refuse a Mach-O file. The console and the MCP server
  load none.

## Not run

- Ported from the Java text and applied by no sample: the ABSOLUTE block (Superseded, 2026-12-22: "the export trie", which
  the lld-linked files have);
  `X86_64_RELOC_GOT_LOAD`, `GOT` and `SIGNED_2`, `ARM64_RELOC_GOT_LOAD_PAGE21`,
  `GOT_LOAD_PAGEOFF12`, `POINTER_TO_GOT` and `AUTHENTICATED_POINTER` on a defined symbol;
  scattered relocations; the relocation lists of `LC_DYSYMTAB`; the lazy and weak bind
  tables apart from what the Go linker writes; a binding to an import without a stub;
  `LC_THREAD`; a big-endian or 32-bit header (read, then refused for its CPU type).
- An executable linked by ld64. Superseded (2026-12-22): "or lld: none was built" ("Chained fixups").
- The decompiler on a Mach-O file, and every analyzer of the two languages against Java on
  one: the columns of the analysis are those measured on ELF files.
- `disasm` against `sleigh_ref` on the objects.

## Decided

- Decided (2026-12-14): bound slots keep Java 12.3's 1, 2, 3… (the external locations' numbers) for byte equality.
