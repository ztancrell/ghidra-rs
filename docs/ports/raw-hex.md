# Raw Binary, Intel HEX and Motorola S-record loaders

Branch `w1-rawhex`, 2026-12-14. Wave 1 item 3 of `../plans/breadth.md` (4.1): Java's three
loaders of a file without a container, for `disasm` and `analyze`. Such a file names no machine,
so the caller names the language, and the base address of a raw binary.

| | result |
|---|---|
| the bytes of an ELF's loaded sections at their addresses, in its `objcopy -O binary`, `-O ihex` and `-O srec` files | all, on 5 ELFs of 4 machines (1,916 to 198,502 bytes each) |
| memory blocks against Java 12.3's loaders: name, start, size, permissions, bytes | identical: 78 of 78, on 11 files |
| the loaders' symbols against Java 12.3 | identical: 49 of 49 |
| functions of `analyze`, next to Java's auto-analysis | "Functions" below; not expected to match |

## What was ported

Java's sources are in `Ghidra/Features/Base/src/main/java/ghidra/app/util/opinion/`
(`MemoryBlockDefinition` and `SleighLanguage` in `Ghidra/Framework/SoftwareModeling`).

| ghidra-rs | Java | what |
|---|---|---|
| `raw::Options::loader_for`, `hex::sniff` | `MotorolaHexLoader.isPossibleHexFile` | which loader takes a file |
| `raw::binary` | `BinaryLoader.loadProgramInto`, `validateOptions`, `clipToMemorySpace` | one block: the bytes of the file from the file offset on, at the base address; read, write, execute |
| `hex::intel`, `hex::intel_record` | `IntelHexLoader.processIntelHex`, `IntelHexMemImage.parseLine`, `IntelHexRecordReader.readRecord`, `IntelHexRecord` | the six record types and the checks of a line; a wrong checksum is reported and the record taken |
| `hex::intel_blocks` | `IntelHexMemImage.createMemory`, `AddressSetPartitioner` | records that touch are one block, cut at each base an extended address record names; all read, write, execute |
| `hex::motorola` | `MotorolaHexLoader.processMotorolaHex` | S1, S2 and S3 records to blocks: a new one where a record does not follow the one before, and where the loader's 64 KiB buffer is full; the last block alone is writable and executable |
| `raw::default_blocks` | `AbstractProgramLoader.createDefaultMemoryBlocks`, `MemoryBlockDefinition` | the `<default_memory_blocks>` of the `.pspec`; none where a block of the file is |
| `raw::default_symbols`, the labels of `raw::build` | `SleighLanguage`'s reading of `<default_symbols>`, `AbstractProgramLoader.applyProcessorLabels`, `IntelHexLoader.createSymbol` | each default symbol a label, an entry point with `entry="true"`; `entry` at the start linear address of an Intel HEX file |
| `raw::dump_blocks` (`analyze --blocks`) | `tools/ghidra/DumpBlocks.java` | the lines the two are compared by |

## The command line

Java's names with a second dash (`rust/README.md`, "Raw binaries and hex files").

| `analyzeHeadless` | ghidra-rs | |
|---|---|---|
| `-processor <language id>` | `--processor <language id>` | a language of the processor registry; always needed |
| `-cspec <id>` | none | the registry has one compiler spec per language |
| `-loader <class>` | `--loader BinaryLoader\|IntelHexLoader\|MotorolaHexLoader` | without it: a hex file by its first line, else a raw binary where the file has no container |
| `-loader-baseAddr <hex>` | `--loader-baseAddr <hex>` | in Java BinaryLoader's alone: the hex loaders' Base Address has no command-line name. Here all three take it |
| `-loader-blockName`, `-loader-fileOffset`, `-loader-length` | `--loader-blockName`, `--loader-fileOffset`, `--loader-length` | the last two: a raw binary |
| `-loader-applyLabels`, and the option Anchor Processor Defined Labels | none | the default symbols are always labels (Java's default for all three loaders) |

Both of Java's hex loaders claim a file by one test (`isPossibleHexFile`: a first line of `:` or
`S` and hex digits), at the same tier and priority. ghidra-rs tells the two apart by that first
character.

## How it is wired

No registry entry: `lang::by_id` finds any language of the registry by its id.

- `rust/ghidra-rs/src/analysis/raw.rs` (new): `Options` (the flags, the choice of the loader,
  `load`), `build` (the image: the file's blocks, the `.pspec`'s blocks, the labels), `binary`,
  `default_blocks`, `default_symbols`, `dump_blocks`.
- `rust/ghidra-rs/src/analysis/hex.rs` (new): `sniff`, `intel`, `motorola`.
- `analysis.rs` (Superseded: split, now `analysis/image.rs` and `analysis/driver.rs`): `Format::Raw`, `IntelHex`, `MotorolaHex`; `Image::labels`; `Analysis::run`
  takes the first executable block of such an image where it takes `.text` of another
  (`Image::flat_text`).
- `lang.rs`: `by_id`; `Language::pspec_path`, which `load_sleigh` now goes through.
- `main.rs`: the flags in `disasm` and `analyze`, the loader's choice before the container
  loaders, `analyze --blocks`; the sweep of `disasm` is now `sweep`, which both kinds of file
  share. `mcp.rs`: the names of the three formats.

An entry point that lies in a block (a default symbol with `entry="true"`, the `entry` of an
Intel HEX file) is in `Image::exports`, which `Analysis::run` starts from, as Java's
Disassemble Entry Points starts from the entry points of the symbol table. The name and the
size of the default space come from the language's `.sla`.

## Measurements

### The bytes of an ELF's sections

`rust/ghidra-rs/tests/rawhex.rs` converts an ELF with `objcopy` and loads the three files: the
raw binary at the address of its first byte (the lowest allocated section with file bytes), the
hex files at 0. Every byte of every such section, read from the ELF by the `object` crate, is at
its address in each image, and the hex images hold no other byte.

```
cd rust
cargo test --release --test rawhex -- --nocapture
RAWHEX_ELF=target/corpus-armhf/x/usr/bin/ls OBJCOPY=llvm-objcopy cargo test --release --test rawhex -- --nocapture
```

| ELF | language | sections, bytes | blocks: raw, Intel HEX, S-record |
|---|---|---|---|
| `/usr/bin/ls`, Arch coreutils 9.12-3 (sha256 `fc514fac...b506e5ec`), GNU objcopy 2.47 | `x86:LE:64:default` | 24, 156,599 | 1, 12, 11 |
| `hello`: `puts("hello")`, gcc 16.2.1 `-O1 -no-pie`, GNU objcopy | `x86:LE:64:default` | 25, 1,916 | 1, 10, 10 |
| `ls`, Debian coreutils 9.7-3 armhf (sha256 `7639f69d...b5f7a1ee`), llvm-objcopy | `ARM:LE:32:v8` | 23, 101,141 | 1, 5, 4 |
| `ls`, Debian coreutils 9.7-3 arm64 (sha256 `0c062cc3...6f1e10f5`), llvm-objcopy | `AARCH64:LE:64:v8A` | 24, 155,629 | 1, 10, 9 |
| `ls`, Debian ports coreutils 9.12-0.3 powerpc (sha256 `2aeb7bf1...955191e`), llvm-objcopy | `PowerPC:BE:32:default` | 25, 198,502 | 1, 10, 9 |

`disasm` prints the same 8 lines at the entry of `/usr/bin/ls` (0x55f0) from the ELF and from
each of its three files.

### Against Java 12.3

`rust/tools/rawhex-ref.sh <elf> <language id> [<compiler spec id>]` converts the ELF, has Java
load the three files and compares `tools/ghidra/DumpBlocks.java` (run before Java's analyzers)
with `analyze --blocks`: a line per memory block (name, start, size, permissions, FNV-1a 64 of
the bytes) and per symbol (address, name, entry point).

```
export GHIDRA=$PWD/target/java123/ghidra_12.3_DEV JAVA_HOME=/usr/lib/jvm/java-25-openjdk
export PATH=$JAVA_HOME/bin:$PATH PROJ=<a path with no component starting with ".">
tools/rawhex-ref.sh /usr/bin/ls x86:LE:64:default gcc
HEXBASE=0x200000 OUT=target/rawhex-ref-base tools/rawhex-ref.sh /usr/bin/ls x86:LE:64:default gcc
printf '#include <stdio.h>\nint main(void) { puts("hello"); return 0; }\n' >target/hello.c && gcc -O1 -no-pie -o target/hello target/hello.c
OUT=target/rawhex-ref-hello tools/rawhex-ref.sh target/hello x86:LE:64:default gcc
OBJCOPY=llvm-objcopy OUT=target/rawhex-ref-armhf tools/rawhex-ref.sh target/corpus-armhf/x/usr/bin/ls ARM:LE:32:v8
```

**Java 12.3 imports neither hex format**, headless or through `ProgramLoader`: "Options are not
valid for IntelHexLoader: Invalid base address" (and the same of MotorolaHexLoader). The Base
Address option of the two loaders is null where no program is open, has no command-line name,
and `ProgramLoader.getLoaderOptions` validates the options of every import. So the raw binary is
Java's headless import (`-loader BinaryLoader -loader-baseAddr`), and for the hex files
`tools/ghidra/ImportHex.java` calls the loader class itself (`Loader.load` with the default
options and the base address set), then runs the same two dump scripts around `analyzeAll`.

| file | blocks: Java, ghidra-rs | symbols: Java, ghidra-rs | identical lines | only Java | only ghidra-rs |
|---|---|---|---|---|---|
| `ls.bin` at 0x388 | 1, 1 | 0, 0 | 1 | 0 | 0 |
| `ls.hex` | 12, 12 | 0, 0 | 12 | 0 | 0 |
| `ls.srec` | 11, 11 | 0, 0 | 11 | 0 | 0 |
| `ls.hex`, base 0x200000 | 12, 12 | 0, 0 | 12 | 0 | 0 |
| `ls.srec`, base 0x200000 | 11, 11 | 0, 0 | 11 | 0 | 0 |
| `hello.bin` at 0x400388 | 1, 1 | 0, 0 | 1 | 0 | 0 |
| `hello.hex` | 10, 10 | 1, 1 | 11 | 0 | 0 |
| `hello.srec` | 10, 10 | 0, 0 | 10 | 0 | 0 |
| armhf `ls.bin` at 0x174 | 1, 1 | 16, 16 | 17 | 0 | 0 |
| armhf `ls.hex` | 5, 5 | 16, 16 | 21 | 0 | 0 |
| armhf `ls.srec` | 4, 4 | 16, 16 | 20 | 0 | 0 |

What the files exercise:

- `ls.hex` (GNU objcopy, addresses below 0x100000) has extended segment address records (02) and
  a start segment address record (03), which makes no entry in a flat space. `hello.hex`
  (linked at 0x400000) has extended linear address records (04) and a start linear address
  record (05): the one symbol, `entry` at 0x401040, an entry point.
- With base 0x200000 the 5 blocks of `ls.hex` before its first extended address record are
  at 0x200388 and up, and the 7 after it are at the addresses the file gives: Java's rule,
  followed. Every block of `ls.srec` moves by the base.
- The S-record blocks are read-only and not executable but the last (`r--` three times, then
  `rwx`, on armhf).
- The 16 symbols are the exception vectors of `ARMt.pspec`, `Reset` at 0 to `H_FIQ` at
  0xffff001c, all entry points and all outside the file's blocks.

### Functions

Java: its auto-analysis with the analyzers it has on by default (the headless import of the raw
binary; `analyzeAll` in `ImportHex.java` for the hex files), counted by `DumpPurges.java`.
ghidra-rs: `analyze --purges`. No file has a symbol table, and only `hello.hex` has an entry.

| file | Java | ghidra-rs |
|---|---|---|
| `ls.bin`, `ls.hex` | 179, 179 | 167, 167 |
| `ls.hex`, base 0x200000 | 131 | 121 |
| `hello.bin`, `hello.hex` | 4, 5 | 1, 2 |
| armhf `ls.bin`, `ls.hex` | 139, 141 | 163, 163 |
| every `.srec` | 0 | 0 |

An S-record file has no function in either: only its last block is executable, and in these
files it holds data. The differences were not looked into.

## Where ghidra-rs does not follow Java

Each is in the unit tests of `hex.rs` and `raw.rs`; none was run in Java, they are read from
its source.

- **Intel HEX, an extended linear address of 0x8000 or more, a start address of 0x80000000 or
  more.** Java shifts them in an `int`, so they are negative: in a 32-bit space the record is
  thrown out (the bytes after it land at the base before), in a 64-bit space the address is
  0xffffffff80000000 and up. ghidra-rs takes the address the format gives.
- **Intel HEX, two records for one address.** Java copies them in the order of a hash set and
  reports an overwrite; here the later record stays, with a warning.
- **Intel HEX, records after the end-of-file record.** Java puts them in its OTHER space; here
  they are not loaded, with a warning.
- **S-records, the checksum.** Java reads it and does not compare it. Here a wrong one is a
  warning; the record is taken in both.
- **S-records, a damaged S1, S2 or S3 line** (the count, the address or the data cut short or no
  hex). Java passes over the line after it has moved its end address, so the records after it go
  to the wrong place in its buffer, or it throws NumberFormatException out of the loader. Here
  the load stops and names the line.
- **Raw binary, `--loader-length`.** Without it: the rest of the file from the offset. Java's
  default is the length of the whole file, so it refuses an offset given alone.
- **Messages.** A line Java reports in its MessageLog is a `warning:` on stderr; a blank line
  is none.

## Not ported

- Loading into a program that has blocks, and the Overlay option.
- Default memory blocks in another space than the default one, bit-mapped and byte-mapped
  ones and overlays: reported and not made, since an `Image` has one space. No `.pspec` of the 7
  registry languages has `<default_memory_blocks>`; 35 `.pspec` files of the tree do. Default
  symbols in another space are counted in a warning.
- The labels of memory-mapped registers (the first loop of `applyProcessorLabels`): no registry
  language has such a register.
- A label's comment (`description`) and its pinning; Java's two label options
  (`-loader-applyLabels`, Anchor Processor Defined Labels).
- Segmented spaces: a start segment address record makes no entry, an extended segment address
  is the segment times 16 (16-bit x86 is not in the registry).
- Word-addressed spaces (wave 1 item 1): a block is bytes at byte addresses.
- Addresses past 32 bits: refused still. Superseded: "`Image` keeps `u32` addresses; wave 1 item 2
  widens them": it keeps `u64` ones now, and the loader was left as it was (`section` in
  `analysis/raw.rs`). Taking such a block is a follow-up.
- The read permission: a `Section` is always readable.
- `analyze --functions`, `--gaps`, `--decomp-prelude`, `--facts`, `--store` and
  `--abi-callers` on such a file: refused. The console and the MCP server have no way to name a
  processor, so they load none.
- What `Analysis::run` ties to `.text` (`text_start`, `text_end`) sees the first executable
  block alone; a hex file's code may lie in several. Not measured.

## Not run

- Java's own import of a hex file (it refuses, above), and so which of its two hex loaders it
  would pick without `-loader`.
- Default memory blocks against Java: the unit test reads a spec text.
- A language with a 16-bit, word-addressed or segmented space.
- A damaged file in Java.
- `analyze` on a raw file of the other five registry languages beyond a run without a crash (an
  ARM file as x86, MIPS, PowerPC, AArch64 and Allegrex code).

## Decided

- Decided (2026-12-14): Java's hex loader classes, called directly by `tools/ghidra/ImportHex.java`, are the accepted reference for Intel HEX and S-record, because Java headless refuses those imports.
