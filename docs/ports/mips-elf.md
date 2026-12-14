# MIPS ELF (MIPS:LE:32:default, MIPS:BE:32:default, MIPS:LE:64:default), step 1

Wave 1 item 6 of `../plans/breadth.md`: `analyze` takes a MIPS ELF, where it took only a PSP
PRX. This is step 1 of the family: load, decode, and functions measured against Java 12.3. The
decompiler on these three languages is not part of it.

| | before | now |
|---|---|---|
| MIPS languages in the registry | Allegrex (a PRX), `MIPS:LE:32:default` decoded only | plus `MIPS:BE:32:default` and `MIPS:LE:64:default`; all three load an ELF |
| decoding against `sleigh_ref`, whole `.text`, text and p-code | `mips32le.sla` | 0 differing lines on `mips32le.sla`, `mips32be.sla` and `mips64le.sla` |
| bytes of the image that differ from Java's import | not loaded | 0 on all six inputs |
| functions the loader makes, against Java's | not loaded | the same set on all six inputs |
| Java's functions found by `analyze` | not loaded | 312 of 325 (mipsel `ls`), 326 of 338 (mips `ls`), 260 of 344 (mips64el `ls`); none only here |

## What was ported

From `Ghidra/Processors/MIPS/src/main/java/ghidra/app/util/bin/format/elf/`:

- **`MIPS_ElfRelocationHandler.relocate`**, the types a dynamic relocation table has:
  `R_MIPS_REL32` (the image base adjustment, or the symbol's address, plus the addend),
  `R_MIPS_32` and `R_MIPS_64` (the symbol's address plus the addend), `R_MIPS_JUMP_SLOT` (the
  symbol's address; the slot is an import where the symbol is undefined). `R_MIPS_NONE` is
  skipped. The addend of a `SHT_REL` entry is the word in place.
- **`MIPS_Elf64Relocation` and `MIPS_ElfRelocationContext.processRelocation`**: an entry of a
  64-bit file packs three types and two symbols into `r_info` (`r_sym`, `r_ssym`, `r_type3`,
  `r_type2`, `r_type`). Each type takes the value of the one before as its addend, and the last
  one writes: `R_MIPS_REL32 / R_MIPS_64 / R_MIPS_NONE` writes 8 bytes.
- **`MIPS_ElfExtension`**:
  - `processElf`: the label `_mips_gp0_value` at the `ri_gp_value` of `.reginfo`, or of the
    `ODK_REGINFO` option of `.MIPS.options`; `_mips_gp_value` at `DT_MIPS_GP_VALUE`.
  - `evaluateElfSymbol` (`applyIsaMode`) and `creatingFunction`: a function at an address with
    the low bit set is at the address without it, with `ISA_MODE` 1 stored there.
  - `updateNonRelocatebleGotEntries` and `fixupGot`: the GOT at `DT_PLTGOT`. Its
    `DT_MIPS_LOCAL_GOTNO` local entries and its global entries (one per dynamic symbol from
    `DT_MIPS_GOTSYM` on) move with the image where they are not 0; a global entry that is 0
    gets the address of its symbol, of an undefined one its entry in the EXTERNAL block.
  - `fixupGot`'s `createExternalFunctionLinkage`: the function at each lazy binding stub of
    `.MIPS.stubs` is a thunk of the external function whose GOT entry names the stub.
  - `fixupMipsGot`: the entries of the GOT at `DT_MIPS_PLTGOT` (a file with a PLT).
  - Java's `processMipsStubsSection` is not ported. By its source, `processLinkageTable` does
    not disassemble where the language has `LowBitCodeMode` (mips.sinc:417), and no symbol
    is left in `.MIPS.stubs` to convert; the functions of the loader agree without it.
- **`MIPS.opinion`** (the rows of the ELF loader) with the filter of
  `ElfLoader.findSupportedLoadSpecs`: the language Java picks by the `e_flags` of the file. A
  file whose flags pick another language than the three above is refused
  (`lang::mips::elf_flags`, which reads the rows from the file itself).

## How it is wired

- `rust/ghidra-rs/src/lang/mips.rs`: the registry entries `MIPS32LE`, `MIPS32BE` and `MIPS64LE`
  (what they share is the constant `STOCK`), the ELF machine `MipsElf`, and the hook
  `stub_thunks` (the registry's `plt_thunks`). The analysis columns are the PSP's (`ALLEGREX`)
  with the stock pattern files `MIPS_LE_patterns.xml` and `MIPS_BE_patterns.xml`.
- `rust/ghidra-rs/src/lang.rs`: two lines in `LANGUAGES`, and the column `elf_check` with its call
  in `for_elf` (`lang::mips::elf_flags` is the MIPS check).
- `rust/ghidra-rs/src/analysis/elf.rs`, three helpers and no change to the loader:
  `Reloc::symbol`, `Reloc::with` and `RelocCx::symbol_address`.
- `rust/build-sla.sh`: `mips32be` and `mips64le` in the list.
- New files: `rust/tools/mips-elf-ref.sh` (the check below), `rust/tools/ghidra/DumpImport.java`
  (Java's import, before the analyzers), `rust/ghidra-rs/examples/elf-import.rs` (the same lines
  of `Image::from_elf`), `rust/ghidra-rs/tests/mips.rs` with `tests/data/mips32be-w1.elf`,
  `mips64le-w1.elf` and their source `mips-w1.c`.

`breadth.md` names `reloc/mips.rs` for this item; the machine is in `lang/mips.rs`, where the
other machines are (`rust/README.md`, "Adding a processor", step 3).

## Measurements (2026-12-14)

Java is the 12.3 build of `rust/target/java123` (JDK 25), plain auto-analysis.

### Inputs

| name | file | class and ABI | Java imports it as |
|---|---|---|---|
| mipsel | Debian bookworm `coreutils_9.1-1_mipsel.deb`, `bin/ls` (209,352 bytes) | ELF32, little endian, o32, PIE | `MIPS:LE:32:default` |
| mips64el | Debian bookworm `coreutils_9.1-1_mips64el.deb`, `bin/ls` (211,392 bytes) | ELF64, little endian, n64, PIE | `MIPS:LE:64:default` |
| mips | Debian buster (archive.debian.org) `coreutils_8.30-3_mips.deb`, `bin/ls` (155,380 bytes) | ELF32, big endian, o32, PIE | `MIPS:BE:32:default` |
| clang | `tests/data/mips32be-w1.elf` (3,032 bytes): a shared object of clang and lld 23.1.5 | ELF32, big endian, o32 | `MIPS:BE:32:default` |
| clang64 | `tests/data/mips64le-w1.elf` (4,176 bytes): the same source for `mips64el` | ELF64, little endian, n64 | `MIPS:LE:64:default` |
| exe | an executable of clang and lld that is not position independent, linked against a stand-in shared object: a PLT, `R_MIPS_JUMP_SLOT`, `R_MIPS_COPY`, `DT_MIPS_PLTGOT` | ELF32, big endian, o32 | `MIPS:BE:32:default` |

The packages are fetched into `rust/target/corpus-mips/`. The 64-bit `ls` needs neither
`<truncate_space>` (it is n64, not a `64-32addr` id) nor an address above 4 GiB (a PIE,
loaded at 0x100000).

### Decoding

The whole `.text` against `tools/sleigh_ref.cc`, text and p-code, as "Verifying against the
C++ engine" of `rust/README.md` has it (`llvm-objcopy` and `llvm-readelf` in place of the
system's, which read no MIPS file):

| input | `.sla` | instructions | lines | differing lines |
|---|---|---|---|---|
| mipsel `ls` | `mips32le.sla` | 30,000 | 119,352 | 0 |
| mips64el `ls` | `mips64le.sla` | 29,004 | 113,195 | 0 |
| mips `ls` | `mips32be.sla` | 25,908 | 103,602 | 0 |
| clang | `mips32be.sla` | 128 | 488 | 0 |

`sleigh_ref` was the binary of the main checkout (`rust/target/sleigh_ref`, built 2026-12-14;
`sleigh_ref.cc` is unchanged on this branch). It needed no change: its defaults for a `.sla` whose path contains
`mips` (`PAIR_INSTRUCTION_FLAG` 0, `RELP` 1) are those of `mips32.pspec` and of `mips64.pspec`.

### The import against Java 12.3

```sh
cd rust && cargo build --release && cargo build --release --example elf-import
export GHIDRA=<repository>/rust/target/java123/ghidra_12.3_DEV JAVA_HOME=/usr/lib/jvm/java-25-openjdk
OUT=$PWD/target/mips-elf-ref/mipsel PROJ=<a path with no component starting with "."> \
    tools/mips-elf-ref.sh target/corpus-mips/mipsel/bin/ls
```

Each cell is Java / ghidra-rs / in both.

| input | memory blocks | blocks that differ in their flags | symbols | functions of the loader | bytes at an address both have | differing bytes |
|---|---|---|---|---|---|---|
| mipsel | 29 / 28 / 28 | 18 | 141 / 129 / 129 | 314 / 314 / 314 | 156,142 | 0 |
| mips64el | 29 / 27 / 27 | 17 | 142 / 130 / 130 | 315 / 315 / 315 | 165,741 | 0 |
| mips | 29 / 28 / 28 | 18 | 147 / 135 / 135 | 323 / 323 / 323 | 141,384 | 0 |
| clang | 14 / 13 / 13 | 0 | 20 / 14 / 14 | 4 / 4 / 4 | 1,166 | 0 |
| clang64 | 14 / 13 / 13 | 0 | 18 / 13 / 13 | 4 / 4 / 4 | 1,510 | 0 |
| exe | 20 / 19 / 19 | 1 | 18 / 9 / 9 | 3 / 3 / 3 | 707 | 0 |

ghidra-rs has no block, no symbol and no function that Java lacks. What only Java has is the
shared loader's (`Image::from_elf`), not the MIPS machine's:

- **Blocks**: the `segment_<n>.<m>` blocks, the parts of a segment no section covers: the ELF
  header and the program headers (`segment_4.1` of mipsel, 436 bytes), and on mips64el also
  `segment_3.15`, the 12,400 bytes between `.rel.dyn` and `.init`. Those bytes are the only
  ones Java has and ghidra-rs has not.
- **Flags**: on the Debian files Java gives the 15 read-only sections of the first segment
  (`.interp` to `.rel.dyn`, `.rodata`, `.eh_frame_hdr`, `.eh_frame`) the execute flag of that
  segment, and makes `.init_array`, `.fini_array` and `.data.rel.ro` read-only (`PT_GNU_RELRO`);
  ghidra-rs goes by the flags of each section. On exe, Java made `.bss` initialized, where the
  `R_MIPS_COPY` is.
- **Symbols**: `_DYNAMIC` and the `__DT_*` labels of the dynamic table (12 on each `ls`), and
  on clang `_gp_disp`, which Java has at address 0.

`_mips_gp0_value` is in both, at the gp of the file where it is linked (0x285b0 on clang, not
moved with the image: Java pins it there).

On exe, 1 relocation is not applied, the `R_MIPS_COPY` (Java: unsupported too).

### Analysis against Java 12.3

The same run of `tools/mips-elf-ref.sh`. Java's functions in its EXTERNAL block are left out;
a thunk of an external function is written `EXTERNAL`.

| input | Java | ghidra-rs | entries in both | only Java | only ghidra-rs | identical lines | instructions, Java / ghidra-rs |
|---|---|---|---|---|---|---|---|
| mipsel | 325 | 312 | 312 | 13 | 0 | 219 | 27,669 / 18,627 |
| mips64el | 344 | 260 | 260 | 84 | 0 | 159 | 26,752 / 17,415 |
| mips | 338 | 326 | 326 | 12 | 0 | 225 | 25,252 / 15,882 |
| clang | 4 | 4 | 4 | 0 | 0 | 4 | 84 / 73 |
| clang64 | 4 | 4 | 4 | 0 | 0 | 4 | 86 / 75 |
| exe | 3 | 3 | 3 | 0 | 0 | 2 | 38 / 24 |

Closing these gaps is not part of step 1. What is known of them:

- **The lines that differ, of the entries in both** (mipsel 93, mips64el 101, mips 101):
  - 77, 80 and 87 differ in the purge only, and all are thunks of an external function at a
    stub. Java has purge 0 for 78, 80 and 88 of its 102, 101 and 108 such thunks and no purge
    for the others; ghidra-rs derives no purge on MIPS. Entry, thunk, body and no-return agree.
  - 16, 21 and 14 differ otherwise (not looked at one by one). The computed jumps the PSP's
    table pattern does not resolve are 87, 13 and 59; their cases are most of the missing
    instructions.
  - on exe, the function at the PLT entry: a thunk of `puts` in Java, a plain function here.
- **The functions only Java has** were not traced in Java (`TraceFunctions.java` would name
  the analyzer that makes each). Their first instruction: `lui gp` (9 on mipsel, 8 on mips),
  `addiu sp` (4 and 4), and on mips64el `daddiu sp` (83 of 84). What comes before the 12 of
  mips: a `jalr t9` and its delay slot (4), a branch and its delay slot (4), the gp setup of
  a function, so an entry past it (3), padding (1). Before the 84 of mips64el: a `bne` and its
  delay slot (29), padding (15), `daddiu sp; nop` (7), `jr ra` and its delay slot (8), a
  `bal` or a `jalr t9` and its delay slot (7); the other 18 were not listed. Java follows a call through the GOT
  because its MIPS address analyzer knows gp (the t9 assumption); ghidra-rs does not.

## Tests

`rust/ghidra-rs/tests/mips.rs` (5 tests): the refusal of `e_flags` that pick another language; the loader on the two clang objects with Java's
values (the relocated words, every GOT entry, the imports, `_mips_gp0_value`); one relocation
of the big-endian object rewritten as each type the handler takes (`R_MIPS_REL32` with and
without a symbol, `R_MIPS_32`, `R_MIPS_JUMP_SLOT`, `R_MIPS_COPY`, `R_MIPS_NONE`); and the first
instruction of the big-endian and of the 64-bit `ls` with the text and p-code `sleigh_ref`
prints. `cargo fmt --check` and `cargo clippy --all-targets -- -D warnings` are clean.

## What is not ported

- Relocations: `R_MIPS_COPY` and the TLS types (Java applies neither), and the types only a
  relocatable object has, which the loader refuses: `HI16`, `LO16`, `GOT16` and `CALL16` with
  their deferred lists and the section GOT, `26`, the PC- and GP-relative types, the mips16
  and micromips types. A relocation that leaves its value to the next entry at the same
  offset (`nextRelocationHasSameOffset`). `_gp_disp` and `__gnu_local_gp`.
- The extension: the `STO_MIPS_PLT`, `STO_MIPS16` and `STO_MICROMIPS` marks of `st_other`,
  the `SHN_MIPS_*` sections of a symbol, a GOT found by `_GLOBAL_OFFSET_TABLE_` in a file
  without `DT_PLTGOT`. `.reginfo`, `.MIPS.options`, `.dynsym` and `.dynstr` are found by
  their names, where Java goes by section type and by the dynamic table.
- Analysis (the warning `analyze` prints): the gp value and the t9 assumption of
  `MipsAddressAnalyzer`, Decompiler Switch Analysis, the `<pattern>`s of Function Start
  Search, the thunk of a PLT entry, the mips16 and micromips modes (`ISA_MODE` is stored and
  not followed), `MipsPreAnalyzer`, `MipsSymbolAnalyzer`, GCC Exception Handlers, Function ID,
  DWARF. The decompiler and `--facts` are off for these languages.
- Languages: the ids Java picks by `e_flags` (`micro`, `R6`, `64-32addr` for an n32 or o32
  file of a 64-bit processor, which needs `<truncate_space>`) and `MIPS:BE:64:default`.
  `analyze` refuses a file whose `e_flags` pick one of the first three ("Noticed").

## What was not run

- The full MIPS check on the PSP (`tools/mips-ref.sh` on SOCOM's `BOOT.BIN`): the file is not
  on this machine. The PRX path is covered by the existing tests only.
- No file with mips16 or micromips code, no relocatable object, no big-endian ELF64, no n32
  file, no file with `SHT_RELA` tables or with `DT_MIPS_GP_VALUE`. `R_MIPS_32`,
  `R_MIPS_JUMP_SLOT` with a symbol the file defines, and a pack other than
  `REL32 / 64 / NONE` are checked by the test's rewritten entries or not at all, not against
  Java.
- Decoding of clang64 and exe (the same two `.sla`s as the others).
- `sleigh_ref` was not rebuilt in this worktree.
- `fixupMipsGot` moved no entry: exe, the one input with `DT_MIPS_PLTGOT`, is loaded where it is
  linked.

## Noticed

- The registry finds the language of an ELF by machine, class and byte order. Java's
  `MIPS.opinion` reads `e_flags` too, and `lang::mips::elf_flags` reads its rows the same way:
  flags that pick another language (an n32 file and the other `64-32addr` cases, micromips,
  R6) are refused by `analyze`, where the file would be decoded as `default`. Flags no row
  matches load as before (Java has no pick there and asks for a language), and so does the
  mips16 flag, which the opinion does not read. `disasm` goes by the `object` crate's
  architecture and still decodes such a file with the 32-bit or the 64-bit spec.
- An n64 executable that is not a PIE is linked at 0x120000000 by default: past the 32 bits
  the loader keeps, so it is refused ("is past 32 bits").
- Java adds the image base adjustment to the second GOT entry too, the 0x80000000 marker of
  the GNU dynamic linker (0x80010000 on clang). `MipsElf` does the same, so the bytes agree.
- `tools/aarch64-ref.sh` leaves a MIPS stub thunk out with the EXTERNAL block's functions (it
  is a thunk of an `EXTERNAL:` address directly); `tools/mips-elf-ref.sh` compares the
  functions itself.
- The block flags and the `segment_<n>.<m>` blocks above are differences of the shared loader
  on every ELF with one read and execute segment, not only on MIPS.

## Decided

- Decided (2026-12-14): MIPS `e_flags` words that no `MIPS.opinion` row matches keep loading as `default`.
