# PowerPC 64 (PowerPC:LE:64:A2ALT and PowerPC:BE:64:A2ALT): decode and load

Branch `w1-ppc64`, 2026-12-14: wave 1 item 7 of `../plans/breadth.md` (section 4.1), step (a)
of the family. `disasm` and `analyze` take a 64-bit PowerPC ELF of either byte order: the two
languages, the ELF loader's machine for both ABIs (ELFv2, which the little-endian sample has,
and ELFv1 with its function descriptors, which the big-endian one has) and functions by flow.
The decompiler, the facts, the console and the store do not take these files: `--facts`,
`--decomp-prelude`, `--store` and `--abi-callers` refuse them.

The samples are `usr/bin/ls` of Debian's `coreutils` 9.12-0.3 for `ppc64el` and, from Debian
ports, for `ppc64` ("The samples").

| | ppc64el `ls` (little endian, ELFv2) | ppc64 `ls` (big endian, ELFv1) |
|---|---|---|
| language | `PowerPC:LE:64:A2ALT` | `PowerPC:BE:64:A2ALT` |
| `.text` against `sleigh_ref`, text and p-code | 48,964 words, 226,184 lines, 0 differing | 36,183 words, 166,682 lines, 0 differing |
| import: entries of the EXTERNAL block (of Java 12.3's) | 130 of 130 | 129 of 129 |
| import: functions the loader makes | 9 of 9 | 322 of 322 |
| import: symbols | 15 of 29 | 328 of 342 |
| import: bytes of the initialized blocks, in rows of 16 | 16,475 of 16,514 | 14,330 of 14,366 |
| import: memory blocks with their permissions | 7 of 27 | 8 of 27 |
| Java 12.3's functions found by `analyze` | 274 of 285 | 433 of 436 |
| only ghidra-rs | 1 | 0 |
| identical lines (entry, thunk, body, no-return) | 260 | 410 |
| instructions (Java) | 38,161 (38,914) | 26,663 (29,615) |

What the import lacks of Java's is the shared ELF loader's, not this machine's: the permissions
of the blocks, the block of the file header and the labels of the dynamic table ("Import against
Java 12.3").

## The languages

`PowerPC.opinion` gives an ELF of machine 21 every 64-bit PowerPC language of its byte order
(`<constraint primary="21" processor="PowerPC" size="64"/>`). Java 12.3's headless import takes
`PowerPC:LE:64:A2ALT` for the little-endian sample and `PowerPC:BE:64:A2ALT` for the big-endian
one where no `-processor` is given (its log: `Using Language/Compiler:
PowerPC:LE:64:A2ALT:default`, `PowerPC:BE:64:A2ALT:default`): "Power ISA 3.0 Little Endian
w/Altivec" and "Power ISA 3.0 Big Endian w/Altivec" of `ppc.ldefs`, with
`ppc_64_isa_altivec_le.sla` and `ppc_64_isa_altivec_be.sla`. The registry has one language per
ELF machine, class and byte order, so these two are its entries.

`PowerPC:LE:64:default` and `PowerPC:BE:64:default` ("w/Altivec, G2": `ppc_64_le.sla`,
`ppc_64_be.sla`) have the same processor spec (`ppc_64.pspec`) and compiler specs
(`ppc_64_le.cspec`, `ppc_64_be.cspec`) and differ in the `.sla` only. They are no entries:
nothing names a language on the command line. Their `.sla` files are decoded with `disasm
--sla` ("Decoding"). On the ppc64el sample the choice shows: the `default` spec does not decode
4,667 of the 48,964 words of `.text`, the A2ALT one 2,285.

## What was ported

### The relocations (PowerPC64_ElfRelocationHandler.java)

| type | what `Ppc64Elf::relocate` writes | Java lines |
|---|---|---|
| `R_PPC64_RELATIVE` | the image base adjustment plus the addend | 104-107 |
| `R_PPC64_TOC` | the address of `TOC_BASE`; not applied in a file with no `.toc` and no `.got` | 79-99, 109-111 |
| `R_PPC64_ADDR64`, `R_PPC64_UADDR64`, `R_PPC64_GLOB_DAT` | the symbol's address plus the addend | 251-262 |
| `R_PPC64_JMP_SLOT` | the symbol's address; in an ELFv1 file the three words of the function descriptor a defined symbol names | 212-241 |
| the packed form (`SHT_RELR`) | the image base adjustment added in place, by the loader | 51-54 |
| every other type | nothing: counted, and named in a warning of `analyze` | |

- An undefined symbol's address is its entry in the EXTERNAL block (`RelocCx::bind`), and the
  slot of a `GLOB_DAT` or `JMP_SLOT` is an import of `<EXTERNAL>`.
- ElfProgramBuilder (1023-1030) makes the block a relocation lies in an initialized one, of
  zeros, before it asks the handler. ELFv2's `.plt` and `.iplt` are `SHT_NOBITS` and hold the
  `JMP_SLOT` values after it. `Ppc64Elf::relocate` does this for its own files (`lean:` the
  loader does not, so no other machine has it).
- Not applied: `R_PPC64_COPY` (Java marks it unsupported too); `R_PPC64_IRELATIVE`, which has no
  case in Java either (the 13 of the ppc64el sample); and the 16-, 24-, 26- and 32-bit types
  (`ADDR32`, `ADDR24`, `ADDR16*`, `TOC16*`, `ADDR14*`, `REL24`, `REL32`, `REL14*`, `UADDR32`,
  `UADDR16`; 134-211, 242-250). Those are an object file's, which the loader refuses (`ET_REL`),
  and `RelocCx` gives the value of a defined symbol only. Java's warning and component-offset
  pointer at an `ADDR64` with an addend (257-261) are markup of the listing and are not made.

### The extension (PowerPC64_ElfExtension.java)

- **The ABI version** (`getPpc64ElfABIVersion`, 772-785): 1 for a file with a `.opd` section,
  else the two low bits of `e_flags` (2: ELFv2). `Image::elf_flags` keeps `e_flags`.
- **`TOC_BASE`** (`findTocBase`, 213-243): the start of `.toc`, else 0x8000 past the start of
  `.got`; a symbol of the image (`Image::elf_symbols`).
- **ELFv2 local entries** (`evaluateElfSymbol`, 700-759): a function symbol names the global
  entry of its function, and the three high bits of `st_other` give the local entry, 1, 2, 4, 8
  or 16 instructions further: a function of its own, `.<name>`. The loader passes `st_other`
  (`ElfSym::other`). The ppc64el sample has two (`__errorieee128`, `__error_at_lineieee128`).
- **ELFv1 function descriptors** (`processOPDSection`, `processOPDEntry`,
  `markupDescriptorEntry`; 449-647): each entry of `.opd` is two or three words (the code, its
  TOC, an environment pointer; three unless the word after the second holds the first entry's
  TOC again). The code an entry names is a function. A function the loader made of a symbol in
  `.opd` goes, and the symbols of the descriptor name the code instead; code no symbol names is
  `.opd.FUN_<address>`. `.opd` is read-only from then on. The entry point, `DT_INIT`, `DT_FINI`
  and the entries of the arrays are descriptors too; as in Java, no function is made of them
  (a block that is no code), and the functions come from `.opd`.
- **The table of the PLT** (`processPpc64DynamicPltPointerTable`,
  `processPpc64PltSectionPointerTable`, `markupELFv2PltGot`, `markupELFv1PltPointerTable`;
  245-402): no code on this machine. The table `DT_PLTGOT` names, with an entry per relocation
  of `DT_PLTRELSZ`, else all of a `.plt` that is no code (read-only from then on): in an ELFv2
  file a pointer per entry past a head of 16 bytes, in an ELFv1 file a function descriptor per
  entry past the first.
- **The `.got*` pointers** (ElfDefaultGotPltMarkup, as on AArch64). With those of `.opd` and of
  the PLT's table they are `Image::elf_pointers`, which the analysis reads as pointer data.

Not ported:

- the register values Java gives the code: r2 as `TOC_BASE` over the executable blocks of an
  ELFv2 file and at the code of each ELFv1 descriptor, r12 at each global entry
  (`setPpc64ELFv2TocBase`, `setEntryPointContext`, `markupDescriptorEntry`). The image keeps no
  register value; the PowerPC address analyzer, which reads them, is not ported either;
- the thunk from an ELFv2 global entry to its local entry (`setThunkedFunction`): the image
  keeps no thunk of the loader, and both are plain functions;
- the `.opd` of a file without section names, which Java finds from `e_entry` (456-475), and
  the test that keeps a descriptor whose target has a RELATIVE relocation from making a
  function (625-630);
- a pointer whose value is no address of the image is not kept (Java's `createData` keeps the
  reference of any value).

## How it is wired

- `ghidra-rs/src/lang/ppc.rs`: the entries `PPC64LE` and `PPC64BE` (what they share is the
  constant `PPC64`) and the machine `Ppc64Elf`, after the 32-bit ones. Columns: `ptr_size` and
  `reg_size` 8, `insn_align` and `bad_step` 4, `sp` `r1`, `call_rules` from the compiler spec,
  `start_search` the two `<patternpairs>` of `PPC_LE_patterns.xml` or `PPC_BE_patterns.xml`
  (`patternconstraints.xml` picks by byte order), `eh_frame_refs`, `pairs_in_code`. Off:
  `decompiler`, `switch_table` (the 32-bit hook asks the decompiler), `fid`.
- Shared lines: the two entries in `LANGUAGES` (`lang.rs`); `ElfSym::other` and the header's
  `e_flags` into `Image::elf_flags` (`analysis/elf.rs`, `analysis.rs`; Superseded: `Image` is in `analysis/image.rs`); the four `.sla` in
  `build-sla.sh`; `tools/sleigh_ref.cc` takes any `ppc_*.sla` as a PowerPC one (no x86 context
  defaults); `USAGE` (`main.rs`).
- New files: `ghidra-rs/tests/ppc64.rs`; and the import check, `tools/elf-import-ppc64.sh` with
  `tools/ghidra/DumpElfImage.java` and `ghidra-rs/examples/elf_image.rs`.

## The samples

Only `ls` is taken out of each package, as data; nothing of a package is run.

| | ppc64el | ppc64 |
|---|---|---|
| package | `coreutils_9.12-0.3_ppc64el.deb` (`http://deb.debian.org/debian/pool/main/c/coreutils/`) | `coreutils_9.12-0.3_ppc64.deb` (`http://ftp.ports.debian.org/debian-ports/pool-ppc64/main/c/coreutils/`) |
| sha256 of the `.deb` (as downloaded; not compared with a `Packages` index) | `f813caa7f2fee92a19f7916bce1656dd1d6e294b5f6b1b771a8b182001f22d3c` | `40f889705973a3a37a4118f22295e6b6dc0a5296a6a175695d708a724daeac1c` |
| sha256 of `usr/bin/ls` | `7150d06539203b45740aa90c4e2392d96a4ea0f41b43096c57f4290b55c71e8d` | `b1d66d7e4f6d91a2d2fc6a1d108c042451f9f39789bfecc15be9235101bb6dd5` |
| file | ELF64, little endian, PIE (`ET_DYN`), stripped, `e_flags` 2 (ELFv2) | ELF64, big endian, PIE, stripped, `e_flags` 1, `.opd` of 322 descriptors (ELFv1) |
| `.text` | 0x4b60, 0x2fd10 bytes (195,856) | 0x7de0, 0x2355c bytes (144,732) |
| dynamic relocations | 385 RELATIVE, 115 JMP_SLOT, 26 ADDR64, 13 IRELATIVE | 944 RELATIVE, 115 JMP_SLOT, 25 ADDR64 |

```sh
cd rust && mkdir -p target/corpus-ppc64el/x target/corpus-ppc64/x
(cd target/corpus-ppc64el && curl -fsS -O http://deb.debian.org/debian/pool/main/c/coreutils/coreutils_9.12-0.3_ppc64el.deb &&
    ar x coreutils_9.12-0.3_ppc64el.deb data.tar.xz && tar -xf data.tar.xz -C x ./usr/bin/ls && rm data.tar.xz)
(cd target/corpus-ppc64 && curl -fsS -O http://ftp.ports.debian.org/debian-ports/pool-ppc64/main/c/coreutils/coreutils_9.12-0.3_ppc64.deb &&
    ar x coreutils_9.12-0.3_ppc64.deb data.tar.xz && tar -xf data.tar.xz -C x ./usr/bin/ls && rm data.tar.xz)
```

Both are linked at 0 and loaded at 0x100000, as Java loads a 64-bit PIE.

## Measurements (2026-12-14)

All on the desktop, against Java Ghidra 12.3 (`rust/README.md`, "The 12.3 reference") and
`tools/sleigh_ref.cc` built on the SLEIGH library of the main checkout. The four 64-bit
`.sla` files were not made by `build-sla.sh` in this run: they are the main
checkout's, and its `sleigh_opt` makes the same files from this tree's `.slaspec`s (`cmp`).
`ppc_32_e500_be.sla` is the main checkout's too; `build-sla.sh` does not list it.

### Decoding

The whole `.text`, linear sweep, text and p-code, as "PowerPC, step 1" has it; a word that does
not decode is skipped whole by both engines.

```sh
cd rust/target && mkdir -p ppc64-check && L=../../Ghidra/Processors/PowerPC/data/languages
release/ghidra-rs disasm corpus-ppc64el/x/usr/bin/ls --addr 4b60 --count 1000000000 --pcode > ppc64-check/rs-full.txt
dd if=corpus-ppc64el/x/usr/bin/ls of=ppc64-check/text.raw bs=1 skip=$((0x4b60)) count=$((0x2fd10))
./sleigh_ref $L/ppc_64_isa_altivec_le.sla ppc64-check/text.raw 4b60 pcode > ppc64-check/ref.txt
sed -E 's/^([0-9a-f]{16})  ([0-9a-f]{2} ?)+ +/\1  /; s/^([0-9a-f]{16})  \(bad.*/\1  (bad)/; s/    <no p-code.*/    <no p-code>/' ppc64-check/rs-full.txt > ppc64-check/rs.txt
cmp ppc64-check/rs.txt ppc64-check/ref.txt
```

The other rows take the `.text` of their input the same way, and `disasm --sla <file>` where
the `.sla` is not the registry's.

| `.sla` | input | words | lines | words not decodable | differing lines |
|---|---|---|---|---|---|
| `ppc_64_isa_altivec_le.sla` | ppc64el `ls` | 48,964 | 226,184 | 2,285 | 0 |
| `ppc_64_isa_altivec_be.sla` | ppc64 `ls` | 36,183 | 166,682 | 1,621 | 0 |
| `ppc_64_le.sla` (`--sla`) | ppc64el `ls` | 48,964 | 220,393 | 4,667 | 0 |
| `ppc_64_be.sla` (`--sla`) | ppc64 `ls` | 36,183 | 166,680 | 1,623 | 0 |
| `ppc_32_e500_be.sla` (`--sla`) | `u-boot.e500` | 67,379 | 344,833 | 59 | 0 |

No word decodes without p-code. What this does not show: two small binaries, 238 distinct
mnemonics over the two A2ALT sweeps together, so most of the specs was not decoded once. What
the words that do not decode are (data in `.text`, or instructions the spec lacks) was not
examined; both engines refuse the same ones. Test: `decode_ppc64` (`tests/ppc64.rs`) holds the
first word of each sample.

### Import against Java 12.3

`tools/elf-import-ppc64.sh` runs Java's import without analysis and prints the program
(`tools/ghidra/DumpElfImage.java`), and compares it with the image (`examples/elf_image.rs`) as
sets of lines.

```sh
cd rust && cargo build --release --example elf_image
GHIDRA=<12.3> PROJ=<a path without a `.` component> OUT=$PWD/target/ppc64-import/le \
    PROCESSOR=PowerPC:LE:64:A2ALT tools/elf-import-ppc64.sh target/corpus-ppc64el/x/usr/bin/ls
GHIDRA=<12.3> PROJ=<the same> OUT=$PWD/target/ppc64-import/be \
    PROCESSOR=PowerPC:BE:64:A2ALT tools/elf-import-ppc64.sh target/corpus-ppc64/x/usr/bin/ls
```

```
ls block: in both 7, only java 20, only ghidra-rs 19          (ppc64el)
ls ext: in both 130, only java 0, only ghidra-rs 0
ls func: in both 9, only java 0, only ghidra-rs 0
ls sym: in both 15, only java 14, only ghidra-rs 0
ls bytes: in both 16475, only java 39, only ghidra-rs 0
ls block: in both 8, only java 19, only ghidra-rs 18          (ppc64)
ls ext: in both 129, only java 0, only ghidra-rs 0
ls func: in both 322, only java 0, only ghidra-rs 0
ls sym: in both 328, only java 14, only ghidra-rs 0
ls bytes: in both 14330, only java 36, only ghidra-rs 0
```

- **Bytes.** Every byte of every initialized block the image has is Java's, the relocated
  words included (`.got`, `.plt`, `.iplt`, `.opd`, `.data.rel.ro`, the arrays). The rows only
  Java has are those of its block `segment_2.1`, below.
- **Functions and EXTERNAL entries.** The same on both sides, by address and name: on ppc64el
  the entry point, `DT_INIT`, `DT_FINI`, the two array entries and the global and local entries
  of the two function symbols; on ppc64 the code of the 322 descriptors (320 named
  `.opd.FUN_<address>`, and `error` and `error_at_line`, whose symbols are in `.opd`).
- **Symbols.** The 14 only Java has are `_DYNAMIC` and the 13 `__DT_*` labels it gives the
  addresses of the dynamic table. The shared loader makes none of them.
- **Blocks.** The names and ranges agree for every block but one; what differs is permissions,
  by two rules of ElfProgramBuilder the shared loader (`Image::from_elf`) does not have:
  - a section's block takes read, write and execute from the `PT_LOAD` segment that holds it
    (3555-3562). The first segment of both samples is read and execute, so its 13 blocks that
    are no code (`.dynsym`, `.rodata`, `.eh_frame` and the others, from `.note.gnu.build-id` to
    `.note.ABI-tag`) are executable in Java and not here, where a block has its section's flags;
  - the blocks under `PT_GNU_RELRO` are read-only after the relocations
    (`adjustReadOnlyMemoryRegions`, 566-590): `.init_array`, `.fini_array`, `.data.rel.ro`,
    `.dynamic`, `.plt` and on ppc64el `.iplt`, writable here.
  - `segment_2.1`, only Java's: the file header and the program headers at the start of the
    first segment (0x270 and 0x238 bytes), which no section covers.
  Java also keeps the file's bytes under `.plt` to `.got` as an overlay block, `segment_3.6`
  (the `SHT_NOBITS` sections `.plt` and `.iplt` lie in the file part of a segment); it is no
  part of the image and is not compared.

These rules hold for every ELF machine. They show on PowerPC because its text segment holds the
read-only data too, and they were not seen before because no port compared the blocks. This
item does not edit the shared loader; they are open.

### Analysis against Java 12.3

`tools/aarch64-ref.sh` (it reads nothing of AArch64): Java's plain auto-analysis against
`analyze --purges`.

```sh
GHIDRA=<12.3> PROJ=<a path without a `.` component> OUT=$PWD/target/ppc64-ref/le \
    PROCESSOR=PowerPC:LE:64:A2ALT tools/aarch64-ref.sh target/corpus-ppc64el/x/usr/bin/ls
GHIDRA=<12.3> PROJ=<the same> OUT=$PWD/target/ppc64-ref/be \
    PROCESSOR=PowerPC:BE:64:A2ALT tools/aarch64-ref.sh target/corpus-ppc64/x/usr/bin/ls
```

```
ls: java 285, ghidra-rs 275, entries in both 274, only java 11, only ghidra-rs 1, identical lines 260; instructions: java 38914, ghidra-rs 38161
ls: java 436, ghidra-rs 433, entries in both 433, only java 3, only ghidra-rs 0, identical lines 410; instructions: java 29615, ghidra-rs 26663
```

- ppc64el, only Java (11): 0x104f40, 0x1089a8, 0x10a118, 0x10bb78, 0x113128, 0x120140,
  0x1201e0, 0x120410, 0x122d20, 0x127220, 0x1275e0. Only ghidra-rs (1): 0x12a048.
- ppc64, only Java (3): 0x107ea0, 0x108640, 0x108a00, 24 bytes each.
- `analyze` on ppc64el: 275 functions (115 imports), 404 FDEs to disassemble at, 235 pointers of
  the loader, Repair Flow Damage 3 runs (135 instructions cleared), 13 relocations not applied
  (the IRELATIVE ones). On ppc64: 433 functions (115 imports), 316 FDEs, 472 pointers, 3 runs
  (116 cleared).

Not examined: why each function only one side has is missing, and where the instructions Java
has and `analyze` lacks are (753 on ppc64el, 2,952 on ppc64). What `analyze` does not have on
these files is in its warning (`not_ported` of the entries): among it the cases of a `bctr`,
which are not followed, and the references of the PowerPC address analyzer.

### The 32-bit results did not move

- `analyze` on the `powerpc` `ls` of `ppc.md`, against Java's kept output: `ls: java 433,
  ghidra-rs 424, entries in both 414, only java 19, only ghidra-rs 10, identical lines 159;
  instructions: java 31630, ghidra-rs 31613`, the line of `ppc.md`.
- `tools/ppc-decomp.sh` on `tools/corpus/ppc-ls100.txt`: `reference ran 99 / 100`, `identical
  94 / 100`, as before.

### Tests and lints

`cargo test`, the whole suite, once on the branch: 264 passed, 0 failed, 0 ignored (the three of
`tests/ppc64.rs` among them: the two hand-made files and `decode_ppc64`). `cargo fmt --check` and
`cargo clippy --all-targets -- -D warnings` are clean.

### e500 (an extra)

`/usr/share/qemu/u-boot.e500` (QEMU's firmware; ELF32, big endian, machine 20, `ET_EXEC`,
`.text` at 0xf01000, 0x41ccc bytes). Decode only: `ppc_32_e500_be.sla` with `disasm --sla` is
identical to `sleigh_ref` on the whole `.text` (the table above; 64 words do not decode with
`ppc_32_be.sla`, 59 with the e500 one). Neither engine reads `ppc.ldefs`, where
`PowerPC:BE:32:e500` has `<truncate_space space="ram" size="4"/>`, so the sweep says nothing
about that.

No registry entry, blocked twice: the registry has one language per ELF machine, class and byte
order, and that of an ELF32 big-endian file of machine 20 is `PowerPC:BE:32:default` (nothing
names another on the command line); and `<truncate_space>` is wave 1 item 1's. `analyze` on the
file (as `PowerPC:BE:32:default`) was not run.

## Not run

- The decompiler, the console and the facts on these languages; Function ID; DWARF.
- A file with `SHT_RELR`; a non-PIE executable, a shared library, an unstripped file (a local
  entry per function); a big-endian ELFv2 or a little-endian ELFv1 file; a two-word `.opd`.
- `R_PPC64_TOC`, `R_PPC64_GLOB_DAT` and an ELFv1 `JMP_SLOT` of a defined symbol are in no
  sample: the hand-made files of `tests/ppc64.rs` have them (`load_elf_ppc64le_elfv2`,
  `load_elf_ppc64be_elfv1`), and nothing compared those with Java.
- Addresses above 4 GiB: none met (both samples load at 0x100000). The loader refuses a
  file with a section past 32 bits. Superseded: "`Image` keeps `u32` addresses": `u64` ones since
  wave 1 item 2; the ELF loader and this handler keep 32-bit ones of their own.
- Java's import of the samples as the `default` languages: run once before the A2ALT ids were
  taken (the same blocks), not compared line by line.

## Decided

- Decided (2026-12-14): 64-bit PowerPC uses Java's pick, `PowerPC:LE:64:A2ALT` and `PowerPC:BE:64:A2ALT`.
