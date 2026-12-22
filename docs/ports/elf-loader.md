# The shared ELF loader

Wave 2, queued first, item 1 (`../plans/breadth.md`, section 4.2; 2026-12-22, branch
`w2-elf-loader`): the parts of Java's `ElfProgramBuilder` that hold for every ELF machine and
that `Image::from_elf` lacked. The machines' own parts are in their notes.

## What was ported

All in `rust/ghidra-rs/src/analysis/elf.rs`:

- **Permissions** (`load`; processSectionHeader, ElfProgramBuilder.java:3508, 3551-3562): a block
  has those of the first `PT_LOAD` that holds the section's start, its own where none does. The
  `.got*` blocks are read-only, as before.
- **Blocks of a segment's other bytes** (`segment_gaps`; processProgramHeader, 3276-3333, and
  MemorySectionResolver.java:337-438): the bytes of a `PT_LOAD` that no section holds are the
  block `segment_<n>.<k>`, `n` the index of the program header and `k` the number of the range
  in its segment, from 1, where the ranges that sections hold count too. A segment no section
  cuts is `segment_<n>`. A range of zeros of at most 0xff bytes is dropped and still counts
  (isDiscardableFillerSegment, 318-342). Checked on Java 12.3: `segment_3.15` of the mips64el
  `ls`, and `segment_0.5` after a dropped `segment_0.3` in the file of `tests/elf.rs`.
- **PT_GNU_RELRO** (`protect_relro`; adjustReadOnlyMemoryRegions, 570-644): after the relocations
  every initialized block it overlaps is read-only.
- **Labels** (markupDynamicTable, 2713-2812): `_DYNAMIC`, and `__DT_<tag>` at each address the
  dynamic table holds, in a block or not. The tags are ElfDynamicType's and the machine's
  (`ElfMachine::address_tags`: MIPS, PowerPC 32 and 64). Java makes them before it reads the
  symbol tables, so they stand beside a symbol of the same address (`_init` and `__DT_INIT`);
  only a label of the dynamic table made before keeps one out.
  The table (ElfHeader.parseDynamicTable) is that of the one `PT_DYNAMIC`, none where its
  `p_vaddr` or `p_filesz` is 0, else that of the one `SHT_DYNAMIC` section. It is read where the
  `PT_LOAD` that holds its address has it in the file; the `p_offset` of a `PT_DYNAMIC` counts only
  where there is no such `PT_LOAD`, and a section without one gives no table. `_DYNAMIC` stands where
  that file offset is loaded.
- **The place of the EXTERNAL block** (`linkage_block`; allocateLinkageBlock, 1401-1498): the last
  free range with 0x20000 bytes from a multiple of 0x1000 on, else the largest one. Only the first
  4 GiB are looked at: of a 64-bit file whose last block ends near 4 GiB, Java has the block past it
  all the same and ghidra-rs has it below. (Superseded: always past the highest block, which stopped
  the load of a file with no room there. No sample moves.)
- **The headers** (`Image::elf_headers`, `Image::pointer_data`; markupElfHeader,
  markupProgramHeaders, markupSectionHeaders, 1156-1340): Java defines structures where the file
  header, the program headers and the section headers are loaded, so the searches for pointers in
  data (`driver.rs`, `repair.rs`, `abi.rs`) leave these bytes out, as they leave out the "Headers"
  block of a PE. The other bytes of the same block and the other `segment_<n>.<k>` blocks are
  undefined in Java too, and are searched. A search starts at multiples of 4 from address 0,
  wherever the block starts and for 8-byte pointers too (AddressTableAnalyzer, "Table Alignment").
- **A segment past 32 bits** that no section lies in is left out, with a warning
  (`Image::elf_notes`); a section there is still an error. Java loads both.
- **The EXTERNAL block in the decompiler** (`decomp/flow.rs`, `emit`; `decomp_arch` hands it over):
  Java's block has no bytes (createExternalBlock, 1546-1568), so DecompileCallback.getPcode gives
  no instruction there, GhidraTranslate::oneInstruction throws a BadDataError, and
  FlowInfo::processInstruction truncates the flow ("Bad instruction - Truncating control flow
  here") and goes on with the function. An address in no block at all still ends the decompile. It
  is no section of the image: the analyzers see no block there. `elf-xml` writes it as a writable
  chunk of zeros, which both engines load: a `<binaryimage>` has no block without bytes. Zeros are
  no PowerPC instruction, so the outcome there is Java's; on ARM they decode (`andeq`), and flow
  runs through the block to its end, where both engines stop as they did at its start.

The execute flag of the segment is kept apart (`Image::segment_exec`, `Image::block_exec`) for
reports and comparisons. The analyzers still take a section's own `SHF_EXECINSTR` for code: they
move to Java's flag one at a time (breadth.md, wave 2 items 1 and 4).

`--decomp-prelude` marks every read-only block of an ELF, a non-PIE's too: bfd knows the section
flags only.

## Measurements (2026-12-22)

Against Java 12.3's import (`tools/elf-import-ppc64.sh`, `tools/elf-import-riscv.sh`,
`tools/mips-elf-ref.sh`), before (master 32bf6ca49b) and after. A block counts where start, size,
name and permissions are Java's.

| input | blocks before / after / Java | symbols before / after / Java |
|---|---|---|
| ppc64el `ls` | 7 / 27 / 27 | 15 / 29 / 29 |
| ppc64 `ls` | 8 / 27 / 27 | 328 / 342 / 342 |
| riscv64 `ls` | 5 / 24 / 24 | 26 / 38 / 38 |
| `t64.so` | 16 / 19 / 19 | 17 / 23 / 24 |
| `t64-relr.so` | 17 / 20 / 20 | 17 / 24 / 25 |
| `t32.so` | 16 / 19 / 19 | 18 / 24 / 25 |
| `hello-go` | 12 / 15 / 15 | 2,253 / 2,253 / 2,274 |
| `relocs.elf` | 0 / 4 / 4 | 4 / 4 / 4 |
| arm64 `ls` | 7 / 26 / 26 | 12 / 25 / 25 |
| armhf `ls` | 7 / 25 / 25 | 12 / 25 / 25 |
| powerpc `ls` | 9 / 28 / 28 | 12 / 26 / 26 |
| mips, mipsel `ls` | 10 / 29 / 29 each | 135 / 147 / 147, 129 / 141 / 141 |
| mips64el `ls` | 10 / 29 / 29 | 130 / 142 / 142 |
| MIPS clang, clang64 | 13 / 14 / 14 each | 14 / 19 / 20, 13 / 18 / 18 |
| MIPS exe | 18 / 19 / 20 | 9 / 18 / 18 |
| x86-64 `t1`, `t1-pie`, `t1-cet` | 22 / 27 / 28, 22 / 27 / 28, 23 / 28 / 29 | all but 12 / all |
| x86-64 `t2`, `t2-pie`, `t2-cet` | 23 / 28 / 28, 23 / 29 / 29, 24 / 30 / 30 | all but 12 / all |

What is left of the import, none of it new:

- the `.bss` of the MIPS exe and of the three `t1`: Java makes it an initialized block where a
  COPY relocation is;
- the first word of the GOT of armhf and of the PIE x86-64 files (0x3fda4, 0x103fe8 of `t1-pie`):
  it holds the address of `_DYNAMIC`, which Java moves with the image base
  (ElfDefaultGotPltMarkup.processGOT) and the ports of these two machines leave as the file has
  it, before as after;
- the names: `$d` of a section outside the image, `_gp_disp`, Go names with a space.

**Analysis.** The function and instruction counts of arm64, armhf, ppc64el, ppc64, riscv64,
`hello-go`, `t64.so`, `t32.so`, the six MIPS files and the six x86-64 files are the ones before.
PowerPC 32 too: 424 functions, 414 of Java's 433, 10 extra, and 31,613 instructions (Java 31,630).
Superseded: 421 functions, 7 extra and 31,174 instructions, before the decompiler had the EXTERNAL
block (31,172 once the program headers were no longer searched: `p_filesz` and `p_memsz` of
the first PT_LOAD, 0x2f7d8 twice, had counted as a table: with another `p_memsz` in a copy the two
instructions are gone). With `.plt` read-only, as in Java, the
pointer a PLT call stub loads is a constant, and its `bctr` is followed to the entry of the
import. The function at 0x13f20 ends in a call that does not return (0x34e60); the flow runs on
into the entry code behind it (0x15c00) and through the stub 0x340d0 to 0x52028
(`__libc_start_main`), and the switch of the function was lost
with "Unable to load 512 bytes". 0x33fa0 runs on into the stubs behind it the same way (0x52114).

**The decompiler** (identical / functions):

| check | before | after |
|---|---|---|
| `aarch64-decomp.sh`, arm64 `ls` | 93 / 100 | 93 / 100 |
| `arm-decomp.sh`, armhf `ls` | 86 / 100 | 86 / 100 |
| `ppc-decomp.sh`, every function | 412 / 422, the reference finishes 420 | 412 / 422, the reference finishes 420 |
| `elf64-decomp.sh`, 14 binaries | 809 / 817 | 798 / 817 |
| `CORPORA=m8 bars.sh` | 57 lines | the same 57 lines |

- PowerPC: both engines load the image with the EXTERNAL block. Superseded: 408 / 419, the reference
  finishing 416, without it.
- x86-64: the 11 are all in `cpp3-gcc` and are the check's, not the decompiler's. bfd gives the
  reference the file's bytes without the relocations, so a constant read from the now read-only
  `.data.rel.ro` is unrelocated there (0x1e022 against 0x11e022 at 0x10a570). With the relocated
  bytes written into a copy of the file, both engines agree on 231 / 235, as before.
- `mips-decomp.sh` was not run: no PRX was found on the machine. The PRX loader is not changed.

**Facts** (`elf64-facts.sh`, the 14 binaries, equal to Java's): `block` 340 to 417 of 417, `data`
743 to 801 of 12,072, `undef` 1,090 to 1,106 of 1,407, `string` 502 to 503 of 751, the rest as
before. Records only ghidra-rs has grew: `data` 197 to 253 and `undef` 526 to 630, most in the
new header blocks, where Java defines the ELF header structures (`Elf64_Ehdr`, `Elf64_Phdr`) and
ghidra-rs sees pointers and undefined bytes.

## Not ported

- The split of a block the end of PT_GNU_RELRO cuts: it stays writable. No sample has one: no
  import log of Java's says "block split was required".
- Of a file without section headers, the zeros past `p_filesz` (expandProgramHeaderBlocks).
- The structures of the file header, the program headers and the dynamic table.
- The relocations and the `DT_INIT`, `DT_FINI` and array entries still read the dynamic table of the
  first `SHT_DYNAMIC` section at its `sh_offset`, not the one the labels come from.
- The overlay block Java makes of the file bytes under a `SHT_NOBITS` section (`ppc64.md`).
- Addresses past 32 bits: the next item. `load` checks them in one place, `place`.
