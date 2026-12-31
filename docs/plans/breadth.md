# Breadth plan: every processor, loader and analyzer

Written 2026-12-14, on the user's decision of that day: bring all of Java Ghidra's processors,
loaders and analyzers to ghidra-rs (`rust/`), headless only (no GUI, debugger or version
tracking), in waves of eight agents. This is the Phase 0 inventory: what exists, what ghidra-rs
has, what matters headless, and how each item can be checked. Nothing is built here. Measured
on master `c5d2a6deb7`; the source line numbers below are that commit's.

## Summary

| | In the tree | Ported | In part | Not ported | Not headless-relevant | Not that kind of class |
|---|---|---|---|---|---|---|
| Processor families (`Ghidra/Processors/`) | 39 (202 language ids, 150 `.slaspec` files) | 0 | 6 (12 ids) | 31 | 2 (`DATA`, `Toy`) | |
| Loaders (`*Loader.java`) | 62 | 0 | 7 | 25 | 3 | 27: 5 abstract bases, the `Loader` interface, 21 that load no program |
| Analyzers (`*Analyzer.java`) | 142 | 6 | 26 | 94 | 6 | 10: bases, interfaces, a driver, a JIT helper |

- **Processors.** Updated after wave 1. No family is complete: x86, MIPS, AARCH64, ARM, PowerPC
  and RISCV are in part, with load, decode and analysis. The 12 ids: the 6 of section 1.3, plus
  `MIPS:BE:32:default` and `MIPS:LE:64:default` (`../ports/mips-elf.md`), `PowerPC:LE:64:A2ALT`
  and `PowerPC:BE:64:A2ALT` (`../ports/ppc64.md`), `RISCV:LE:64:default` and
  `RISCV:LE:32:default` (`../ports/riscv.md`). The decompiler runs on x86, MIPS (a PSP PRX),
  AArch64 (`../ports/aarch64.md`), ARM (`../ports/arm.md`) and PowerPC 32 BE (`../ports/ppc.md`);
  not on MIPS ELF, PowerPC 64 or RISC-V (each note says so). Hexagon and Atmel avr8 decode only,
  through the engine (`../ports/sleigh-engine.md`), and are counted as not ported.
  Superseded: "x86, MIPS, AARCH64, ARM and PowerPC each have one or two language ids in", and
  "AARCH64, ARM and PowerPC stop before the decompiler" (`../ports/aarch64.md`, `arm.md`,
  `ppc.md`).
- **Loaders.** The brief counted 57; the tree has **62** files named `*Loader.java` under
  `Ghidra/**/src/main` (one more, `SkeletonLoader`, is a template in `GhidraBuild/`). 35 are
  concrete program loaders. ELF, PE, Mach-O (first slice: x86-64 and arm64 executables and
  objects, chained fixups with them; `../ports/macho.md`), Raw Binary, Intel HEX and Motorola HEX
  (`../ports/raw-hex.md`) are in part, `.gdt` through its own reader. Superseded: "Mach-O in
  `disasm` only" (`../ports/macho.md`).
- **Analyzers.** 142 as counted (`SkeletonAnalyzer` in `GhidraBuild/` is the 143rd, a template).
  Of the 94 not ported, 29 annotate a container, firmware or file-system format (its structures
  laid down as data), and 4 are prototypes Java itself hides by default.
- **"Ported" here means the README or the code calls it a port and names the Java class.** It
  was not re-verified option by option.

Rough size of each proposed wave (section 4). The number is the Java source lines of the classes
in scope: a proxy for size, not a time estimate, and the Rust port can be smaller or larger.

| Wave | Theme | Java lines in scope | Largest item | Items with no test input on this machine |
|---|---|---|---|---|
| 1 | **Done** (item 2, the `analysis.rs` split and the 64-bit addresses, landed last). Superseded: "Done except item 2". engine gaps, analysis layout, raw and Mach-O loaders, big-endian decompiler, three ELF targets | about 29,000 | Mach-O (about 21,000) | none |
| 2 | the generic analyzers, PE, five more ELF targets | about 17,000 | constant propagation (about 4,200) | none |
| 3 | processor analyzers for the targets that are in, Hexagon, 16-bit x86 | about 9,000 | Hexagon (about 3,100) | DOS `MZ` |
| 4 | microcontrollers and embedded ELF | about 9,000 | PIC 12 to 18 (about 3,000) | 12 families and 6 parts of families (4.4) |
| 5 | debug info, compilers, language runtimes | about 166,000 | PDB (about 92,000) | Swift; linked Objective-C images |
| 6 | old loaders, Dalvik, JVM | about 68,000 | DEX and Android (about 32,000) | NE, OMF, SOM, a.out, DEX |
| 7 | format annotators, interop loaders, leftovers | about 52,000 | crash dumps (about 14,600) | most Apple and Android images, the dyld cache, crash dumps |

Waves 1 and 2 are a firm proposal. Waves 3 to 7 are the queue in order and should be cut again
when the wave before reports.

**Decisions for the user** (section 4 says where each bites; all three decided):

1. Decided (2026-12-14): yes, split. Whether wave 1 may split `rust/ghidra-rs/src/analysis.rs`
   (5,761 lines) into one module per analyzer and loader. Without it, eight agents cannot work
   on analysis at once.
2. Decided (2026-12-14): per processor. Whether the decompiler on each new processor is part of
   the waves. It is outside the three lists, but four analyzers run it.
3. Decided (2026-12-14): in `docs/ports/<item>.md`. Where wave agents write their notes: eight
   branches that each append a section to `rust/README.md` will conflict at merge.

## How this was measured

- Processors: `ls Ghidra/Processors`; language ids from every `<language>` of the `.ldefs`
  files; spec features by `grep` over `.slaspec`, `.sinc`, `.cspec`, `.pspec`; the engine's
  refusals by `grep` over `rust/ghidra-rs/src/sla.rs` and `sleigh.rs`.
- Loaders and analyzers: `find Ghidra -path '*/src/main/*' -name '*Loader.java'` (and
  `*Analyzer.java`); name, description, priority and `canAnalyze` read from each file by script;
  the port state from `grep -w <ClassName>` over `rust/ghidra-rs/src`, `rust/ghidra-rs/tests`
  and `rust/README.md`, then the citing lines read.
- Java priorities are `AnalysisPriority.java`'s: FORMAT 100, BLOCK 200, DISASSEMBLY 300, CODE
  400, FUNCTION 500, REFERENCE 600, DATA 700, FUNCTION_ID 800, DATA_TYPE_PROPOGATION 900, LOW
  10000; each `.before()` is minus 1 and each `.after()` plus 1. A lower number runs first. An
  analyzer that sets none gets LOW.
- Test inputs: `pacman -Q` (installed), `pacman -Ss` (this machine's repositories; the AUR was
  not looked at), `llc --version`, `go tool dist list`, `file` on what is on disk. Installed
  clang 23.1.5 was run once per target on a two-function C file to confirm it emits an object,
  and `ld.lld` to confirm it links one. Nothing was downloaded or installed.
- **Not checked online:** the Debian architecture names. They are from memory, and from the
  README's own use of `deb.debian.org` (arm64, armhf) and `ftp.ports.debian.org` (powerpc).
- "Java lines" are `wc -l` of the `.java` files named.

- Superseded (2026-12-14): the `analysis.rs:<line>` references of this plan are of the file as
  measured. Wave 1 item 2 split it: `Image` is in `rust/ghidra-rs/src/analysis/image.rs`,
  `Image::from_pe` in `analysis/pe.rs`, the queue and its tasks in `analysis/driver.rs`, and each
  analyzer in a file of its own (the map is in `rust/README.md`, "Layout").

## 1. Processors

### 1.1 What the specs need that ghidra-rs lacks

`rust/build-sla.sh` compiles six of the 150 `.slaspec` files today (`x86-64`, `x86`,
`mips32le`, `AARCH64`, `ppc_32_be`, `ARM8_le`), plus ghidra-allegrex's `allegrex` from
`rust/processors/Allegrex`, which is not one of the 39 families.

| Feature | State in ghidra-rs | Specs that use it |
|---|---|---|
| `crossbuild` | refused: `sleigh.rs:2137`, "crossbuild is not supported". Superseded (2026-12-14, branch `w1-engine`): ported for decoding, `Builder::cross_build` over `ParseCache` in `sleigh.rs` (`../ports/sleigh-engine.md`) | Hexagon only (42 lines) |
| `inst_next2` | refused: `sleigh.rs:1190` and `:1582`. Superseded (2026-12-14, `w1-engine`): ported, `Sleigh::look_ahead` and `Parse::next2` | Toy only (2 lines) |
| flowref and flowdest (`inst_ref`, `inst_dest`) | refused: `sleigh.rs:1583`. Superseded (2026-12-14, `w1-engine`): `C::FlowRef` and its siblings read `Parse::call_addr`; a unit test only, since no `.sla` can hold them | none: no `.slaspec` or `.sinc` names them |
| `<truncate_space>` in `.ldefs` | refused: `Sleigh::refuse_truncated`, `sleigh.rs:869`. Superseded (2026-12-14, `w1-engine`): decoding takes one through `Sleigh::truncate_space` (`Sleigh::ldefs_truncations` reads the `.ldefs`), measured on `MIPS:LE:64:64-32addr`; `refuse_truncated` stays as the console's guard for the decompiler, which has no `RulePtrFlow` | 18 ids: `AARCH64:LE:32:ilp32`, `AARCH64:BE:32:ilp32`; MIPS `64-32addr`, `micro64-32addr`, `64-32R6addr` (LE and BE); PowerPC `64-32addr`, `A2-32addr`, `A2ALT-32addr` (LE and BE), `e500` (LE and BE), `VLE-32addr`, `VLEALT-32addr` |
| Word-addressed space (`wordsize` other than 1) | not handled as far as `grep` shows: `sla.rs` and `sleigh.rs` never mention a word size. Superseded (2026-12-14, `w1-engine`): ported, `Space::word_size` and `Sleigh::wrap`, measured on Toy `wordSize2` and avr8 | Atmel avr8 (`code`), CP1600, PIC (`CODE`, `rom`, `HWSTACK`), Toy `wordSize2`; NDS32 and RISCV for the `csreg` space only |
| More than one ram space | decode: not checked. Analysis: `Image` is one flat space (`analysis.rs:27-57`) | 8048, 8051, 8085, Atmel, BPF, eBPF, JVM, Loongarch, M8C, NDS32, PIC, RISCV, V850, Z80 |
| Segmented addresses (`<segmented_address>`, the `segment()` op) | the decompiler has `<segmentop>` (`decomp/userop.rs`, `decomp/rules/segment.rs`); the analysis has no segment model | x86 Real Mode and Protected Mode; HCS12 (21 lines); Z80 (13 lines) |
| Addresses wider than 32 bits in the analysis | **Done in the analysis** (wave 1 item 2): `Image` and `Analysis` keep `u64` addresses. Superseded: "`Image` keeps addresses as `u32` (`entry`, `exports`, `elf_funcs`)". The ELF loader makes an image above 4 GiB (2026-12-22, `../ports/elf-loader.md`); the Mach-O, raw and hex loaders do not (4.1). Superseded: "Open: no loader makes an image above 4 GiB yet" | any 64-bit image mapped above 4 GiB |
| Big endian | decode yes; analysis through the flag `Image::ppc`; the decompiler stops loudly (README, "PowerPC, step 1") | 68000, 8051, CP1600, HCS08, HCS12, JVM, M8C, MC6800, PA-RISC, Sparc, SuperH, and every BE id |
| Stack that grows up (`growth="positive"`) | the decompiler refuses it: `decomp/cspec.rs:155` | 8048, 8051, CP1600, M8C, PA-RISC, PIC, Toy `posStack` |
| `cpool`, `newobject` and Java-side p-code injection (`dynamic="true"`) | `sleigh.rs:99` names the `CPOOLREF` op; no port of `ConstantPoolJava`, `ConstantPoolDex` or `PcodeInjectLibrary*` (no hit in `src`) | Dalvik, JVM |
| Delay slots | ported (MIPS) | MIPS, Sparc, SuperH, SuperH4, Toy |
| Context (`globalset`) | ported: `ContextDb` (README, "ARM, step 1") | 8048, ARM, Atmel, CP1600, Hexagon, M16C, M8C, MIPS, PA-RISC (110 lines), PIC, PowerPC, Toy, Xtensa |

Also true of the analysis today: `Image` carries one boolean per target (`elf64`, `mips`,
`aarch64`, `ppc`, `arm`), and there is one loader function per target (`from_pe`, `from_elf`,
`from_elf_aarch64`, `from_elf_arm`, `from_elf_ppc32`, `from_prx`). The registry and the generic
ELF loader of branch `breadth-p0` are assumed to replace both.

A family whose row below names no gap may already decode once its `.sla` is built. Nothing was
run to find out.

### 1.2 The 39 families

"Java" is the family's own `src/main/java`: files / lines. `*EmulateInstructionStateModifier`
and `*PcodeUseropLibraryFactory` classes serve the emulator and are not needed for static
analysis. Every family can be checked for decode with no real binary: a byte sweep against the
C++ engine (`rust/tools/sleigh_ref.cc`). The "Test input" column is what the loader and the
analysis need.

| Family | Ids / `.slaspec` | Spec lines | State in ghidra-rs | Needs first | Java | Test input |
|---|---|---|---|---|---|---|
| 6502 | 2 / 2 | 722 | not started | raw or hex loader | none | repositories: `xa` 2.4.1 (assembler), `sdcc` 4.6.0 (its port list was not checked: not installed) |
| 68000 | 5 / 5 | 3,308 | not started | big endian in analysis and decompiler | 3 / 613: `Motorola68KAnalyzer`; no ELF relocation handler in the module | Debian ports `m68k`, `ls` |
| 8048 | 1 / 1 | 561 | not started | raw loader; 4 ram spaces; stack grows up | none | none known |
| 8051 | 5 / 5 | 1,987 | not started | raw, hex and OMF-51 loaders; several ram spaces (10 names across the five specs); stack grows up | none in the module | repositories: `sdcc` (port list not checked). 80251, mx51: none known |
| 8085 | 1 / 1 | 551 | not started | raw or hex loader; `io` space | none | none confirmed |
| AARCH64 | 5 / 3 | 62,233 | **in part**: `AARCH64:LE:64:v8A` ELF. `disasm` identical to the C++ engine on Debian arm64 `ls` (23,973 words); `analyze` finds 438 / 439 of Java 12.3's functions, 0 extra; `print C` identical to `decomp_dbg` on 93 / 100 sampled functions, 7 loud (`../ports/aarch64.md`; Superseded: 430 / 439, 6 extra, decompiler not started) | BE ids not tried; ilp32 ids not tried, the engine has `<truncate_space>` now (`../ports/sleigh-engine.md`; Superseded: "ilp32 ids need `<truncate_space>`"); AppleSilicon needs the Mach-O loader | 10 / 3,447: the ELF relocation handler and the PLT thunk analyzer are cited in `src`; the COFF and Mach-O handlers are not | Debian arm64 (in use). BE: installed clang (`aarch64_be` links with `ld.lld`). ilp32: `aarch64_32` is a registered target, not tried |
| ARM | 22 / 16 | 22,879 | **in part**: `ARM:LE:32:v8` ELF32, ARM and Thumb. `disasm` identical on `.text` of Debian armhf `ls`; `analyze` 278 / 283, 8 extra; `print C` identical to the C++ reference on 86 of the 88 sampled functions it finishes, 2 loud (`../ports/arm.md`; Superseded: 185 / 283, 13 extra, decompiler not started) | `ArmAnalyzer` in part ("not ported for ARM", `lang/arm.rs`; Superseded: Function Start Search and the PLT thunks, ported in step 2); the BE, LEBE, v4 to v7, Cortex and v8-m ids not tried | 13 / 3,139: `ARM_ElfExtension` and `ARM_ElfRelocationHandler` cited in `src` | Debian armhf (in use), armel; repositories `arm-none-eabi-gcc`; installed clang (`armeb` objects confirmed) |
| Atmel | 5 / 5 | 8,634 | decode only: `avr8:LE:16:default` text and p-code identical to `sleigh_ref` on clang objects, 43,824 words, 0 differing lines (`../ports/sleigh-engine.md`); no loader or analysis (Superseded: "not started") | avr8: word-addressed `code` space (in the engine, `../ports/sleigh-engine.md`) and a second space `mem`. avr32: big endian | 5 / 1,083: AVR8 and AVR32 ELF relocation handlers, `AVR8_ElfExtension` | avr8: installed clang (`avr`, links with `ld.lld`); repositories `avr-gcc` 16.2.0, `avr-libc`. avr32: none known |
| BPF | 1 / 1 | 186 | not started | raw loader; `mem` and `packet` spaces | none | none ready: classic BPF bytecode would come from `pcap_compile` (libpcap is installed, `tcpdump` is not) |
| CP1600 | 1 / 1 | 657 | not started | word-addressed space; stack grows up | none | none known |
| CR16 | 1 / 2 | 2,717 | not started | raw loader | none | none known |
| Dalvik | 13 / 11 | 3,472 | not started | DEX loader; `cpool` and `newobject` with the DEX constant pool; `PcodeInjectLibraryDex`; `<jumpassist>` | 4 / 573, plus FileFormats' `android` package (299 / 29,963) | none here (no `d8`; the installed `dex` package is a desktop-entry tool). Any APK is a download |
| DATA | 2 / 2 | 38 | **not a real target**: the language of data-only programs (`CramFsAnalyzer` checks for it) | | 1 / 48 | |
| eBPF | 2 / 2 | 465 | not started | `syscall` space | 5 / 754: ELF relocation handler and extension, `eBPFSyscallAnalyzer` | installed clang (`bpf`): ELF objects; `bpfeb` is a registered target, not tried |
| HCS08 | 6 / 3 | 2,091 | not started | raw or hex loader | none | repositories: `sdcc` (HC08 and S08, unverified). HC05: none known |
| HCS12 | 4 / 3 | 6,981 | not started | `segment()` op with `<segmentop>` paging | 2 / 328: `HCS12ConventionAnalyzer`, `HCS12X_ElfExtension` | none known |
| Hexagon | 1 / 1 | 29,636 | decode only: `Hexagon:LE:32:default` text and p-code identical to `sleigh_ref` on clang objects, 28,397 words, 0 differing lines (`../ports/sleigh-engine.md`); no loader or analysis (Superseded: "not started") | `crossbuild` (in the engine, `../ports/sleigh-engine.md`) | 14 / 3,063: ELF relocation handler and extension, 4 analyzers | installed clang (`hexagon`, links with `ld.lld`) |
| JVM | 1 / 1 | 2,158 | not started | `JavaLoader` and the class-file parser; `cpool`, `newobject`; 14 `dynamic="true"` injections (`PcodeInjectLibraryJava`); 4 ram spaces; big endian | 96 / 11,619 | installed JDKs 21, 25 and 27 (`javac`) |
| Loongarch | 4 / 4 | 16,604 | not started | nothing found beyond the `iocsr` space | 3 / 732: ELF relocation handler, `LoongsonAnalyzer` | Debian ports `loong64`, `ls`; installed clang (`loongarch64` links, `loongarch32` objects) and Go (`linux/loong64`); repositories `loongarch64-linux-gnu-gcc` |
| M16C | 2 / 2 | 8,677 | not started | raw or hex loader | none | none known |
| M8C | 1 / 1 | 977 | not started | 4 ram spaces; stack grows up | none | none known |
| MC6800 | 3 / 3 | 2,367 | not started | raw or hex loader | none | none known (6809, 6309, 6805) |
| MCS96 | 1 / 1 | 1,368 | not started | raw or hex loader | none | none known |
| MIPS | 22 / 6 | 11,190 | **in part**: `MIPS:LE:32:default`, and Allegrex from ghidra-allegrex. `disasm` on a little-endian MIPS32 ELF and a PSP PRX; `analyze` on a PRX only (13,592 / 13,593 of Java's functions on the retail SOCOM `BOOT.BIN`); decompiler first step (500 / 500 `print C` identical on `socom-retail500`). Plus `MIPS:BE:32:default` and `MIPS:LE:64:default`; all three load an ELF in `analyze`, 0 differing decode lines on `mips32le.sla`, `mips32be.sla` and `mips64le.sla`, the loader's functions the same set as Java's on six inputs; no decompiler on them (`../ports/mips-elf.md`; Superseded: "`analyze` on a PRX only") | mips16 and micromips; the decompiler on the ELF languages (`../ports/mips-elf.md`); the engine has `<truncate_space>` (`../ports/sleigh-engine.md`). Superseded: "BE; 64-bit; 6 ids need `<truncate_space>`; a Linux ELF in `analyze`" | 11 / 4,623: ELF relocation handler and extension, 3 analyzers | Debian mipsel and mips64el (bookworm), mips (buster, on the archive); installed clang (`mips` links; `mips64el` objects) and Go (`mips`, `mipsle`, `mips64`, `mips64le`) |
| NDS32 | 2 / 2 | 1,756 | not started | `csreg` space with `wordsize=4` | 3 / 463: ELF relocation handler, `NDS32Analyzer` | repositories: `nds32le-elf-gcc` 15.2.0 with newlib |
| PA-RISC | 1 / 1 | 3,638 | not started | big endian; stack grows up; 110 `globalset` lines on the context port | none | on disk: `/usr/share/qemu/hppa-firmware.img` (ELF32 PA-RISC, not stripped, with debug info); Debian ports `hppa`, `ls` |
| PIC | 13 / 13 | 12,929 | not started | word-addressed `CODE` and `rom`; `DATA` and `HWSTACK` spaces; stack grows up; 67 `<tracked_set>` | 11 / 3,810: 6 analyzers, the PIC30 ELF relocation handler and extension | PIC-12, 16, 17, 18: repositories `gputils` 1.5.2 (`gpasm`), `sdcc` (unverified). PIC-24 and dsPIC: none known |
| PowerPC | 23 / 18 | 21,599 | **in part**: `PowerPC:BE:32:default` ELF32. `disasm` identical on Debian ports powerpc `ls` (34,248 words); `analyze` 420 / 433, 17 extra (../ports/start-search.md; Superseded: 414 / 433, 7 extra, and 10 extra before 2026-12-22, ../ports/elf-loader.md); `print C` identical to `decomp_dbg` on 94 of 99 sampled functions, 5 loud (`../ports/ppc.md`; Superseded: 330 / 433, 11 extra, decompiler not started). `PowerPC:LE:64:A2ALT` and `PowerPC:BE:64:A2ALT` ELF: decode 0 differing lines on Debian ppc64el and ppc64 `ls`, load and `analyze`; no decompiler (`../ports/ppc64.md`; Superseded: "LE and 64-bit files refused") | 32-bit LE; the decompiler on 64-bit (`../ports/ppc64.md`); the engine has `<truncate_space>` (`../ports/sleigh-engine.md`; Superseded: "LE; 64-bit; 10 ids need `<truncate_space>`"); thunks, switch recovery, `PowerPCAddressAnalyzer`, Repair Flow Damage (README, "PowerPC, step 1"); VLE | 13 / 3,448: `PowerPC_ElfRelocationHandler` and `PowerPC_ElfExtension` cited in `src`; the 64-bit ones are not | Debian ports powerpc (in use) and ppc64; Debian ppc64el; on disk `/usr/share/qemu/openbios-ppc` and `u-boot.e500` (ELF32); installed clang (`powerpc64le` links) and Go (`ppc64`, `ppc64le`). VLE: none known |
| RISCV | 12 / 3 | 10,204 | **in part**: `RISCV:LE:64:default` and `RISCV:LE:32:default` ELF; load, decode (0 differing lines on all four inputs with the engine merged) and `analyze` measured against Java 12.3; no decompiler (`../ports/riscv.md`; Superseded: "not started") | `csreg` space with `wordsize` (CSR instructions only; in the engine, `../ports/riscv.md`); `ExecTable` space | 6 / 960: ELF relocation handler and extension, `RISCVAddressAnalyzer` | Debian riscv64, `ls`; installed clang (`riscv64` links, `riscv32` objects) and Go (`linux/riscv64`); repositories `riscv64-linux-gnu-gcc`, `riscv64-elf-gcc` |
| Sparc | 2 / 2 | 1,915 | not started | big endian; delay slots (ported) | 5 / 912: 32- and 64-bit ELF relocation handlers, 2 analyzers | on disk: `/usr/share/qemu/openbios-sparc32` (ELF32) and `openbios-sparc64` (ELF64); Debian ports `sparc64`, `ls`; installed clang (`sparcv9` links, `sparc` objects) |
| SuperH | 3 / 3 | 2,414 | not started | big endian; delay slots; raw loader | none | repositories: `sh2-elf-binutils` (assembler only); no compiler packaged |
| SuperH4 | 2 / 2 | 3,150 | not started | delay slots | 5 / 675: ELF relocation handler, 2 analyzers | Debian ports `sh4`, `ls` (little endian). BE: repositories `sh4-elf-binutils` (assembler only) |
| TI_MSP430 | 2 / 2 | 5,326 | not started | nothing found | 5 / 509: ELF relocation handlers and extension | installed clang (`msp430`): objects; `ld.lld` failed on a relocation with default addresses (not pursued). MSP430X: none known |
| Toy | 13 / 13 | 710 | **not a real target**: Ghidra's test language. Useful as the engine's own test: it has `inst_next2`, `wordsize`, harvard spaces, delay slots and a positive stack | | 1 / 57: `ToyAnalyzer` | the specs themselves |
| tricore | 4 / 1 | 9,430 | not started | nothing found (2 `<callotherfixup>`, 1 `<prefersplit>`) | 4 / 950: ELF relocation handler | none known |
| V850 | 2 / 2 | 2,867 | not started | `sysreg` space | none | none known |
| x86 | 6 / 2 | 39,252 | **in part**, the most complete: `x86:LE:64:default` and `x86:LE:32:default`. `disasm` identical to the C++ engine (ls, libcrypto, libLLVM); `analyze` on a 32-bit PE, an x86-64 ELF and, built on `w2-pe64`, merged to master 2026-12-28 (Superseded: "not merged"), a PE32+ and an i386 ELF (`../ports/pe64.md`; Superseded: "`analyze` on a 32-bit PE and an x86-64 ELF"); the decompiler on the first two (M500: 487 / 499 against Java's C) | Real Mode and Protected Mode need segmented addresses; System Management Mode and compat32 not tried; the decompiler on a PE32+ (`../ports/pe64.md`; Superseded: "a PE32+ or an i386 ELF in `analyze`") | 17 / 2,254: `X86_64_ElfRelocationHandler` cited in `src`; the 32-bit ELF, COFF and Mach-O handlers are not | local binaries; installed gcc, mingw-w64-gcc and Go; wine's PE DLLs (`/usr/lib/wine/i386-windows`, `x86_64-windows`). 16-bit: the option ROMs in `/usr/share/qemu` (raw) |
| Xtensa | 2 / 2 | 2,535 | not started | nothing found (8 `<callotherfixup>`) | 4 / 656: ELF relocation handler | none packaged: this `llc` has no xtensa target; `crosstool-ng` (repositories) could build a compiler |
| Z80 | 4 / 2 | 2,583 | not started | `segment()` op with `<segmentop>`; `io` space | none | repositories: `sdcc` (Z80, Z180; unverified) |

Pattern files for Function Start Search exist for 17 families: 68000, AARCH64, ARM, Atmel,
Hexagon, Loongarch, MIPS, NDS32, PA-RISC, PowerPC, RISCV, Sparc, SuperH4, tricore, V850, x86,
Xtensa. Emulator tests (`src/test.processors`) exist for 20, and their C sources are in the
tree at `Ghidra/Extensions/SleighDevTools/pcodetest/c_src`: any compiler named above can build
them into a second test input.

### 1.3 Language ids by family

All 202, from the `.ldefs` files. In ghidra-rs today: `x86:LE:32:default`, `x86:LE:64:default`,
`MIPS:LE:32:default`, `AARCH64:LE:64:v8A`, `ARM:LE:32:v8`, `PowerPC:BE:32:default`.

- **6502**: `6502:LE:16:default`, `65C02:LE:16:default`
- **68000**: `68000:BE:32:default`, `68000:BE:32:MC68030`, `68000:BE:32:MC68020`, `68000:BE:32:Coldfire`, `68000:BE:32:CPU32`
- **8048**: `8048:LE:16:default`
- **8051**: `8051:BE:16:default`, `80251:BE:24:default`, `80390:BE:24:default`, `8051:BE:24:mx51`, `8051:BE:24:cip-51`
- **8085**: `8085:LE:16:default`
- **AARCH64**: `AARCH64:LE:64:v8A`, `AARCH64:BE:64:v8A` (instructions little endian), `AARCH64:LE:32:ilp32`, `AARCH64:BE:32:ilp32` (instructions little endian), `AARCH64:LE:64:AppleSilicon`
- **ARM**: `ARM:LE:32:v8`, `ARM:LE:32:v8T`, `ARM:LEBE:32:v8LEInstruction` (instructions little endian), `ARM:BE:32:v8`, `ARM:BE:32:v8T`, `ARM:LE:32:v7`, `ARM:LEBE:32:v7LEInstruction` (instructions little endian), `ARM:BE:32:v7`, `ARM:LE:32:Cortex`, `ARM:BE:32:Cortex`, `ARM:LE:32:v8-m`, `ARM:BE:32:v8-m`, `ARM:LE:32:v6`, `ARM:BE:32:v6`, `ARM:LE:32:v5t`, `ARM:BE:32:v5t`, `ARM:LE:32:v5`, `ARM:BE:32:v5`, `ARM:LE:32:v4t`, `ARM:BE:32:v4t`, `ARM:LE:32:v4`, `ARM:BE:32:v4`
- **Atmel**: `avr32:BE:32:default`, `avr8:LE:16:default`, `avr8:LE:16:extended` (deprecated), `avr8:LE:16:atmega256`, `avr8:LE:24:xmega`
- **BPF**: `BPF:LE:32:default`
- **CP1600**: `CP1600:BE:16:default`
- **CR16**: `CR16C:LE:16:default`
- **Dalvik**: `Dalvik:LE:32:default` (deprecated), `Dalvik:LE:32:DEX_Base`, `Dalvik:LE:32:DEX_KitKat`, `Dalvik:LE:32:ODEX_KitKat`, `Dalvik:LE:32:DEX_Lollipop`, `Dalvik:LE:32:Marshmallow`, `Dalvik:LE:32:DEX_Nougat`, `Dalvik:LE:32:DEX_Oreo`, `Dalvik:LE:32:DEX_Pie`, `Dalvik:LE:32:DEX_Android10`, `Dalvik:LE:32:DEX_Android11`, `Dalvik:LE:32:DEX_Android12`, `Dalvik:LE:32:DEX_Android13`
- **DATA**: `DATA:LE:64:default`, `DATA:BE:64:default`
- **eBPF**: `eBPF:BE:64:default`, `eBPF:LE:64:default`
- **HCS08**: `HC05:BE:16:default`, `HC05:BE:16:M68HC05TB`, `HC08:BE:16:default`, `HC08:BE:16:MC68HC908QY4`, `HCS08:BE:16:default`, `HCS08:BE:16:MC9S08GB60`
- **HCS12**: `HC-12:BE:16:default`, `HCS-12:BE:24:default`, `HCS-12X:BE:24:default`, `HCS12:BE:24:default` (deprecated)
- **Hexagon**: `Hexagon:LE:32:default`
- **JVM**: `JVM:BE:32:default`
- **Loongarch**: `Loongarch:LE:32:ilp32f`, `Loongarch:LE:32:ilp32d`, `Loongarch:LE:64:lp64f`, `Loongarch:LE:64:lp64d`
- **M16C**: `M16C/60:LE:16:default`, `M16C/80:LE:16:default`
- **M8C**: `M8C:BE:16:default`
- **MC6800**: `6809:BE:16:default`, `H6309:BE:16:default`, `6805:BE:16:default`
- **MCS96**: `MCS96:LE:16:default`
- **MIPS**: `MIPS:BE:32:default`, `MIPS:BE:32:16e`, `MIPS:LE:32:default`, `MIPS:LE:32:16e`, `MIPS:BE:32:R6`, `MIPS:LE:32:R6`, `MIPS:BE:64:default`, `MIPS:BE:64:16e`, `MIPS:LE:64:default`, `MIPS:LE:64:16e`, `MIPS:BE:64:micro`, `MIPS:LE:64:micro`, `MIPS:BE:64:R6`, `MIPS:LE:64:R6`, `MIPS:BE:64:64-32addr`, `MIPS:LE:64:64-32addr`, `MIPS:LE:64:micro64-32addr`, `MIPS:BE:64:micro64-32addr`, `MIPS:BE:64:64-32R6addr`, `MIPS:LE:64:64-32R6addr`, `MIPS:BE:32:micro`, `MIPS:LE:32:micro`
- **NDS32**: `NDS32:BE:32:default` (instructions big endian), `NDS32:LE:32:default` (instructions big endian)
- **PA-RISC**: `pa-risc:BE:32:default`
- **PIC**: `PIC-12:LE:16:PIC-12C5xx`, `PIC-16:LE:16:PIC-16C5x`, `PIC-16:LE:16:PIC-16`, `PIC-16:LE:16:PIC-16F`, `PIC-17:LE:16:PIC-17C7xx`, `PIC-18:LE:24:PIC-18`, `PIC-24E:LE:24:default`, `PIC-24F:LE:24:default`, `PIC-24H:LE:24:default`, `dsPIC30F:LE:24:default`, `dsPIC33F:LE:24:default`, `dsPIC33E:LE:24:default`, `dsPIC33C:LE:24:default`
- **PowerPC**: `PowerPC:BE:32:default`, `PowerPC:LE:32:default`, `PowerPC:BE:64:default`, `PowerPC:BE:64:64-32addr`, `PowerPC:LE:64:64-32addr`, `PowerPC:LE:64:default`, `PowerPC:BE:32:4xx`, `PowerPC:LE:32:4xx`, `PowerPC:BE:32:MPC8270`, `PowerPC:BE:32:QUICC`, `PowerPC:LE:32:QUICC`, `PowerPC:BE:32:e500`, `PowerPC:LE:32:e500`, `PowerPC:BE:32:e500mc`, `PowerPC:LE:32:e500mc`, `PowerPC:BE:64:A2-32addr`, `PowerPC:LE:64:A2-32addr`, `PowerPC:BE:64:A2ALT-32addr`, `PowerPC:LE:64:A2ALT-32addr`, `PowerPC:BE:64:A2ALT`, `PowerPC:LE:64:A2ALT`, `PowerPC:BE:64:VLE-32addr`, `PowerPC:BE:64:VLEALT-32addr`
- **RISCV**: `RISCV:LE:32:AndeStar_v5`, `RISCV:LE:64:RV64I` (deprecated), `RISCV:LE:64:RV64IC` (deprecated), `RISCV:LE:64:RV64G` (deprecated), `RISCV:LE:64:RV64GC` (deprecated), `RISCV:LE:32:RV32I` (deprecated), `RISCV:LE:32:RV32IC` (deprecated), `RISCV:LE:32:RV32IMC` (deprecated), `RISCV:LE:32:RV32G` (deprecated), `RISCV:LE:32:RV32GC` (deprecated), `RISCV:LE:64:default`, `RISCV:LE:32:default`
- **Sparc**: `sparc:BE:32:default`, `sparc:BE:64:default`
- **SuperH**: `SuperH:BE:32:SH-2A`, `SuperH:BE:32:SH-2`, `SuperH:BE:32:SH-1`
- **SuperH4**: `SuperH4:BE:32:default`, `SuperH4:LE:32:default`
- **TI_MSP430**: `TI_MSP430:LE:16:default`, `TI_MSP430X:LE:32:default`
- **Toy**: `Toy:BE:32:default`, `Toy:BE:32:posStack`, `Toy:LE:32:default`, `Toy:BE:32:wordSize2`, `Toy:LE:32:wordSize2`, `Toy:BE:64:default`, `Toy:BE:64:harvard`, `Toy:BE:64:harvard_rev`, `Toy:LE:64:default`, `Toy:BE:32:builder`, `Toy:LE:32:builder`, `Toy:BE:32:builder.align2`, `Toy:LE:32:builder.align2`
- **tricore**: `tricore:LE:32:default`, `tricore:LE:32:tc29x`, `tricore:LE:32:tc172x`, `tricore:LE:32:tc176x`
- **V850**: `V850:LE:32:default`, `V850:LE:32:v850e3v5`
- **x86**: `x86:LE:32:default`, `x86:LE:32:System Management Mode`, `x86:LE:16:Real Mode`, `x86:LE:16:Protected Mode`, `x86:LE:64:default`, `x86:LE:64:compat32`
- **Xtensa**: `Xtensa:LE:32:default`, `Xtensa:BE:32:default`
- **Z80**: `z80:LE:16:default`, `z8401x:LE:16:default`, `z180:LE:16:default`, `z182:LE:16:default`

## 2. Loaders

62 files: 35 concrete program loaders (2.1), 5 abstract bases and the `Loader` interface (2.2),
and 21 classes that load no program (2.3). "Java lines" is the class, then the format package
it drives.

ghidra-rs also loads one format this tree has no loader for: the PSP PRX (`psp.rs`,
`Image::from_prx`), after ghidra-allegrex.

### 2.1 Concrete loaders

| Loader (module) | Format | Java lines | ghidra-rs | Headless relevance | Test input |
|---|---|---|---|---|---|
| `ElfLoader` (Base) | ELF | 218; `ElfProgramBuilder` 3,821; package `elf` 13,378 | **in part**: `Image::from_elf` (x86-64), `from_elf_aarch64`, `from_elf_arm` (`analysis.rs`) and `from_elf_ppc32` (`analysis/ppc.rs`), each a subset of `ElfProgramBuilder`; the generic one is on branch `breadth-p0`. Wave 1 added the MIPS, PowerPC 64 and RISC-V machines (`lang/mips.rs`, `lang/ppc.rs`, `lang/riscv.rs`; `../ports/mips-elf.md`, `../ports/ppc64.md`, `../ports/riscv.md`) | yes: the main format | Debian `ls` per architecture; clang and Go builds (section 1) |
| `PeLoader` (Base) | PE and PE32+ | 1,121; package `pe` 32,463 | **in part**: `Image::from_pe` (`analysis.rs:98`) reads a PE32: sections, exports, imports. Built on `w2-pe64`, merged to master 2026-12-28 (Superseded: "not merged"): a PE32+ of x86-64 too, with the compiler spec by the compiler and the functions of the exception directory (`../ports/pe64.md`; Superseded: "A PE32+ only in `disasm`, through the `object` crate") | yes | installed mingw-w64-gcc 16.2.0; wine's DLLs; `GhidraDocs/GhidraClass/ExerciseFiles/WinhelloCPP/WinHelloCPP.exe` (PE32) |
| `MachoLoader` (Base) | Mach-O | 675; `MachoProgramBuilder` 1,846; package `macho` 18,530 | **in part**: first slice in `analysis/macho.rs`, x86-64 and arm64 executables and objects, for `analyze` and `disasm`, with chained fixups (`analysis/macho/chained.rs`, `../ports/macho.md`; Superseded: "no chained fixups"; Superseded: "`disasm` only, through the `object` crate; nothing of `MachoLoader` is cited in `src`") | yes | installed Go (`darwin/amd64`, `darwin/arm64`); installed clang emits Mach-O objects for both |
| `BinaryLoader` (Base) | raw bytes at a base address, language chosen by the caller | 414 | **in part**: `analysis/raw.rs`, the caller names the language and base address; memory blocks and symbols of the three loaders identical to Java 12.3 on 11 files (`../ports/raw-hex.md`; Superseded: "not: `main.rs` has no flag for a language or a base address") | yes: all firmware without a container | any file; `objcopy -O binary` (installed) |
| `IntelHexLoader` (Base) | Intel HEX | 297 | **in part**: `analysis/hex.rs` (`../ports/raw-hex.md`; Superseded: "not") | yes: microcontroller firmware | `objcopy -O ihex` of any ELF (installed binutils lists `ihex`) |
| `MotorolaHexLoader` (Base) | Motorola S-record | 455 | **in part**, with Intel HEX (`../ports/raw-hex.md`; Superseded: "not") | yes: the same | `objcopy -O srec` |
| `CoffLoader` (Base) | COFF objects, not Microsoft's | 844; package `coff` 4,194 | not | yes, less common | `gpasm` objects (repositories `gputils`); none installed |
| `MSCoffLoader` (Base) | Microsoft COFF objects (extends `CoffLoader`) | 52 | not | yes: `.obj` files and library members | objects from installed mingw-w64-gcc |
| `MzLoader` (Base) | DOS MZ executable | 555; package `mz` 618 | not | yes, old; needs segmented addresses | none on this machine |
| `ComLoader` (Base) | DOS `.COM` | 239 | not | yes, old | a flat 16-bit binary from installed `as` and `ld --oformat binary` |
| `NeLoader` (Base) | 16-bit Windows and OS/2 NE | 842; package `ne` 2,783 | not | low: obsolete format | none known |
| `OmfLoader` (Base) | relocatable OMF objects | 682; package `omf` 5,250 | not | low | none known |
| `Omf51Loader` (Base) | OMF-51 (8051 objects) | 488 | not | yes for 8051 | not confirmed (`sdcc` may write one) |
| `PefLoader` (Base) | classic Mac OS PEF (PowerPC) | 507; package `pef` 3,284 | not | low: obsolete | on disk: `/usr/share/qemu/qemu_vga.ndrv` (magic `Joy!peffpwpc`) |
| `SomLoader` (Base) | SOM (HP-UX, PA-RISC) | 311; package `som` 3,868 | not | low | none known |
| `UnixAoutLoader` (Base) | Unix a.out | 176, and `UnixAoutProgramLoader` 478; package `unixaout` 1,084 | not | low | none known |
| `DyldCacheLoader` (Base) | Apple dyld shared cache | 227 | not | yes for Apple system code | none here |
| `DbgLoader` (Base) | Windows `.dbg` separate debug file | 104 | not | low: obsolete | none |
| `DefLoader` (Base) | module-definition `.def` | 118 | not | low | a hand-written file |
| `MapLoader` (Base) | linker `.map` | 248 | not | low | none ready |
| `XmlLoader` (Base) | Ghidra's XML export of a program | 344 | not | interop with Java Ghidra only | a Java Ghidra export |
| `GzfLoader` (Base) | Ghidra packed program file | 174 | not | interop only; needs a reader for Ghidra's database | a Java Ghidra project |
| `GdtLoader` (Base) | Ghidra data-type archive | 147 | **in part**: `gdt/` reads a `.gdt` in place, read-only (`--gdt`, `gdt-protos`); the class is not cited | yes | Ghidra's own archives |
| `DecompileDebugXmlLoader` (Base) | the decompiler's debug XML | 306 | not as a loader | low | a decompiler debug dump |
| `DexLoader` (FileFormats) | Dalvik DEX | 257 | not | yes for Android | none here |
| `ApkLoader` (FileFormats) | Android APK (extends `DexLoader`) | 309 | not | yes for Android | none here |
| `CDexLoader` (FileFormats) | compact DEX (extends `DexLoader`) | 93 | not | low | none here |
| `DyldCacheExtractLoader` (FileFormats) | one image out of a dyld cache (extends `MachoLoader`) | 292 | not | with `DyldCacheLoader` | none here |
| `MachoFileSetExtractLoader` (FileFormats) | one entry of a Mach-O file set (extends `MachoLoader`) | 134 | not | with `MachoLoader` | none here |
| `DumpFileLoader` (FileFormats) | "Dump File Loader": crash dumps (the package was not read) | 334; package `dump` 14,280 | not | low: next to the debugger | none here |
| `SarifLoader` (Sarif) | SARIF export of a program | 330; module 13,673 | not | interop only | a Java Ghidra export |
| `JavaLoader` (Processors/JVM) | Java `.class` | 230 | not | yes, with the JVM family | installed JDKs |
| `GztLoader` (Debug/Debugger) | "GZT Input Format" | 177 | not | **no: debugger** | |
| `TenetLoader` (Debug/Debugger-importers) | "Tenet Trace Format" | 535 | not | **no: debugger** | |
| `TenetPlusPlusLoader` (Debug/Debugger-importers) | "Tenet++ Trace Format" | 604 | not | **no: debugger** | |

### 2.2 Abstract bases and the interface

| Class | Lines | What the concrete loaders get from it |
|---|---|---|
| `Loader` (interface) | 304 | the contract: find load specs, load, options |
| `AbstractProgramLoader` | 594 | program creation; the options "Apply Processor Defined Labels" and "Anchor Processor Defined Labels" |
| `AbstractProgramWrapperLoader` | 91 | a thin wrapper most format loaders extend |
| `AbstractLibrarySupportLoader` | 1,330 | finding and linking imported libraries across the files of a project |
| `AbstractOrdinalSupportLoader` | 386 | ordinal-to-name lookup; cited 3 times in `src` (the `--exports` option) |
| `AbstractPeDebugLoader` | 562 | the PE debug options shared by `PeLoader` and `DbgLoader` |

### 2.3 Classes named `*Loader` that load no program (21)

- Base: `ProgramLoader` (704 lines; the import front end that picks a loader and a language:
  ghidra-rs's counterpart is the sniffing in `main.rs` and the registry of `breadth-p0`),
  `UnixAoutProgramLoader` (the working half of `UnixAoutLoader`), `FunctionTagLoader` and
  `RichProductIdLoader` (helpers, not read).
- Base, GUI tables and fields: `LabelFieldSymbolLoader`, `CombinedMatchTableLoader`,
  `EmptyMemoryMatchTableLoader`, `FindOnceTableLoader`, `MemoryMatchTableLoader`,
  `NewSearchTableLoader`, `RefreshResultsTableLoader`, `TableDataLoader`,
  `SearchAndReplaceQuckFixTableLoader`, `BrowserLoader`, `TableModelLoader`.
- Framework, Java class loading and the like: `GHelpClassLoader`, `CachingLoader`,
  `FlexibleTrustStoreLoader`, `ExtensionModuleClassLoader`, `GClassLoader`, `GhidraClassLoader`.

## 3. Analyzers

142 files. Columns: **Prio** is Java's priority (lower runs first; section "How this was
measured"). **ghidra-rs** is ported, in part or not, with where it shows. An analyzer's
dependencies in Java are its priority and its trigger (bytes, instructions, functions or data
added); "Runs after, needs" names what must exist first.

The analyzer queue ghidra-rs has today (`analysis.rs:1661-1707`) holds fourteen tasks at Java's
priorities: `EntryPoints`, `StartSearch`, `Rtti`, `AddressTables`, `StartSearchAfterData`,
`StartSearchAfterCode`, `SharedReturns`, `SlotJumps`, `Purge`, `StartDelayed`, `Constants`,
`ConstantWalks`, `ComputedCalls`, `Reference`. Its own comment says of three of them: "Not Java's analyzers, the old discovery at
their priorities (to port)". The rows marked "in part" below mostly point there.

### 3.1 Code and function discovery (18)

| Analyzer (module) | What it does | Prio | ghidra-rs | Headless; applies to | Runs after, needs |
|---|---|---|---|---|---|
| `NoReturnFunctionAnalyzer` (Base) | "Non-Returning Functions - Known": marks functions known by name not to return (`exit`, `abort`) | 97 | in part: the ELF list `ElfFunctionsThatDoNotReturn` (`analysis.rs:1558`); other name files not confirmed | yes; programs with a name file for their format | loader symbols and imports |
| `FunctionStartPreFuncAnalyzer` (BytePatterns) | the pattern search that must run before any disassembly | 199 | not (no citation) | yes; the families with a `prepatternconstraints.xml`: AARCH64, ARM, PowerPC, x86 | pattern files as data |
| `EntryPointAnalyzer` (Base) | "Disassemble Entry Points" | 200 | in part, built on `w2-thunks`, merged to master 2026-12-28 (Superseded: "not merged"): the do-later set on a PE (`Task::EntryPointsLater`, [ports/thunks.md](../ports/thunks.md)); the labels of the other loaders, the dummy functions and the code map are not modelled. Superseded: "the do-later set is not modelled" | yes; all | loader entry points |
| `CreateThunkAnalyzer` (Base) | makes thunk functions early (extends the class `FunctionAnalyzer`) | 202 | **ported**, built on `w2-thunks`, merged to master 2026-12-28 (Superseded: "not merged"): `Task::CreateThunks`, with `CreateThunkFunctionCmd` in `analysis/thunks.rs` ([ports/thunks.md](../ports/thunks.md) names what is left out). Superseded: "in part: import-slot jumps, the AArch64 PLT and `thunk="true"` patterns make thunks; `CreateThunkFunctionCmd.isThunk` is named not ported" | yes; all | `CreateThunkFunctionCmd` (996 lines) |
| `CallFixupAnalyzer` (Base) | "Call-Fixup Installer": installs the compiler spec's call fixups by function name; repairs callers of no-return functions | 301 | in part: a function's fixup name for `--facts` (`factsout.rs:558`); README: "no call-fixup analyzer here" | yes; specs with `<callfixup>`: x86, ARM, AARCH64, PowerPC, Sparc, Hexagon, 8051 | function names; the `.cspec` |
| `CallFixupChangeAnalyzer` (Base) | the same, triggered when a function's modifiers change | 301 | not | yes | `CallFixupAnalyzer` |
| `FindNoReturnFunctionsAnalyzer` (Base) | "Non-Returning Functions - Discovered": collects evidence that a function does not return, marks it, repairs the flow after its calls | 302 | **ported**: `find_noreturn`, with Repair Flow Damage in `analysis/repair.rs`; not run on PowerPC (README, "PowerPC, step 1") | yes; enabled per language by a property (its default was not read) | calls and instructions; `ClearFlowAndRepairCmd` (1,022 lines) |
| `ExternalEntryFunctionAnalyzer` (Base) | "External Entry References": a function at each external entry point that has code | 398 | **ported**, built on `w2-thunks`, merged to master 2026-12-28 (Superseded: "not merged"): `Task::ExternalEntries` (`entry_starts`, `analysis/thunks.rs`). Superseded: "in part: the seeds stand in" | yes; all | entry points disassembled |
| `SharedReturnAnalyzer` (Base) | "Shared Return Calls": a jump to another function becomes a call followed by a return | 398 | in part: `Task::SharedReturns`, `SharedReturnAnalysisCmd` with x86's defaults (`analysis.rs:4858`) | yes; enabled per language by a property (its default was not read) | functions |
| `SharedReturnJumpAnalyzer` (Base) | the same, triggered by new jump instructions | 398 | not as its own task (class not cited) | yes | `SharedReturnAnalyzer` |
| `FunctionAnalyzer` (Base, the class) | "Subroutine References": a function at every call target | 399 | **ported**, built on `w2-thunks`, merged to master 2026-12-28 (Superseded: "not merged"): `Task::SubroutineReferences`, a queued analyzer on the instructions each task added. Superseded: "in part: done inside `descend`, not as a queued analyzer" | yes; all | call references |
| `DecompilerSwitchAnalyzer` (Decompiler) | "Decompiler Switch Analysis": recovers the tables of computed jumps with the decompiler | 400 | not: named not ported at `analysis.rs:2093` and `:2100`; x86, MIPS and AArch64 find tables by pattern instead | yes; any language with p-code | the decompiler on that processor; functions |
| `FunctionStartAnalyzer` (BytePatterns) | "Function Start Search": byte patterns of function starts | 402 | **in part**: Java's five analyzers on one engine for x86, MIPS, AArch64, ARM, PowerPC and RISC-V (`../ports/start-search.md`, with what is left out). Superseded: "in part: `Task::StartSearch` on x86 PE, MIPS, AArch64 and PowerPC (its two pattern pairs only); not on ARM" | yes; the 17 families with pattern files | pattern files as data; `PseudoDisassembler` (1,155 lines) |
| `FunctionStartFuncAnalyzer` (BytePatterns) | the same search on functions just made | 498 | in part (cited at `analysis.rs:2872`) | yes | `FunctionStartAnalyzer` |
| `FunctionStartPostAnalyzer` (BytePatterns) | "... After Code": the search on code just added | 898 | in part: `Task::StartSearchAfterCode` (README, "AArch64, step 3"); on AArch64 its first call searches the whole program (`../ports/aarch64.md`) | yes | `FunctionStartAnalyzer` |
| `FunctionStartDataPostAnalyzer` (BytePatterns) | "... After Data": the search on data just added | 898 | in part: a full sweep stands in (`analysis.rs:1683`), and it does not run on one path (`:1859`); on AArch64 its first call runs, on the whole program (`../ports/aarch64.md`) | yes | `FunctionStartAnalyzer` |
| `AggressiveInstructionFinderAnalyzer` (Base) | disassembles undefined bytes that look like code | 901 | not | prototype, off by default | code already found |
| `CondenseFillerBytesAnalyzer` (Base) | collapses the filler bytes between functions | 905 | not | prototype | functions |

### 3.2 References, constants and data (9)

| Analyzer (module) | What it does | Prio | ghidra-rs | Headless; applies to | Runs after, needs |
|---|---|---|---|---|---|
| `EmbeddedMediaAnalyzer` (Base) | "Embedded Media": finds png, gif, jpeg, wav and lays them down as data | 200 | not | yes, low value; all | memory blocks |
| `ConstantPropagationAnalyzer` (Base) | "<processor> Constant Reference Analyzer": follows constants over several instructions and makes the references they form. The base of 13 processor analyzers; the generic one runs where none claims the processor | 596 | **ported** for x86, x86-64 and AArch64: `analysis/constprop.rs` (`../ports/constprop.md`), run in the queue as `Task::ConstantWalks` (`w2-constprop-queue`). Superseded: "run once after the queue" and "in part", until 2026-12-22 | yes; all with p-code | functions; `SymbolicPropogator` (3,047 lines), `ConstantPropagationContextEvaluator` (560) |
| `ScalarOperandAnalyzer` (Base) | "Scalar Operand References": scalar operands that are valid addresses | 598 | not (no citation) | yes; every format but ELF | instructions; the relocation table as a guide |
| `ElfScalarOperandAnalyzer` (Base) | the same for an ELF, where offsets relative to the GOT look like addresses | 598 | not: README, "ELF64 analysis", lists it under "Not made" | yes; ELF | `ScalarOperandAnalyzer` |
| `OperandReferenceAnalyzer` (Base) | "Reference": what instructions point at: pointers, strings, address tables, code | 600 | in part: `Task::Reference`; `checkForAscii`, `checkForUnicode` and the pointer checks are cited | yes; all but segmented spaces | instructions |
| `DataOperandReferenceAnalyzer` (Base) | "Data Reference": the same for what data points at | 602 | in part (`analysis.rs:1829`, `:1920`) | yes | `OperandReferenceAnalyzer` |
| `AddressTableAnalyzer` (Base) | "Create Address Tables": runs of pointers in undefined data | 899 | **ported**: `address_tables` (`Task::AddressTables`), run on PE x86 and on PowerPC | yes; address spaces wider than 16 bits; Java enables it by a heuristic | references |
| `StackVariableAnalyzer` (Base) | "Stack": creates the stack variables of a function | 903 | in part: `NewFunctionStackAnalysisCmd` for `--facts` (`factsout.rs:1001`); "not in the queue" (README) | yes; all | functions; the stack pointer of the `.cspec` |
| `StringsAnalyzer` (Base) | "ASCII Strings": finds strings and scores them with a trigram model | 905 | **ported**: `strings.rs`, used by `--facts` | yes; all | memory blocks |

### 3.3 Names, types and signatures (14)

| Analyzer (module) | What it does | Prio | ghidra-rs | Headless; applies to | Runs after, needs |
|---|---|---|---|---|---|
| `SourceLanguageAnalyzer` (Base) | "Source Language Support": adds a source language's spec extensions to the program | 95 | not | yes; programs tagged with a source language (Rust and Swift check for the tag) | loader |
| `DWARFAnalyzer` (Base) | imports DWARF: types, functions, variables | 101 | in part: `dwarf/` imports the data types and function signatures of an ELF's DWARF (`dwarf/mod.rs:2559`); other containers and the rest of the import not confirmed | yes; ELF, Mach-O and PE with DWARF | loader sections |
| `PdbUniversalAnalyzer` (PDB) | "PDB Universal": reads a PDB in pure Java and applies its symbols and types | 101 | built on `w5-pdb` for a PE, merged to master ([pdb.md](../ports/pdb.md)). Superseded: "not", "not merged" | yes; PE (the source also contains `setPrototype()`; whether it is active was not checked) | the PDB module (752 files, 91,637 lines) |
| `PdbAnalyzer` (PDB) | "PDB MSDIA": the same through Microsoft's DIA SDK, or XML made with it | 101 | not | **no**: needs the DIA SDK, which is Windows only | |
| `FidAnalyzer` (FunctionID) | "Function ID": names known functions by hash | 799 | **ported**: `fid.rs` (the hasher, the `.fidbf` reader, matching and naming; `fid.rs:551`) | yes; languages with a `.fidbf` database | functions and their bodies |
| `ApplyDataArchiveAnalyzer` (Base) | "Apply Data Archives": gives named functions the prototypes of the `.gdt` archives | 801 | in part: `gdt/`, `--gdt` (`factsout.rs:1822`) | yes; off by default for Go programs | names from the loader, the demanglers and Function ID |
| `DecompilerCallConventionAnalyzer` (Decompiler) | "Call Convention ID": asks the decompiler which calling convention a function uses | 803 | in part: modelled for `--facts`, "taken to succeed" without the decompiler run (`factsout.rs:520`; README) | yes; specs with more than one convention | the decompiler; functions |
| `RustDemanglerAnalyzer` (Rust) | "Demangler Rust" | 896 | not | yes; Rust binaries | loader symbols |
| `ExternalSymbolResolverAnalyzer` (Base) | "External Symbol Resolver": ties unresolved externals to the libraries of the same project | 896 | not | only with a project that holds the libraries; ghidra-rs's store has none | library programs |
| `GnuDemanglerAnalyzer` (GnuDemangler) | "Demangler GNU": demangles names; applies namespaces and parameter types | 897 | in part: the demangler and its parser are ported (`gnudemangle.rs`, `gnuparse.rs`); applying the result is partial (README: the namespace and prototype of a mangled name "are not derived") | yes; GNU-mangled names | loader symbols |
| `MicrosoftDemanglerAnalyzer` (MicrosoftDemangler) | "Demangler Microsoft": the same for Microsoft names | 897 | in part: `mdmang.rs` (MDMang and the name parts); applying is partial, as above | yes; Microsoft-mangled names | loader symbols |
| `SwiftDemanglerAnalyzer` (Swift) | "Demangler Swift": calls a native Swift demangler | 897 | not | only where a Swift toolchain is installed (none here) | a native demangler binary |
| `DecompilerFunctionAnalyzer` (Decompiler) | "Decompiler Parameter ID": parameters and locals from the decompiler | 902 | in part: the parameters and the return value, on a PE under 2 MiB (`param_id.rs`; [pe64.md](../ports/pe64.md)) | yes; Java leaves it off for large programs | the decompiler |
| `FormatStringAnalyzer` (DecompilerDependent) | "Variadic Function Signature Override": reads the format strings at variadic calls and overrides each call's signature | 10000 | **unclear**, counted as in part: `factsout.rs:1938` handles what it writes, and the README lists 27 functions that differ because of it | yes; all | the decompiler; strings |

### 3.4 Compiler, runtime and format specific (19)

| Analyzer (module) | What it does | Prio | ghidra-rs | Headless; applies to | Runs after, needs |
|---|---|---|---|---|---|
| `MingwRelocationAnalyzer` (Base) | "MinGW Relocations": applies MinGW's pseudo-relocations right after import | 95 | not; it does not run on a MinGW file as Java imports it, whose compiler spec is `gcc` (`../ports/pe64.md`) | yes; PE built by MinGW (input: installed mingw-w64-gcc) | PE loader |
| `ObjcTypeMetadataAnalyzer` (Objective-C) | finds Objective-C type metadata records | 100 | not | yes; Objective-C 1 and 2 programs | Mach-O loader |
| `SwiftTypeMetadataAnalyzer` (Swift) | finds Swift type metadata records | 100 | not | yes; Swift binaries (no input here) | loader |
| `MachoConstructorDestructorAnalyzer` (FileFormats) | pointers to a Mach-O's global constructors and destructors | 100 | not | yes; Mach-O | Mach-O loader |
| `CFStringAnalyzer` (FileFormats) | reads a Mach-O's CFString section and comments its references | 101 | not | yes; Mach-O | Mach-O loader |
| `GccExceptionAnalyzer` (Base) | "GCC Exception Handlers": `.eh_frame`, the LSDA tables, try and catch regions | 102 | in part: `gccexcept.rs` on x86-64 ELF; on AArch64 the disassembly at the FDEs and the references to code (`../ports/aarch64.md`; Superseded: "on AArch64 only the FDE starts") | yes; compiler spec `gcc` or `default` | loader sections |
| `PEExceptionAnalyzer` (MicrosoftCodeAnalyzer) | "Windows x86 PE Exception Handling": marks up Visual Studio's exception data | 102 | not | yes; PE from Visual Studio or clang | PE loader |
| `TEBAnalyzer` (MicrosoftCodeAnalyzer) | creates the Thread Environment Block and points FS or GS at it | 102 | in part: the TEB's fields for `--facts` (`factsout.rs:69`) | yes; x86 PE | PE loader |
| `GolangSymbolAnalyzer` (Base) | "Golang Symbols": Go's runtime type and function tables | 102 | not | yes; Go binaries of any format (input: installed Go 1.27.5) | package `golang` (85 files, 16,718 lines) |
| `CliMetadataTokenAnalyzer` (Base) | rewrites .NET metadata tokens | 400 | not | **no**: a prototype that wants a language id containing `CLI`; none of the 39 families has one | |
| `RttiAnalyzer` (MicrosoftCodeAnalyzer) | "Windows x86 PE RTTI Analyzer": RTTI records and their vftables | 599 | yes, built on `w5-rtti`: `analysis/rtti.rs`, [rtti.md](../ports/rtti.md). Superseded: "in part", the vftables only | yes; PE from Visual Studio or clang | PE loader; references |
| `GolangStringAnalyzer` (Base) | "Golang Strings": finds and labels Go string structures | 603 | not | yes; Go binaries | `GolangSymbolAnalyzer` |
| `PefAnalyzer` (Base, `ghidra.app.plugin.core.analysis`) | "PEF Indirect Addressing": references through R2 | 698 | not | yes; PEF | PEF loader |
| `ObjcMessageAnalyzer` (Objective-C) | resolves `_objc_msgSend` calls | 698 | not | yes; Objective-C 2 | functions; the type metadata |
| `MachoFunctionStartsAnalyzer` (Base) | functions from `LC_FUNCTION_STARTS` | 801 | not | yes; Mach-O and dyld cache | Mach-O loader |
| `WindowsResourceReferenceAnalyzer` (MicrosoftCodeAnalyzer) | references from resource API calls to the resources they name | 900 | not | yes; PE | PE resources; calls |
| `PropagateExternalParametersAnalyzer` (MicrosoftCodeAnalyzer) | comments pushed arguments with the parameter names of external Windows functions | 905 | not | prototype | data archives |
| `PefDebugAnalyzer` (Base) | applies PEF debug information | 1800 | not | yes; PEF | PEF loader |
| `RustStringAnalyzer` (Rust) | splits Rust's static strings into slices | 10000 | not | yes; Rust binaries | the Rust source-language tag |

### 3.5 Processor specific (34)

All apply to their own family only and run headless, unless the row says otherwise. Those "of
the base" extend `ConstantPropagationAnalyzer` (3.2) and need it first. Four live in Base.

| Analyzer (module) | What it does | Prio | ghidra-rs | Java lines |
|---|---|---|---|---|
| `X86Analyzer` (x86) | x86 constant analyzer, of the base | 596 | **ported**, as the base is: `constprop::X86` | 100 |
| `X86FunctionPurgeAnalyzer` (Base) | "X86 Function Callee Purge": the bytes a callee pops (stdcall); 32 bits or narrower | 500 | **ported**: `Task::Purge`, `--purges` (`analysis.rs:1971`) | 58 |
| `SegmentedCallingConventionAnalyzer` (Base) | picks a convention from the kind of return, in segmented x86 programs | 10000 | not | 101 |
| `ArmAnalyzer` (ARM) | ARM constant analyzer, of the base: TMode at `bx` and `blx`, `ldr pc`, switch tables | 596 | not: named at `analysis.rs:1570` | 879 |
| `ArmSymbolAnalyzer` (Base) | "ARM Symbol": Thumb symbols at odd addresses | 96 | not as an analyzer; the ARM ELF loader stores TMode as `ARM_ElfExtension` does | 193 |
| `ArmAggressiveInstructionFinderAnalyzer` (Base) | tries to disassemble mixed ARM and Thumb code | 901 | not; a prototype | 590 |
| `AARCH64PltThunkAnalyzer` (AARCH64) | "AARCH64 ELF PLT Thunks" | 100 | **ported**: `plt_thunks` | 293 |
| `MipsSymbolAnalyzer` (MIPS) | "MIPS Symbol": mips16 symbols at odd addresses | 96 | not | 181 |
| `MipsPreAnalyzer` (MIPS) | "MIPS UnAlligned Instruction Fix": pairs `lwl/lwr`, `swl/swr`, `ldl/ldr`, `sdl/sdr` | 201 | not | 461 |
| `MipsAddressAnalyzer` (MIPS) | MIPS constant analyzer, of the base: `gp`, `t9`, switch tables | 596 | in part: the fold of the x86 analysis with `sp` stands in, and switch tables go by pattern (README, "Function discovery on MIPS (MIPS-3)") | 775 |
| `PowerPCAddressAnalyzer` (PowerPC) | PowerPC constant analyzer, of the base | 596 | not (README, "PowerPC, step 1") | 754 |
| `RISCVAddressAnalyzer` (RISCV) | RISC-V constant analyzer, of the base: `gp` | 596 | not | 141 |
| `LoongsonAnalyzer` (Loongarch) | Loongarch constant analyzer, of the base | 596 | not | 144 |
| `SparcEarlyAddressAnalyzer` (Sparc) | `SparcAnalyzer` run at disassembly time | 300 | not | 86 |
| `SparcAnalyzer` (Sparc) | Sparc constant analyzer, of the base; checks `o7` in the delay slot of calls | 501 | not | 156 |
| `SH4EarlyAddressAnalyzer` (SuperH4) | `SH4AddressAnalyzer` run at disassembly time | 300 | not | 92 |
| `SH4AddressAnalyzer` (SuperH4) | SuperH4 constant analyzer, of the base | 596 | not | 188 |
| `Motorola68KAnalyzer` (68000) | 68000 constant analyzer, of the base, with switch table recovery | 596 | not | 443 |
| `NDS32Analyzer` (NDS32) | NDS32 constant analyzer, of the base; reads `gp` from `_SDA_BASE_` | 596 | not | 172 |
| `HexagonPrologEpilogAnalyzer` (Hexagon) | marks common prolog and epilog helpers inline | 399 | not | 288 |
| `HexagonThunkAnalyzer` (Hexagon) | finds a common thunk pattern | 399 | not | 292 |
| `HexagonUnsupportSemanticAnalyzer` (Hexagon) | bookmarks packets that read a predicate register before it is written | 400 | not | 190 |
| `HexagonAnalyzer` (Hexagon) | Hexagon constant analyzer, of the base | 401 | not | 226 |
| `Pic24DInitAnalyzer` (PIC) | processes the `.dinit` data-initialisation section (PIC-24, dsPIC) | 199 | not | 162 |
| `Pic12Analyzer` (PIC) | "PIC-12C5xx or PIC-16C5x": analysis of the 12-bit instructions | 303 | not | 674 |
| `Pic16Analyzer` (PIC) | PIC-16 constant analyzer, of the base | 303 | not | 167 |
| `Pic17c7xxAnalyzer` (PIC) | analysis of PIC-17 instructions | 303 | not | 1,160 |
| `Pic18Analyzer` (PIC) | analysis of PIC-18 instructions | 303 | not | 713 |
| `PicSwitchAnalyzer` (PIC) | "PIC Switch Tables" | 304 | not | 298 |
| `HCS12ConventionAnalyzer` (HCS12) | picks a convention from the kind of return, with paged memory | 500 | not | 126 |
| `eBPFSyscallAnalyzer` (eBPF) | gives the functions of the `syscall` space their signatures | 799 | not | 106 |
| `JavaAnalyzer` (JVM) | the class-file analyzer (not read; by its size the main JVM markup) | not read | not | 801 |
| `JvmSwitchAnalyzer` (JVM) | disassembles the targets of `tableswitch` and `lookupswitch` | 300 | not | 276 |
| `ToyAnalyzer` (Toy) | Toy constant analyzer, of the base | 596 | not; **not headless-relevant**: Toy is no real target | 57 |

### 3.6 File-format annotators (38)

None is ported. Each lays a container's, firmware image's or file system's structures down as
data, so its value is low until the matching loader exists. Priority 100 unless the row says
otherwise.

Seven are in Base (`ghidra.app.analyzers`), each a 27-line wrapper of a `BinaryAnalysisCommand`
under `AbstractBinaryFormatAnalyzer`; the commands were not read: `AppleSingleDoubleAnalyzer`,
`CoffAnalyzer`, `CoffArchiveAnalyzer`, `ElfAnalyzer`, `MachoAnalyzer`, `PefAnalyzer` (the second
class of that name), `PortableExecutableAnalyzer`.

Thirty-one are in FileFormats:

| Analyzer | Annotates | Note |
|---|---|---|
| `DexHeaderFormatAnalyzer` | DEX and CDEX header | the six `Dex*` analyzers are needed with `DexLoader`, not only markup |
| `DexMarkupDataAnalyzer` | DEX data | |
| `DexMarkupInstructionsAnalyzer` | DEX instructions | |
| `DexMarkupSwitchTableAnalyzer` | DEX switch tables | |
| `DexExceptionHandlersAnalyzer` | disassembles DEX exception handlers | |
| `DexCondenseFillerBytesAnalyzer` | DEX filler bytes | |
| `ArtAnalyzer` | Android ART (also runs on OAT) | |
| `OatHeaderAnalyzer` | Android OAT sections | |
| `OatExecAnalyzer` | OAT executable section | **not headless-relevant**: Java's `canAnalyze` returns false |
| `OdexHeaderFormatAnalyzer` | Android ODEX header | |
| `VdexHeaderAnalyzer` | Android VDEX (also runs on OAT) | |
| `BootImageAnalyzer` | Android boot, recovery and vendor images | prototype |
| `AndroidBootLoaderAnalyzer` | Android boot loader header | priority LOW |
| `FBPK_Analyzer` | FBPK | |
| `BinaryPropertyListAnalyzer` | binary property list | off by default |
| `CramFsAnalyzer` | CramFS, in a raw `DATA` program | priority LOW |
| `DtbAnalyzer` | device tree DTB and DTBO | input on disk: `/usr/share/qemu/dtb/*.dtb` |
| `FdtAnalyzer` | flattened device tree | the same input |
| `Ext4Analyzer` | Ext4 file system | |
| `NewExt4Analyzer` | Ext4 file system, the newer class | |
| `Apple8900Analyzer` | Apple 8900 file | |
| `DmgAnalyzer` | DMG | |
| `DyldCacheAnalyzer` | a dyld cache imported raw | |
| `iOS_Analyzer` | first analysis of iBoot, LLB, iBSS and the like | |
| `iOS_FixupArmSymbolsAnalyzer` | moves the predefined ARM symbols to the image base of an iOS boot binary | |
| `iOS_KextStubFixupAnalyzer` | names for kext stubs | **not headless-relevant**: Java's `canAnalyze` returns false |
| `iBootImAnalyzer` | iBoot image | |
| `Img2Analyzer` | IMG2 | |
| `Img3Analyzer` | IMG3 | |
| `LzssAnalyzer` | LZSS compressed file | |
| `TestAnalyzer` | nothing: "This is a test analyzer" | **not headless-relevant** |

### 3.7 Bases, interfaces and classes that are not analyzers (10)

- `Analyzer` (Base, interface) and `AbstractAnalyzer` (Base): the framework. ghidra-rs's
  counterpart is the queue in `analysis.rs` and `queue.rs`.
- Abstract bases: `AbstractBinaryFormatAnalyzer` (Base), `AbstractDemanglerAnalyzer` (Base;
  cited in `mdmang.rs` and `factsout.rs`), `FileFormatAnalyzer` (FileFormats),
  `AbstractJavaAnalyzer` (JVM).
- `FunctionAnalyzer` (Base, an interface: the second file of that name) and `MySwitchAnalyzer`
  (Base), which implements it: not auto-analyzers; their use was not traced.
- `HeadlessAnalyzer` (Base, 1,903 lines): the `analyzeHeadless` driver. ghidra-rs's CLI stands
  in for it.
- `JitDataFlowBlockAnalyzer` (Framework/Emulation): part of the p-code JIT emulator.

## 4. Proposed waves

Eight items a wave, one agent an item. Waves 1 and 2 are spelled out; waves 3 to 7 are the queue
in order. File names under "Owns" are proposals, not existing paths.

### 4.0 Order and ground rules

What must land before what:

1. **The registry and the generic ELF loader** (branch `breadth-p0`, assumed done; not read for
   this plan). The plan assumes they give: a language looked up by id from the `.ldefs`; its
   `.pspec` and `.cspec`; and a hook per ELF machine for a relocation handler and a load adapter
   (Java's `ElfRelocationHandler` and `ElfExtension`). **If the loader has no such hook, adding
   it is item zero of wave 1.**
2. **The engine gaps** (1.1), before Hexagon, avr8, PIC, CP1600 and the 18 truncated ids.
3. **The raw and hex loaders**, before every family whose inputs are firmware images.
4. **Analyzers in separate files**, before the generic analyzers; those before each family's
   own analyzers (13 of them extend `ConstantPropagationAnalyzer`).
5. **The decompiler on a processor**, before Decompiler Switch Analysis, Call Convention ID,
   Parameter ID and the variadic override on that processor.
6. **A format's loader**, before its analyzers: Mach-O before Objective-C, CFStrings and the
   function starts; PE before RTTI, exceptions, PDB and MinGW; DEX before the `Dex*` analyzers.

Ground rules proposed for every wave:

- One agent per shared file: `sleigh.rs` with `sla.rs`, `decomp/`, the registry, the ELF
  loader's core. Everything else an item touches is a new file of its own.
- A family comes in three steps, each its own item: **(a) decode and load** (the `.sla` built,
  the relocation handler and load adapter, `disasm` identical to the C++ engine on a sample's
  code); **(b) analysis** (the generic analyzers and the family's own, functions compared with
  Java); **(c) the decompiler**.
- The checks ghidra-rs already uses: decode against `rust/tools/sleigh_ref.cc`; analysis against
  Java Ghidra 12.3 headless on the same file (`rust/tools/aarch64-ref.sh` takes `PROCESSOR`);
  the decompiler against `decomp_dbg` (`rust/tools/decomp-diff.sh`).

### 4.1 Wave 1

| # | Item | Why now | Owns | Check and input | Java lines |
|---|---|---|---|---|---|
| 1 | SLEIGH engine gaps: `crossbuild`, `inst_next2`, flowref and flowdest, word-addressed spaces, `<truncate_space>` | every later decode item assumes a complete engine; unblocks Hexagon, avr8, PIC, CP1600, Toy and 18 ids | `sleigh.rs`, `sla.rs` | text and p-code identical to `sleigh_ref.cc` on Toy's 13 specs, a clang Hexagon object, a clang AVR object and a `MIPS:LE:64:64-32addr` sweep | none: the reference is the C++ engine |
| 2 | **Done.** Split `analysis.rs` into a module per analyzer and loader; widen its addresses to 64 bits | from wave 2 on several agents work on analysis at once; an image above 4 GiB does not fit `u32` | `analysis.rs`, `analysis/` (no other wave-1 item touches them) | every existing test passes and the `tools/bars.sh` summaries do not change | none: 5,761 Rust lines moved |
| 3 | Raw Binary, Intel HEX and Motorola S-record loaders: a language and a base address on the command line, the `.pspec`'s default memory blocks and symbols | the way in for the families with no ELF input (wave 4) | new `loaders/raw.rs`, `loaders/hex.rs` | `objcopy -O binary`, `-O ihex` and `-O srec` of an ELF that already loads: the same bytes at the same addresses, and Java's import of the same three files | 1,166 |
| 4 | Mach-O loader, first slice: x86-64 and arm64 executables and objects | the third main format, `disasm` only today | new `loaders/macho.rs` | Go `darwin/amd64` and `darwin/arm64` builds and clang Mach-O objects against Java's import | 21,051 for the whole format: more than one run, so the slice is segments, symbols, entry points and the fixups of those two machines |
| 5 | The decompiler on big-endian code | PowerPC BE is in and decompiled (`../ports/ppc.md`; Superseded: "cannot be decompiled"); MIPS BE, Sparc, 68000 and PA-RISC wait on it | `decomp/` | `decomp_dbg` on functions of Debian ports powerpc `ls` | none: the reference is the C++ decompiler |
| 6 | MIPS ELF: relocation handler and load adapter; decode of the BE and 64-bit specs | MIPS decodes today, but `analyze` takes only a PRX | new `reloc/mips.rs` | Debian mipsel, mips64el and mips `ls`; clang shared objects; a decode sweep per `.sla` | about 3,200 |
| 7 | PowerPC ELF: the 64-bit handler and adapter, little endian | only `PowerPC:BE:32:default` is in | new `reloc/ppc64.rs` | Debian ppc64el and ports ppc64 `ls`; `/usr/share/qemu/u-boot.e500` | about 2,700 |
| 8 | **Done.** RISC-V ELF: relocation handler and load adapter; decode | a common target with nothing in | new `reloc/riscv.rs` | Debian riscv64 `ls`; clang and Go builds | about 800 |

- **Shared lines.** Items 3 and 4 each add format sniffing to `main.rs`; items 6 to 8 each
  register a handler with the ELF loader. A line or two each, for the merger to join.
- **Items 2 and 5 were open decisions 1 and 2; both are decided (2026-12-14).** Item 5 is done
  by `../ports/ppc.md`; item 2 is done (below). Superseded: "item 2 is in progress on
  branch `w1-split`"; "If the user
  drops either, wave 2's items 7 and 8 move up in its place (Sparc and PA-RISC; Loongarch,
  SuperH4 and 68000)."
- **Item 4 is the one item that will not finish in a run.** Its rest is in later waves: the
  Mach-O analyzers in wave 5, the dyld cache and the file sets in wave 7.
- **Done (2026-12-14), merged together.** Superseded: the plan of items 1, 3, 4, 6, 7 and 8
  above (their "Owns" names `loaders/` and `reloc/` files that were not made); what landed:
  - 1: `../ports/sleigh-engine.md`, in `rust/ghidra-rs/src/sleigh.rs` and `sla.rs`;
  - 3: `../ports/raw-hex.md`, in `rust/ghidra-rs/src/analysis/raw.rs` and `analysis/hex.rs`;
  - 4: `../ports/macho.md`, in `rust/ghidra-rs/src/analysis/macho.rs`;
  - 6: `../ports/mips-elf.md`, in `rust/ghidra-rs/src/lang/mips.rs`;
  - 7: `../ports/ppc64.md`, in `rust/ghidra-rs/src/lang/ppc.rs`;
  - 8: `../ports/riscv.md`, in `rust/ghidra-rs/src/lang/riscv.rs`.
- **Item 5 is done by `../ports/ppc.md`** (PowerPC step 3, the decompiler on big-endian code).
- **Item 2 is done (2026-12-14)**, in two commits. Superseded: "Item 2 is open."
  - The split: `rust/ghidra-rs/src/analysis.rs` keeps what the analyzers share, and each loader
    and each analyzer is a file under `analysis/` (the map: `rust/README.md`, "Layout").
  - The addresses: `Image`, `Ins`, `Analysis`, the queue, and what the console, the MCP server,
    the scripts and the facts take from them are `u64`. A test analyzes code at 0x100000000
    (`code_above_4_gib_is_analyzed`, `rust/ghidra-rs/tests/aarch64.rs`).
  - Left as it was, each a follow-up, because lifting it changes measured output or needs a
    handler widened first:
    - (done 2026-12-22, section 4.2, "Queued first") `Image::from_elf` loads a file with addresses past
      32 bits, and so do `RelocCx`, `Reloc` and the handlers of `lang/`. Superseded: "refuses" one;
    - `Image::from_macho` moves an image linked past 4 GiB down to 0x10000000;
    - the raw and the hex loaders refuse a block past 32 bits;
    - a flow, a pointer or a folded address past 32 bits that leaves the image is refused as
      before (`Image::in_reach`), where Java keeps a reference outside memory;
    - `edit`, `export` and the scripts behind them parse an address of at most 32 bits: they take a
      32-bit PE only. The console, the MCP server and `--seeds` take 64 (2026-12-22);
    - `--abi-callers` cuts a constant to 32 bits, as before (a 32-bit PE only). The data accesses of the
      facts keep 64 for a 64-bit program (2026-12-22).

### 4.2 Wave 2

Queued first (2026-12-14, the user's decision), before item 1:

1. Shared ELF loader: block permissions from `PT_LOAD` segments, `PT_GNU_RELRO` read-only, the
   `segment_N` header block, `_DYNAMIC`/`__DT_*` labels (Java's `ElfProgramBuilder`); re-measure
   every ELF processor after. **Done** (2026-12-22, merged to master as `7b6c9c43d9`;
   [ports/elf-loader.md](../ports/elf-loader.md)): blocks and permissions are Java's on every
   sample but for a `.bss` with a COPY relocation. Execute from the segment is kept apart
   (`Image::block_exec`): the analyzers move to it in items 1 and 4.
   Then, as its own commit (2026-12-22, the user's decision): load an ELF file with addresses past
   32 bits (`Image::from_elf`, `RelocCx`, `Reloc` and the handlers of `lang/`; section 4.1, "Left
   as it was"). **Done** (2026-12-22, merged to master as `613f74c4ac`; the same note, "Addresses
   past 32 bits"; Superseded: "Built, not merged"): files linked above 4 GiB import as in Java, and
   no sample below moves.
2. Mach-O chained fixups (`LC_DYLD_CHAINED_FIXUPS`), measured on an lld-linked executable. **Done**
   (2026-12-23, merged to master from `w2-macho-fixups`; [ports/macho.md](../ports/macho.md),
   "Chained fixups"; Superseded: "Built, not merged"): the lld-linked files import as in Java, byte for byte. Superseded: "refused".

| # | Item | Needs | Owns | Check and input | Java lines |
|---|---|---|---|---|---|
| 1 | Function Start Search for every family: the pre-search, After Code, After Data and the function variant, every pattern-file feature, the `patternconstraints.xml` trees (**done**, 2026-12-24, merged to master from `w2-start-search`: [ports/start-search.md](../ports/start-search.md); Superseded: "built, not merged") | wave 1 item 2 | `analysis/start_search.rs`, `analysis/patterns.rs` (Superseded: `analysis/startsearch.rs`) | functions against Java on the samples of the 5 families in | about 1,300 |
| 2 | `ConstantPropagationAnalyzer` with `SymbolicPropogator`, processor-neutral (first slice **done**, merged to master as `44f9ab39aa`: x86, x86-64, AArch64; Superseded: "built on `w2-constprop`"; the run inside the queue at 596, with call fixups and the code found after the walks, **done**, merged to master 2026-12-24 from `w2-constprop-queue` with the fixes of `w2-plain-parity` ([ports/constprop.md](../ports/constprop.md), [ports/plain-parity.md](../ports/plain-parity.md)); left: the evaluators of the other processors) | wave 1 item 2 | `analysis/constprop.rs` | references against Java, on the x86 PE and the x86-64 ELF first | about 4,200 |
| 3 | Thunks and entries (**built on `w2-thunks`, merged to master 2026-12-28 (Superseded: "not merged")**, 2026-12-27: [ports/thunks.md](../ports/thunks.md)): `CreateThunkAnalyzer` with all of `CreateThunkFunctionCmd`, `FunctionAnalyzer`, `ExternalEntryFunctionAnalyzer`, `EntryPointAnalyzer`'s do-later set, the generic GOT and PLT markup; with it the open edits of thunks and marks in a store ([ports/start-search.md](../ports/start-search.md), "Open: edits of thunks and marks") | wave 1 item 2 | `analysis/thunks.rs` | thunks against Java on the ELF samples | about 2,600 |
| 4 | The reference analyzers: `OperandReferenceAnalyzer` in full, `ScalarOperandAnalyzer`, `ElfScalarOperandAnalyzer`, `DataOperandReferenceAnalyzer` | wave 1 item 2 | `analysis/refs.rs` | references against Java | about 1,800 |
| 5 | The analyzers that run the decompiler: Decompiler Switch Analysis, Call Convention ID, Parameter ID; the Call-Fixup Installer and its change variant | the decompiler, x86 first | `analysis/decomp_driven.rs` | switch tables and conventions against Java on M500 | about 2,000 |
| 6 | x86 containers: a PE32+ in `analyze`, i386 ELF relocations, MinGW pseudo-relocations, the PE exception analyzer (built on `w2-pe64`, merged to master 2026-12-28 (Superseded: "not merged"): the PE32+ load, the functions of the exception directory, the i386 ELF with its dynamic relocations; left: the decompiler on the `windows` spec, the EXTERNAL block, the COFF symbols, the TLS callbacks; the pseudo-relocations do not run in Java on such a file; [ports/pe64.md](../ports/pe64.md)) | registry, ELF loader | `loaders/pe.rs`, `reloc/x86.rs` | mingw-w64-gcc builds, wine's DLLs, Debian i386 `ls` | about 3,200, and what `from_pe` lacks of the `pe` package |
| 7 | Sparc and PA-RISC ELF: decode and load | ELF loader | `reloc/sparc.rs` | `openbios-sparc32`, `openbios-sparc64` and `hppa-firmware.img`, all on disk | about 700 |
| 8 | Loongarch, SuperH4 and 68000 ELF: decode and load | ELF loader | `reloc/loongarch.rs`, `reloc/sh.rs` | Debian ports loong64, sh4 and m68k `ls` | about 1,000 |

### 4.3 Wave 3: the analysis of each family that is in

| # | Item | Java lines | Input |
|---|---|---|---|
| 1 | ARM: `ArmAnalyzer`, `ArmSymbolAnalyzer`, the ARM patterns, PLT thunks; the BE, Cortex and v4 to v7 ids | about 1,100 | Debian armhf and armel; `arm-none-eabi-gcc` (repositories) |
| 2 | MIPS: `MipsAddressAnalyzer` in full, `MipsPreAnalyzer`, `MipsSymbolAnalyzer`, mips16 and micromips | about 1,400 | Debian mipsel and mips |
| 3 | PowerPC: `PowerPCAddressAnalyzer`, the pre-patterns, thunks, switch recovery, Repair Flow Damage | about 750 | Debian ports powerpc; ppc64el |
| 4 | RISC-V and Loongarch: their constant analyzers and patterns | about 300 | Debian riscv64 and loong64 |
| 5 | Sparc, SuperH4, 68000 and PA-RISC: their analyzers and patterns | about 1,000 | as in wave 2 |
| 6 | 16-bit x86: segmented addresses, `SegmentedCallingConventionAnalyzer`, the MZ and COM loaders, the x86-16 patterns | about 1,600 | QEMU's option ROMs; a COM file from `as` and `ld`; no MZ file here |
| 7 | AArch64, the rest: big endian, ilp32, AppleSilicon, the Windows patterns, the COFF and Mach-O relocations | not sized | clang builds; Go `darwin/arm64` |
| 8 | Hexagon: decode, load and analysis (its 4 analyzers) | about 3,100 | clang and `ld.lld` builds |

### 4.4 Wave 4: microcontrollers and embedded ELF

| # | Item | Java lines | Input |
|---|---|---|---|
| 1 | Atmel: avr8 (word-addressed code, two spaces, the ELF handler and extension, patterns); avr32 decode only | about 1,100 | clang `avr`; `avr-gcc` (repositories). avr32: none |
| 2 | TI_MSP430; eBPF with `eBPFSyscallAnalyzer`; BPF | about 1,300 | clang `msp430` and `bpf`. BPF: none ready |
| 3 | PIC-12, 16, 17 and 18: their four analyzers and `PicSwitchAnalyzer` | about 3,000 | `gpasm`, `sdcc` (repositories) |
| 4 | PIC-24 and dsPIC: the PIC30 ELF handler and extension, `Pic24DInitAnalyzer` | about 800 | none |
| 5 | The 8051 family with the OMF-51 loader; 8048; 8085 | about 650 | `sdcc` for 8051. 8048: none |
| 6 | Z80, 6502, MC6800, HCS08 | none | `sdcc`, `xa` (repositories). MC6800: none |
| 7 | HCS12 (paging, `HCS12ConventionAnalyzer`, the ELF extension), M16C, M8C, MCS96, CP1600, CR16 | about 330 | none |
| 8 | NDS32, Xtensa, tricore, V850, SuperH | about 2,100 | `nds32le-elf-gcc` (repositories) only |

**No compiler or binary is known** on this machine, in its repositories or in Debian for 12
families: 8048, 8085, CP1600, CR16, HCS12, M16C, M8C, MC6800, MCS96, tricore, V850, Xtensa. The
same holds for 6 parts of families: avr32; 80251 and mx51; HC05; MSP430X; PIC-24 and dsPIC;
SuperH-1, 2 and 2A (an assembler only). Their decode can still be checked by a byte sweep
against the C++ engine. Their loading and analysis cannot be compared with Java without a file.

### 4.5 Waves 5 to 7

Wave 5, debug info, compilers and language runtimes:

| # | Item | Java lines | Input |
|---|---|---|---|
| 1 | PDB, part 1 of 3: the reader. **Built on `w5-pdb`, merged to master** (Superseded: "not merged"; 2026-12-28, [pdb.md](../ports/pdb.md)) | 91,637 for the whole module | clang with `-gcodeview` and `lld-link /debug` (run on `w5-pdb`) |
| 2 | The Microsoft code analyzers: RTTI in full (built on `w5-rtti`: [rtti.md](../ports/rtti.md)), PE exceptions, the TEB, resource references, external parameters | 9,977 | M500; mingw and wine files |
| 3 | Go: `GolangSymbolAnalyzer`, `GolangStringAnalyzer` | about 18,500 | Go 1.27.5, for every target it lists |
| 4 | DWARF: what `dwarf/` lacks, the other containers; `GccExceptionAnalyzer` on every family | 23,223, in part done | `hppa-firmware.img` has debug info; any `-g` build |
| 5 | The Mach-O analyzers and Objective-C | about 7,600 | clang can emit Objective-C Mach-O objects (not run here); no linked image |
| 6 | Swift: the type metadata, the demangler bridge | 10,905 | none: no Swift toolchain |
| 7 | Rust: the demangler, `RustStringAnalyzer`, `SourceLanguageAnalyzer` | about 3,100 | ghidra-rs's own binary |
| 8 | Names and types: applying demangled names in full, every data archive, every no-return name file, `ExternalSymbolResolverAnalyzer` | about 1,500 | the samples in use |

Wave 6, old loaders, Dalvik and the JVM:

| # | Item | Java lines | Input |
|---|---|---|---|
| 1 | NE loader | about 3,600 | none |
| 2 | OMF loader | about 5,900 | none |
| 3 | PEF loader with `PefAnalyzer` and `PefDebugAnalyzer` | about 4,100 | `/usr/share/qemu/qemu_vga.ndrv` |
| 4 | SOM and a.out loaders | about 5,900 | none |
| 5 | DEX, APK and CDEX loaders; the Dalvik family; the six `Dex*` analyzers | about 32,000 with the `android` package | none |
| 6 | JVM: `JavaLoader`, `JavaAnalyzer`, `JvmSwitchAnalyzer`, the constant pool and the injections | 11,619 | the JDKs' class files |
| 7 | COFF and Microsoft COFF loaders, with the x86 COFF relocations | about 5,100 | mingw objects; `gpasm` objects |
| 8 | PDB, part 2 of 3: symbols. **Built on `w5-pdb`, merged to master** (Superseded: "not merged"; 2026-12-28) | see wave 5 | as wave 5 |

Wave 7, annotators, interop and leftovers:

| # | Item | Java lines | Input |
|---|---|---|---|
| 1 | The seven raw-format annotators of Base | not sized: the commands were not read | any ELF, PE or Mach-O imported raw |
| 2 | Android images: ART, OAT, ODEX, VDEX, boot images, FBPK | the rest of the `android` package | none |
| 3 | Apple: the dyld cache and file-set loaders, the firmware annotators, binary property lists | about 12,000 | none |
| 4 | File systems and device trees: Ext4, CramFS, DTB, FDT | about 7,500 | QEMU's `.dtb` files |
| 5 | Interop and small loaders: Ghidra XML, SARIF, the decompiler's debug XML, `.def`, `.map`, `.dbg`; `.gzf` only if a reader for Ghidra's database exists | about 1,800, and Sarif's 13,673 | exports from Java Ghidra |
| 6 | Crash dumps: `DumpFileLoader` | about 14,600 | none |
| 7 | Small analyzers: Embedded Media, Condense Filler Bytes, the two aggressive finders, the variadic override in full, Stack in the queue | about 2,400 | the samples in use |
| 8 | PDB, part 3 of 3: types. **Built on `w5-pdb`, merged to master** (Superseded: "not merged"; 2026-12-28; bitfields in the decompiler, virtual tables and lines are left); then Toy as the engine's regression suite | see wave 5 | as wave 5 |

**Step (c), the decompiler on each family, has no slot yet.** Wave 1 item 5 will show what a
second kind of processor costs; the slots should be cut after it reports. It needs, beyond big
endian, a stack that grows up (8048, 8051, CP1600, M8C, PA-RISC, PIC) and the `.cspec` features
each family brings (`<prefersplit>`, `<callotherfixup>`, `<jumpassist>`).

### 4.6 In no wave

- The emulator's classes: every `*EmulateInstructionStateModifier` and
  `*PcodeUseropLibraryFactory`, and `JitDataFlowBlockAnalyzer`.
- What Java itself cannot run headless on Linux or keeps switched off: `PdbAnalyzer` (DIA SDK),
  `CliMetadataTokenAnalyzer`, `OatExecAnalyzer`, `iOS_KextStubFixupAnalyzer`, `TestAnalyzer`.
- The debugger's three loaders (`GztLoader`, `TenetLoader`, `TenetPlusPlusLoader`) and the 21
  classes of 2.3.
- `DATA` and `Toy` as targets. Toy's specs are still the best test of wave 1 item 1.

## 5. Blockers, and what was noticed

Blockers:

1. **No test input** for the 12 families and 6 parts of families of 4.4, and for NE, OMF, SOM,
   a.out, DEX, the dyld cache, Swift, crash dumps and most Apple and Android images. Decode can
   be checked without one; loading and analysis cannot.
2. **The three open decisions** of the summary.
3. **`breadth-p0` was not read.** If its loader has no hook per machine, or its registry does
   not read the `.ldefs`, wave 1 items 3 and 6 to 8 start later.
4. **Compilers in the repositories are not installed**: `sdcc`, `gputils`, `xa`, `avr-gcc`,
   `arm-none-eabi-gcc`, `nds32le-elf-gcc`, `riscv64-elf-gcc`, `loongarch64-linux-gnu-gcc`.
   Installing them is the user's call, and so is each Debian `ls` a wave agent would download,
   as the README did for arm64, armhf and powerpc.

Noticed, and left alone (outside the brief):

- `DESIGN.md`, "Decided", still says "Breadth is picked by real work: what a real project needs
  next is built next" (the 2026-11-13 entry). The 2026-12-14 decision this plan serves is not
  recorded there in this checkout.
- `Image` (`analysis.rs:27`) has one boolean per target and `u32` addresses; the queue's own
  comment (`analysis.rs:1677`) says three of its tasks are "Not Java's analyzers".
  Superseded (2026-12-14): `Image` (`analysis/image.rs`) keeps `u64` addresses, and the processor
  registry (`lang.rs`) stands where the booleans were.
- Two class names occur twice in Base: `PefAnalyzer` (two packages) and `FunctionAnalyzer` (a
  class and an interface).
- `rust/README.md`'s "Status" heading is dated 2026-12-06 and holds entries of 2026-12-14.
- `ld.lld` did not link the clang `msp430` object at default addresses (a relocation out of
  range); the object itself is fine.
- The installed package named `dex` is a desktop-entry tool, not a Dalvik one.
- `PdbUniversalAnalyzer.java` contains a `setPrototype()` call; whether it runs was not read.
