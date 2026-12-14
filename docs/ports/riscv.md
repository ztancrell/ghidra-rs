# RISC-V (RISCV:LE:64:default and RISCV:LE:32:default, ELF)

Step (a) of the family (branch `w1-riscv`, 2026-12-14; wave 1 item 8 of
`../plans/breadth.md`): decode and load. `analyze` runs and is measured against Java 12.3. The
decompiler on RISC-V is not part of this step.

## What was ported

- **The languages** of `riscv.ldefs`, which has two in 12.3: `RISCV:LE:64:default`
  (`riscv.lp64d.sla`, `RV64.pspec`, compiler `gcc`: `riscv64-fp.cspec`) and `RISCV:LE:32:default`
  (`riscv.ilp32d.sla`, `RV32.pspec`, `riscv32-fp.cspec`). `riscv.opinion` gives an ELF of machine
  243 its language by the class of the file.
  - Java's own choice, read from the log of an import without `-processor`: the 64-bit id for
    Debian's `ls`, the clang shared object and the Go build. For the 32-bit sample it is
    `RISCV:LE:32:AndeStar_v5`, the first of the two candidates the opinion leaves for a 32-bit
    file. The registry has `RISCV:LE:32:default`, and Java was run with `-processor` for that
    sample, as for PowerPC, whose entry is not Java's first choice either.
- **The relocation handler**, `RISCV_ElfRelocationHandler.relocate` with every case it has
  (`RiscvElf`):
  - no symbol needed: `RELATIVE`; `PCREL_LO12_I` and `PCREL_LO12_S`, which take their value from
    the `PCREL_HI20` or `GOT_HI20` entry at the address their symbol labels
    (`RISCV_ElfRelocationContext.getHi20Relocation`: a search of the table, so the HI20 entry
    may come after); `COPY` is unsupported;
  - with the symbol: `32`, `64`, `JUMP_SLOT`, `BRANCH`, `JAL`, `CALL`, `CALL_PLT`, `GOT_HI20`,
    `PCREL_HI20`, `HI20`, `LO12_I`, `LO12_S`, `ADD8` to `ADD64`, `SUB8` to `SUB64`, `RVC_BRANCH`,
    `RVC_JUMP`, `SUB6`, `SET6`, `SET8`, `SET16`, `SET32`, `32_PCREL`; `RELAX` is skipped; any
    other type (TLS, `IRELATIVE`, `ALIGN`, the GP- and TP-relative ones) is unsupported.
  - Java's oddities are kept, since the bar is Java's import: `SET16`, `SET32` and `32_PCREL`
    write zero (the handler writes its `value8`, not what it computed); `PCREL_LO12_S` does not
    set the S-type fields `LO12_S` sets; `GOT_HI20` is the symbol's own offset, no GOT entry.
  - A table without addends (`SHT_REL`) is unsupported, entry by entry. So is the packed form
    (`SHT_RELR`): Java gives its entries to the handler as `RELATIVE` without an addend, and the
    words stay as the file has them (measured: `t64-relr.so` below).
- **`RISCV_ElfExtension`** adds no rule to the loader (a data type suffix).
- **Of the loader's GOT and PLT markup** (`ElfDefaultGotPltMarkup`, every machine's in Java):
  the first entry of a `.got*` block that holds `_DYNAMIC`'s address as the file has it moves
  with the image (`RiscvElf::process_got_plt`; Java's import of an lld shared object has that
  word changed), and `.plt` is disassembled at load past 16 bytes (the column `plt_code`).
- **GCC Exception Handlers** as the task PowerPC and AArch64 have (the column `eh_frame_refs`):
  the disassembly at each FDE and the references to code. Both columns are on because they
  were measured (below).

## How it is wired

- `rust/ghidra-rs/src/lang/riscv.rs`: the registry entries `RV64` and `RV32`, and `RiscvElf`.
- Shared files, a few lines each:
  - `lang.rs`: `pub mod riscv;` and two lines of `LANGUAGES`.
  - `analysis/elf.rs`: `ElfMachine::relocate_in`, which the loader now calls for each entry of
    an `SHT_RELA` table with the whole table (default: `relocate`, so no other machine
    changes); `RelocCx::symbol_value`, the address of a relocation's symbol, defined or in the
    EXTERNAL block. The handler needs both for the `PCREL_LO12` pair.
  - `build-sla.sh` (the two specs), `tools/sleigh_ref.cc` (`MXL` by the name of the `.sla`; a
    word that does not decode skips 2 bytes), `main.rs` (`USAGE`).
  - `tools/aarch64-ref.sh`: Java writes `ram:` before each address of a language with a second
    memory space (RISC-V's `csreg`); the script takes it off.
- New: `rust/ghidra-rs/tests/riscv.rs`; the import check, `rust/tools/elf-import-riscv.sh` with
  `rust/tools/ghidra/DumpImage.java` (Java's side) and `rust/ghidra-rs/examples/elf-image.rs`
  (ghidra-rs's side). The check is not RISC-V's own: it takes any ELF `analyze` loads.

## Measurements

All on the desktop, 2026-12-14. Java is headless Ghidra 12.3 DEV
(`rust/target/java123/ghidra_12.3_DEV`, `JAVA_HOME=/usr/lib/jvm/java-25-openjdk`). Commands run
from `rust/`.

### Inputs

| input | what it is |
|---|---|
| `ls` | `usr/bin/ls` of Debian's `coreutils_9.7-3_riscv64.deb` (`https://deb.debian.org/debian/pool/main/c/coreutils/`), sha256 of the `.deb` `47b00d78d09c7921296f1b849cd04e5cdda7fd948abf17d8659efb906ac386d7` (the value of trixie's `main/binary-riscv64/Packages` index), of the file `990b7de7d64a76d007f1fbb4ea9165590334e98c5be84f588d6637f4ed3a21b8`; a PIE, RV64GC |
| `t64.so` | `clang --target=riscv64-linux-gnu -O2 -fPIC -shared -nostdlib -fuse-ld=lld t.c` (clang and LLD 23.1.5) |
| `t64-relr.so` | the same with `-Wl,-z,pack-relative-relocs` |
| `t32.so` | the same source with `--target=riscv32-linux-gnu` |
| `hello-go` | `GOOS=linux GOARCH=riscv64 GOFLAGS=-trimpath go build hello.go` (Go 1.27.5): static, no relocations |
| `relocs.elf` | the file `tests/riscv.rs` makes by hand ("The relocation types of an object") |

```sh
mkdir -p target/corpus-riscv64/x && cd target/corpus-riscv64
curl -fsS -O https://deb.debian.org/debian/pool/main/c/coreutils/coreutils_9.7-3_riscv64.deb
ar x coreutils_9.7-3_riscv64.deb data.tar.xz && tar -xf data.tar.xz -C x ./usr/bin/ls && rm data.tar.xz
```

`t.c` (PLT calls, a GOT entry of a data symbol, pointers in data, a switch, floating point,
three CSR instructions) and `hello.go`:

```c
extern int puts(const char *);
extern void *memcpy(void *, const void *, unsigned long);
extern int errno_like;
extern char **environ;
static int add(int a, int b) { return a + b; }
static int mul(int a, int b) { return a * b; }
int (*const ops[])(int, int) = {add, mul};
const char *names[] = {"add", "mul", "none"};
int counter;
double scale(double x, int n) { return x * n + 0.5; }
int pick(int k, int x) {
    switch (k) {
    case 0: return x + 1;
    case 1: return x * 3;
    case 2: return x - 7;
    case 3: return x ^ 0x55;
    case 4: return x << 2;
    case 5: return -x;
    default: return 0;
    }
}
int run(int k, int a, int b) {
    char buf[32];
    memcpy(buf, names[k & 1], 4);
    puts(buf);
    counter += errno_like;
    return ops[k & 1](a, b) + pick(k, a) + (environ != 0);
}
unsigned long csr(unsigned long v) {
    unsigned long old, rm, t;
    __asm__ volatile("csrrw %0, fcsr, %1" : "=r"(old) : "r"(v));
    __asm__ volatile("csrr %0, frm" : "=r"(rm));
    __asm__ volatile("rdtime %0" : "=r"(t));
    return old + rm + t;
}
```

```go
package main

import (
	"fmt"
	"os"
	"sort"
	"strings"
)

func main() {
	args := append([]string(nil), os.Args[1:]...)
	sort.Strings(args)
	fmt.Println(strings.Join(args, ","), len(args))
}
```

### Decoding against the C++ engine

The whole `.text` of each input, text and p-code, against `target/sleigh_ref` (built as
`rust/README.md`, "Verifying against the C++ engine", has it). The system's `objdump` and
`objcopy` are not used: LLVM's read the files.

```sh
start=$(llvm-readelf -S BIN | awk '{for(i=1;i<=NF;i++) if($i==".text"){print $(i+2); exit}}')
llvm-objcopy -O binary --only-section=.text BIN text.raw
target/sleigh_ref ../Ghidra/Processors/RISCV/data/languages/riscv.lp64d.sla text.raw $start pcode > ref.txt
target/release/ghidra-rs disasm BIN --addr $start --count 1000000000 --pcode \
  | sed -E 's/^([0-9a-f]{16})  ([0-9a-f]{2} ?)+ +/\1  /; s/^([0-9a-f]{16})  \(bad.*/\1  (bad)/; s/    <no p-code.*/    <no p-code>/' > rs.txt
diff rs.txt ref.txt
```

| input | `.sla` | bytes of `.text` | lines with an address | all lines | differing lines |
|---|---|---|---|---|---|
| `ls` | `riscv.lp64d.sla` | 72,566 | 24,982 (1 `(bad)`) | 79,589 | 18 |
| `t64.so` | `riscv.lp64d.sla` | 376 | 131 | 401 | 1 |
| `hello-go` | `riscv.lp64d.sla` | 484,522 | 156,398 (2,851 `(bad)`, data in the text) | 521,620 | 1 |
| `t32.so` | `riscv.ilp32d.sla` | 370 | 130 | 385 | 1 |

The text of every instruction is identical. Every differing line is a p-code line with a
varnode of the `csreg` space, one per instruction: the space is word-addressed
(`wordsize=$(XLEN)`), an engine gap that wave 1 item 1 owns (`sleigh.rs`, `sla.rs`), left as
it is here. ghidra-rs has the word index where the reference has the byte offset:

- `ls`: 18 instructions (16 `csrs`, 2 `csrsi`): `csreg[0x1]:8`, where the reference prints the
  register at that word, `fflags`;
- `t64.so`, `t32.so`, `hello-go`: 1 instruction each, a read of CSR 0xc01 (`csrr`; the
  `rdtime` of the clang samples): `csreg[0xc01]`, where the reference prints `csreg[0x6008]`
  (`csreg[0x3004]` in the 32-bit sample, whose words are 4 bytes).

With the engine merged (wave 1's landing, 2026-12-14) all four inputs show 0 differing lines:
the engine places a word-addressed space's varnodes at byte offsets
(`../ports/sleigh-engine.md`, `Sleigh::word`). Superseded: the 18, 1, 1 and 1 lines above,
measured on the branch before the merge.

### The import against Java 12.3

```sh
cargo build --release --example elf-image
GHIDRA=$PWD/target/java123/ghidra_12.3_DEV JAVA_HOME=/usr/lib/jvm/java-25-openjdk \
    PROJ=<a path with no component starting with "."> tools/elf-import-riscv.sh BIN
```

Java imports without analysis and `DumpImage.java` writes the blocks of the default space,
the imported labels and functions in them, the bytes of the initialized blocks in rows of 32,
and the relocations. `t32.so` was run with `PROCESSOR=RISCV:LE:32:default`.

| input | blocks ghidra-rs / Java | ghidra-rs's that are Java's by start, size and name | and by permissions | symbols ghidra-rs / Java / in both | rows of bytes ghidra-rs / identical in Java | rows with other bytes |
|---|---|---|---|---|---|---|
| `ls` | 23 / 24 | 23 | 5 | 26 / 38 / 26 | 4,198 / 4,198 | 0 |
| `t64.so` | 18 / 19 | 18 | 16 | 18 / 24 / 17 | 64 / 64 | 0 |
| `t64-relr.so` | 19 / 20 | 19 | 17 | 18 / 25 / 17 | 62 / 62 | 0 |
| `t32.so` | 18 / 19 | 18 | 16 | 19 / 25 / 18 | 53 / 53 | 0 |
| `hello-go` | 14 / 15 | 14 | 12 | 2,274 / 2,274 / 2,253 | 41,100 / 41,100 | 0 |
| `relocs.elf` | 3 / 4 | 3 | 0 | 4 / 4 / 4 | 24 / 24 | 0 |

Every byte ghidra-rs loads is Java's, relocated words included. Java's relocation table:

| input | Java's relocations |
|---|---|
| `ls` | 220 `RELATIVE`, 17 `R_RISCV_64`, 113 `JUMP_SLOT`, all applied; ghidra-rs counts 0 not applied |
| `t64.so` | 5 `RELATIVE`, 5 `R_RISCV_64`, 2 `JUMP_SLOT` applied, and the artificial one of `.got`'s first entry |
| `t64-relr.so` | 5 `R_RISCV_64`, 2 `JUMP_SLOT` applied; the 5 `RELATIVE` of the `SHT_RELR` table unsupported; the artificial one. ghidra-rs counts the table as 1 not applied |
| `t32.so` | 5 `RELATIVE`, 5 `R_RISCV_32`, 2 `JUMP_SLOT` applied, and the artificial one |
| `hello-go` | none |

What differs is the shared loader's (`Image::from_elf`), on every ELF language, and is left:

- **One block only Java has**, `segment_N.1`: the ELF header and the program headers at the
  start of the first `PT_LOAD`. Java loads segments, ghidra-rs the allocated sections.
- **Permissions.** Java gives a block its segment's and makes `PT_GNU_RELRO` read-only;
  ghidra-rs reads the section's flags. On `ls`, whose first segment is `R E`, 18 blocks differ:
  `.rodata`, `.eh_frame` and the tables before `.plt` are executable in Java, and
  `.data.rel.ro`, `.dynamic` and the three arrays are read-only. On the others,
  `.data.rel.ro` and `.dynamic` (clang), the two notes (Go).
- **Symbols only Java has**: the labels of the dynamic table (`__DT_SYMTAB` and the like, and
  `_DYNAMIC` where no symbol table has it): 12 on `ls`, 6 on `t64.so` and `t32.so`, 7 on
  `t64-relr.so`. A `$d` of a section outside the image is at 0 in Java and at the image base
  here (1 per clang sample).
- **Names**: 21 of `hello-go` have a space, which Java writes `_`.

### The relocation types of an object

`Image::from_elf` refuses a relocatable object (`ET_REL`: Java packs its sections, which the
shared loader has not ported), so a clang `.o` cannot be compared. The types a link editor
resolves are measured on a shared object made by hand instead (`reloc_elf` in
`tests/riscv.rs`): `.text`, `.data` and one `SHT_RELA` table that is part of the image, with 26
entries of 25 types, among them a `PCREL_HI20` with its `PCREL_LO12_I` and `PCREL_LO12_S`, a
`PCREL_LO12_I` before its `GOT_HI20`, and a `CALL` and a `JUMP_SLOT` of an undefined symbol.

```sh
RISCV_RELOC_ELF=$PWD/target/riscv/relocs.elf cargo test --release --test riscv load_elf
tools/elf-import-riscv.sh target/riscv/relocs.elf
```

Java applies 24, skips 1 (`RELAX`) and has 1 unsupported (`COPY`); all 24 rows of bytes are
identical (the table above), and the test asserts those words.

### Analysis against Java 12.3

```sh
GHIDRA=$PWD/target/java123/ghidra_12.3_DEV JAVA_HOME=/usr/lib/jvm/java-25-openjdk \
    PROJ=<a path with no component starting with "."> OUT=$PWD/target/riscv-ref tools/aarch64-ref.sh BIN
```

| input | Java functions | ghidra-rs | entry in both | only Java | only ghidra-rs | whole line identical | instructions Java | ghidra-rs |
|---|---|---|---|---|---|---|---|---|
| `ls` | 306 | 277 | 277 | 29 | 0 | 268 | 25,440 | 21,123 |
| `t64.so` | 8 | 8 | 8 | 0 | 0 | 6 | 147 | 112 |
| `t32.so` | 8 | 8 | 8 | 0 | 0 | 6 | 146 | 111 |
| `hello-go` | 1,720 | 1,717 | 1,717 | 3 | 0 | 1,687 | 152,749 | 152,686 |

Java's functions in its EXTERNAL block are left out, as the script has it (120 on `ls`).

The two columns of the registry, on `ls`:

| | ghidra-rs | entry in both | only Java | only ghidra-rs | whole line identical | instructions |
|---|---|---|---|---|---|---|
| neither | 237 | 234 | 72 | 3 | 224 | 16,044 |
| `plt_code` | 234 | 234 | 72 | 0 | 227 | 16,215 |
| `eh_frame_refs` | 282 | 277 | 29 | 5 | 264 | 20,997 |
| both (this branch) | 277 | 277 | 29 | 0 | 268 | 21,123 |

The differences left are not traced:

- `ls`, 29 only Java: 3 in `.plt` (0x103f80, 0x103fb0, 0x104020) and 26 in `.text`.
- `hello-go`, 3 only Java: 0x87488, 0x87498, 0x874a8.
- `t64.so` and `t32.so`, 2 lines each: the bodies of `pick`, which has the switch, and of `run`,
  which has it inlined (66 and 262 addresses in Java, 28 and 202 here on `t64.so`).

## Not ported, and not run

- What `analyze` warns of on a RISC-V file: Function Start Search (`riscv_gc_patterns.xml`),
  `RISCVAddressAnalyzer`, the thunks of the PLT stubs, the pointers of `.got`, switch tables,
  the call sites and landing pads of GCC Exception Handlers, Function ID, DWARF.
- The decompiler and the facts: `decompiler` is off, and `analyze` refuses `--facts` and
  `--decomp-prelude` on a RISC-V file.
- Superseded: "the word-addressed `csreg` space: wave 1 item 1". Done with the engine's merge
  (above, "Decoding").
- Relocatable objects, in the shared loader.
- Relocation cases ported from the source and not run against Java: `ADD8`, `ADD16`, `ADD64`,
  `SUB8`, `SUB16`, `SUB64`, `SET8`, `R_RISCV_32` in a 64-bit file, `R_RISCV_64` in a 32-bit one.
- `RISCV:LE:32:AndeStar_v5` (`andestar_v5.sla`), Java's own choice for a 32-bit file.
- 32 bits is measured on the clang sample only; no distribution binary was at hand.
- `rust/build-sla.sh` was not run whole here: the two specs were compiled by its command
  (`sleigh_opt <spec>.slaspec <spec>.sla`) with the main tree's build of the compiler.
