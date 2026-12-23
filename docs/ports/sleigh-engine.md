# SLEIGH engine: `crossbuild`, `inst_next2`, word-addressed spaces, truncated spaces

Wave 1, item 1 of the breadth plan (`../plans/breadth.md`, 1.1 and 4.1), branch `w1-engine`,
2026-12-14, from master `fc8031bfbe`. Decode only: text and p-code. No analysis, no decompiler,
no loader and no registry entry.

## What was ported

All of it is in `rust/ghidra-rs/src/sleigh.rs` (the reader's two new attribute ids are in
`sla.rs`). The C++ files are in `Ghidra/Features/Decompiler/src/decompile/cpp`.

| Feature | C++ source | In `sleigh.rs` |
|---|---|---|
| `crossbuild` (Hexagon: 40 lines of `hexagon.sinc`) | `SleighBuilder::appendCrossBuild`, `DisassemblyCache` (`sleigh.cc`), `ParserWalker`'s cross context (`context.hh`) | `Builder::cross_build`, `ParseCache`, `Builder::fix` |
| `inst_next2` (Toy's `sk`) | `ParserContext::getN2addr` (`context.cc`), `Sleigh::instructionLength`, `Next2Symbol`, `Next2InstructionValue` | `Sleigh::look_ahead`, `Parse::next2` |
| Word-addressed spaces (`wordsize`: Toy `wordSize2`, avr8's `code`) | `AddrSpace::calcScaleMask`, `wrapOffset`, `addressToByte`, `byteToAddress` (`space.cc`, `space.hh`), `HandleTpl::fix` (`semantics.cc`), `ParserContext::applyCommits` | `Space::word_size`, `Sleigh::wrap`, `Sleigh::word`, `fix_handle`, `eval`, `decode_one` |
| `<truncate_space>` of an `.ldefs` | `AddrSpaceManager::truncateSpace` (`translate.cc`), `AddrSpace::truncateSpace`, `LanguageDescription::decode` (`sleigh_arch.cc`) | `Sleigh::truncate_space`, `Sleigh::ldefs_truncations` |
| flowref and flowdest (`inst_ref`, `inst_dest`) | `ConstTpl::fix` (`semantics.cc`), `ParserContext::calladdr` | `C::FlowRef` and its three siblings, `Parse::call_addr` |

Two more parts of `Sleigh::oneInstruction` came with them, because Toy's specs differ from the
C++ engine without them:

- **The spec's alignment** (`define alignment`, the `.sla` attribute `align`): an instruction at
  another address prints, has no p-code (`PcodeError::Unimplemented`, the C++ `UnimplError`
  "Instruction address not aligned") and commits no context, and its delay slots are not taken.
- **An instruction whose handles do not resolve** prints too, and has no p-code and no context
  commits (`Parse::hand_err`): the C++ engine resolves the handles for the p-code only. Until
  now `decode` failed on it. Toy's 17-byte `nop` is one (`toy_builder.sinc`).

## How it works

- **`crossbuild`.** A Hexagon packet is up to four instructions that run at once. The last one
  builds, in its own p-code, named sections of the others (`crossbuild CrossBuildAddr1,COMMIT`).
  The C++ engine takes the other instruction's parse from its cache of the last parses and fails
  where it is not there. `ParseCache` is that cache as `crossbuild` reads it: a ring of 8 parses
  found through a table of 256 over the low bits of the address. `decode` enters each
  instruction; `Builder::cross_build` builds the section from the cached parse, with the
  addresses (`inst_start`, `inst_next`) of the instruction that asked. Only a spec with a
  `crossbuild` gets a cache.
- **`inst_next2`.** The address after the instruction after this one. `look_ahead` resolves the
  next instruction for its length, with the context stored at its address, when a spec names
  `inst_next2` anywhere (Toy only). It commits nothing.
- **Word size.** A space with `wordsize` 2 counts addresses in 2-byte units. Pattern values
  (`inst_start`, `inst_next`, `inst_next2`) are in units; a constant pointer export and a
  computed `globalset` address are multiplied back to bytes; offsets wrap at the last byte of
  the space, not at a power of 256.
- **Truncation.** `truncate_space("ram", 4)` sets the address size of the space. Offsets then
  wrap at 4 bytes and `inst_start` and `inst_next` have that size where a template asks for the
  size of the current space. `ldefs_truncations(sla, id)` reads the `<truncate_space>` elements
  of a language from the `.ldefs` next to the `.sla`. Nothing calls the two together yet: no
  language of the registry has one.
- **`inst_ref`, `inst_dest`.** Both are `Parse::call_addr`, the address of the call a p-code
  snippet is injected at. No compiled spec can hold them (only the snippet parser defines the
  symbols, `pcodeparse.y:693`), so a parse made by `decode` has none and a template that names
  them gives an error.

Code map:

- `rust/ghidra-rs/src/sleigh.rs`, `Builder::cross_build`: the section of another instruction.
- `rust/ghidra-rs/src/sleigh.rs`, `ParseCache::entry` and `find`: the C++ cache's ring.
- `rust/ghidra-rs/src/sleigh.rs`, `Sleigh::decode_one` and `look_ahead`: resolve, look ahead,
  handles, commits.
- `rust/ghidra-rs/src/sleigh.rs`, `Sleigh::wrap`: the wrap of a word-addressed or truncated space.

Files added: `rust/ghidra-rs/tests/sleigh_engine.rs` (six tests, one per feature),
`rust/ghidra-rs/examples/sleigh_sweep.rs` (the twin of `sleigh_ref` on ghidra-rs's engine, for
a language `disasm` has no loader for). Two unit tests are in `sleigh.rs` (`engine_tests`).
`rust/build-sla.sh` compiles five more specs, which the tests read: Toy's `toy_builder_be` and
`toy_wsz_be`, `hexagon`, Atmel's `avr8` and MIPS's `mips64le`.

`rust/tools/sleigh_ref.cc` changed in three places: a `.sla` without x86's `addrsize` and
`opsize` gets no built-in context defaults (it crashed on one before), `badstep=<bytes>` sets
the bytes skipped at a word that does not decode, and `truncate=<space>:<size>` applies a
`<truncate_space>`.

## Measurements

Against the C++ engine, text and p-code, linear sweeps, 2026-12-14, clang 23.1.5. Paths are
from `rust/`.

```sh
./build-sla.sh
for s in ../Ghidra/Processors/Toy/data/languages/*.slaspec; do target/sleigh-build/sleigh_opt $s ${s%.slaspec}.sla; done
make -C target/sleigh-build -o xml.cc -o pcodeparse.cc -o slghparse.cc -o slghparse.hh -o slghscan.cc libsla.a
g++ -O2 -std=c++11 -Itarget/sleigh-build tools/sleigh_ref.cc target/sleigh-build/libsla.a -lz -o target/sleigh_ref
cargo build --release --example sleigh_sweep
T=target/w1-engine; L=../Ghidra/Processors; R=target/sleigh_ref; S=target/release/examples/sleigh_sweep
mkdir -p $T/obj $T/stub/sys
```

### The inputs

Toy has no compiler, so its input is every 16-bit word in big-endian order, the same words in
little-endian order, then 256 KiB of a fixed stream (524,288 bytes, sha256 `e588f57beb86925f...`):

```sh
seq 0 65535 | awk '{printf "%04x", $1}' | xxd -r -p > $T/be16.raw
seq 0 65535 | awk '{printf "%02x%02x", $1%256, int($1/256)}' | xxd -r -p > $T/le16.raw
head -c 262144 /dev/zero | openssl enc -aes-128-ctr -K 00000000000000000000000000000000 -iv 00000000000000000000000000000000 > $T/rand.raw
cat $T/be16.raw $T/le16.raw $T/rand.raw > $T/toy.raw
```

Hexagon, avr8 and MIPS n32 get the `.text` of clang objects: six files of Ghidra's own zlib
and a file `mix.c`, each at `-O2` and `-O0`, concatenated.

```sh
Z=../Ghidra/Features/Decompiler/src/decompile/zlib
printf '#include <stddef.h>\nvoid *memcpy(void *, const void *, size_t); void *memset(void *, int, size_t); int memcmp(const void *, const void *, size_t); size_t strlen(const char *);\n' > $T/stub/string.h
printf '#include <stddef.h>\nvoid *malloc(size_t); void *calloc(size_t, size_t); void free(void *);\n' > $T/stub/stdlib.h
printf 'typedef long off_t;\n' > $T/stub/sys/types.h; : > $T/stub/unistd.h
cc() { tag=$1; shift; : > $T/$tag.raw
  for f in $T/mix.c $Z/adler32.c $Z/deflate.c $Z/inffast.c $Z/inflate.c $Z/inftrees.c $Z/trees.c; do for opt in -O2 -O0; do
    o=$T/obj/$tag-$(basename $f .c)$opt.o
    clang "$@" $opt -ffreestanding -w -I$T/stub -c $f -o $o && llvm-objcopy -O binary --only-section=.text $o $o.text && cat $o.text >> $T/$tag.raw
  done; done; }
cc hex --target=hexagon; cc avr --target=avr -mmcu=atmega328p; cc n32 --target=mips64el-linux-gnuabin32
```

`mix.c`:

```c
typedef unsigned char u8; typedef unsigned short u16; typedef unsigned int u32; typedef unsigned long long u64;
typedef struct node { struct node *next; int key; short s; char c; double d; float f; } node;
volatile u32 io;
extern int ext(int, ...);
static u32 rotl(u32 x, int r) { return (x << r) | (x >> (32 - r)); }
u32 hash(const u8 *p, u32 n) { u32 h = 0x811c9dc5u; while (n--) { h ^= *p++; h *= 16777619u; h = rotl(h, 13) + 0xe6546b64u; } return h ^ (h >> 16); }
u64 mul64(u64 a, u64 b) { return a * b + (a >> 7) - (b << 3); }
u64 div64(u64 a, u64 b) { return b ? a / b + a % b : 0; }
int sdiv(int a, int b) { return b ? a / b - a % b : -1; }
double fp(double x, float y, int n) { double r = x; for (int i = 0; i < n; i++) r = r * y + (double)i / (x + 1.5); return r < 0 ? -r : r; }
int sw(int x) { switch (x) { case 0: return 11; case 1: return 22; case 2: return ext(3); case 3: return x * 7; case 4: return x << 3; case 5: return ~x; case 6: return -x; case 7: return ext(x, x); default: return x ? sw(x - 8) : 0; } }
int list(node *n, int (*f)(node *)) { int t = 0; for (; n; n = n->next) { t += f ? f(n) : n->key + n->s + n->c; if (n->d > n->f) t ^= (int)n->d; } return t; }
void copy(u8 *d, const u8 *s, u32 n) { while (n--) *d++ = *s++; }
void fill(u16 *d, u16 v, u32 n) { for (u32 i = 0; i < n; i++) d[i] = v + i; }
u32 bits(u32 x) { u32 c = 0; while (x) { c += x & 1; x >>= 1; } return c + __builtin_clz(x | 1) + __builtin_ctz(x | 0x80000000u) + __builtin_popcount(io); }
long long sat(long long a, long long b) { long long r; if (__builtin_add_overflow(a, b, &r)) return a < 0 ? -0x7fffffffffffffffLL - 1 : 0x7fffffffffffffffLL; return r; }
u32 sel(u32 a, u32 b, u32 c) { return a > b ? (a > c ? a : c) : (b > c ? b : c); }
void vol(void) { io |= 0x80; io &= ~1u; io = io * 3 + 1; }
int cmpstr(const char *a, const char *b) { while (*a && *a == *b) { a++; b++; } return (u8)*a - (u8)*b; }
u8 tab[256]; void mktab(void) { for (int i = 0; i < 256; i++) tab[i] = (u8)(i * 167 + 13) ^ (i >> 3); }
```

Hexagon and n32 compile all 14 objects (113,588 and 135,312 bytes). avr8 compiles 11 (88,406
bytes): clang stops on `deflate.c`, `inflate.c` and `trees.c` at `-O0` ("ran out of registers
during register allocation").

### The sweeps

```sh
for s in $L/Toy/data/languages/*.sla; do n=$(basename $s .sla); step=1; case $n in *align2|toy_wsz_*) step=2;; esac
  $R $s $T/toy.raw 0 pcode badstep=$step > $T/ref-$n.txt; $S $s $T/toy.raw 0 pcode badstep=$step > $T/rs-$n.txt; cmp $T/rs-$n.txt $T/ref-$n.txt; done
$R $L/Hexagon/data/languages/hexagon.sla $T/hex.raw 10000 pcode packetOffset=0 badstep=4 > $T/ref-hexagon.txt
$S $L/Hexagon/data/languages/hexagon.sla $T/hex.raw 10000 pcode packetOffset=0 badstep=4 > $T/rs-hexagon.txt
$R $L/Atmel/data/languages/avr8.sla $T/avr.raw 0 pcode badstep=2 > $T/ref-avr8.txt
$S $L/Atmel/data/languages/avr8.sla $T/avr.raw 0 pcode badstep=2 > $T/rs-avr8.txt
# MIPS:LE:64:64-32addr: mips64le.sla with ram truncated to 4 bytes. sleigh_ref has mips64.pspec's two context defaults built in
$R $L/MIPS/data/languages/mips64le.sla $T/n32.raw fff00000 pcode badstep=4 truncate=ram:4 > $T/ref-n32.txt
$S $L/MIPS/data/languages/mips64le.sla $T/n32.raw fff00000 pcode badstep=4 truncate=ram:4 RELP=1 PAIR_INSTRUCTION_FLAG=0 > $T/rs-n32.txt
head -c $((0x1da00)) $T/rand.raw > $T/rand-mips.raw
$R $L/MIPS/data/languages/mips64le.sla $T/rand-mips.raw 0 pcode badstep=4 truncate=ram:4 > $T/ref-n32rand.txt
$S $L/MIPS/data/languages/mips64le.sla $T/rand-mips.raw 0 pcode badstep=4 truncate=ram:4 RELP=1 PAIR_INSTRUCTION_FLAG=0 > $T/rs-n32rand.txt
```

`badstep` is the spec's alignment, so that a word that does not decode leaves the sweep on it.
"Words" are the address lines of the reference; "decoded" are those that are not `(bad)`.

| Spec (language) | Input | `badstep` | Words | Decoded | No p-code | Lines | Differing lines |
|---|---|---|---|---|---|---|---|
| `toy_be` (`Toy:BE:32:default`) | `toy.raw` at 0 | 1 | 264,384 | 259,904 | 4,118 | 1,504,440 | 0 |
| `toy_be_posStack` | same | 1 | 264,384 | 259,904 | 4,118 | 1,504,440 | 0 |
| `toy64_be` | same | 1 | 264,384 | 259,904 | 4,118 | 1,504,440 | 0 |
| `toy64_be_harvard` | same | 1 | 264,384 | 259,904 | 4,118 | 1,504,440 | 0 |
| `toy64_be_harvard_rev` | same | 1 | 264,384 | 259,904 | 4,118 | 1,504,440 | 0 |
| `toy_builder_be` | same | 1 | 264,158 | 260,310 | 4,100 | 1,502,714 | 0 |
| `toy_le` | same | 1 | 264,384 | 259,904 | 4,111 | 1,503,907 | **4** |
| `toy64_le` | same | 1 | 264,384 | 259,904 | 4,111 | 1,503,907 | **4** |
| `toy_builder_le` | same | 1 | 264,156 | 259,871 | 4,104 | 1,502,360 | **4** |
| `toy_builder_be_align2` | same | 2 | 262,259 | 255,396 | 129,092 | 999,435 | **2** |
| `toy_builder_le_align2` | same | 2 | 261,968 | 256,869 | 115,775 | 1,065,624 | **2** |
| `toy_wsz_be` (`wordSize2`) | same | 2 | 262,144 | 253,712 | 4,770 | 1,468,339 | **2** |
| `toy_wsz_le` (`wordSize2`) | same | 2 | 262,144 | 253,739 | 4,766 | 1,468,383 | **2** |
| `hexagon` (`Hexagon:LE:32:default`) | clang objects at 0x10000 | 4 | 28,397 | 28,397 | 0 | 240,127 | 0 |
| `avr8` (`avr8:LE:16:default`) | clang objects at 0 | 2 | 43,824 | 43,824 | 0 | 330,028 | 0 |
| `mips64le`, `ram` truncated (`MIPS:LE:64:64-32addr`) | clang n32 objects at 0xfff00000 | 4 | 33,828 | 33,828 | 0 | 132,477 | 0 |
| the same | the first 121,344 bytes of `rand.raw` at 0 | 4 | 30,336 | 24,656 | 1,121 | 168,002 | 0 |

The truncation shows in the references themselves: without `truncate=ram:4` the reference
differs in 2 lines on the n32 objects and in 1,142 lines on the random bytes (branch targets
below 0 or past 4 GiB).

The x86-64 sweep of "Verifying against the C++ engine" (`../../rust/README.md`) still shows 0
differing lines on `/bin/ls` (24,632 instructions, 130,902 lines).

### The 20 lines that differ, and two faults of the C++ engine

**The 20 lines are 10 instructions, all of one kind: a branch with a delay slot whose slot
instruction is an `sk`** (`brds` or `callds`, then `sk`). The C++ engine keeps 2 parses for a
spec like Toy (`Sleigh::initialize`, `sleigh.cc:548`). The branch holds one, its slot the
other, and the `sk`'s look-ahead for `inst_next2` takes the branch's own (`sleigh.cc:478`)
while the branch is being built. What the branch prints after the slot is read from the
look-ahead's parse: `BRANCH unique[0xa00]:1` where the spec says `goto Rel82`, or `lr = COPY
0x7e99a:4` where `inst_next` is 0x7e998. ghidra-rs prints the spec's target (`BRANCH
ram[0x6e936]:4`, `lr = COPY 0x7e998:4`).

Checked by giving the C++ engine the 8 parses it takes for a spec with `crossbuild`, and
nothing else:

```sh
sed 's/uint4 parser_cachesize = 2;/uint4 parser_cachesize = 8;/; s/uint4 parser_windowsize = 32;/uint4 parser_windowsize = 256;/' target/sleigh-build/sleigh.cc > $T/sleigh-cache8.cc
g++ -O2 -std=c++11 -Itarget/sleigh-build tools/sleigh_ref.cc $T/sleigh-cache8.cc target/sleigh-build/libsla.a -lz -o $T/sleigh_ref_cache8
```

Against that build **all 13 Toy specs show 0 differing lines**. The 2-parse fault was not
ported.

**The C++ engine crashes (SIGSEGV) on the random bytes as MIPS**, at the `j` at 0x1dab8, whose
delay slot instruction (`pul.ps`) has no p-code body. It does so with 2 parses and with 8, and
again somewhere in the bytes after 0x1dac0. By reading, not by a debugger: the `UnimplError`
handler of `Sleigh::oneInstruction` (`sleigh.cc:753-766`) walks `builder.getCurrentWalker()`,
which still points at the walker local to `delaySlot`. ghidra-rs gives the `j` no p-code. So
the random bytes are compared up to 0x1da00 only.

## Not ported, and not run

- **The console still refuses a truncated language** (`Sleigh::refuse_truncated`, called from
  `console.rs`): the decompiler puts `RulePtrFlow` to work on a truncated space, and that rule
  is not ported. The refusal is the decompiler's; decoding takes the language.
- **No language of the registry is truncated, word-addressed or Hexagon.** `disasm` and
  `analyze` read no `.ldefs` and call neither `ldefs_truncations` nor `truncate_space`. The
  registry entries and loaders are other items of the plan.
- **`crossbuild` outside a sweep.** An instruction whose packet neighbours were not decoded
  just before it has no p-code ("Could not obtain cached crossbuild instruction"), as in the
  C++ engine. Java parses the other instruction on demand. Hexagon's analysis will need that.
- **The cache holds no delay slot and no look-ahead parse, and a cached parse is never
  reused**: ghidra-rs decodes each instruction again. No spec has `crossbuild` together with
  delay slots or `inst_next2`.
- **`inst_next2` is taken when the instruction is parsed**, before its own context commits;
  the C++ engine takes it at the first use. An instruction that names `inst_next2` and commits
  context that changes the length of the next instruction would differ. No spec has one.
- **`inst_ref` and `inst_dest` are not compared with the C++ engine**: no `.sla` can hold
  them. The unit test `flow_addresses_of_a_parse` makes the template elements by hand. The
  decompiler's own p-code snippets do not go through this path.
- **Not run:** the other word-addressed specs (CP1600, PIC, avr8's `avr8eind` and
  `avr8xmega`); the 17 other truncated language ids (big-endian MIPS, the microMIPS and R6
  ones, AARCH64 ILP32, PowerPC); Java's listing or p-code for any of these (the check is
  against the C++ engine only); MIPS16 and microMIPS code under truncation.
- **Addresses at the very top of a space**: `inst_next` of the last instruction below the top
  is not wrapped to 0 as the C++ engine's is. The sweeps stay below it.

## Decided

- Decided (2026-12-14): Toy's 20 lines that differ from the stock C++ engine (its 2-parse memory-reuse fault) stay as they are.
- Decided (2026-12-14): `Sleigh::refuse_truncated` stays as the decompiler's guard until `RulePtrFlow` is ported.
