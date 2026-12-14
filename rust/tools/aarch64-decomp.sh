#!/bin/bash
# The AArch64 decompiler check (docs/ports/aarch64.md): `print C` of an AArch64 ELF's functions
# against the reference decomp_dbg, per function, with decomp-diff.sh.
#
# The system's libbfd reads no AArch64 ELF (objdump: "architecture: UNKNOWN!"), so both engines
# load the image `ghidra-rs elf-xml` writes: the file as `analyze` loads it (a PIE at 0x100000,
# relocations applied), a <binaryimage> of arch AARCH64:LE:64:v8A:default. The reference finds
# the language under SLEIGHHOME (the repository root: Ghidra/Processors/AARCH64/data/languages,
# with the AARCH64.sla build-sla.sh makes). The prelude is `analyze --decomp-prelude`'s without
# its `adjust vma` line (the image is already where Ghidra loads it): the read-only marks, the
# GOT import slots and every function.
#
# Usage: tools/aarch64-decomp.sh <aarch64-elf> [corpus]  (corpus: default tools/corpus/arm64-ls100.txt)
# Environment: OUT (default rust/target/aarch64-decomp), and decomp-diff.sh's (DECOMP: the built
# decomp_dbg; PRINT defaults to `print C` here).
set -e
rust=$(cd "$(dirname "$0")/.." && pwd)
b=$1
corpus=${2:-$rust/tools/corpus/arm64-ls100.txt}
OUT=${OUT:-$rust/target/aarch64-decomp}
rs=${GHIDRA_RS:-$rust/target/release/ghidra-rs}
t=$(basename "$b")
mkdir -p "$OUT"
"$rs" elf-xml "$b" "$OUT/$t.xml"
"$rs" analyze "$b" --decomp-prelude "$OUT/$t.prelude.all" >/dev/null 2>"$OUT/$t.analyze.log"
grep -v '^adjust vma ' "$OUT/$t.prelude.all" >"$OUT/$t.prelude"
rm "$OUT/$t.prelude.all"
BIN=$OUT/$t.xml PRELUDE=$OUT/$t.prelude GHIDRA_RS=$rs PRINT=${PRINT:-print C} OUT=$OUT/check \
    "$rust/tools/decomp-diff.sh" "$corpus"
