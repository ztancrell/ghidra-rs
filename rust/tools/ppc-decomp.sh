#!/bin/bash
# The PowerPC decompiler check (docs/ports/ppc.md): the decompiler on a 32-bit big-endian PowerPC
# ELF against the reference decomp_dbg, per function, with decomp-diff.sh.
#
# The system's libbfd reads no PowerPC ELF, so both engines load the image `ghidra-rs elf-xml`
# writes: the file as `analyze` loads it (a PIE linked at 0 moved to 0x10000, relocations
# applied), a <binaryimage> of arch PowerPC:BE:32:default:default. The reference finds the
# language through ppc.ldefs under SLEIGHHOME (ppc_32_be.sla, ppc_32.pspec, ppc_32.cspec).
# The prelude maps every function `analyze --functions` finds.
#
# Usage: tools/ppc-decomp.sh <elf> [corpus]    (corpus: a file of addresses; default: every
#        function `analyze` finds)
# Environment: OUT (default rust/target/ppc-decomp), DECOMP_REF (the built decomp_dbg, default
# rust/target/decomp-build/decomp_dbg), and decomp-diff.sh's (PRINT defaults to `print C` here,
# REFCACHE to 0).
set -e
rust=$(cd "$(dirname "$0")/.." && pwd)
b=$1
OUT=${OUT:-$rust/target/ppc-decomp}
ref=${DECOMP_REF:-$rust/target/decomp-build/decomp_dbg}
rs=${GHIDRA_RS:-$rust/target/release/ghidra-rs}
t=$(basename "$b")
mkdir -p "$OUT"
"$rs" elf-xml "$b" "$OUT/$t.xml"
"$rs" analyze "$b" --functions "$OUT/$t.functions" >/dev/null 2>&1
awk -F, 'NR > 1 { printf "map function 0x%08x\n", strtonum($1) }' "$OUT/$t.functions" > "$OUT/$t.prelude"
corpus=${2:-$OUT/$t.txt}
[ -n "$2" ] || awk '{ print $3 }' "$OUT/$t.prelude" > "$corpus"
BIN=$OUT/$t.xml PRELUDE=$OUT/$t.prelude DECOMP=$ref GHIDRA_RS=$rs PRINT=${PRINT:-print C} \
    REFCACHE=${REFCACHE:-0} OUT=$OUT/check "$rust/tools/decomp-diff.sh" "$corpus"
