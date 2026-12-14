#!/bin/bash
# The ARM decompiler check (docs/ports/arm.md): `print C` of ghidra-rs against the reference
# decomp_dbg on a little-endian ARM ELF (ARM:LE:32:v8:default), per function, with decomp-diff.sh.
#
# The system's libbfd reads no ARM ELF, so both engines load the image `ghidra-rs elf-xml`
# writes: the file as `analyze` loads it (a PIE moved, the relocations applied), a
# <binaryimage> of arch ARM:LE:32:v8:default. The prelude is `analyze --decomp-prelude`'s for
# such a file: `set context TMode 1` over the Thumb code the analysis decoded, and every
# function (a PLT thunk by its import's name).
#
# Without a corpus the sample is made: the first 10 and the last 2 functions with code outside
# the Thumb regions (ARM code: `.init`, the PLT stubs, `.fini`) and Thumb functions at even
# steps, 100 in all (N).
#
# Usage: tools/arm-decomp.sh <arm-elf> [corpus]
# Environment: OUT (default rust/target/arm-decomp), GHIDRA_RS (default the release build), N
# (default 100), and decomp-diff.sh's (DECOMP: the built decomp_dbg; PRINT defaults to
# `print C` here, REFCACHE to 0).
set -e
rust=$(cd "$(dirname "$0")/.." && pwd)
b=$1
OUT=${OUT:-$rust/target/arm-decomp}
rs=${GHIDRA_RS:-$rust/target/release/ghidra-rs}
t=$(basename "$b")
mkdir -p "$OUT"
"$rs" elf-xml "$b" "$OUT/$t.xml"
"$rs" analyze "$b" --decomp-prelude "$OUT/$t.prelude" >/dev/null 2>"$OUT/$t.analyze.log"
corpus=$2
if [ -z "$corpus" ]; then
    corpus=$OUT/$t.corpus
    awk -v n="${N:-100}" '
        $1 == "set" && $2 == "context" { lo[++r] = strtonum($5); hi[r] = strtonum($6) }
        $1 == "map" && $2 == "function" && $NF != "nocode" {
            a = strtonum($3); thumb = 0
            for (i = 1; i <= r; i++) if (a >= lo[i] && a < hi[i]) thumb = 1
            if (thumb) t[++nt] = $3; else arm[++na] = $3
        }
        END {
            for (i = 1; i <= na; i++) if (i <= 10 || i > na - 2) { print arm[i]; picked++ }
            want = n - picked; step = nt / want; if (step < 1) step = 1
            for (k = 0; k < want && int(k * step) < nt; k++) print t[int(k * step) + 1]
        }' "$OUT/$t.prelude" > "$corpus"
fi
BIN=$OUT/$t.xml PRELUDE=$OUT/$t.prelude GHIDRA_RS=$rs PRINT=${PRINT:-print C} \
    REFCACHE=${REFCACHE:-0} OUT=$OUT/check "$rust/tools/decomp-diff.sh" "$corpus"
