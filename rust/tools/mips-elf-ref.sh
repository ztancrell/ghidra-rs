#!/bin/sh
# The MIPS ELF check (docs/ports/mips-elf.md): Java 12.3's import and plain auto-analysis of a
# MIPS ELF against ghidra-rs's.
#
# Java runs once per file (the output is kept: delete <OUT>/<name>.java to run it again), with
# DumpImport.java before the analyzers and DumpPurges.java and DumpInstructions.java after them.
#
# The import is compared with the lines of the `elf-import` example (`cargo build --release
# --example elf-import`): the memory blocks (a block is its range and its name; those that
# differ in their flags are counted apart), the symbols, the functions the loader made, and
# the bytes of the initialized blocks. The bytes that differ at an address both have go to
# <OUT>/<name>.byte-diff (address, Java's, ghidra-rs's).
#
# The functions after analysis are compared as tools/aarch64-ref.sh does, with `analyze
# --purges` (columns: entry, purge, thunk, body min, body max, address count, no-return).
# Java's functions in its EXTERNAL block are left out; a thunk of an external function is
# written `EXTERNAL`: on MIPS that is each lazy binding stub of `.MIPS.stubs`, which that
# script would leave out with the block's.
#
# Usage: tools/mips-elf-ref.sh <mips-elf>
# Environment: GHIDRA (default /opt/ghidra; the reference is the 12.3 build), JAVA_HOME,
# GHIDRA_RS and ELF_IMPORT (default the release builds), OUT (default
# rust/target/mips-elf-ref; one directory per file where two have the same name), PROJ (default
# OUT: where the throwaway Ghidra project goes; Ghidra refuses a path with a component starting
# with `.`), PROCESSOR (a language id for the import; default: the loader's choice).
set -eu
export LC_ALL=C
here=$(cd "$(dirname "$0")" && pwd)
out=${OUT:-$(cd "$here/.." && pwd)/target/mips-elf-ref}
proj=${PROJ:-$out}
rs=${GHIDRA_RS:-$here/../target/release/ghidra-rs}
imp=${ELF_IMPORT:-$here/../target/release/examples/elf-import}
ghidra=${GHIDRA:-/opt/ghidra}
b=$1
t=$(basename "$b")
mkdir -p "$out"
if [ ! -s "$out/$t.java" ]; then
    mkdir -p "$proj/proj-$t"
    "$ghidra/support/analyzeHeadless" "$proj/proj-$t" p -import "$b" ${PROCESSOR:+-processor "$PROCESSOR"} -scriptPath "$here/ghidra" \
        -preScript DumpImport.java "$out/$t.java.import" \
        -postScript DumpPurges.java "$out/$t.java" \
        -postScript DumpInstructions.java "$out/$t.java.insns" >"$out/$t.java.log" 2>&1
    rm -r "$proj/proj-$t"
fi
echo "$t: java imports it as $(sed -n 's/.*Using Language\/Compiler: *\([^ ]*\).*/\1/p' "$out/$t.java.log" | head -1)"
"$imp" "$b" "$out/$t.rs.import"
for k in block sym func byte; do
    f=9
    [ $k = block ] && f=4
    [ $k = func ] && f=2
    for s in java rs; do
        grep "^$k " "$out/$t.$s.import" | cut -d' ' -f1-$f | sort -u >"$out/$t.$s.$k"
    done
    echo "$t $k: java $(wc -l <"$out/$t.java.$k"), ghidra-rs $(wc -l <"$out/$t.rs.$k"), in both $(comm -12 "$out/$t.java.$k" "$out/$t.rs.$k" | wc -l), only java $(comm -23 "$out/$t.java.$k" "$out/$t.rs.$k" | wc -l), only ghidra-rs $(comm -13 "$out/$t.java.$k" "$out/$t.rs.$k" | wc -l)"
done
for s in java rs; do
    grep "^block " "$out/$t.$s.import" | sort -u >"$out/$t.$s.flags"
done
echo "$t block flags: of the blocks in both, $(($(comm -12 "$out/$t.java.block" "$out/$t.rs.block" | wc -l) - $(comm -12 "$out/$t.java.flags" "$out/$t.rs.flags" | wc -l))) differ"
awk -v d="$out/$t.byte-diff" 'BEGIN { printf "" >d } NR == FNR { j[$2] = $3; next }
    $2 in j { both++; if (j[$2] != $3) { diff++; print $2, j[$2], $3 >d } }
    END { printf "bytes at an address both have: %d, differing: %d\n", both, diff }' "$out/$t.java.byte" "$out/$t.rs.byte"
"$rs" analyze "$b" --purges "$out/$t.rs" 2>"$out/$t.rs.log" >/dev/null
set -- $(awk '$1 == "block" && $4 == "EXTERNAL" { print $2, $3 }' "$out/$t.java.import")
awk -v lo="${1:-}" -v hi="${2:-}" '($1 "") >= lo && ($1 "") <= hi { ext[$1] = 1; next } { rows[++n] = $0 }
    END { for (i = 1; i <= n; i++) { split(rows[i], f, " "); if (f[3] ~ /^EXTERNAL:/ || f[3] in ext) sub(" " f[3] " ", " EXTERNAL ", rows[i]); print rows[i] } }' \
    "$out/$t.java" | sort >"$out/$t.java.n"
sort "$out/$t.rs" >"$out/$t.rs.n"
cut -d' ' -f1 "$out/$t.java.n" >"$out/$t.java.e"
cut -d' ' -f1 "$out/$t.rs.n" >"$out/$t.rs.e"
comm -23 "$out/$t.java.e" "$out/$t.rs.e" >"$out/$t.only-java"
comm -13 "$out/$t.java.e" "$out/$t.rs.e" >"$out/$t.only-rs"
echo "$t functions: java $(wc -l <"$out/$t.java.n"), ghidra-rs $(wc -l <"$out/$t.rs.n"), entries in both $(comm -12 "$out/$t.java.e" "$out/$t.rs.e" | wc -l), only java $(wc -l <"$out/$t.only-java"), only ghidra-rs $(wc -l <"$out/$t.only-rs"), identical lines $(comm -12 "$out/$t.java.n" "$out/$t.rs.n" | wc -l); instructions: java $(wc -l <"$out/$t.java.insns"), ghidra-rs $(sed -n 's/^analyzed \([0-9]*\) instructions.*/\1/p' "$out/$t.rs.log")"
rm -f "$out/$t.java.e" "$out/$t.rs.e"
