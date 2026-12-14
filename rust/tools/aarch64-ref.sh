#!/bin/sh
# The AArch64 step 2 check (rust/README.md, "AArch64, step 2"): Java's plain auto-analysis of a
# little-endian AArch64 ELF (DumpPurges.java and DumpInstructions.java; once, the output is
# kept: delete <name>.java to run Java again) against `ghidra-rs analyze --purges`: the function
# entries in both, only Java's and only ghidra-rs's, the identical lines, and the instructions.
#
# As tools/elf64-ref.sh: Java's functions in its artificial EXTERNAL block are left out, and a
# thunk of one is written `EXTERNAL`. Columns: entry, purge, thunk, body min, body max, address
# count, no-return.
#
# A language with a second memory space (RISC-V: `csreg`) has Java write the name of the
# space before each address (`ram:00103bb0`): it is taken off.
#
# Usage: tools/aarch64-ref.sh <aarch64-elf>
# Environment: GHIDRA (default /opt/ghidra; the reference is the 12.3 build, README "The 12.3
# reference"), JAVA_HOME, GHIDRA_RS (default the release build), OUT (default
# rust/target/aarch64-ref), PROJ (default OUT: where the throwaway Ghidra project goes; Ghidra
# refuses a project path with a component starting with `.`, so in a worktree under .claude/
# set PROJ to a path without one). PROCESSOR (a language id such as PowerPC:BE:32:default,
# for the import; default: the loader's first choice, which for a 32-bit PowerPC ELF is the e500
# variant).
set -eu
here=$(cd "$(dirname "$0")" && pwd)
out=${OUT:-$(cd "$here/.." && pwd)/target/aarch64-ref}
proj=${PROJ:-$out}
rs=${GHIDRA_RS:-$here/../target/release/ghidra-rs}
ghidra=${GHIDRA:-/opt/ghidra}
b=$1
t=$(basename "$b")
mkdir -p "$out"
if [ ! -s "$out/$t.java" ]; then
    mkdir -p "$proj/proj-$t"
    "$ghidra/support/analyzeHeadless" "$proj/proj-$t" p -import "$b" ${PROCESSOR:+-processor "$PROCESSOR"} -scriptPath "$here/ghidra" \
        -postScript DumpPurges.java "$out/$t.java" \
        -postScript DumpInstructions.java "$out/$t.java.insns" >"$out/$t.java.log" 2>&1
    rm -r "$proj/proj-$t"
fi
"$rs" analyze "$b" --purges "$out/$t.rs" 2>"$out/$t.rs.log" >/dev/null
awk '{ gsub(/ram:/, "") } $3 ~ /^EXTERNAL:/ { ext[$1] = 1; next } { rows[++n] = $0 }
    END { for (i = 1; i <= n; i++) { split(rows[i], f, " "); if (f[3] in ext) sub(" " f[3] " ", " EXTERNAL ", rows[i]); print rows[i] } }' \
    "$out/$t.java" | sort >"$out/$t.java.n"
sort "$out/$t.rs" >"$out/$t.rs.n"
cut -d' ' -f1 "$out/$t.java.n" >"$out/$t.java.e"
cut -d' ' -f1 "$out/$t.rs.n" >"$out/$t.rs.e"
comm -23 "$out/$t.java.e" "$out/$t.rs.e" >"$out/$t.only-java"
comm -13 "$out/$t.java.e" "$out/$t.rs.e" >"$out/$t.only-rs"
echo "$t: java $(wc -l <"$out/$t.java.n"), ghidra-rs $(wc -l <"$out/$t.rs.n"), entries in both $(comm -12 "$out/$t.java.e" "$out/$t.rs.e" | wc -l), only java $(wc -l <"$out/$t.only-java"), only ghidra-rs $(wc -l <"$out/$t.only-rs"), identical lines $(comm -12 "$out/$t.java.n" "$out/$t.rs.n" | wc -l); instructions: java $(wc -l <"$out/$t.java.insns"), ghidra-rs $(sed -n 's/^analyzed \([0-9]*\) instructions.*/\1/p' "$out/$t.rs.log")"
rm -f "$out/$t.java.e" "$out/$t.rs.e"
