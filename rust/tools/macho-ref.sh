#!/bin/sh
# The Mach-O loader check (docs/ports/macho.md): Java's import of a Mach-O file as it is before
# auto-analysis (tools/ghidra/DumpLoad.java, a pre-script) against the example `macho_load`:
# the memory blocks with a checksum of their bytes after the fixups, the label and function
# symbols, the external locations, the external entry points, the loader's functions and the
# relocation table, as sorted lines; and the bytes of the initialized blocks, byte for byte.
# Then the functions of Java's auto-analysis (DumpPurges.java) next to `ghidra-rs analyze`'s.
# Java runs once and its output is kept: delete <name>.load to run it again.
#
# Not compared: the compiler spec Java picks by the file (`gcc`, `default`, `golang`).
#
# Usage: tools/macho-ref.sh <mach-o>
# Environment: GHIDRA (default /opt/ghidra; the reference is the 12.3 build, README "The 12.3
# reference"), JAVA_HOME, GHIDRA_RS (default the release build), MACHO_LOAD (default the release
# build of the example), OUT (default rust/target/macho-ref), PROJ (default OUT: where the
# throwaway Ghidra project goes; Ghidra refuses a project path with a component starting with
# `.`, so in a worktree under .claude/ set PROJ to a path without one).
set -eu
here=$(cd "$(dirname "$0")" && pwd)
out=${OUT:-$(cd "$here/.." && pwd)/target/macho-ref}
proj=${PROJ:-$out}
rs=${GHIDRA_RS:-$here/../target/release/ghidra-rs}
load=${MACHO_LOAD:-$here/../target/release/examples/macho_load}
ghidra=${GHIDRA:-/opt/ghidra}
b=$1
t=$(basename "$b")
mkdir -p "$out"
if [ ! -s "$out/$t.load" ]; then
    mkdir -p "$proj/proj-$t"
    "$ghidra/support/analyzeHeadless" "$proj/proj-$t" p -import "$b" -scriptPath "$here/ghidra" \
        -preScript DumpLoad.java "$out/$t.load" \
        -postScript DumpPurges.java "$out/$t.java" \
        -postScript DumpInstructions.java "$out/$t.java.insns" >"$out/$t.java.log" 2>&1
    rm -r "$proj/proj-$t"
fi
"$load" "$b" "$out/$t.rs.load" 2>"$out/$t.rs.load.log"
norm() { awk '$1 == "I" { $3 = "-" } { print }' "$1" | sort; }
norm "$out/$t.load" >"$out/$t.load.n"
norm "$out/$t.rs.load" >"$out/$t.rs.load.n"
line="$t:"
for k in "I language" "B blocks" "S symbols" "X externals" "E entry-points" "F functions" "R relocations"; do
    set -- $k
    j=$(grep -c "^$1 " "$out/$t.load.n" || true)
    r=$(grep -c "^$1 " "$out/$t.rs.load.n" || true)
    same=$(comm -12 "$out/$t.load.n" "$out/$t.rs.load.n" | grep -c "^$1 " || true)
    line="$line $2 java $j, ghidra-rs $r, identical $same;"
done
if cmp -s "$out/$t.load.bin" "$out/$t.rs.load.bin"; then bytes="identical ($(wc -c <"$out/$t.load.bin"))"; else bytes="DIFFER"; fi
echo "$line bytes of the initialized blocks $bytes"
if "$rs" analyze "$b" --purges "$out/$t.rs" 2>"$out/$t.rs.log" >/dev/null; then
    echo "$t: functions after analysis: java $(wc -l <"$out/$t.java"), ghidra-rs $(wc -l <"$out/$t.rs"); instructions: java $(wc -l <"$out/$t.java.insns"), ghidra-rs $(sed -n 's/^analyzed \([0-9]*\) instructions.*/\1/p' "$out/$t.rs.log")"
else
    echo "$t: analyze failed: $(tail -1 "$out/$t.rs.log")"
fi
