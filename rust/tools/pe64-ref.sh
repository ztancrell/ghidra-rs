#!/bin/sh
# The 64-bit PE check (docs/ports/pe64.md): Java's import of a PE32+ as it is before
# auto-analysis (tools/ghidra/DumpLoad.java, a pre-script) against the example `pe_load`: the
# language and compiler spec, the memory blocks (start, execute flag, name; not the size, which
# Java rounds up to the section alignment, nor the write flag), the external
# locations (the imports), the external entry points and the loader's functions, as sorted
# lines. Then the functions of Java's auto-analysis (DumpPurges.java) next to `ghidra-rs
# analyze`'s, by entry, and the time of each program: Java's with the start of the JVM and the
# import, one run.
# Java runs once and its output is kept: delete <name>.load to run it again.
#
# Usage: tools/pe64-ref.sh <pe>...        (absolute paths)
# Environment: GHIDRA (default /opt/ghidra; the reference is the 12.3 build), JAVA_HOME,
# GHIDRA_RS and PE_LOAD (default the release builds), OUT (default rust/target/pe64-ref), PROJ
# (default /proc/self/cwd, with OUT as the working directory: Ghidra refuses a project path with
# a component starting with `.`, as a worktree under .claude/ has).
set -eu
here=$(cd "$(dirname "$0")" && pwd)
out=${OUT:-$(cd "$here/.." && pwd)/target/pe64-ref}
proj=${PROJ:-/proc/self/cwd}
rs=${GHIDRA_RS:-$here/../target/release/ghidra-rs}
load=${PE_LOAD:-$here/../target/release/examples/pe_load}
ghidra=${GHIDRA:-/opt/ghidra}
mkdir -p "$out"
cd "$out"
now() { date +%s.%N; }
norm() {
    awk '$1 == "I" { print "I", $2, $3, $4 } $1 == "B" { print "B", $2, substr($4, 3, 1), $NF }
         $1 == "X" || $1 == "E" { print } $1 == "F" { print "F", $2 }' "$1" | sort -u
}
for b in "$@"; do
    t=$(basename "$b")
    if [ ! -s "$out/$t.load" ]; then
        mkdir -p "$(cd "$proj" && pwd -P)/proj-$t" # GNU mkdir -p changes directory on its way
        s=$(now)
        "$ghidra/support/analyzeHeadless" "$proj/proj-$t" p -import "$b" -scriptPath "$here/ghidra" \
            -preScript DumpLoad.java "$out/$t.load" \
            -postScript DumpPurges.java "$out/$t.java" >"$out/$t.java.log" 2>&1 || true
        echo "$(now) $s" | awk '{ printf "%.1f\n", $1 - $2 }' >"$out/$t.java.time"
        rm -rf "$out/proj-$t" "$out/$t.load.bin"
    fi
    if [ ! -s "$out/$t.load" ]; then
        echo "$t: Java made no import: $(grep -m1 -i "error\|exception" "$out/$t.java.log")"
        continue
    fi
    "$load" "$b" "$out/$t.rs.load" 2>"$out/$t.rs.load.log" || { echo "$t: pe_load failed: $(cat "$out/$t.rs.load.log")"; continue; }
    norm "$out/$t.load" >"$out/$t.load.n"
    norm "$out/$t.rs.load" >"$out/$t.rs.load.n"
    line="$t: $(grep "^I " "$out/$t.load.n") |"
    for k in "I language" "B blocks" "X imports" "E entry-points" "F functions"; do
        set -- $k
        j=$(grep -c "^$1 " "$out/$t.load.n" || true)
        r=$(grep -c "^$1 " "$out/$t.rs.load.n" || true)
        same=$(comm -12 "$out/$t.load.n" "$out/$t.rs.load.n" | grep -c "^$1 " || true)
        line="$line $2 java $j, ghidra-rs $r, identical $same;"
    done
    echo "$line"
    s=$(now)
    if "$rs" analyze "$b" --purges "$out/$t.rs" 2>"$out/$t.rs.log" >"$out/$t.rs.out"; then
        e=$(echo "$(now) $s" | awk '{ printf "%.1f", $1 - $2 }')
        awk '{ print $1 }' "$out/$t.java" | sed 's/^0x//' | sort -u >"$out/$t.java.f"
        awk '{ print $1 }' "$out/$t.rs" | sed 's/^0x//' | sort -u >"$out/$t.rs.f"
        echo "$t: functions after analysis: both $(comm -12 "$out/$t.java.f" "$out/$t.rs.f" | wc -l), only java $(comm -23 "$out/$t.java.f" "$out/$t.rs.f" | wc -l), only ghidra-rs $(comm -13 "$out/$t.java.f" "$out/$t.rs.f" | wc -l); time: java $(cat "$out/$t.java.time") s, ghidra-rs $e s"
    else
        echo "$t: analyze failed: $(tail -1 "$out/$t.rs.log")"
    fi
done
