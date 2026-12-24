#!/bin/bash
# The fair reference of plain discovery: mercs2 imported by Java Ghidra into a new project and
# analyzed by its default auto-analysis alone, with none of mercs2's scripts. (The project of
# tools/ghidra-facts.sh is mercs2's own: its scripts made 16,447 functions after auto-analysis.)
#
#   ghidra-plain-ref.sh    writes, unless they are there: $GHIDRA_REF/proj (the project `mercs2`,
#                          as the other tools open it), import.log, import.secs (the seconds the
#                          import and analysis took), purges.txt (DumpPurges.java: one line per
#                          function), mercs2.facts (ghidra-facts.sh) and java-funcs.csv (the
#                          function entries of the facts)
#
# Then the other tools work on it through GHIDRA_REF: `ghidra-diff.sh m500` captures Java's C of
# the corpus functions this project has (an address without a function is left out of the row),
# `facts-own.sh` compares the facts.
#
#   GHIDRA_REF   default rust/target/ghidra-ref-plain;  GHIDRA, BIN  as ghidra-diff.sh
# Writes only under GHIDRA_REF.
set -e
rust=$(cd "$(dirname "$0")/.." && pwd)
export GHIDRA_REF=${GHIDRA_REF:-$rust/target/ghidra-ref-plain}
ref=$GHIDRA_REF
case $ref in */.*) echo "GHIDRA_REF $ref: Ghidra refuses a path component starting with '.'" >&2; exit 1 ;; esac
BIN=${BIN:-$HOME/projects/mercs/mercs2-decomp/orig/Mercenaries2.analysis.exe}
mkdir -p "$ref"
if [ ! -s "$ref/import.secs" ]; then
    rm -rf "$ref/proj"
    mkdir -p "$ref/proj"
    start=$(date +%s)
    GHIDRA_HEADLESS_MAXMEM=${GHIDRA_HEADLESS_MAXMEM:-6G} "${GHIDRA:-/opt/ghidra}/support/analyzeHeadless" \
        "$ref/proj" mercs2 -import "$BIN" -scriptPath "$rust/tools/ghidra" \
        -postScript DumpPurges.java "$ref/purges.txt" > "$ref/import.log" 2>&1
    if grep -q 'SCRIPT ERROR\|error:' "$ref/import.log" || [ ! -s "$ref/purges.txt" ]; then
        echo "headless Ghidra failed: see $ref/import.log" >&2
        exit 1
    fi
    echo $(($(date +%s) - start)) > "$ref/import.secs"
fi
"$rust/tools/ghidra-facts.sh"
awk -F'\t' '$1 == "func" { print "0x" $2 }' "$ref/mercs2.facts" > "$ref/java-funcs.csv"
echo "plain reference: $(wc -l < "$ref/java-funcs.csv") functions, import and analysis $(cat "$ref/import.secs") s"
