#!/bin/sh
# Compares the references of `ghidra-rs analyze --references` with Java's (the output of
# tools/ghidra/DumpReferences.java on the same file; docs/ports/constprop.md): source address,
# target and class, READ, WRITE, READ_WRITE and INDIRECTION counted as one class, and PARAM as
# DATA. Prints one line a class and writes <rs>.only-java and <rs>.only-rs.
#
# Usage: tools/refs-diff.sh <java refs> <ghidra-rs refs>
set -eu
export LC_ALL=C
awk '{ t = $3
       if (t ~ /CALL/) c = "CALL"; else if (t ~ /JUMP/) c = "JUMP"; else if (t == "DATA" || t == "PARAM") c = "DATA"; else c = "RW"
       print $1, $2, c }' "$1" | sort -u >"$2.j"
sort -u "$2" >"$2.r"
comm -23 "$2.j" "$2.r" >"$2.only-java"
comm -13 "$2.j" "$2.r" >"$2.only-rs"
for c in RW DATA CALL JUMP ""; do
    n() { grep -c " $c" "$1" || true; }
    [ -n "$c" ] && l=$c || { l=all; c="[A-Z]*\$"; }
    j=$(n "$2.j") o=$(n "$2.only-java") r=$(n "$2.only-rs")
    echo "$l: java $j, both $((j - o)), only java $o, only ghidra-rs $r"
done
rm "$2.j" "$2.r"
