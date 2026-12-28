#!/bin/bash
# pdb-c.sh [names]: `print C` of the PDB samples (tools/pdb-samples.sh), each function with the facts
# `analyze` derives itself with the PDB, against Java's C (tools/pdb-ref.sh). Blank lines around a function
# are dropped on both sides. Prints the functions that differ and a count for each sample.
# OUT: the directory of both scripts' files; SHOW=1: the differences too; KIND=plain: both without the PDB.
cd "$(dirname "$0")/.." || exit 1
RS=${RS:-target/release/ghidra-rs}; OUT=${OUT:-target/w5-pdb}; KIND=${KIND:-pdb}; mkdir -p "$OUT/c"
trim() { sed -e '/./,$!d' | tac | sed -e '/./,$!d' | tac; }
for s in ${*:-c1 c1-o cc1 cc1-o}; do
    exe=$OUT/samples/$s.exe
    [ "$KIND" = pdb ] || { cp "$exe" "$OUT/c/" && exe=$OUT/c/$s.exe; }
    facts=$OUT/c/$s.facts same=0 all=0 failed=0
    "$RS" analyze "$exe" --facts "$facts" > "$OUT/c/$s.log" 2>&1 || { cat "$OUT/c/$s.log"; exit 1; }
    for a in $(sed -n 's/^\/\/ \(0x[0-9a-f]*\)$/\1/p' "$OUT/java/$s.$KIND.c"); do
        all=$((all + 1))
        printf 'load file %s\nload facts %s\nload addr %s\ndecompile\nprint C\nquit\n' "$exe" "$facts" "$a" > "$OUT/c/in"
        "$RS" decompile -i "$OUT/c/in" > "$OUT/c/$s.$a.log" 2>&1
        sed -e '1,/^init> print C/d' -e '/^init> /,$d' "$OUT/c/$s.$a.log" | trim > "$OUT/c/$s.$a.c"
        awk -v a="// $a" '/^\/\/ 0x[0-9a-f]*$/ { on = $0 == a; next } on' "$OUT/java/$s.$KIND.c" | trim > "$OUT/c/$s.$a.java"
        if cmp -s "$OUT/c/$s.$a.c" "$OUT/c/$s.$a.java"; then
            same=$((same + 1))
        elif why=$(grep -m1 "ERROR\|^error" "$OUT/c/$s.$a.log"); then
            failed=$((failed + 1)); echo "  $s $a: $why"
        else
            echo "  $s $a: $(diff "$OUT/c/$s.$a.c" "$OUT/c/$s.$a.java" | grep -c '^[<>]') lines differ"
            [ -z "$SHOW" ] || diff "$OUT/c/$s.$a.c" "$OUT/c/$s.$a.java"
        fi
    done
    echo "$s: $same of $all functions print Java's C, $failed fail by name"
done
