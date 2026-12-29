#!/bin/bash
# Java Ghidra on the PDB samples (tools/pdb-samples.sh): each program imported and analyzed twice, with
# its PDB beside it and alone, for the comparison of docs/ports/pdb.md.
#
#   pdb-ref.sh [<name>...]     default: the 32-bit samples
#
#   GHIDRA   Java Ghidra 12.3 (needs JAVA_HOME);  OUT  default rust/target/w5-pdb
#   PROJ_LINK  a symbolic link to OUT, where the path of OUT has a component that starts with `.`
# Writes OUT/java/<name>.{pdb,plain}.{dump,facts} (DumpPdb.java, ExportFacts.java), .c (the C of every
# function, DecompileRef.java) and .log; the projects are deleted.
set -e
here=$(cd "$(dirname "$0")" && pwd)
out=${OUT:-$here/../target/w5-pdb}
out=$(cd "$out" && pwd)
ghidra=${GHIDRA:?the directory of Java Ghidra 12.3}
names=("$@")
[ $# -gt 0 ] || names=(c1 c1-o cc1 cc1-o)
mkdir -p "$out/java"
for n in "${names[@]}"; do
    for with in pdb plain; do
        # Ghidra refuses a path component that starts with `.` (a worktree under .claude): PROJ_LINK, a
        # link to OUT, names it without one
        proj=$(mktemp -d "$out/proj.XXXX")
        [ -z "$PROJ_LINK" ] || proj=$PROJ_LINK/${proj##*/}
        cp "$out/samples/$n.exe" "$proj/"
        [ $with = pdb ] && cp "$out/samples/$n.pdb" "$proj/"
        r=$out/java/$n.$with
        rm -rf "$r.cdir" "$r.cdir.status"
        mkdir -p "$r.cdir" "$proj/p"
        GHIDRA_HEADLESS_MAXMEM=2G "$ghidra/support/analyzeHeadless" "$proj/p" p -import "$proj/$n.exe" \
            -scriptPath "$here/ghidra" -postScript DumpPdb.java "$r.dump" -postScript ExportFacts.java "$r.facts" \
            -postScript DecompileRef.java "$r.cdir" all > "$r.log" 2>&1 || true
        rm -rf "$proj"
        # one file, in the order of the addresses
        for f in "$r.cdir"/*; do echo "// ${f##*/}"; cat "$f"; echo; done > "$r.c"
        rm -rf "$r.cdir" "$r.cdir.status"
        echo "$n.$with: $(grep -c '^F ' "$r.dump") functions, $(grep -c '^T ' "$r.dump") types, $(grep -c 'SCRIPT ERROR' "$r.log") script errors"
    done
done
