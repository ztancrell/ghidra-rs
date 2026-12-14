#!/bin/sh
# The import check of an ELF (docs/ports/riscv.md): Java's import without analysis
# (tools/ghidra/DumpImage.java; once, the output is kept: delete <name>.java.image to run Java
# again) against `Image::from_elf` (the example `elf-image`). It prints, for the memory blocks
# (B), the symbols (S) and the rows of 32 bytes of the initialized blocks (D), the lines in
# both, only Java's and only ghidra-rs's; the blocks again without their permissions (Java
# takes them from the segment and from PT_GNU_RELRO, ghidra-rs from the section); for the rows,
# how many of those lie at the same address in both with other bytes (a relocation applied
# another way); then the blocks only Java has, Java's relocations by type and status, and
# ghidra-rs's count of those not applied.
#
# Usage: tools/elf-import-riscv.sh <elf>
# Environment: GHIDRA, JAVA_HOME, PROJ and PROCESSOR as tools/aarch64-ref.sh has them; OUT
# (default rust/target/elf-import); ELF_IMAGE (default the release build of the example:
# `cargo build --release --example elf-image`).
set -eu
here=$(cd "$(dirname "$0")" && pwd)
out=${OUT:-$(cd "$here/.." && pwd)/target/elf-import}
proj=${PROJ:-$out}
dump=${ELF_IMAGE:-$here/../target/release/examples/elf-image}
ghidra=${GHIDRA:-/opt/ghidra}
b=$1
t=$(basename "$b")
mkdir -p "$out"
if [ ! -s "$out/$t.java.image" ]; then
    mkdir -p "$proj/proj-$t"
    "$ghidra/support/analyzeHeadless" "$proj/proj-$t" p -import "$b" ${PROCESSOR:+-processor "$PROCESSOR"} -noanalysis \
        -scriptPath "$here/ghidra" -postScript DumpImage.java "$out/$t.java.image" >"$out/$t.java.image.log" 2>&1
    rm -r "$proj/proj-$t"
fi
"$dump" "$b" "$out/$t.rs.image"
# <key>: the lines of both files in both, only Java's and only ghidra-rs's
both() {
    echo "  $1: java $(wc -l <"$out/$t.java.$1"), ghidra-rs $(wc -l <"$out/$t.rs.$1"), in both $(comm -12 "$out/$t.java.$1" "$out/$t.rs.$1" | wc -l), only java $(comm -23 "$out/$t.java.$1" "$out/$t.rs.$1" | wc -l), only ghidra-rs $(comm -13 "$out/$t.java.$1" "$out/$t.rs.$1" | wc -l)"
}
echo "$t: java $(sed -n 's/^L //p' "$out/$t.java.image")"
for k in B S D; do
    for side in java rs; do
        grep "^$k " "$out/$t.$side.image" | sort >"$out/$t.$side.$k" || true
    done
    both "$k"
    comm -23 "$out/$t.java.$k" "$out/$t.rs.$k" >"$out/$t.only-java.$k"
    comm -13 "$out/$t.java.$k" "$out/$t.rs.$k" >"$out/$t.only-rs.$k"
done
for side in java rs; do
    cut -d' ' -f1-3,5- "$out/$t.$side.B" | sort >"$out/$t.$side.blocks"
    cut -d' ' -f2 "$out/$t.only-$side.D" | sort >"$out/$t.$side.rows"
done
both blocks
echo "  D rows at the same address with other bytes: $(comm -12 "$out/$t.java.rows" "$out/$t.rs.rows" | wc -l)"
echo "  blocks only java has: $(comm -23 "$out/$t.java.blocks" "$out/$t.rs.blocks" | cut -d' ' -f5- | tr '\n' ' '); other spaces and EXTERNAL: $(grep -c '^O ' "$out/$t.java.image" || true)"
echo "  java relocations (type status=count): $(awk '$1 == "R" { n[$3 " " $4]++ } END { for (k in n) printf "%s=%d; ", k, n[k] }' "$out/$t.java.image")"
echo "  ghidra-rs relocations not applied: $(sed -n 's/^U //p' "$out/$t.rs.image")"
for side in java rs; do
    rm "$out/$t.$side.B" "$out/$t.$side.S" "$out/$t.$side.D" "$out/$t.$side.blocks" "$out/$t.$side.rows"
done
