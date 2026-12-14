#!/bin/sh
# The import check of an ELF (docs/ports/ppc64.md): the program Java's ELF loader makes of it,
# without analysis (tools/ghidra/DumpElfImage.java; once, the output is kept: delete
# <name>.java-image to run Java again), against the image `Image::from_elf` makes of it
# (ghidra-rs/examples/elf_image.rs). Compared as sets of lines: the memory blocks, the entries
# of the EXTERNAL block, the functions, the symbols, and the bytes of the initialized blocks in
# rows of 16. Each side's sorted lines are left in <name>.java.<kind> and <name>.rs.<kind>, and
# the lines only one side has in <name>.only-java.<kind> and <name>.only-rs.<kind>.
#
# Usage: tools/elf-import-ppc64.sh <elf>
# Environment: GHIDRA, OUT (default rust/target/elf-import), PROJ and PROCESSOR as
# tools/aarch64-ref.sh; ELF_IMAGE (default the release build of the example:
# cargo build --release --example elf_image).
set -eu
here=$(cd "$(dirname "$0")" && pwd)
out=${OUT:-$(cd "$here/.." && pwd)/target/elf-import}
proj=${PROJ:-$out}
rs=${ELF_IMAGE:-$here/../target/release/examples/elf_image}
ghidra=${GHIDRA:-/opt/ghidra}
b=$1
t=$(basename "$b")
mkdir -p "$out"
if [ ! -s "$out/$t.java-image" ]; then
    mkdir -p "$proj/proj-$t"
    "$ghidra/support/analyzeHeadless" "$proj/proj-$t" p -import "$b" ${PROCESSOR:+-processor "$PROCESSOR"} -noanalysis \
        -scriptPath "$here/ghidra" -postScript DumpElfImage.java "$out/$t.java-image" >"$out/$t.java-image.log" 2>&1
    rm -r "${proj:?}/proj-${t:?}"
fi
"$rs" "$b" >"$out/$t.rs-image"
for kind in block ext func sym bytes; do
    case $kind in bytes) re='^[0-9a-f]*: ' ;; *) re="^$kind " ;; esac
    grep "$re" "$out/$t.java-image" | sort -u >"$out/$t.java.$kind"
    grep "$re" "$out/$t.rs-image" | sort -u >"$out/$t.rs.$kind"
    comm -23 "$out/$t.java.$kind" "$out/$t.rs.$kind" >"$out/$t.only-java.$kind"
    comm -13 "$out/$t.java.$kind" "$out/$t.rs.$kind" >"$out/$t.only-rs.$kind"
    echo "$t $kind: in both $(comm -12 "$out/$t.java.$kind" "$out/$t.rs.$kind" | wc -l), only java $(wc -l <"$out/$t.only-java.$kind"), only ghidra-rs $(wc -l <"$out/$t.only-rs.$kind")"
done
