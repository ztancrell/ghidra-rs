#!/bin/sh
# The Function Start Search check (docs/ports/start-search.md): the functions `ghidra-rs analyze
# --purges` finds on each sample against the ones Java 12.3 found (DumpPurges.java, kept by
# tools/aarch64-ref.sh, arm-ref.sh, mips-elf-ref.sh, elf64-ref.sh and ghidra-plain-ref.sh): the
# entries in both, only Java's and only ghidra-rs's. Java's functions in its EXTERNAL block are
# left out, as in those scripts.
#
# Usage: tools/start-search-check.sh <ghidra-rs binary> <out dir> [sample name ...]
# Environment: REF (default rust/target): where the samples and Java's results are; MERCS2:
# the 32-bit PE (default: left out).
set -eu
export LC_ALL=C
here=$(cd "$(dirname "$0")" && pwd)
rs=$1
out=$2
shift 2
ref=${REF:-$(cd "$here/.." && pwd)/target}
mkdir -p "$out"
one() {
    name=$1 bin=$2 java=$3
    [ -s "$bin" ] && [ -s "$java" ] || { echo "$name: missing $bin or $java"; return; }
    start=$(date +%s.%N)
    "$rs" analyze "$bin" --purges "$out/$name.rs" 2>"$out/$name.rs.log" >/dev/null || { echo "$name: analyze failed"; return; }
    secs=$(echo "$(date +%s.%N) $start" | awk '{ printf "%.1f", $1 - $2 }')
    set -- 0 0
    [ -s "$java.import" ] && set -- $(awk '$1 == "block" && $4 == "EXTERNAL" { print $2, $3 }' "$java.import") 0 0
    awk -v lo="$1" -v hi="$2" '{ gsub(/ram:/, "") } lo == "0" && $3 ~ /^EXTERNAL:/ { next }
        lo != "0" && ($1 "") >= lo && ($1 "") <= hi { next } { print $1 }' "$java" | sort -u >"$out/$name.java.e"
    cut -d' ' -f1 "$out/$name.rs" | sort -u >"$out/$name.rs.e"
    comm -23 "$out/$name.java.e" "$out/$name.rs.e" >"$out/$name.only-java"
    comm -13 "$out/$name.java.e" "$out/$name.rs.e" >"$out/$name.only-rs"
    echo "$name: java $(wc -l <"$out/$name.java.e"), both $(comm -12 "$out/$name.java.e" "$out/$name.rs.e" | wc -l), only java $(wc -l <"$out/$name.only-java"), only ghidra-rs $(wc -l <"$out/$name.only-rs"), ${secs}s"
    rm -f "$out/$name.java.e" "$out/$name.rs.e"
}
want() { [ -z "$only" ] || echo " $only " | grep -q " $1 "; }
only="$*"
while read -r name bin java; do
    want "$name" && one "$name" "$ref/$bin" "$ref/$java"
done <<EOF2
aarch64-ls corpus-arm64/x/usr/bin/ls aarch64-ref/ls.java
arm-ls corpus-armhf/x/usr/bin/ls arm-trace/ls.java
ppc-ls corpus-ppc/x/usr/bin/ls ppc-ref/ls.java
ppc64-ls corpus-ppc64/x/usr/bin/ls ppc64-ref/be/ls.java
ppc64el-ls corpus-ppc64el/x/usr/bin/ls ppc64-ref/le/ls.java
riscv64-ls corpus-riscv64/x/usr/bin/ls riscv-ref/ls.java
riscv-hello-go riscv/hello-go riscv-ref/hello-go.java
riscv-t32 riscv/t32.so riscv-ref/t32.so.java
riscv-t64 riscv/t64.so riscv-ref/t64.so.java
mips-ls corpus-mips/mips/bin/ls mips-elf-ref/mips/ls.java
mipsel-ls corpus-mips/mipsel/bin/ls mips-elf-ref/mipsel/ls.java
mips64el-ls corpus-mips/mips64el/bin/ls mips-elf-ref/mips64el/ls.java
x64-t1 elf64/t1 elf64/t1.java
x64-t1-cet elf64/t1-cet elf64/t1-cet.java
x64-t1-pie elf64/t1-pie elf64/t1-pie.java
x64-t2 elf64/t2 elf64/t2.java
x64-t2-cet elf64/t2-cet elf64/t2-cet.java
x64-t2-pie elf64/t2-pie elf64/t2-pie.java
EOF2
if [ -n "${MERCS2:-}" ] && want mercs2; then
    one mercs2 "$MERCS2" "$ref/ghidra-ref-plain/purges.txt"
fi
