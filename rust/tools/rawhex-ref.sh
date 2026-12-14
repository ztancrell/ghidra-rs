#!/bin/sh
# The check of the raw and hex loaders (docs/ports/raw-hex.md): an ELF as `objcopy -O binary`,
# `-O ihex` and `-O srec` write it, loaded by Java's BinaryLoader (at the address of the file's
# first byte), IntelHexLoader and MotorolaHexLoader (once, the output is kept: delete
# <name>.<bin|hex|srec>.java.blocks to run Java again) and by `ghidra-rs analyze`. Compared: the
# memory blocks (name, start, size, permissions, a hash of the bytes) and the loader's symbols
# (tools/ghidra/DumpBlocks.java before Java's analyzers run, `--blocks`). Counted: the functions
# of each (DumpPurges.java after Java's plain auto-analysis, `--purges`).
#
# Usage: tools/rawhex-ref.sh <elf> <language id> [<compiler spec id>]
# The compiler spec id is Java's `-cspec` (ghidra-rs has one compiler spec per language, the
# registry's: `gcc` for x86:LE:64:default).
# Environment: GHIDRA, JAVA_HOME, GHIDRA_RS and PROJ as tools/aarch64-ref.sh; OUT (default
# rust/target/rawhex-ref); OBJCOPY (default objcopy; llvm-objcopy converts an ELF of a machine
# the system's binutils do not know); HEXBASE (hex, default 0): the base address of the two hex
# files, `--loader-baseAddr` (the raw binary's is always the address of its first byte). The
# outputs are named after the ELF alone: another HEXBASE or machine takes another OUT.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
out=${OUT:-$(cd "$here/.." && pwd)/target/rawhex-ref}
proj=${PROJ:-$out}
rs=${GHIDRA_RS:-$here/../target/release/ghidra-rs}
ghidra=${GHIDRA:-/opt/ghidra}
objcopy=${OBJCOPY:-objcopy}
elf=$1
lang=$2
cspec=${3:-}
t=$(basename "$elf")
mkdir -p "$out"
"$objcopy" -O binary "$elf" "$out/$t.bin"
"$objcopy" -O ihex "$elf" "$out/$t.hex"
"$objcopy" -O srec "$elf" "$out/$t.srec"
# the address of the first byte of the binary file: the lowest allocated section with file bytes
base=$(readelf -SW "$elf" | sed -n 's/^ *\[ *[0-9]*\] *//p' |
    awk '$2 != "NOBITS" && $7 ~ /A/ && $5 !~ /^0+$/ { print $3 }' | sort | head -1)

# The raw binary, by Java's headless import.
if [ ! -s "$out/$t.bin.java.blocks" ]; then
    mkdir -p "$proj/proj-$t-bin"
    "$ghidra/support/analyzeHeadless" "$proj/proj-$t-bin" p -import "$out/$t.bin" -loader BinaryLoader \
        -loader-baseAddr "0x$base" -processor "$lang" ${cspec:+-cspec "$cspec"} -scriptPath "$here/ghidra" \
        -preScript DumpBlocks.java "$out/$t.bin.java.blocks" \
        -postScript DumpPurges.java "$out/$t.bin.java" >"$out/$t.bin.java.log" 2>&1 || true
    rm -r "$proj/proj-$t-bin"
fi

# A hex file. Java 12.3's import refuses both formats ("Options are not valid for
# IntelHexLoader: Invalid base address"), so tools/ghidra/ImportHex.java calls the loader class
# from a script, as the pre-script of a throwaway import (the same file as raw bytes).
# import_hex <suffix> <loader class>
import_hex() {
    f=$1
    [ -s "$out/$t.$f.java.blocks" ] && return 0
    mkdir -p "$proj/proj-$t-$f"
    "$ghidra/support/analyzeHeadless" "$proj/proj-$t-$f" p -import "$out/$t.$f" -loader BinaryLoader \
        -processor "$lang" ${cspec:+-cspec "$cspec"} -noanalysis -scriptPath "$here/ghidra" \
        -preScript ImportHex.java "$out/$t.$f" "$2" "$lang" "${cspec:-default}" "${HEXBASE:-0}" \
        "$out/$t.$f.java.blocks" "$out/$t.$f.java" >"$out/$t.$f.java.log" 2>&1 || true
    rm -r "$proj/proj-$t-$f"
}
import_hex hex IntelHexLoader
import_hex srec MotorolaHexLoader

for f in bin hex srec; do
    case $f in
    bin) set -- --loader-baseAddr "0x$base" ;;
    *) set -- ${HEXBASE:+--loader-baseAddr "$HEXBASE"} ;;
    esac
    if [ ! -s "$out/$t.$f.java.blocks" ]; then
        echo "$t.$f: Java loaded nothing, see $out/$t.$f.java.log"
        continue
    fi
    "$rs" analyze "$out/$t.$f" --processor "$lang" "$@" --blocks "$out/$t.$f.rs.blocks" \
        --purges "$out/$t.$f.rs" 2>"$out/$t.$f.rs.log" >/dev/null
    sort "$out/$t.$f.java.blocks" >"$out/$t.$f.java.n"
    sort "$out/$t.$f.rs.blocks" >"$out/$t.$f.rs.n"
    echo "$t.$f: blocks java $(grep -c '^block ' "$out/$t.$f.java.n"), ghidra-rs $(grep -c '^block ' "$out/$t.$f.rs.n"); symbols java $(grep -c '^symbol ' "$out/$t.$f.java.n"), ghidra-rs $(grep -c '^symbol ' "$out/$t.$f.rs.n"); lines in both $(comm -12 "$out/$t.$f.java.n" "$out/$t.$f.rs.n" | wc -l), only java $(comm -23 "$out/$t.$f.java.n" "$out/$t.$f.rs.n" | wc -l), only ghidra-rs $(comm -13 "$out/$t.$f.java.n" "$out/$t.$f.rs.n" | wc -l); functions: java $(wc -l <"$out/$t.$f.java"), ghidra-rs $(wc -l <"$out/$t.$f.rs")"
done
