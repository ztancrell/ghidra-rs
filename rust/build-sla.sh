#!/bin/sh
# Rebuild Ghidra's C++ SLEIGH compiler out of tree (in target/sleigh-build) and use it to
# compile x86-64.slaspec, x86.slaspec, MIPS's mips32le.slaspec, AARCH64.slaspec, AARCH64_AppleSilicon.slaspec (the language of an arm64 Mach-O file), PowerPC's ppc_32_be.slaspec and ARM8_le.slaspec into .sla files next to the specs, where
# Ghidra keeps them (*.sla is gitignored upstream). The upstream source tree is not modified.
# It also compiles the PSP's allegrex.slaspec (rust/processors/Allegrex, from ghidra-allegrex).
# And five specs that only the engine's tests read (docs/ports/sleigh-engine.md): Toy's
# toy_builder_be and toy_wsz_be, hexagon.slaspec, Atmel's avr8.slaspec and MIPS's mips64le.slaspec.
# JOBS (as ~/.claude/bin/heavy-run exports it) sets the parallel jobs; default: all cores.
set -e
here=$(cd "$(dirname "$0")" && pwd)
root="$here/.."
src="$root/Ghidra/Features/Decompiler/src/decompile/cpp"
proc="$root/Ghidra/Processors"
build="$here/target/sleigh-build"
mkdir -p "$build"
cp "$src"/*.cc "$src"/*.hh "$src"/*.h "$src"/*.y "$src"/*.l "$src"/Makefile "$build"/
# -o: use the checked-in bison/flex outputs instead of regenerating them
make -C "$build" -j"${JOBS:-$(nproc)}" -o xml.cc -o pcodeparse.cc -o slghparse.cc -o slghparse.hh -o slghscan.cc sleigh_opt
for spec in "$proc/x86/data/languages/x86-64" "$proc/x86/data/languages/x86" "$proc/MIPS/data/languages/mips32le" \
    "$proc/AARCH64/data/languages/AARCH64" "$proc/AARCH64/data/languages/AARCH64_AppleSilicon" "$proc/ARM/data/languages/ARM8_le" \
    "$proc/PowerPC/data/languages/ppc_32_be" \
    "$proc/Toy/data/languages/toy_builder_be" "$proc/Toy/data/languages/toy_wsz_be" \
    "$proc/Hexagon/data/languages/hexagon" "$proc/Atmel/data/languages/avr8" "$proc/MIPS/data/languages/mips64le" \
    "$here/processors/Allegrex/data/languages/allegrex"; do
    "$build/sleigh_opt" "$spec.slaspec" "$spec.sla"
    ls -l "$spec.sla"
done
