#!/bin/sh
# Rebuild Ghidra's C++ SLEIGH compiler out of tree (in target/sleigh-build) and use it to
# compile x86-64.slaspec, x86.slaspec, MIPS's mips32le.slaspec, mips32be.slaspec and mips64le.slaspec, AARCH64.slaspec, AARCH64_AppleSilicon.slaspec (the language of an arm64 Mach-O file), PowerPC's ppc_32_be.slaspec, ppc_64_isa_altivec_le.slaspec, ppc_64_isa_altivec_be.slaspec, ppc_64_le.slaspec, ppc_64_be.slaspec, ARM8_le.slaspec and RISC-V's riscv.lp64d.slaspec and riscv.ilp32d.slaspec into .sla files next to the specs, where
# Ghidra keeps them (*.sla is gitignored upstream). The upstream source tree is not modified.
# It also compiles the PSP's allegrex.slaspec (rust/processors/Allegrex, from ghidra-allegrex).
# And four specs that only the engine's tests read (docs/ports/sleigh-engine.md): Toy's
# toy_builder_be and toy_wsz_be, hexagon.slaspec and Atmel's avr8.slaspec; they read mips64le too.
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
for spec in "$proc/x86/data/languages/x86-64" "$proc/x86/data/languages/x86" "$proc/MIPS/data/languages/mips32le" "$proc/MIPS/data/languages/mips32be" "$proc/MIPS/data/languages/mips64le" \
    "$proc/AARCH64/data/languages/AARCH64" "$proc/AARCH64/data/languages/AARCH64_AppleSilicon" "$proc/ARM/data/languages/ARM8_le" \
    "$proc/PowerPC/data/languages/ppc_32_be" "$proc/PowerPC/data/languages/ppc_64_isa_altivec_le" \
    "$proc/PowerPC/data/languages/ppc_64_isa_altivec_be" \
    "$proc/PowerPC/data/languages/ppc_64_le" "$proc/PowerPC/data/languages/ppc_64_be" \
    "$proc/RISCV/data/languages/riscv.lp64d" "$proc/RISCV/data/languages/riscv.ilp32d" \
    "$proc/Toy/data/languages/toy_builder_be" "$proc/Toy/data/languages/toy_wsz_be" \
    "$proc/Hexagon/data/languages/hexagon" "$proc/Atmel/data/languages/avr8" \
    "$here/processors/Allegrex/data/languages/allegrex"; do
    "$build/sleigh_opt" "$spec.slaspec" "$spec.sla"
    ls -l "$spec.sla"
done
