#!/bin/bash
# The PDB samples: the programs of tools/corpus/pdb built with clang and lld-link, each with its
# PDB beside it (docs/ports/pdb.md). No Microsoft tool made them. The files do not depend on where the tree is.
#
#   pdb-samples.sh         writes rust/target/w5-pdb/samples/<name>.exe and <name>.pdb
#
#   OUT   another directory
# Names: c1 (C, two modules), cc1 (C++), cc2 (C++, two modules); -o: optimized; -64: x86-64.
# rtti, rtti-64: C++ with RTTI; rtti.sed moves symbols of its assembly onto RTTI data (pdb.md "With RTTI").
set -e
here=$(cd "$(dirname "$0")" && pwd)
out=${OUT:-$here/../target/w5-pdb/samples}
mkdir -p "$out"
out=$(cd "$out" && pwd); src=$here/corpus/pdb; cd "$out"
for arch in i686 x86_64; do
    for opt in O0 O2; do
        t=
        [ $opt = O2 ] && t=-o
        [ $arch = x86_64 ] && t=$t-64
        flags=(--target=$arch-pc-windows-msvc19.40 -g -gcodeview -$opt -fno-stack-protector -ffreestanding -fms-extensions
            "-ffile-prefix-map=$src=src" -fdebug-compilation-dir=. -gno-codeview-command-line)
        [ $opt = O2 ] && flags+=(-fno-builtin)
        clang "${flags[@]}" -c "$src/c1a.c" -o "c1a$t.obj"
        clang "${flags[@]}" -c "$src/c1b.c" -o "c1b$t.obj"
        clang++ "${flags[@]}" -fno-exceptions -fno-rtti -fno-threadsafe-statics -c "$src/cc1.cpp" -o "cc1$t.obj"
        for m in a b; do
            clang++ "${flags[@]}" -fno-exceptions -fno-rtti -fno-threadsafe-statics -c "$src/cc2$m.cpp" -o "cc2$m$t.obj"
        done
        link=(lld-link /nologo /debug /entry:start /subsystem:console /nodefaultlib /opt:noref /opt:noicf
            /Brepro /pdbsourcepath:/src /pdbaltpath:%_PDB%)
        "${link[@]}" "/out:c1$t.exe" "/pdb:c1$t.pdb" "c1a$t.obj" "c1b$t.obj"
        "${link[@]}" "/out:cc1$t.exe" "/pdb:cc1$t.pdb" "cc1$t.obj"
        "${link[@]}" "/out:cc2$t.exe" "/pdb:cc2$t.pdb" "cc2a$t.obj" "cc2b$t.obj"
        rm -f ./*.obj
    done
done

for arch in i686 x86_64; do
    t=
    [ $arch = x86_64 ] && t=-64
    target=--target=$arch-pc-windows-msvc19.40
    flags=($target -g -gcodeview -O0 -fno-stack-protector -ffreestanding -fms-extensions
        "-ffile-prefix-map=$src=src" -fdebug-compilation-dir=. -gno-codeview-command-line -fno-exceptions)
    clang++ "${flags[@]}" -S "$src/rtti.cpp" -o rtti.s0
    sed -f "$src/rtti.sed" rtti.s0 > rtti.s
    # a C name has no `_` before it in 64 bits
    [ $arch = i686 ] || sed -i -e 's/^\.globl _\(beside\|alone\)$/.globl \1/' -e 's/^_\(beside\|alone\) =/\1 =/' rtti.s
    clang++ $target -c rtti.s -o rtti.obj
    clang++ "${flags[@]}" -fno-rtti -c "$src/rttib.cpp" -o rttib.obj
    "${link[@]}" "/out:rtti$t.exe" "/pdb:rtti$t.pdb" rtti.obj rttib.obj
    rm -f rtti.s0 rtti.s rtti.obj rttib.obj
done
