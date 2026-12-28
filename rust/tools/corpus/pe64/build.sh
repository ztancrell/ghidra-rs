#!/bin/sh
# The MinGW samples of the 64-bit PE check (docs/ports/pe64.md): a program and a DLL of
# x86_64-w64-mingw32-gcc, built into rust/target/pe64 (or $1).
set -eu
here=$(cd "$(dirname "$0")" && pwd)
out=${1:-$here/../../../target/pe64}
mkdir -p "$out"
x86_64-w64-mingw32-gcc -O2 -o "$out/hello-mingw.exe" "$here/hello.c"
x86_64-w64-mingw32-gcc -O2 -shared -o "$out/shapes-mingw.dll" "$here/shapes.c"
