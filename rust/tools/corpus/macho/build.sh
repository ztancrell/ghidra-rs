#!/bin/sh
# Builds the samples of the Mach-O loader check (docs/ports/macho.md) into rust/target/macho:
# Go executables for darwin/amd64 and darwin/arm64 (without the commit of this repository in
# their build info, so they do not change with it), clang objects for x86-64 and arm64, and two
# universal files of the objects, one per order of the slices. llvm-lipo puts arm64 last
# whatever the order it is given, so the arm64-first file is the other with the two entries of
# its fat header swapped.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
out=${OUT:-$here/../../../target/macho}
mkdir -p "$out"
for a in amd64 arm64; do
    (cd "$here" && GOOS=darwin GOARCH=$a CGO_ENABLED=0 go build -trimpath -buildvcs=false -o "$out/hello-$a" .)
done
for t in x86_64 arm64; do
    clang --target=$t-apple-macos -O1 -c "$here/t.c" -o "$out/t-$t.o"
done
x="$out/t-fat-x86first.o"
llvm-lipo -create "$out/t-x86_64.o" "$out/t-arm64.o" -output "$x"
{ head -c 8 "$x"; tail -c +29 "$x" | head -c 20; tail -c +9 "$x" | head -c 20; tail -c +49 "$x"; } >"$out/t-fat-armfirst.o"
sha256sum "$out"/hello-amd64 "$out"/hello-arm64 "$out"/t-*.o
