#!/bin/sh
# Builds the files with chained fixups of the Mach-O loader check (docs/ports/macho.md) into
# rust/target/macho, with the installed clang and ld64.lld, without a macOS SDK (libext.tbd):
#   fx-<arch>, fx32-<arch>, fx64-<arch>  executables, by the import format lld picks (plain, a
#                                        32-bit addend, a 64-bit addend)
#   fx-<arch>.dylib                      the same code as a library, linked at 0
#   fx-<arch>-gone                       fx-<arch> with other names in the imports than in the
#                                        symbol table: the loader has to make those symbols
#   weak-<arch>                          an executable with weak definitions, bound by name
#   imports-<arch>.dylib                 a library with more imports than its code has addresses
#   cs-<format>.dylib, ts.dylib          __TEXT,__chain_starts of a pointer format, and
#                                        __TEXT,__thread_starts (starts.s)
set -eu
here=$(cd "$(dirname "$0")" && pwd)
out=${OUT:-$here/../../../target/macho}
mkdir -p "$out"
cd "$out"
for a in x86_64 arm64; do
    link="ld64.lld -arch $a -platform_version macos 13.0 13.0"
    for v in fx: fx32:-DADDEND=0x1000 fx64:-DADDEND=0x123456789a; do
        n=${v%%:*}-$a
        # shellcheck disable=SC2086
        clang --target=$a-apple-macos13 -O1 ${v#*:} -c "$here/fixups.c" -o "$n.o"
        $link -fixup_chains -o "$n" "$n.o" "$here/libext.tbd"
    done
    $link -fixup_chains -dylib -install_name fx.dylib -o "fx-$a.dylib" "fx-$a.o" "$here/libext.tbd"
    cp "fx-$a" "fx-$a-gone"
    # the 20 names of the import table come before those of the symbol table
    grep -abo _miss_ "fx-$a" | head -20 | cut -d: -f1 | while read -r at; do
        printf _gone_ | dd of="fx-$a-gone" bs=1 seek="$at" conv=notrunc status=none
    done
done
for a in x86_64 arm64; do
    link="ld64.lld -arch $a -platform_version macos 13.0 13.0 -fixup_chains"
    clang --target=$a-apple-macos13 -O1 -c "$here/weak.c" -o weak.o
    $link -o "weak-$a" weak.o "$here/libext.tbd"
    clang --target=$a-apple-macos13 -c "$here/imports.S" -o imports.o
    $link -dylib -install_name imports.dylib -undefined dynamic_lookup -o "imports-$a.dylib" imports.o "$here/libext.tbd"
done
link="ld64.lld -arch arm64 -platform_version macos 13.0 13.0 -dylib -no_fixup_chains"
as="clang --target=arm64-apple-macos13 -x assembler-with-cpp"
for f in 1 2 4 6 8 9 10 12 13; do
    $as -DTHREAD=0 -DFORMAT=$f -c "$here/starts.s" -o cs.o
    $link -install_name cs.dylib -o "cs-$f.dylib" cs.o "$here/libext.tbd"
done
$as -DTHREAD=1 -c "$here/starts.s" -o ts.o
$link -install_name ts.dylib -o ts.dylib ts.o "$here/libext.tbd"
rm -f cs.o ts.o weak.o imports.o fx*.o
sha256sum fx* weak-* imports-* cs-* ts.dylib
