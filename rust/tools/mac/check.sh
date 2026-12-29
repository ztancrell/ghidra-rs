#!/bin/bash
# check.sh <commit>: run on the Mac by run.sh, under its lock: fmt, clippy and all tests, on 14 of the 16
# threads. Every step sets `bad` if it fails; the last line is "MAC OK <commit>" only if none did.
# It prints the lowest CPU speed limit too: under 100% the Mac was hot.
export PATH=/usr/local/bin:$HOME/.cargo/bin:$PATH LC_ALL=C
J=$(cd "$(dirname "$0")" && pwd); R=~/ghidra-rs-wt/mac-check; o=$R/rust/target/mac; bad=0
fail() { echo "FAILED: $*"; bad=1; }
stop() { echo "FAILED: $*"; exit 1; }
# what two tests need, or they skip themselves: an ELF and objcopy (rawhex), the FID databases (fid)
export RAWHEX_ELF=~/ghidra-rs-wt/mac-samples/samples/ls OBJCOPY=/usr/local/opt/binutils/bin/objcopy
export GHIDRA_RS_FID=~/ghidra_12.2_PUBLIC/Ghidra/Features/FunctionID/data

cd "$R" && git checkout -qf --detach "$1" && git clean -qfd || stop "checkout of $1"
[ "$(git rev-parse HEAD)" = "$1" ] && s=$(git status --porcelain) && [ -z "$s" ] || stop "the tree is not $1"
# the specs of this commit's worktree, and no others
find Ghidra/Processors rust/processors -name '*.sla' -delete && cp -R "$J/sla/." . || stop "the .sla files"
rm -rf "$o"; mkdir -p "$o/t"; cd rust; echo "HEAD $(git rev-parse --short=10 HEAD)"; t0=$(date +%s)
( while :; do pmset -g therm | awk '/CPU_Speed_Limit/{print $3}'; sleep 5; done ) > "$o/therm" & th=$!
trap 'kill $th 2>/dev/null' EXIT

cargo fmt --check > "$o/fmt.out" 2>&1 && echo "fmt ok" || fail "fmt"
CARGO_TARGET_DIR=$R/rust/target/clippy cargo clippy --release --locked -j 4 --all-targets -- -D warnings \
    > "$o/clippy.out" 2>&1 & cl=$!
cargo test --release --locked --no-run -j 10 > "$o/build.out" 2>&1; b=$?
wait $cl && echo "clippy ok" || { fail "clippy"; grep -A12 '^error' "$o/clippy.out" | head -40; }
[ $b = 0 ] || { grep -A12 '^error' "$o/build.out" | head -40; stop "test build"; }
echo "built in $(( $(date +%s) - t0 )) s"

sed -n 's/^ *Executable .*(\(.*\))$/\1/p' "$o/build.out" > "$o/bins"; n=$(grep -c . "$o/bins")
cargo test --release --locked --doc > "$o/doc.out" 2>&1 & dt=$!
xargs -P 6 -n 1 bash "$J/one.sh" "$o/t" < "$o/bins" || fail "a test binary"
wait $dt && echo "doc tests ok" || fail "doc tests"
# a binary counts as run once it printed its result line
ran=$(grep -l '^test result: ok' "$o"/t/*.out | wc -l | tr -d ' ')
echo "test binaries: $ran of $n ok"; [ "$n" -gt 0 ] && [ "$ran" = "$n" ] || fail "not every test binary ran and passed"
cat "$o"/t/*.out "$o/doc.out" | awk '/^test result/ { p += $4; f += $6; i += $8 }
    END { print "tests: " p + 0 " passed, " f + 0 " failed, " i + 0 " ignored" }'
grep -h '^test .*FAILED\|panicked at' "$o"/t/*.out | sort -u | head -30
grep -hi 'skipped$\|^skipped' "$o"/t/*.out && fail "tests skipped themselves"
echo "lowest CPU speed limit $(sort -n "$o/therm" | head -1)%, $(( $(date +%s) - t0 )) s in all"
[ $bad = 0 ] && echo "MAC OK $1"
