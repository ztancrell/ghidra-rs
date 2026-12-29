#!/bin/bash
# run.sh <worktree>: fmt, clippy and every test of the worktree's HEAD on the MacBook (`ssh mbp`), one
# job at a time: a second one waits. Needs a clean tree with its .sla files (rust/build-sla.sh). Prints
# a summary, also kept in the worktree's rust/target/mac; ends with "ALL PASSED <commit>" and exit 0
# only if everything ran and passed.
# Once per Mac: a clone of this repository in ~/ghidra-rs-wt/mac-check, used by this script alone (it is
# cleaned at every run), and what check.sh names for the two tests that need files from outside.
# lean: a .sla compiled before its .slaspec or .sinc changed is not noticed, as in a run on the desktop.
# Upgrade: build-sla.sh records a hash of the sources it compiled, checked here
set -e -o pipefail
W=$(cd "$1" && pwd); T=$(cd "$(dirname "$0")" && pwd); D=ghidra-rs-wt
h=$(git -C "$W" rev-parse HEAD); o=$W/rust/target/mac/${h:0:10}.out; job=$D/mac-jobs/$h.$$
s=$(git -C "$W" status --porcelain)
[ -z "$s" ] || { echo "uncommitted changes in $W: commit first"; exit 1; }
# the specs build-sla.sh compiles must all be there: a missing one would not be noticed on the Mac
want=$(grep -oE '\$(proc|here)/[A-Za-z0-9_./-]+/data/languages/[A-Za-z0-9_.-]+' "$W/rust/build-sla.sh" |
    sed 's#^\$proc#Ghidra/Processors#; s#^\$here#rust#')
[ -n "$want" ] || { echo "no specs found in rust/build-sla.sh"; exit 1; }
for f in $want; do [ -s "$W/$f.sla" ] || { echo "$f.sla is missing: run rust/build-sla.sh first"; exit 1; }; done
mkdir -p "$W/rust/target/mac"
git -C "$W" push -q --no-verify "mbp:$D/mac-check" "$h:refs/heads/job/$h"
ssh -o BatchMode=yes mbp "mkdir -p $job/sla"
(cd "$W" && find Ghidra/Processors rust/processors -name '*.sla' | rsync -aL --files-from=- ./ "mbp:$job/sla/")
rsync -a "$T/check.sh" "$T/one.sh" "mbp:$job/"
ssh -o BatchMode=yes -o ServerAliveInterval=30 mbp \
    "lockf -k ~/$D/mac.lock caffeinate -i bash ~/$job/check.sh $h; r=\$?; rm -rf ~/$job; exit \$r" | tee "$o" ||
    { echo "NOT PASSED ${h:0:10}"; exit 1; }
[ "$(tail -1 "$o")" = "MAC OK $h" ] || { echo "NOT PASSED ${h:0:10}: the run did not end"; exit 1; }
echo "ALL PASSED ${h:0:10}"
