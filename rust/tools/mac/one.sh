#!/bin/bash
# one.sh <output folder> <test binary>: run on the Mac by check.sh: one test binary as cargo runs it, from
# the package folder, with the output of passing tests, so that one that skips itself shows
R=~/ghidra-rs-wt/mac-check; e=$2; case $e in /*) ;; *) e=$R/rust/$e ;; esac
cd $R/rust/ghidra-rs && RUST_TEST_THREADS=2 "$e" --show-output > "$1/$(basename "$e").out" 2>&1
