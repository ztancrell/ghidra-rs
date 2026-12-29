#!/bin/sh
# The Function ID check of a 64-bit PE (docs/ports/fid64.md): what Java's Function ID analyzer
# left at each function (tools/ghidra/DumpFid.java, a post-script) against the example
# `fid_dump`, function by function:
#   same              both mark the function, Java has our name among the symbols at its entry
#                     and its plate comment begins with ours (the demangler adds a line to it)
#   different name / different comment / comment not derived here
#   only Java, only here: one side marks it. With the cause as far as the dumps show it: no
#                     function there on the other side, another body (the count of its addresses),
#                     another hash, or the same hash (then the children, the parents or the
#                     names differ: the K and P lines of the two dumps)
# and, of the functions and instructions both have, how many have the same body, the same hash
# and the same masks and operand objects for the hasher. The hash of Java's dump is of the
# program after analysis; Function ID ran before the analyzers that follow it.
# The differences are listed in <OUT>/<name>.diff and <OUT>/<name>.insns.diff.
# Java runs once and its dump is kept: delete <OUT>/<name>.java to run it again.
#
# Usage: tools/fid-ref.sh <pe>...        (absolute paths)
# Environment: GHIDRA (default /opt/ghidra; the reference is the 12.3 build), JAVA_HOME,
# FID_DUMP (default the release build of the example), GHIDRA_RS_SLA and GHIDRA_RS_FID as
# `ghidra-rs analyze` takes them, OUT (default rust/target/fid64), PROJ (default
# /proc/self/cwd, with OUT as the working directory: Ghidra refuses a project path with a
# component starting with `.`, as a worktree under .claude/ has).
set -eu
here=$(cd "$(dirname "$0")" && pwd)
out=${OUT:-$(cd "$here/.." && pwd)/target/fid64}
proj=${PROJ:-/proc/self/cwd}
dump=${FID_DUMP:-$here/../target/release/examples/fid_dump}
ghidra=${GHIDRA:-/opt/ghidra}
mkdir -p "$out"
cd "$out"
for b in "$@"; do
    t=$(basename "$b")
    if [ ! -s "$out/$t.java" ]; then
        mkdir -p "$(cd "$proj" && pwd -P)/proj-$t" # GNU mkdir -p changes directory on its way
        "$ghidra/support/analyzeHeadless" "$proj/proj-$t" p -import "$b" -scriptPath "$here/ghidra" \
            -postScript DumpFid.java "$out/$t.java" >"$out/$t.java.log" 2>&1 || true
        rm -rf "$out/proj-$t"
    fi
    if [ ! -s "$out/$t.java" ]; then
        echo "$t: Java made no dump: $(grep -m1 -i "error\|exception" "$out/$t.java.log")"
        continue
    fi
    "$dump" "$b" "$out/$t.rs" 2>"$out/$t.rs.log" || { echo "$t: fid_dump failed: $(tail -1 "$out/$t.rs.log")"; continue; }
    echo "$t (SHA-1 $(sha1sum "$b" | cut -c1-40)): $(tail -1 "$out/$t.rs.log")"
    awk -v diff="$out/$t.diff" '
        function rest(n,   s, i) { s = $n; for (i = n + 1; i <= NF; i++) s = s " " $i; return s }
        function text() { return substr($0, length($1) + length($2) + 3) }
        FNR == 1 { side++ }
        side == 1 && $1 == "F" { jf[$2] = 1; jbody[$2] = $4; jq[$2] = rest(5) }
        side == 1 && $1 == "B" && index($0, " Function ID Analyzer|") { jmark[$2] = 1 }
        side == 1 && $1 == "S" { js[$2, rest(5)] = 1 }
        side == 1 && $1 == "C" { jc[$2] = text() }
        side == 2 && $1 == "F" { rf[$2] = 1; rbody[$2] = $4; rq[$2] = rest(5) }
        side == 2 && $1 == "N" { rmark[$2] = 1; rname[$2] = rest(4) }
        side == 2 && $1 == "C" { rc[$2] = text() }
        END {
            printf "" > diff
            for (e in jf) { nj++; if (e in rf) { both++; body += jbody[e] == rbody[e]; hash += jq[e] == rq[e] } }
            for (e in rf) nr++
            for (e in jmark) { all[e] = 1; mj++ }
            for (e in rmark) { all[e] = 1; mr++ }
            for (e in all) {
                if ((e in jmark) && (e in rmark)) {
                    if (rname[e] != "" && !((e, rname[e]) in js)) k = "different name"
                    else if (!(e in rc)) k = "comment not derived here"
                    else if (index(jc[e], rc[e]) != 1) k = "different comment"
                    else k = "same"
                } else {
                    k = (e in jmark) ? "only Java" : "only here"
                    if (!(e in rf)) k = k ": no function here"
                    else if (!(e in jf)) k = k ": no function in Java"
                    else if (jbody[e] != rbody[e]) k = k ": another body"
                    else if (jq[e] != rq[e]) k = k ": another hash"
                    else k = k ": the same hash"
                }
                n[k]++
                if (k != "same") print e, k, (e in rmark ? rname[e] : "") >> diff
            }
            printf "  functions: java %d, ghidra-rs %d, both %d; of those the same body %d, the same hash %d\n", nj, nr, both, body, hash
            printf "  Function ID marks: java %d, ghidra-rs %d, same %d", mj, mr, n["same"]
            for (k in n) if (k != "same") printf "; %s %d", k, n[k]
            printf "\n"
        }' "$out/$t.java" "$out/$t.rs"
    awk -v diff="$out/$t.insns.diff" '
        # the line of an instruction without the operand type that only Java prints, an address
        # object without its value and an operand mask of no bits as none
        function norm(java,   n, seg, i, f, m, j, s) {
            n = split($0, seg, " [|] ")
            s = seg[1]
            for (i = 2; i <= n; i++) {
                m = split(seg[i], f, " ")
                s = s " | " (f[1] ~ /^0*$/ ? "-" : f[1])
                for (j = java ? 3 : 2; j <= m; j++) s = s " " (f[j] ~ /^A/ ? "A" : f[j])
            }
            return s
        }
        FNR == 1 { side++ }
        side == 1 { j[$1] = norm(1) }
        side == 2 && ($1 in j) { both++; r = norm(0); if (j[$1] == r) same++; else { print "java", j[$1] >> diff; print "here", r >> diff } }
        BEGIN { printf "" > diff }
        END { printf "  instructions both have: %d; the same for the hasher %d\n", both, same }
    ' "$out/$t.java.insns" "$out/$t.rs.insns"
    sort "$out/$t.diff" | sed "s/^/  /"
done
