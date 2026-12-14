#!/bin/bash
# The decompiler beyond mercs2 (rust/README.md, "Decompiler breadth"): `print C` of ghidra-rs
# against a reference on the same facts, per function of a committed sample, and the causes of
# what is not identical, ranked over every binary run. A measurement: it changes nothing.
#
#   breadth.sh draw <name> <binary> [n]   write tools/corpus/breadth-<name>.txt: n (default 300)
#                                         of the functions the binary's prelude maps with code,
#                                         or of LIST (a file of addresses) when set; GNU shuf with
#                                         a fixed --random-source (SEED, default 20261205), sorted
#   breadth.sh cxx <name> <binary>        the sample on decomp_dbg and on ghidra-rs, both with
#                                         ghidra-rs's own prelude (decomp-diff.sh)
#   breadth.sh java <name> <binary> <facts> <dir>
#                                         the sample on ghidra-rs with Java's facts against
#                                         Java's C, already captured as <dir>/<address>
#                                         (hatred-java-run.sh); no Java is started
#   breadth.sh rank                       the table and the ranked causes of every run under OUT
#
# A run writes OUT/<name>-<cxx|java>.res, one line per function: run, kind (identical, loud,
# silent, reffail), address, and for a miss its text. loud: ghidra-rs printed an error, panicked
# or timed out, and the text is that line. silent: both printed C, and the text is the first
# differing line of each. reffail: the reference did not finish; left out of the counts.
# `rank` reads only the .res files: a loud cause is the error line with its numbers and quoted
# names replaced, a silent cause is the class `silent_cause` below gives the first differing lines.
#
# Environment: OUT (default rust/target/breadth), JOBS (default 4), TIMEOUT (default 120), and
# decomp-diff.sh's and ghidra-diff.sh's (GHIDRA_RS, DECOMP, GHIDRA_RS_SLA).
set -e
rust=$(cd "$(dirname "$0")/.." && pwd)
OUT=${OUT:-$rust/target/breadth}
rs=${GHIDRA_RS:-$rust/target/release/ghidra-rs}
export JOBS=${JOBS:-4} TIMEOUT=${TIMEOUT:-120}
mkdir -p "$OUT"
cmd=$1 name=$2 bin=$3
corpus=$rust/tools/corpus/breadth-$name.txt
loudre='ERROR\|error:\|panicked\|has overflowed its stack\|^decomp-diff.sh: timed out'

prelude() {
    [ -s "$OUT/$name.prelude" ] || "$rs" analyze "$bin" --decomp-prelude "$OUT/$name.prelude" >/dev/null 2>"$OUT/$name.prelude.log"
}
addresses() { grep -v '^#' "$corpus" | awk 'NF { print $1 }'; }

case $cmd in
draw)
    n=${4:-300}
    if [ -n "$LIST" ]; then
        src=$LIST from="the addresses of $(basename "$LIST")"
    else
        prelude
        src=$OUT/$name.prelude from="the functions its prelude maps with code"
    fi
    all=$(awk '/^map function/ { if ($0 !~ /nocode/) print $3; next } /^0x/ { print $1 }' "$src")
    pick=$(shuf -n "$n" --random-source=<(yes "${SEED:-20261205}") <<<"$all" | sort)
    {
        echo "# breadth-$name: $(basename "$bin") ($(wc -c < "$bin" | tr -d ' ') bytes, cksum $(cksum < "$bin" | cut -d' ' -f1)), $(wc -l <<<"$pick" | tr -d " ") of $(wc -l <<<"$all" | tr -d ' '):"
        echo "# $from, drawn by rust/tools/breadth.sh draw (seed ${SEED:-20261205})"
        echo "$pick"
    } > "$corpus"
    echo "$corpus: $(addresses | wc -l | tr -d ' ') functions"
    ;;
cxx)
    prelude
    o=$OUT/$name-cxx
    BIN=$bin PRELUDE=$OUT/$name.prelude OUT=$o PRINT='print C' "$rust/tools/decomp-diff.sh" "$corpus" > "$o.diff" 2>&1 || true
    for a in $(addresses); do
        l=$(grep -m1 "^[a-z ]* $a[:,] " "$o.diff" || true)
        case $l in
        "reference failed"*) printf '%s\treffail\t%s\t%s\n' "$name-cxx" "$a" "${l#*: }" ;;
        "") printf '%s\tidentical\t%s\n' "$name-cxx" "$a" ;;
        *)
            if grep -q "$loudre" "$o/rust/$a"; then
                printf '%s\tloud\t%s\t%s\n' "$name-cxx" "$a" "$(grep -m1 "$loudre" "$o/rust/$a" | cut -c1-200)"
            else
                printf '%s\tsilent\t%s\t%s\n' "$name-cxx" "$a" "$(cut -c1-300 <<<"${l#*, }")"
            fi ;;
        esac
    done > "$o.res"
    grep -E 'reference ran|identical' "$o.diff"
    ;;
java)
    facts=$4 dir=$5
    prelude
    o=$OUT/$name-java
    # ghidra-diff.sh looks for Java's C under GHIDRA_REF/java/<corpus name>/
    mkdir -p "$o-ref/java"
    ln -sfn "$dir" "$o-ref/java/breadth-$name"
    GHIDRA_REF=$o-ref BIN=$bin FACTS=$facts PRELUDE=$OUT/$name.prelude OUT=$o "$rust/tools/ghidra-diff.sh" "$corpus" | tee "$o.out"
    body() { awk 'NF { for (; b > 0; b--) print ""; print; s = 1; next } s { b++ }' "$1"; }
    for a in $(addresses); do
        l=$(grep -m1 "^[a-z ]* $a\(:\|\$\)" "$o/breadth-$name.miss" || true)
        case $l in
        "java failed"*) printf '%s\treffail\t%s\t%s\n' "$name-java" "$a" "${l#*: }" ;;
        "") printf '%s\tidentical\t%s\n' "$name-java" "$a" ;;
        loud*)
            t=${l#*: }
            [ -n "$t" ] || t=$(grep -v '^init> ' "$o/con/$a.log" | tail -1 | cut -c1-200)
            printf '%s\tloud\t%s\t%s\n' "$name-java" "$a" "${t:-no print C, no error line (timed out or killed)}" ;;
        *)
            d=$(diff <(body "$dir/$a") <(sed -n '/^init> print C/,/^init> quit/p' "$o/con/$a.log" | sed '1d;$d' | body /dev/stdin) || true)
            printf '%s\tsilent\t%s\tline %s: ref: %s | rust: %s\n' "$name-java" "$a" "$(head -1 <<<"$d" | grep -o '^[0-9]*')" \
                "$(grep -m1 '^<' <<<"$d" | cut -c3-140)" "$(grep -m1 '^>' <<<"$d" | cut -c3-140)" ;;
        esac
    done > "$o.res"
    ;;
rank)
    cat "$OUT"/*.res | awk -F'\t' '
        # the class of a silent difference, from the first differing line of each side
        function silent_cause(t,    r, u, a, b) {
            r = t; sub(/^line [0-9]*: ref: /, "", r); u = r
            sub(/ \| rust: .*$/, "", r); sub(/^.* \| rust: /, "", u)
            if (r ~ /WARNING|^ *\/[\/*]/ || u ~ /WARNING|^ *\/[\/*]/) return "a warning or comment line differs or is missing"
            if (t ~ /^line 1: / || (r ~ /\)$/ && u ~ /\)$/ && r !~ /[;=]/ && r ~ /^[A-Za-z_]/)) return "the function header (return type, name, parameters) differs"
            if (r == "" || u == "") return "one side has lines the other lacks (first difference is an added or missing line)"
            a = r; b = u
            gsub(/[a-z]+Var[0-9]+|[a-zA-Z]*Stack_?[0-9a-fx]+|local_[0-9a-f]+|param_[0-9]+|in_[A-Za-z0-9_]+|extraout_[A-Za-z0-9_]+|unaff_[A-Za-z0-9_]+/, "V", a)
            gsub(/[a-z]+Var[0-9]+|[a-zA-Z]*Stack_?[0-9a-fx]+|local_[0-9a-f]+|param_[0-9]+|in_[A-Za-z0-9_]+|extraout_[A-Za-z0-9_]+|unaff_[A-Za-z0-9_]+/, "V", b)
            if (r ~ /^ +[A-Za-z_][A-Za-z0-9_ :<>,*]* \**[A-Za-z_][A-Za-z0-9_]*( *\[[0-9]+\])*;$/ || u ~ /^ +[A-Za-z_][A-Za-z0-9_ :<>,*]* \**[A-Za-z_][A-Za-z0-9_]*( *\[[0-9]+\])*;$/)
                return (a == b) ? "a local declaration: same type, another variable name or storage" : "a local declaration: another type, or a variable more or less"
            if (a == b) return "a statement equal but for the names of its variables"
            gsub(/\([A-Za-z_][A-Za-z0-9_ :<>]*\**\)/, "", a); gsub(/\([A-Za-z_][A-Za-z0-9_ :<>]*\**\)/, "", b)
            if (a == b) return "a statement equal but for a cast"
            if ((r ~ /^ *(if|while|do|for|switch|else|goto|break|case|return)/) || (u ~ /^ *(if|while|do|for|switch|else|goto|break|case|return)/)) return "control flow: another condition, loop, branch or return statement"
            if (r ~ /\(.*\);$/ && u ~ /\(.*\);$/ && r !~ / = / && u !~ / = /) return "a call statement: other arguments or target"
            return "an assignment or expression statement differs"
        }
        function loud_cause(t) {
            gsub(/0x[0-9a-fA-F]+/, "N", t); gsub(/[0-9]+/, "N", t)
            gsub(/`[^`]*`/, "`..`", t); gsub(/"[^"]*"/, "\"..\"", t); gsub(/\047[^\047]*\047/, "\047..\047", t)
            sub(/^.*(Low-level ERROR|Execution error|error): */, "", t)
            sub(/ (in|into) [^,]*, a symbol/, " in .., a symbol", t); sub(/function .*: the /, "function ..: the ", t)
            return substr(t, 1, 110)
        }
        {
            run[$1] = 1; k[$1, $2]++
            if ($2 == "loud") c = "loud: " loud_cause($4)
            else if ($2 == "silent") c = "silent: " silent_cause($4)
            else next
            n[c]++; per[c, $1]++
            if (!(c in ex)) ex[c] = $1 " " $3
        }
        END {
            print "| run | sample | reference ran | identical | loud | silent |"
            print "|---|---|---|---|---|---|"
            for (r in run) {
                f = k[r, "identical"] + k[r, "loud"] + k[r, "silent"]
                printf "| %s | %d | %d | %d | %d | %d |\n", r, f + k[r, "reffail"], f, k[r, "identical"], k[r, "loud"], k[r, "silent"] | "sort"
            }
            close("sort")
            print ""
            for (c in n) {
                s = ""
                for (r in run) if (per[c, r]) s = s " " r " " per[c, r] ","
                sub(/,$/, "", s)
                printf "%d\t%s\t(%s)\texample %s\n", n[c], c, substr(s, 2), ex[c] | "sort -t\"\t\" -k1,1nr -k2,2"
            }
        }'
    ;;
*)
    sed -n '2,/^set -e/p' "$0" | sed '$d' >&2
    exit 1
    ;;
esac
