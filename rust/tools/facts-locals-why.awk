# How the `func` records facts-diff.sh found different differ in purge and stack variables: counts
# per purge class, how the stack variables at negative offsets (the Stack analyzer's) and at the
# others (parameters) differ, and whether Java's body has a chunk more than 0x10000 from its entry
# (`far-chunk`: on mercs2 a SecuROM fragment FoldSlotFragments folded in). Needs gawk.
#   gawk [-v out=<per-record file>] -f facts-locals-why.awk <java.facts> <func.different>
BEGIN { FS = "\t" }
NR == FNR {
    if ($1 == "body") {
        far[$2] = 0; split($3, a, "-"); lo = strtonum("0x" a[1])
        for (i = 4; i <= NF; i++) {
            split($i, b, "-"); d = strtonum("0x" b[1]) - lo
            if (d < 0) d = -d
            if (d > 0x10000) far[$2] = 1
        }
    }
    next
}
function vars(x, neg,   s, m, o, z, r, v, n, i) {
    n = 0; s = x
    while (match(s, /space="stack" offset="0x[0-9a-f]+" size="[0-9]+"/)) {
        m = substr(s, RSTART, RLENGTH); s = substr(s, RSTART + RLENGTH)
        o = m; sub(/.*offset="0x/, "", o); sub(/".*/, "", o)
        z = m; sub(/.*size="/, "", z); sub(/"/, "", z)
        if ((strtonum("0x" o) >= 0x80000000) == neg) v[++n] = o ":" z
    }
    n = asort(v); r = ""
    for (i = 1; i <= n; i++) r = r " " v[i]
    return r
}
/^  ours: / { o = $0; next }
/^  java: / {
    j = $0
    po = match(o, /extrapop="[^"]*"/) ? substr(o, RSTART, RLENGTH) : ""
    pj = match(j, /extrapop="[^"]*"/) ? substr(j, RSTART, RLENGTH) : ""
    pc = (po == pj) ? "pop-equal" : (po ~ /unknown/) ? "pop-ours-unknown" : (pj ~ /unknown/) ? "pop-java-unknown" : "pop-value"
    a1 = vars(o, 1); b1 = vars(j, 1)
    lc = (a1 == b1) ? "locals-equal" : (a1 == "") ? "locals-java-only" : (b1 == "") ? "locals-ours-only" : "locals-differ"
    qc = (vars(o, 0) == vars(j, 0)) ? "params-equal" : "params-differ"
    k = pc " " lc " " qc " " (far[key] ? "far-chunk" : "near")
    c[k]++
    if (out != "") print key "\t" k "\tO" a1 "\tJ" b1 > out
    next
}
!/^  / { key = $1 }
END { for (k in c) printf "%6d %s\n", c[k], k }
