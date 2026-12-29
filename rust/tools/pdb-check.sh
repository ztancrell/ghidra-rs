#!/bin/bash
# pdb-check.sh <pdb>...: the records `ghidra-rs pdb` reads against `llvm-pdbutil dump`, field by field.
# Compared: every type and item record, the global, public and module symbols (the kind and size of each; the
# fields of functions, thunks, blocks, labels, data, publics, typedefs, constants, locals and references), the
# number of lines. Quotes, commas and brackets are dropped on both sides. Prints a line for each file.
# RS: the binary; OUT: where the two dumps go.
set -e -o pipefail
cd "$(dirname "$0")/.."
RS=${RS:-target/release/ghidra-rs}; OUT=${OUT:-target/w5-pdb/check}; mkdir -p "$OUT"; bad=0
plain() { tr -d "\`',[]" | sed -E 's/ +/ /g; s/ $//'; }

# one line for each record of llvm-pdbutil's dump: its table, its number, its text
records() {
    awk -f <(cat <<'X'
function flush() { if (rec != "") print rec; rec = "" }
/Types \(TPI/ { flush(); tag = "T" }
/Types \(IPI/ { flush(); tag = "I" }
/Global Symbols/ { flush(); tag = "G" }
/Public Symbols/ { flush(); tag = "P" }
/^ *Mod [0-9]+ \|/ { flush(); tag = "S" $2; next }
/^ *(0x[0-9A-F]+|[0-9]+) \| (LF|S)_/ {
    flush(); kind = $3; sub(/\| /, ""); rec = tag " " $0
    sym = kind ~ /^S_/
    keep = !sym || kind ~ /^S_(.PROC32|THUNK32|BLOCK32|LABEL32|.DATA32|.THREAD32|PUB32|UDT|CONSTANT|BPREL32|REGREL32|REGISTER|LOCAL|L?PROCREF|DATAREF)/
    if (sym && !keep) sub(/\].*/, "]", rec)
    next
}
rec != "" && /^      / {
    if (!keep) next
    if (sym) { sub(/ \(.*\)/, ""); sub(/`0x/, "0x"); sub(/, debug start.*/, "") }
    # an entry of a list, with the name of what it is
    if ($0 ~ /^ +(0x[0-9A-F]+|<no type>)( \([^)]*\))?: /) { sub(/<no type>/, "-"); sub(/:$/, "", $1); $0 = $1 }
    rec = rec " " $0
    next
}
/^$/ || /^ *[A-Z=]/ { flush() }
END { flush() }
X
)
}

# the names of the fields away
fields() {
    sed -E -f <(cat <<'X'
s/ +- (LF_|Method)/  \1/g
s/Method \[//g
s/(LF_ENUMERATE \[[^]]*) = /\1 /g
s/\[size = ([0-9]+)\]/\1/
s/<no type>/-/g
s/(0x[0-9A-F]{4}) \([^()]*\)/\1/g
s/options: .*, sizeof/ /
s/options: .*$//
s/calling conv = [a-z ]+, options = ([a-z |]+|None)//
s/opts = [^,]*,//
s/modifiers = .*//
s/# args = [0-9]+, //
s/,? *attrs = [a-z +]+/ /g
s/ (unique name|vtable|base list|field list|underlying type|size|index type|element type|ID|String): / /g
s/(# overloads|overload list|this type|return type|class type|param list|original type|this adjust|vftable offset|vbptr offset|vtable index|bit offset|# bits|parent scope|sum name = 0|code size|next = 0 *kind = thunk, size|flags = [a-z |]+)( ?= ?|,|$)/ /g
s/(\(| |\[)(name|[Tt]ype|referent|mode|kind|base|vbptr|parent|udt|file|line|module|end|addr|value|offset) ?= ?/ /g
X
) | sed -E 's/\)$//'
}

for pdb; do
    n=$(basename "$pdb" .pdb)
    "$RS" pdb "$pdb" "$OUT/$n.dump"
    grep -E '^(T|I|G|P|S[0-9]+) ' "$OUT/$n.dump" | plain > "$OUT/$n.ours"
    llvm-pdbutil dump -types -ids -globals -publics -symbols "$pdb" > "$OUT/$n.llvm"
    records < "$OUT/$n.llvm" | fields | plain > "$OUT/$n.theirs"
    d=$(diff "$OUT/$n.ours" "$OUT/$n.theirs" | grep -c '^[<>]' || true)
    ours=$(grep -c '^L' "$OUT/$n.dump" || true)
    llvm-pdbutil dump -l "$pdb" > "$OUT/$n.llvm-lines"
    theirs=$(grep -o 'line/addr entries = [0-9]*' "$OUT/$n.llvm-lines" | awk '{ s += $4 } END { print s + 0 }')
    echo "$n: $(wc -l < "$OUT/$n.ours") records, $(wc -l < "$OUT/$n.theirs") of llvm-pdbutil, $d lines differ; $ours and $theirs lines; $(grep '^# \(types\|symbols\)' "$OUT/$n.dump" | tr '\n' ' ')"
    [ "$d" = 0 ] && [ "$ours" = "$theirs" ] || bad=1
done
exit $bad
