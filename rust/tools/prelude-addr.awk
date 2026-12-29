# The addresses of a decompiler prelude (`analyze --decomp-prelude`), whatever width they are
# written in. They are handled as text: awk's numbers are doubles, exact only to 2^53.
#
#   awk -v a=<0x address> -f prelude-addr.awk <prelude>
#       the name `load function` takes for the function mapped there: its own, or for an unnamed
#       one `func_` and the address as AddrSpace::printRaw writes it (space.cc:219; `raw_addr` in
#       decomp/printc.rs): 8 digits below 4 GB, then 12, from 2^48 on 16. Nothing when none is mapped
#   awk -v list=1 -f prelude-addr.awk <prelude or file of addresses>
#       the functions mapped with code, or the addresses, as 0x%08x: the form of the corpus files
#       and of the Java captures (ghidra/DecompileRef.java)
function digits(t) { t = tolower(t); sub(/^0x/, "", t); sub(/^0+/, "", t); return t }
function pad(d, w) { while (length(d) < w) d = "0" d; return "0x" d }
BEGIN { k = digits(a) }
list && /^map function/ { if ($0 !~ /nocode/) print pad(digits($3), 8); next }
list && /^0x/ { print pad(digits($1), 8) }
list { next }
$1 == "map" && $2 == "function" && digits($3) == k {
    n = ($4 == "" || $4 == "nocode") ? "func_" pad(k, length(k) <= 8 ? 8 : length(k) <= 12 ? 12 : 16) : $4
}
END { if (n != "") print n }
