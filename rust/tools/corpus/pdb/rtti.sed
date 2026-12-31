# On the assembly of rtti.cpp: what no C++ source says (see there).
/section.*"??_7Root@shape@@6B@"/s/\.rdata/.rdata$b/
/section.*"??_7Last@@6B@"/s/\.rdata/.rdata$x/
# `before` ends after its first word
/^_\?before:/,/^$/{
/\.\(long\|quad\).*4/d
}
# the symbols on type descriptors
/\.sec\(rel32\|idx\).*\b_\?typed\b/s/\b_\?typed\b/"??_R0?AULast@@@8"/
/\.sec\(rel32\|idx\).*\b_\?ticked\b/s/\b_\?ticked\b/"??_R0?AUSide@shape@@@8"/
/\.asciz.*"ticked"/s/ticked/shape::Side `RTTI Type Descriptor'/
/\.sec\(rel32\|idx\).*\b_\?nested\b/s/\b_\?nested\b/"??_R0?AURoot@shape@@@8"/
/\.asciz.*"nested"/s/nested/shape::Root::`RTTI Type Descriptor'/
/\.sec\(rel32\|idx\).*\b_\?tabled\b/s/\b_\?tabled\b/"??_7Side@shape@@6B@"/
/\.asciz.*"tabled"/s/tabled/shape::Side::`vftable'/
# no public symbols for these
/section.*"??_R0?AURoot@shape@@@8"/s/,discard.*//
/globl.*"??_R0?AURoot@shape@@@8"/d
/section.*"??_R0?AUSide@shape@@@8"/s/,discard.*//
/globl.*"??_R0?AUSide@shape@@@8"/d
# a C name beside the mangled one, and a C name alone
$a\
.globl _beside\
_beside = "??_R4Box@shape@@6BRoot@1@@"\
.globl _alone\
_alone = "??_R2Last@@8"
/section.*"??_R2Last@@8"/s/,discard.*//
/globl.*"??_R2Last@@8"/d
