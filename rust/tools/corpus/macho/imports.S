// A library linked at 0 with 6,000 imports bound from __data (docs/ports/macho.md): a bound slot
// holds the number of an external location, and those numbers are addresses of its code here.
        .text
        .globl _f
        .p2align 2
_f:
#if __x86_64__
        callq *_slots(%rip)
        ret
// code nothing leads to but the numbers
        .rept 3000
        xorl %eax, %eax
        ret
        .endr
#else
        ret
        .rept 1500
        mov w0, #0
        ret
        .endr
#endif
        .data
        .p2align 3
        .globl _slots
_slots:
        .altmacro
        .macro slot n
        .quad _imp_\n
        .endm
        .set i, 10000
        .rept 6000
        slot %i
        .set i, i + 1
        .endr
