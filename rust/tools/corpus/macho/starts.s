// Chains found through a section, no load command (docs/ports/macho.md): built with -DTHREAD=0
// for __TEXT,__chain_starts (pointer format FORMAT) and -DTHREAD=1 for __TEXT,__thread_starts.
// The entries are written by hand, a dylib linked at 0: offset, file offset and address agree.
        .text
        .globl _f
_f:     ret
#if THREAD
        .section __TEXT,__thread_starts
        .long 1                         // steps of 8 bytes
        .long _chain - ___dso_handle
        .long _second - ___dso_handle
        .long 0xffffffff
#else
        .section __TEXT,__chain_starts
        .p2align 2
        .long FORMAT, 2
        .long _chain - ___dso_handle
        .long _second - ___dso_handle
#endif
        .data
        .p2align 3
        .globl _chain, _second
#define NEXT(n) ((n) << 51)
_chain: .quad 0x1000 + NEXT(2)          // a plain pointer, the next entry 2 steps on
        .quad 0x1111111111111111        // 1 step of 8
        .quad 0x8000000000000f00 + NEXT(2) + (0xabcd << 32) // authenticated in arm64e
        .quad 0x2222222222222222
        .quad 0x0000040000000f08        // the last one, its bit 42 set
_second: .quad 0x0004000000000f10
