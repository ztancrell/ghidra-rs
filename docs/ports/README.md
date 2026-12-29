# Port notes

One file per ported item of the breadth work (`../../DESIGN.md`, Decided, 2026-12-14): a
processor, a loader or an analyzer. The file is `<item>.md`, named after the item
(`m68k.md`, `macho-loader.md`).

A file holds, for its item:

- what was ported, and from which Java or C++ sources;
- how it is wired: the registry entry (`rust/ghidra-rs/src/lang/`) and the files it added;
- the measurements with their commands and counts: decoding and p-code against the C++ SLEIGH
  engine (`rust/tools/sleigh_ref.cc`), analysis against Java 12.3, the decompiler against the
  C++ reference (`decomp_dbg`);
- what is not ported, and what was not run.

`rust/README.md` keeps the status table and a link to each file; its "Adding a processor" has
the steps. The sections of the processors ported before this layout (MIPS, AArch64, ARM,
PowerPC) are still in `rust/README.md`.

## The notes

- [`sleigh-engine.md`](sleigh-engine.md): SLEIGH engine gaps: `crossbuild`, `inst_next2`, word-addressed and truncated spaces, flowref and flowdest (wave 1 item 1)
- [`raw-hex.md`](raw-hex.md): Raw Binary, Intel HEX and Motorola S-record loaders, `--processor` and `--loader` (wave 1 item 3)
- [`macho.md`](macho.md): Mach-O loader, first slice: x86-64 and arm64 executables and objects (wave 1 item 4)
- [`mips-elf.md`](mips-elf.md): MIPS ELF: relocations, load adapter, BE and 64-bit decode, `e_flags` refusal (wave 1 item 6)
- [`ppc64.md`](ppc64.md): PowerPC 64, little and big endian ELF: decode and load (wave 1 item 7)
- [`riscv.md`](riscv.md): RISC-V ELF: relocations, load adapter and decode (wave 1 item 8)
- [`constprop.md`](constprop.md): `ConstantPropagationAnalyzer` with `SymbolicPropogator` and `X86Analyzer`: x86, x86-64, AArch64 (wave 2 item 2)
- [`elf-loader.md`](elf-loader.md): the shared ELF loader: permissions of the segments, `segment_<n>` blocks, PT_GNU_RELRO, dynamic table labels (wave 2, queued first, item 1)
- [`rtti.md`](rtti.md): Microsoft RTTI: type descriptors, class hierarchies, vftables, the classes as text (wave 5 item 2, its RTTI part)
- [`pdb.md`](pdb.md): Microsoft PDB files: the reader, and their names, prototypes, types and data on 32-bit PE, and the functions of a 64-bit one (wave 5 item 1, wave 8, built early)
- [`thunks.md`](thunks.md): thunks and entries: `CreateThunkFunctionCmd`, Create Thunks, Subroutine References, External Entry References, the do-later set, `thunk="true"`, the GOT pointers, edits of thunks in a store (wave 2 item 3, built on `w2-thunks`, merged to master 2026-12-28 (Superseded: "not merged"))
- [`fid64.md`](fid64.md): Function ID for 64-bit Windows programs: the databases of a program, relocations, 64-bit addresses, the masks of `x86-64.sla`, thunks and the names of several matches (W64-5)
