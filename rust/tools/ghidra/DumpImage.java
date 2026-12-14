// Dumps the import of a program for tools/elf-import-riscv.sh, in the lines of the example
// `elf-image` (rust/ghidra-rs/examples/elf-image.rs). Run with -noanalysis: the program as
// the loader leaves it. Argument: the output file.
//
//   L <language id> <compiler spec id>
//   B <start> <size> <rwx> <init|uninit> <name>   a block of the default space
//   O <start> <size> <name>                       another block: EXTERNAL, or one of another space
//   D <address> <hex>                             up to 32 bytes of an initialized B block
//   S <address> <name>                            an imported label or function in a B block
//   s <address> <source> <name>                   one of another source that is not DEFAULT
//   R <address> <type> <status> <symbol>          a relocation
// @category ghidra-rs
import java.io.PrintWriter;
import java.util.Iterator;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.reloc.Relocation;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolType;

public class DumpImage extends GhidraScript {
	private static final char[] HEX = "0123456789abcdef".toCharArray();

	@Override
	public void run() throws Exception {
		AddressSpace ram = currentProgram.getAddressFactory().getDefaultAddressSpace();
		MemoryBlock external = currentProgram.getMemory().getBlock(MemoryBlock.EXTERNAL_BLOCK_NAME);
		try (PrintWriter out = new PrintWriter(getScriptArgs()[0])) {
			out.println("L " + currentProgram.getLanguageID() + " " +
				currentProgram.getCompilerSpec().getCompilerSpecID());
			for (MemoryBlock b : currentProgram.getMemory().getBlocks()) {
				if (b.getStart().getAddressSpace() != ram || b == external) {
					out.println("O " + b.getStart() + " " + Long.toHexString(b.getSize()) + " " + b.getName());
					continue;
				}
				String perm = (b.isRead() ? "r" : "-") + (b.isWrite() ? "w" : "-") + (b.isExecute() ? "x" : "-");
				out.println(String.format("B %08x %x %s %s %s", b.getStart().getOffset(), b.getSize(), perm,
					b.isInitialized() ? "init" : "uninit", b.getName()));
				if (!b.isInitialized()) {
					continue;
				}
				byte[] bytes = new byte[(int) b.getSize()];
				b.getBytes(b.getStart(), bytes);
				StringBuilder row = new StringBuilder();
				for (int i = 0; i < bytes.length; i += 32) {
					row.setLength(0);
					for (int j = i; j < Math.min(i + 32, bytes.length); j++) {
						row.append(HEX[bytes[j] >> 4 & 15]).append(HEX[bytes[j] & 15]);
					}
					out.println(String.format("D %08x %s", b.getStart().getOffset() + i, row));
				}
			}
			for (Symbol s : currentProgram.getSymbolTable().getAllSymbols(true)) {
				boolean kind = s.getSymbolType() == SymbolType.LABEL || s.getSymbolType() == SymbolType.FUNCTION;
				if (!kind || s.getSource() == SourceType.DEFAULT || s.getAddress().getAddressSpace() != ram ||
					(external != null && external.contains(s.getAddress()))) {
					continue;
				}
				String a = String.format("%08x", s.getAddress().getOffset());
				out.println(s.getSource() == SourceType.IMPORTED ? "S " + a + " " + s.getName()
						: "s " + a + " " + s.getSource() + " " + s.getName());
			}
			Iterator<Relocation> it = currentProgram.getRelocationTable().getRelocations();
			while (it.hasNext()) {
				Relocation r = it.next();
				out.println(String.format("R %08x %d %s %s", r.getAddress().getOffset(), r.getType(), r.getStatus(),
					r.getSymbolName()));
			}
		}
	}
}
