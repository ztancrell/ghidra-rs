// Prints the program an import made, for tools/elf-import-ppc64.sh: the memory blocks of the loaded
// image (no overlay block, no block of the OTHER space), the symbols that are not default ones
// (`ext` for every symbol of the EXTERNAL block), the functions outside the EXTERNAL block, and
// the bytes of the initialized blocks in rows of 16.
// Usage: -postScript DumpElfImage.java <out>
import java.io.PrintWriter;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;

public class DumpElfImage extends GhidraScript {
	// An address of the image: not of an overlay (Java keeps the file bytes of a segment under
	// a SHT_NOBITS section as one) and not of the OTHER space (the sections outside the image).
	private boolean inImage(Address a) {
		return a.isLoadedMemoryAddress() && !a.getAddressSpace().isOverlaySpace();
	}

	@Override
	public void run() throws Exception {
		MemoryBlock external = currentProgram.getMemory().getBlock(MemoryBlock.EXTERNAL_BLOCK_NAME);
		try (PrintWriter out = new PrintWriter(getScriptArgs()[0])) {
			for (MemoryBlock b : currentProgram.getMemory().getBlocks()) {
				long start = b.getStart().getOffset(), end = b.getEnd().getOffset();
				if (!inImage(b.getStart())) {
					out.printf("other %s %s %x %x%n", b.getStart().getAddressSpace().getName(), b.getName(), start, end);
				}
				else if (b == external) {
					out.printf("block EXTERNAL %x %x%n", start, end);
				}
				else {
					out.printf("block %s %x %x %s%s%s %s%n", b.getName(), start, end, b.isRead() ? "r" : "-",
						b.isWrite() ? "w" : "-", b.isExecute() ? "x" : "-", b.isInitialized() ? "init" : "uninit");
				}
			}
			for (Symbol s : currentProgram.getSymbolTable().getAllSymbols(false)) {
				Address a = s.getAddress();
				boolean ext = external != null && external.contains(a);
				if (inImage(a) && (ext || s.getSource() != SourceType.DEFAULT)) {
					out.printf("%s %x %s%n", ext ? "ext" : "sym", a.getOffset(), s.getName());
				}
			}
			for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
				Address a = f.getEntryPoint();
				if (inImage(a) && (external == null || !external.contains(a))) {
					out.printf("func %x %s%n", a.getOffset(), f.getName());
				}
			}
			for (MemoryBlock b : currentProgram.getMemory().getBlocks()) {
				if (!inImage(b.getStart()) || !b.isInitialized() || b == external) {
					continue;
				}
				byte[] bytes = new byte[(int) b.getSize()];
				b.getBytes(b.getStart(), bytes);
				StringBuilder row = new StringBuilder();
				for (int i = 0; i < bytes.length; i += 16) {
					row.setLength(0);
					for (int j = i; j < Math.min(i + 16, bytes.length); j++) {
						row.append(String.format("%02x", bytes[j] & 0xff));
					}
					out.printf("%x: %s%n", b.getStart().getOffset() + i, row);
				}
			}
		}
	}
}
