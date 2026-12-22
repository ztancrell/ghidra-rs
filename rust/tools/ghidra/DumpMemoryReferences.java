// Post-script: every reference of the program to an address of a memory space, one per line:
//   <from> <to> <type> <I|D> <in|ext|out> <source>
// I: from an instruction, D: from data; in: to a block of memory, ext: to the EXTERNAL block,
// out: to no block. Argument: the output file.
//@category ghidra-rs
import ghidra.app.script.GhidraScript;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import java.io.PrintWriter;

public class DumpMemoryReferences extends GhidraScript {
	@Override
	public void run() throws Exception {
		try (PrintWriter out = new PrintWriter(getScriptArgs()[0])) {
			ReferenceIterator refs = currentProgram.getReferenceManager()
					.getReferenceIterator(currentProgram.getMinAddress());
			while (refs.hasNext()) {
				Reference r = refs.next();
				if (!r.isMemoryReference()) {
					continue;
				}
				MemoryBlock b = currentProgram.getMemory().getBlock(r.getToAddress());
				String where = b == null ? "out" : b.getName().equals("EXTERNAL") ? "ext" : "in";
				boolean insn = currentProgram.getListing().getInstructionAt(r.getFromAddress()) != null;
				out.println(r.getFromAddress() + " " + r.getToAddress() + " " + r.getReferenceType() + " " +
					(insn ? "I" : "D") + " " + where + " " + r.getSource());
			}
		}
	}
}
