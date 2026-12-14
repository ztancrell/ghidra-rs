// Pre-script (the loader's work, before any analyzer): the memory blocks and the symbols of the
// program, the lines of `ghidra-rs analyze --blocks`:
// `block <name> <space>:<start> <size> <rwx> <FNV-1a 64 of the bytes, or uninit>` and
// `symbol <space>:<address> <name> <entry or ->`. Arguments: output path.
//@category Mercs2
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolTable;
import java.io.PrintWriter;

public class DumpBlocks extends GhidraScript {
    private static String at(Address a) {
        return a.getAddressSpace().getName() + ":" + Long.toHexString(a.getOffset());
    }

    @Override
    public void run() throws Exception {
        SymbolTable table = currentProgram.getSymbolTable();
        try (PrintWriter out = new PrintWriter(getScriptArgs()[0])) {
            for (MemoryBlock b : currentProgram.getMemory().getBlocks()) {
                String bytes = "uninit";
                if (b.isInitialized()) {
                    byte[] data = new byte[(int) b.getSize()];
                    b.getBytes(b.getStart(), data);
                    long h = 0xcbf29ce484222325L;
                    for (byte x : data) {
                        h = (h ^ (x & 0xff)) * 0x100000001b3L;
                    }
                    bytes = String.format("%016x", h);
                }
                out.println("block " + b.getName() + " " + at(b.getStart()) + " "
                    + Long.toHexString(b.getSize()) + " " + (b.isRead() ? "r" : "-")
                    + (b.isWrite() ? "w" : "-") + (b.isExecute() ? "x" : "-") + " " + bytes);
            }
            for (Symbol s : table.getAllSymbols(false)) {
                out.println("symbol " + at(s.getAddress()) + " " + s.getName() + " "
                    + (table.isExternalEntryPoint(s.getAddress()) ? "entry" : "-"));
            }
        }
    }
}
