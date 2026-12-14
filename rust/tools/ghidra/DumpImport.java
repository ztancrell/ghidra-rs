// Pre-script: the program as the loader left it, before any analyzer runs. One line per memory
// block of the default address space (`block <start> <end> <name> <rwx> <init|uninit>`), per
// byte of an initialized one (`byte <address> <value>`), per label or function name there that
// is not a default one (`sym <address> <name>`) and per function (`func <entry> <thunked entry,
// EXTERNAL or ->`). Addresses are 8 hex digits. Arguments: output path.
// `ghidra-rs/examples/elf-import.rs` writes the same lines of ghidra-rs's loader.
//@category Mercs2
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Function;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolType;
import java.io.PrintWriter;

public class DumpImport extends GhidraScript {
    @Override
    public void run() throws Exception {
        AddressSpace ram = currentProgram.getAddressFactory().getDefaultAddressSpace();
        try (PrintWriter out = new PrintWriter(getScriptArgs()[0])) {
            for (MemoryBlock b : currentProgram.getMemory().getBlocks()) {
                if (b.getStart().getAddressSpace() != ram) continue;
                out.println(String.format("block %08x %08x %s %s%s%s %s", b.getStart().getOffset(),
                    b.getEnd().getOffset(), b.getName(), b.isRead() ? "r" : "-", b.isWrite() ? "w" : "-",
                    b.isExecute() ? "x" : "-", b.isInitialized() ? "init" : "uninit"));
                if (!b.isInitialized()) continue;
                byte[] data = new byte[(int) b.getSize()];
                b.getBytes(b.getStart(), data);
                for (int i = 0; i < data.length; i++) {
                    out.println(String.format("byte %08x %02x", b.getStart().getOffset() + i, data[i] & 0xff));
                }
            }
            for (Symbol s : currentProgram.getSymbolTable().getAllSymbols(false)) {
                Address a = s.getAddress();
                SymbolType t = s.getSymbolType();
                if (a.getAddressSpace() != ram || s.getSource() == SourceType.DEFAULT) continue;
                if (t != SymbolType.LABEL && t != SymbolType.FUNCTION) continue;
                out.println(String.format("sym %08x %s", a.getOffset(), s.getName()));
            }
            for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
                Function t = f.getThunkedFunction(false);
                out.println(String.format("func %08x %s", f.getEntryPoint().getOffset(), t == null ? "-"
                    : t.isExternal() ? "EXTERNAL" : String.format("%08x", t.getEntryPoint().getOffset())));
            }
        }
    }
}
