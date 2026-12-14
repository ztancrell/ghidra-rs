// Pre-script: what the loader made of the file, before auto-analysis. One line per item:
//   I <language> <compiler spec> <image base>
//   B <start> <size> <rwx> <init|uninit> <FNV-1a 64 of the bytes, or -> <name>   a memory block
//   S <address> <L|F> <P|-> <E|-> <source> <name>   a label or function symbol: primary, entry point
//   X <name>                                        an external location
//   E <address>                                     an external entry point
//   F <entry> <thunked function, or -> <name>       a function
//   R <address> <status> <type> <length> <symbol>   an entry of the relocation table
// An address outside the default space is written <space>:<offset>. The bytes of the
// initialized blocks go to <out>.bin: the default space's by address, then each overlay's.
// Arguments: output path. rust/tools/macho-ref.sh compares it with the example `macho_load`.
//@category GhidraRs
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.reloc.Relocation;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.program.model.symbol.SymbolType;
import java.io.BufferedOutputStream;
import java.io.FileOutputStream;
import java.io.OutputStream;
import java.io.PrintWriter;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.Iterator;
import java.util.List;

public class DumpLoad extends GhidraScript {
    private String at(Address a) {
        boolean plain = a.getAddressSpace() == currentProgram.getAddressFactory().getDefaultAddressSpace();
        return (plain ? "" : a.getAddressSpace().getName() + ":") + Long.toHexString(a.getOffset());
    }

    @Override
    public void run() throws Exception {
        String path = getScriptArgs()[0];
        try (PrintWriter out = new PrintWriter(path);
                OutputStream bin = new BufferedOutputStream(new FileOutputStream(path + ".bin"))) {
            out.println("I " + currentProgram.getLanguageID() + " "
                + currentProgram.getCompilerSpec().getCompilerSpecID() + " " + at(currentProgram.getImageBase()));
            List<MemoryBlock> blocks = new ArrayList<>();
            for (MemoryBlock b : currentProgram.getMemory().getBlocks()) blocks.add(b);
            blocks.sort(Comparator
                .comparing((MemoryBlock b) -> b.isOverlay() ? b.getStart().getAddressSpace().getName() : "")
                .thenComparing((MemoryBlock b) -> b.getStart().getOffset(), Long::compareUnsigned));
            for (MemoryBlock b : blocks) {
                String sum = "-";
                if (b.isInitialized()) {
                    byte[] bytes = new byte[(int) b.getSize()];
                    b.getBytes(b.getStart(), bytes);
                    bin.write(bytes);
                    long h = 0xcbf29ce484222325L;
                    for (byte x : bytes) h = (h ^ (x & 0xff)) * 0x100000001b3L;
                    sum = Long.toHexString(h);
                }
                out.println("B " + at(b.getStart()) + " " + Long.toHexString(b.getSize()) + " "
                    + (b.isRead() ? "r" : "-") + (b.isWrite() ? "w" : "-") + (b.isExecute() ? "x" : "-") + " "
                    + (b.isInitialized() ? "init" : "uninit") + " " + sum + " " + b.getName());
            }
            SymbolTable st = currentProgram.getSymbolTable();
            for (Symbol s : st.getAllSymbols(false)) {
                SymbolType t = s.getSymbolType();
                if (t != SymbolType.LABEL && t != SymbolType.FUNCTION) continue;
                if (s.isExternal()) {
                    out.println("X " + s.getName(true));
                    continue;
                }
                out.println("S " + at(s.getAddress()) + " " + (t == SymbolType.FUNCTION ? "F" : "L") + " "
                    + (s.isPrimary() ? "P" : "-") + " " + (s.isExternalEntryPoint() ? "E" : "-") + " "
                    + s.getSource() + " " + s.getName(true));
            }
            for (Address a : st.getExternalEntryPointIterator()) out.println("E " + at(a));
            for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
                Function t = f.getThunkedFunction(false);
                out.println("F " + at(f.getEntryPoint()) + " " + (t == null ? "-" : t.getName(true)) + " " + f.getName(true));
            }
            Iterator<Relocation> it = currentProgram.getRelocationTable().getRelocations();
            while (it.hasNext()) {
                Relocation r = it.next();
                out.println("R " + at(r.getAddress()) + " " + r.getStatus() + " " + r.getType() + " "
                    + r.getLength() + " " + r.getSymbolName());
            }
        }
    }
}
