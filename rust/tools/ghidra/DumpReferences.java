// Post-script: one line per reference an instruction makes, direct flows left out: from, to,
// type, operand index, source type. An external target is written EXTERNAL:<label>. Arguments:
// output path.
//@category Mercs2
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.Symbol;
import java.io.PrintWriter;

public class DumpReferences extends GhidraScript {
    @Override
    public void run() throws Exception {
        try (PrintWriter out = new PrintWriter(getScriptArgs()[0])) {
            for (Instruction i : currentProgram.getListing().getInstructions(true)) {
                for (Reference r : i.getReferencesFrom()) {
                    RefType t = r.getReferenceType();
                    boolean external = r.isExternalReference();
                    if (t.isFlow() && !t.isComputed() && !t.isIndirect() || !external && !r.isMemoryReference()) {
                        continue;
                    }
                    Symbol s = external ? getSymbolAt(r.getToAddress()) : null;
                    String to = external ? "EXTERNAL:" + (s == null ? "?" : s.getName()) : r.getToAddress().toString();
                    out.println(i.getAddress() + " " + to + " " + t + " " + r.getOperandIndex() + " " + r.getSource());
                }
            }
        }
    }
}
