// Post-script: one line per instruction of the listing: its address and length. Arguments:
// output path.
//@category Mercs2
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Instruction;
import java.io.PrintWriter;

public class DumpInstructions extends GhidraScript {
    @Override
    public void run() throws Exception {
        try (PrintWriter out = new PrintWriter(getScriptArgs()[0])) {
            for (Instruction i : currentProgram.getListing().getInstructions(true)) {
                out.println(i.getAddress() + " " + i.getLength());
            }
        }
    }
}
