// Post-script: what Function ID left at each function, and what its hasher sees, for
// tools/fid-ref.sh. Arguments: output path. Lines of <out>, by function entry:
//   F entry thunked-entry|- body-addresses code-units full-hash specific-count specific-hash
//     (the four of FidService.hashFunction, as the program is after analysis; - without a hash)
//   K entry child...      FidProgramSeeker.getChildren(f, true)
//   P entry parent...     FidProgramSeeker.getParents(f, true)
//   B entry category|text the bookmarks of Function ID (its mark, and the conflict's)
//   S entry p|- source name   every symbol at the entry (p: the primary one)
//   C entry comment       the plate comment, a line break as \n
//   R address type status length   the relocation table
// Lines of <out>.insns, one per instruction of a function's body:
//   address length call mask | operand-mask|- operand-type objects... | ...
//   (objects: S<signed value>, R<register offset>, A<address>)
//@category Mercs2
import ghidra.app.script.GhidraScript;
import ghidra.feature.fid.cmd.ApplyFidEntriesCommand;
import ghidra.feature.fid.hash.FidHashQuad;
import ghidra.feature.fid.service.FidProgramSeeker;
import ghidra.feature.fid.service.FidService;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.InstructionPrototype;
import ghidra.program.model.lang.Mask;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Bookmark;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.reloc.Relocation;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.Symbol;
import java.io.PrintWriter;
import java.util.Iterator;

public class DumpFid extends GhidraScript {
    private static String hex(byte[] b) {
        StringBuilder s = new StringBuilder();
        for (byte x : b) s.append(String.format("%02x", x));
        return s.toString();
    }

    @Override
    public void run() throws Exception {
        FidService service = new FidService();
        String path = getScriptArgs()[0];
        try (PrintWriter out = new PrintWriter(path); PrintWriter ins = new PrintWriter(path + ".insns")) {
            for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
                if (f.isExternal()) continue;
                Address e = f.getEntryPoint();
                Function t = f.getThunkedFunction(false);
                FidHashQuad q = service.hashFunction(f);
                out.println("F " + e + " " + (t == null ? "-" : t.getEntryPoint().toString()) + " "
                    + f.getBody().getNumAddresses() + " "
                    + (q == null ? "-" : q.getCodeUnitSize() + " " + Long.toHexString(q.getFullHash()) + " "
                        + q.getSpecificHashAdditionalSize() + " " + Long.toHexString(q.getSpecificHash())));
                StringBuilder k = new StringBuilder("K " + e);
                for (Function c : FidProgramSeeker.getChildren(f, true)) k.append(" ").append(c.getEntryPoint());
                out.println(k);
                StringBuilder p = new StringBuilder("P " + e);
                for (Function c : FidProgramSeeker.getParents(f, true)) p.append(" ").append(c.getEntryPoint());
                out.println(p);
                for (Bookmark b : currentProgram.getBookmarkManager().getBookmarks(e)) {
                    String c = b.getCategory();
                    if (c.equals(ApplyFidEntriesCommand.FID_BOOKMARK_CATEGORY)
                        || c.equals(ApplyFidEntriesCommand.FIDCONFLICT_BOOKMARK_CATEGORY)) {
                        out.println("B " + e + " " + c + "|" + b.getComment());
                    }
                }
                for (Symbol s : currentProgram.getSymbolTable().getSymbols(e)) {
                    out.println("S " + e + " " + (s.isPrimary() ? "p" : "-") + " " + s.getSource() + " " + s.getName(true));
                }
                String c = f.getComment();
                if (c != null) out.println("C " + e + " " + c.replace("\\", "\\\\").replace("\n", "\\n"));
                for (Instruction i : currentProgram.getListing().getInstructions(f.getBody(), true)) {
                    InstructionPrototype proto = i.getPrototype();
                    StringBuilder s = new StringBuilder(i.getAddress() + " " + i.getLength() + " "
                        + (i.getFlowType().isCall() ? 1 : 0) + " " + hex(proto.getInstructionMask().getBytes()));
                    for (int n = 0; n < i.getNumOperands(); n++) {
                        Mask m = proto.getOperandValueMask(n);
                        s.append(" | ").append(m == null ? "-" : hex(m.getBytes())).append(" ")
                            .append(Integer.toHexString(i.getOperandType(n)));
                        for (Object o : i.getOpObjects(n)) {
                            if (o instanceof Scalar) s.append(" S").append(((Scalar) o).getSignedValue());
                            else if (o instanceof Register) s.append(" R").append(((Register) o).getOffset());
                            else if (o instanceof Address) s.append(" A").append(o);
                            else s.append(" ?");
                        }
                    }
                    ins.println(s);
                }
            }
            Iterator<Relocation> relocs = currentProgram.getRelocationTable().getRelocations();
            while (relocs.hasNext()) {
                Relocation r = relocs.next();
                out.println("R " + r.getAddress() + " " + r.getType() + " " + r.getStatus() + " " + r.getLength());
            }
        }
    }
}
