// Post-script: what the RTTI analyzer laid down, one structure a line: address, size and data-type,
// symbol with its namespace, plate comment and end-of-line comment, with tabs between them (a line
// break is \n), then its error bookmarks. `ghidra-rs analyze --rtti` writes the same. Arguments:
// output path.
//@category Mercs2
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Bookmark;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Data;
import ghidra.program.model.symbol.Symbol;
import java.io.PrintWriter;
import java.util.Iterator;

public class DumpRtti extends GhidraScript {
    private String comment(CommentType type, Address at) {
        String s = currentProgram.getListing().getComment(type, at);
        return s == null ? "" : s.replace("\n", "\\n");
    }

    @Override
    public void run() throws Exception {
        try (PrintWriter out = new PrintWriter(getScriptArgs()[0], "UTF-8")) {
            for (Data d : currentProgram.getListing().getDefinedData(true)) {
                Address at = d.getAddress();
                String type = d.getDataType().getName();
                Symbol s = getSymbolAt(at);
                String label = s == null || s.isDynamic() ? "" : s.getName(true);
                String eol = comment(CommentType.EOL, at);
                boolean table = label.contains("vftable") || comment(CommentType.PLATE, at).contains("vftable");
                boolean part = eol.equals("TypeDescriptor.name") || eol.startsWith("terminator for ");
                if (type.startsWith("RTTI") || type.equals("TypeDescriptor") || table || part) {
                    out.println(at + " " + d.getLength() + " " + type + "\t" + label + "\t" +
                        comment(CommentType.PLATE, at) + "\t" + eol);
                }
            }
            Iterator<Bookmark> marks = currentProgram.getBookmarkManager().getBookmarksIterator("Error");
            while (marks.hasNext()) {
                Bookmark b = marks.next();
                if (b.getComment().contains("RTTI") || b.getComment().contains("vfTable") ||
                    b.getComment().contains("TypeDescriptor")) {
                    out.println("bookmark " + b.getAddress() + " " + b.getComment().replace("\n", "\\n"));
                }
            }
        }
    }
}
