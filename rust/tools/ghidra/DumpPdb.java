// Post-script (after auto-analysis): what the program has of its PDB, for tools/pdb-ref.sh, in the
// form of `ghidra-rs pdb <program> <out>` (docs/ports/pdb.md). Sorted lines:
//   T <path>\t<definition>     a data type of the PDB's category (its members, values, parameters)
//   F <address>\t<name> ...    a function: its signature's source, convention, return value, parameters
//   D <address>\t<type> <len>  defined data
//   S <address>\t<name>        a symbol that is not dynamic, `*` before a primary one
//   L <address>\t<file>:<line> a source line's first address
// Arguments: output path.
//@category GhidraRs
import ghidra.app.script.GhidraScript;
import ghidra.program.model.data.*;
import ghidra.program.model.data.Enum;
import ghidra.program.model.listing.*;
import ghidra.program.database.sourcemap.SourceFile;
import ghidra.program.model.sourcemap.*;
import ghidra.program.model.symbol.*;
import java.io.PrintWriter;
import java.util.*;

public class DumpPdb extends GhidraScript {
    static String ref(DataType dt) {
        return dt == null ? "null" : dt.getPathName();
    }

    static String body(DataType dt) {
        StringBuilder sb = new StringBuilder();
        if (dt instanceof Composite c) {
            sb.append(dt instanceof Union ? "union" : "struct").append(" len=").append(c.isZeroLength() ? 0 : c.getLength())
                .append(" align=").append(c.getAlignment()).append(c.isPackingEnabled() ? " packed" : "");
            for (DataTypeComponent dtc : c.getDefinedComponents()) {
                sb.append(" | ").append(dtc.getOffset()).append(':').append(dtc.getLength())
                    .append(':').append(dtc.getFieldName()).append(':');
                if (dtc.getDataType() instanceof BitFieldDataType bf) {
                    sb.append(ref(bf.getBaseDataType())).append(":bf").append(bf.getBitOffset())
                        .append(',').append(bf.getBitSize());
                } else {
                    sb.append(ref(dtc.getDataType()));
                }
            }
        } else if (dt instanceof TypeDef td) {
            sb.append("typedef -> ").append(ref(td.getDataType()));
        } else if (dt instanceof Enum e) {
            sb.append("enum len=").append(e.getLength()).append(" vals=");
            List<String> names = new ArrayList<>(Arrays.asList(e.getNames()));
            names.sort(Comparator.comparingLong((String n) -> e.getValue(n)).thenComparing(n -> n));
            StringJoiner j = new StringJoiner(",");
            for (String n : names) j.add(n + "=" + e.getValue(n));
            sb.append(j);
        } else if (dt instanceof FunctionDefinition f) {
            sb.append("funcdef ").append(sig(f.getCallingConventionName(), f.getReturnType(),
                f.hasVarArgs(), f.hasNoReturn()));
            for (ParameterDefinition p : f.getArguments())
                sb.append(" | ").append(p.getName()).append(':').append(ref(p.getDataType()));
        } else {
            return null;
        }
        return sb.toString();
    }

    static String sig(String cc, DataType ret, boolean varargs, boolean noreturn) {
        return "cc=" + cc + " ret=" + ref(ret) + (varargs ? " varargs" : "") + (noreturn ? " noreturn" : "");
    }

    @Override
    public void run() throws Exception {
        List<String> lines = new ArrayList<>();
        Iterator<DataType> it = currentProgram.getDataTypeManager().getAllDataTypes();
        while (it.hasNext()) {
            DataType dt = it.next();
            if (!dt.getCategoryPath().getPath().contains(".pdb")) continue;
            String b = body(dt);
            if (b != null) lines.add("T " + dt.getPathName() + "\t" + b);
        }
        for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
            StringBuilder sb = new StringBuilder("F " + f.getEntryPoint() + "\t" + f.getName(true) + " "
                + f.getSignatureSource() + (f.isThunk() ? " thunk" : "") + " "
                + sig(f.getCallingConventionName(), f.getReturnType(), f.hasVarArgs(), f.hasNoReturn()));
            for (Parameter p : f.getParameters())
                sb.append(" | ").append(p.getName()).append(':').append(ref(p.getDataType()))
                    .append('@').append(p.getVariableStorage());
            for (Variable v : f.getLocalVariables())
                if (v.getSource() == SourceType.IMPORTED)
                    sb.append(" # ").append(v.getName()).append(':').append(ref(v.getDataType()))
                        .append('@').append(v.getVariableStorage());
            lines.add(sb.toString());
        }
        for (Data d : currentProgram.getListing().getDefinedData(true)) {
            if (d.getAddress().getOffset() < currentProgram.getImageBase().getOffset() + 0x1000) continue;
            lines.add("D " + d.getAddress() + "\t" + ref(d.getDataType()) + " " + d.getLength());
        }
        for (Symbol s : currentProgram.getSymbolTable().getAllSymbols(false)) {
            if (!s.getAddress().isMemoryAddress() || s.getSource() == SourceType.DEFAULT) continue;
            if (s.getAddress().getOffset() < currentProgram.getImageBase().getOffset() + 0x1000) continue;
            lines.add("S " + s.getAddress() + "\t" + (s.isPrimary() ? "*" : "") + s.getName(true));
        }
        SourceFileManager m = currentProgram.getSourceFileManager();
        for (SourceFile f : m.getMappedSourceFiles()) {
            for (SourceMapEntry e : m.getSourceMapEntries(f)) {
                lines.add("L " + e.getBaseAddress() + "\t" + f.getFilename() + ":" + e.getLineNumber() + " " + e.getLength());
            }
        }
        Collections.sort(lines);
        try (PrintWriter out = new PrintWriter(getScriptArgs()[0])) {
            for (String l : lines) out.println(l);
        }
    }
}
