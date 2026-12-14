// Pre-script: logs which auto-analysis analyzer made or cleared each code unit (instructions,
// data) and each memory reference, the way TraceCreators.java logs the functions: every
// analyzer's added()/removed() call is wrapped and the program's events are flushed before and
// after it, so an event delivered inside a call belongs to that analyzer ("in:<name>") and one
// delivered before the next call was made between calls, by the commands queued after the
// analyzer named ("after:<name>"). Before the analysis it writes the listing as the loader left it.
// With a second argument (any) it is a post-script: it writes the listing as it is, and no trace.
// Output lines:
//   "A in:<analyzer> <addresses> <min> <max>"  an analyzer call and its address set
//   "LD <addr> <length> <type>"            defined data after the import ("D ..." as post-script)
//   "LI <addr>"                            an instruction after the import
//   "LR <from> <to> <type> <source>"       a reference from an address that holds no instruction,
//                                          after the import ("R ..." as post-script)
//   "C+ <start> <end> insn|data:<type> <analyzer>"   code units added
//   "C- <start> <end> <analyzer>"                    code units cleared
//   "R+ <from> <to> <type> insn|data <analyzer>"     a memory reference added (an instruction's
//                                                    flow references are left out)
//   "R- <from> <to> <type> <analyzer>"               a memory reference removed
//   "F+ <entry> <analyzer>", "F- <entry> <analyzer>" a function made or removed
// Arguments: output path, then anything to make it the post-script dump.
//@category Mercs2
import ghidra.app.plugin.core.analysis.AnalysisScheduler;
import ghidra.app.plugin.core.analysis.AnalysisTaskList;
import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.script.GhidraScript;
import ghidra.app.services.Analyzer;
import ghidra.framework.model.DomainObjectChangeRecord;
import ghidra.framework.model.DomainObjectChangedEvent;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressIterator;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.program.util.ProgramChangeRecord;
import ghidra.program.util.ProgramEvent;
import java.io.PrintWriter;
import java.lang.reflect.Field;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.util.List;

public class TraceCode extends GhidraScript {
    static ghidra.framework.model.DomainObjectListener listener;
    PrintWriter out;
    volatile String where = "after:import";

    String typeOf(Object v) {
        try {
            return v instanceof Data d ? "data:" + d.getDataType().getName().replace(' ', '_') : "insn";
        } catch (RuntimeException e) {
            return "data:?";
        }
    }

    void dump(String tag, boolean instructions) {
        Listing listing = currentProgram.getListing();
        ReferenceManager rm = currentProgram.getReferenceManager();
        for (Data d : listing.getDefinedData(true)) {
            out.println(tag + "D " + d.getAddress() + " " + d.getLength() + " " + typeOf(d).substring(5));
        }
        if (instructions) {
            for (Instruction i : listing.getInstructions(true)) {
                out.println(tag + "I " + i.getAddress());
            }
        }
        AddressIterator it = rm.getReferenceSourceIterator(currentProgram.getMinAddress(), true);
        while (it.hasNext()) {
            Address from = it.next();
            if (listing.getInstructionContaining(from) != null) {
                continue;
            }
            for (Reference r : rm.getReferencesFrom(from)) {
                out.println(tag + "R " + from + " " + r.getToAddress() + " " + r.getReferenceType() + " " + r.getSource());
            }
        }
    }

    @Override
    @SuppressWarnings("unchecked")
    public void run() throws Exception {
        out = new PrintWriter(new java.io.FileWriter(getScriptArgs()[0]), true);
        if (getScriptArgs().length > 1) {
            dump("", false);
            out.close();
            return;
        }
        dump("L", true);
        Listing listing = currentProgram.getListing();
        // the program holds its listeners weakly: keep this one alive past the script
        listener = (DomainObjectChangedEvent ev) -> {
            for (DomainObjectChangeRecord r : ev) {
                if (!(r instanceof ProgramChangeRecord p)) {
                    continue;
                }
                Object t = r.getEventType();
                if (t == ProgramEvent.FUNCTION_ADDED) {
                    out.println("F+ " + p.getStart() + " " + where);
                } else if (t == ProgramEvent.FUNCTION_REMOVED) {
                    out.println("F- " + p.getStart() + " " + where);
                } else if (t == ProgramEvent.CODE_ADDED) {
                    out.println("C+ " + p.getStart() + " " + p.getEnd() + " " + typeOf(p.getNewValue()) + " " + where);
                } else if (t == ProgramEvent.CODE_REMOVED) {
                    out.println("C- " + p.getStart() + " " + p.getEnd() + " " + where);
                } else if (t == ProgramEvent.REFERENCE_ADDED && p.getNewValue() instanceof Reference ref
                    && ref.isMemoryReference()) {
                    boolean insn = listing.getInstructionContaining(ref.getFromAddress()) != null;
                    if (!(insn && ref.getReferenceType().isFlow())) {
                        out.println("R+ " + ref.getFromAddress() + " " + ref.getToAddress() + " "
                            + ref.getReferenceType() + " " + (insn ? "insn" : "data") + " " + where);
                    }
                } else if (t == ProgramEvent.REFERENCE_REMOVED && p.getOldValue() instanceof Reference ref
                    && ref.isMemoryReference()) {
                    out.println("R- " + ref.getFromAddress() + " " + ref.getToAddress() + " "
                        + ref.getReferenceType() + " " + where);
                }
            }
        };
        currentProgram.addListener(listener);
        AutoAnalysisManager mgr = AutoAnalysisManager.getAnalysisManager(currentProgram);
        Field arr = AutoAnalysisManager.class.getDeclaredField("taskArray");
        arr.setAccessible(true);
        Field tasks = AnalysisTaskList.class.getDeclaredField("tasks");
        tasks.setAccessible(true);
        Field an = AnalysisScheduler.class.getDeclaredField("analyzer");
        an.setAccessible(true);
        int wrapped = 0;
        for (AnalysisTaskList list : (AnalysisTaskList[]) arr.get(mgr)) {
            for (AnalysisScheduler s : (List<AnalysisScheduler>) tasks.get(list)) {
                Analyzer real = (Analyzer) an.get(s);
                an.set(s, (Analyzer) Proxy.newProxyInstance(Analyzer.class.getClassLoader(),
                    new Class[] {Analyzer.class}, (proxy, m, args) -> {
                        boolean trace = m.getName().equals("added") || m.getName().equals("removed");
                        if (trace) {
                            currentProgram.flushEvents();
                            where = "in:" + real.getName().replace(' ', '_');
                            out.println("A " + where + " " + (args != null && args.length > 1
                                && args[1] instanceof ghidra.program.model.address.AddressSetView s2
                                    ? s2.getNumAddresses() + " " + s2.getMinAddress() + " " + s2.getMaxAddress() : ""));
                        }
                        try {
                            return m.invoke(real, args);
                        } catch (InvocationTargetException e) {
                            throw e.getCause();
                        } finally {
                            if (trace) {
                                currentProgram.flushEvents();
                                where = "after:" + real.getName().replace(' ', '_');
                            }
                        }
                    }));
                wrapped++;
            }
        }
        out.println("wrapped " + wrapped + " analyzers");
    }
}
