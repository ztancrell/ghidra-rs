// Loads an Intel HEX or a Motorola S-record file with Java's loader class, which Java 12.3's
// import refuses, headless or not ("Options are not valid for IntelHexLoader: Invalid base
// address": the Base Address option of the two loaders has no command-line argument and is
// null without a program, and ProgramLoader validates the options of every import). The script
// calls the loader with its default options and the base address given, without that check.
// On the program as loaded it runs DumpBlocks.java, then the auto-analysis (analyzeAll), then
// DumpPurges.java. Run it as the pre-script of any import with -noanalysis: it does not read
// the program of that import.
// Arguments: file, loader class (IntelHexLoader or MotorolaHexLoader), language id, compiler
// spec id (one the language does not have, as `default` where it has none of that name: the
// language's default), base address (hex), the output of DumpBlocks.java, the output of
// DumpPurges.java.
//@category Mercs2
import ghidra.app.script.GhidraScript;
import ghidra.app.script.GhidraState;
import ghidra.app.util.Option;
import ghidra.app.util.bin.ByteArrayProvider;
import ghidra.app.util.importer.MessageLog;
import ghidra.app.util.opinion.IntelHexLoader;
import ghidra.app.util.opinion.LoadResults;
import ghidra.app.util.opinion.LoadSpec;
import ghidra.app.util.opinion.Loader;
import ghidra.app.util.opinion.MotorolaHexLoader;
import ghidra.framework.model.DomainObject;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.CompilerSpecID;
import ghidra.program.model.lang.CompilerSpecNotFoundException;
import ghidra.program.model.lang.Language;
import ghidra.program.model.lang.LanguageCompilerSpecPair;
import ghidra.program.model.lang.LanguageID;
import ghidra.program.model.listing.Program;
import ghidra.program.util.DefaultLanguageService;
import java.io.File;
import java.nio.file.Files;
import java.util.List;

public class ImportHex extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] a = getScriptArgs();
        File file = new File(a[0]);
        Loader loader = a[1].equals("IntelHexLoader") ? new IntelHexLoader() : new MotorolaHexLoader();
        Language language =
            DefaultLanguageService.getLanguageService().getLanguage(new LanguageID(a[2]));
        CompilerSpecID cspec;
        try {
            cspec = language.getCompilerSpecByID(new CompilerSpecID(a[3])).getCompilerSpecID();
        }
        catch (CompilerSpecNotFoundException e) {
            cspec = language.getDefaultCompilerSpec().getCompilerSpecID();
        }
        LoadSpec spec = new LoadSpec(loader, 0,
            new LanguageCompilerSpecPair(language.getLanguageID(), cspec), false);
        Address base = language.getAddressFactory().getDefaultAddressSpace()
            .getAddress(Long.parseUnsignedLong(a[4].replaceFirst("^0[xX]", ""), 16));
        MessageLog log = new MessageLog();
        Object owner = new Object();
        try (ByteArrayProvider provider =
            new ByteArrayProvider(file.getName(), Files.readAllBytes(file.toPath()))) {
            List<Option> options = loader.getDefaultOptions(provider, spec, null, false, false);
            for (Option o : options) {
                if (o.getName().equals("Base Address")) {
                    o.setValue(base);
                }
            }
            Loader.ImporterSettings settings = new Loader.ImporterSettings(provider,
                file.getName(), state.getProject(), "/", false, spec, options, owner, log, monitor);
            try (LoadResults<? extends DomainObject> results = loader.load(settings)) {
                println("loader messages: " + log);
                Program p = (Program) results.getPrimaryDomainObject(this);
                try {
                    GhidraState loaded =
                        new GhidraState(state.getTool(), state.getProject(), p, null, null, null);
                    runScript("DumpBlocks.java", new String[] { a[5] }, loaded);
                    int tx = p.startTransaction("auto-analysis");
                    try {
                        analyzeAll(p);
                    }
                    finally {
                        p.endTransaction(tx, true);
                    }
                    runScript("DumpPurges.java", new String[] { a[6] }, loaded);
                }
                finally {
                    p.release(this);
                }
            }
        }
    }
}
