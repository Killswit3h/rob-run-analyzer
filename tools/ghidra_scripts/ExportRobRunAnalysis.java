// Exports a function list and decompiler pseudocode for Rob Run Analyzer.
// Read-only: the program is analysed in a temporary project and nothing is written back to the analysed file.
// Arguments: <output folder> <maximum number of functions to decompile>
//@category RobRunAnalyzer

import java.io.BufferedWriter;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.decompiler.DecompiledFunction;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;

public class ExportRobRunAnalysis extends GhidraScript {

    private static final int FUNCTIONS_PER_FILE = 200;
    private static final int SECONDS_PER_FUNCTION = 30;
    private static final String BANNER =
        "/*\n" +
        " * RECONSTRUCTED PSEUDOCODE - produced by the Ghidra decompiler.\n" +
        " * This is NOT the original source code. Names, types and structure are the decompiler's\n" +
        " * approximation of compiled machine code and may be wrong or incomplete.\n" +
        " */\n\n";

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 1) {
            println("RRA: no output folder was given");
            return;
        }
        File outDir = new File(args[0]);
        int maxDecompile = 400;
        if (args.length > 1) {
            try {
                maxDecompile = Integer.parseInt(args[1].trim());
            } catch (NumberFormatException e) {
                maxDecompile = 400;
            }
        }
        File pseudoDir = new File(outDir, "pseudocode");
        if (!pseudoDir.isDirectory() && !pseudoDir.mkdirs()) {
            throw new IOException("Could not create " + pseudoDir);
        }

        int functionCount = 0;
        int decompiled = 0;
        int failures = 0;
        int fileIndex = 0;
        int inFile = 0;
        BufferedWriter pseudo = null;

        DecompInterface decompiler = new DecompInterface();
        boolean opened = decompiler.openProgram(currentProgram);
        if (!opened) {
            println("RRA: the decompiler could not open this program: " + decompiler.getLastMessage());
        }

        try (BufferedWriter list = Files.newBufferedWriter(new File(outDir, "functions.csv").toPath(), StandardCharsets.UTF_8)) {
            list.write("address,name,size_bytes,thunk,external,pseudocode_written\n");
            FunctionIterator functions = currentProgram.getFunctionManager().getFunctions(true);
            while (functions.hasNext()) {
                if (monitor.isCancelled()) {
                    break;
                }
                Function f = functions.next();
                functionCount++;
                boolean skip = f.isThunk() || f.isExternal();
                boolean written = false;

                if (opened && !skip && decompiled < maxDecompile) {
                    String code = null;
                    try {
                        DecompileResults results = decompiler.decompileFunction(f, SECONDS_PER_FUNCTION, monitor);
                        if (results != null && results.decompileCompleted()) {
                            DecompiledFunction df = results.getDecompiledFunction();
                            if (df != null) {
                                code = df.getC();
                            }
                        }
                    } catch (Exception e) {
                        code = null;
                    }
                    if (code != null && code.length() > 0) {
                        if (pseudo == null || inFile >= FUNCTIONS_PER_FILE) {
                            if (pseudo != null) {
                                pseudo.close();
                            }
                            fileIndex++;
                            inFile = 0;
                            File part = new File(pseudoDir, String.format("part-%04d.c", fileIndex));
                            pseudo = Files.newBufferedWriter(part.toPath(), StandardCharsets.UTF_8);
                            pseudo.write(BANNER);
                        }
                        pseudo.write("/* ---- " + f.getName() + " at " + f.getEntryPoint() + " ---- */\n");
                        pseudo.write(code);
                        pseudo.write("\n");
                        inFile++;
                        decompiled++;
                        written = true;
                        if (decompiled % 50 == 0) {
                            println("RRA: pseudocode written for " + decompiled + " functions");
                        }
                    } else {
                        failures++;
                    }
                }
                list.write(csv(f.getEntryPoint().toString()) + "," + csv(f.getName()) + "," + f.getBody().getNumAddresses() + ","
                    + f.isThunk() + "," + f.isExternal() + "," + written + "\n");
            }
        } finally {
            if (pseudo != null) {
                pseudo.close();
            }
            decompiler.dispose();
        }

        String compiler = currentProgram.getCompiler();
        String json = "{\n"
            + "  \"program\": " + quote(currentProgram.getName()) + ",\n"
            + "  \"format\": " + quote(currentProgram.getExecutableFormat()) + ",\n"
            + "  \"language\": " + quote(currentProgram.getLanguageID().toString()) + ",\n"
            + "  \"compiler\": " + quote(currentProgram.getCompilerSpec().getCompilerSpecID().toString() + (compiler == null ? "" : " / " + compiler)) + ",\n"
            + "  \"functionCount\": " + functionCount + ",\n"
            + "  \"decompiledCount\": " + decompiled + ",\n"
            + "  \"decompileFailures\": " + failures + ",\n"
            + "  \"decompilerOpened\": " + opened + ",\n"
            + "  \"note\": \"Pseudocode is decompiler output, not original source code.\"\n"
            + "}\n";
        Files.write(new File(outDir, "ghidra-summary.json").toPath(), json.getBytes(StandardCharsets.UTF_8));
        println("RRA: finished - " + functionCount + " functions listed, " + decompiled + " with pseudocode");
    }

    private static String csv(String value) {
        if (value == null) {
            return "";
        }
        if (value.indexOf(',') >= 0 || value.indexOf('"') >= 0 || value.indexOf('\n') >= 0) {
            return "\"" + value.replace("\"", "\"\"") + "\"";
        }
        return value;
    }

    private static String quote(String value) {
        if (value == null) {
            return "\"\"";
        }
        StringBuilder sb = new StringBuilder("\"");
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c == '"' || c == '\\') {
                sb.append('\\').append(c);
            } else if (c < 0x20) {
                sb.append(String.format("\\u%04x", (int) c));
            } else {
                sb.append(c);
            }
        }
        return sb.append('"').toString();
    }
}
