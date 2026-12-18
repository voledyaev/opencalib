/* Export code references to the calibration region.
 *
 * Identifying which functions read each table requires more than structural byte
 * analysis. Write two files to the project directory.
 *   xrefs.csv contains target,from_addr,function,mnemonic.
 *   callsites.csv contains the function, call count and number of calibration pointer
 *     arguments to identify potential interpolators.
 * @category opencalib
 */

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import java.io.*;
import java.util.*;

public class ExportCalibXrefs extends GhidraScript {

    // Calibration region in physical ST10 addresses (file 0x80000-0x8C000).
    static final long CAL_LO = 0xC80000L;
    static final long CAL_HI = 0xC8C000L;

    @Override
    public void run() throws Exception {
        String out = System.getProperty("opencalib.out", "data/re/I444GI04");
        new File(out).mkdirs();

        Listing listing = currentProgram.getListing();
        ReferenceManager refs = currentProgram.getReferenceManager();

        PrintWriter xw = new PrintWriter(new FileWriter(out + "/xrefs.csv"));
        xw.println("target,from,function,mnemonic,reftype");

        // Count calibration accesses per function.
        Map<String, Integer> fnHits = new HashMap<>();
        // Track the calibration addresses each function accesses.
        Map<String, TreeSet<Long>> fnTargets = new HashMap<>();

        int total = 0;
        InstructionIterator it = listing.getInstructions(true);
        while (it.hasNext()) {
            if (monitor.isCancelled()) break;
            Instruction ins = it.next();
            for (Reference r : ins.getReferencesFrom()) {
                Address ta = r.getToAddress();
                if (ta == null) continue;
                long t = ta.getOffset();
                if (t < CAL_LO || t >= CAL_HI) continue;

                Function f = getFunctionContaining(ins.getAddress());
                String fname = (f == null) ? "?" : f.getName();

                xw.printf("0x%06X,0x%06X,%s,%s,%s%n",
                        t, ins.getAddress().getOffset(), fname,
                        ins.getMnemonicString(), r.getReferenceType());

                fnHits.merge(fname, 1, Integer::sum);
                fnTargets.computeIfAbsent(fname, k -> new TreeSet<>()).add(t);
                total++;
            }
        }
        xw.close();

        // Functions reading many distinct calibration addresses are likely
        // interpolators or map dispatchers.
        PrintWriter cw = new PrintWriter(new FileWriter(out + "/calib_functions.csv"));
        cw.println("function,refs,distinct_targets,called_by,min_target,max_target");

        List<String> names = new ArrayList<>(fnHits.keySet());
        names.sort((a, b) -> fnTargets.get(b).size() - fnTargets.get(a).size());

        for (String n : names) {
            TreeSet<Long> ts = fnTargets.get(n);
            int callers = 0;
            Function f = findFunctionByName(n);
            if (f != null) {
                callers = f.getSymbol().getReferenceCount();
            }
            cw.printf("%s,%d,%d,%d,0x%06X,0x%06X%n",
                    n, fnHits.get(n), ts.size(), callers, ts.first(), ts.last());
        }
        cw.close();

        println("=== ExportCalibXrefs ===");
        println("ссылок в зону калибровок : " + total);
        println("функций-потребителей     : " + fnHits.size());
        println("записано в               : " + out);

        // Brief log summary.
        int shown = 0;
        for (String n : names) {
            println(String.format("  %-30s refs=%-5d distinct=%d",
                    n, fnHits.get(n), fnTargets.get(n).size()));
            if (++shown >= 15) break;
        }
    }

    private Function findFunctionByName(String name) {
        for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
            if (f.getName().equals(name)) return f;
        }
        return null;
    }
}
