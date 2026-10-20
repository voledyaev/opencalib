/* Ищет все обращения к массиву мониторов 0x894EF и к таблице классов
 * (страница 0x31C, т.е. файловое смещение 0x70000).
 *
 * Цель: найти место, где значение класса (3/4/5) используется как индекс,
 * а не просто проверяется на ноль.
 *
 * @category opencalib
 */

import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.Reference;
import java.util.*;

public class PEFindArr extends GhidraScript {

    @Override
    public void run() throws Exception {
        // 16-битные смещения, по которым код адресует эти области
        int[] wanted = {0x94EF, 0x94F0, 0x24EC, 0x25E4, 0x0054, 0x3054};

        Listing l = currentProgram.getListing();
        Map<Integer, List<String>> hits = new TreeMap<>();

        InstructionIterator it = l.getInstructions(true);
        while (it.hasNext()) {
            if (monitor.isCancelled()) break;
            Instruction ins = it.next();

            for (int i = 0; i < ins.getNumOperands(); i++) {
                Scalar s = ins.getScalar(i);
                long v = -1;
                if (s != null) v = s.getUnsignedValue();
                if (v < 0) continue;
                for (int w : wanted) {
                    if (v == w) {
                        Function f = getFunctionContaining(ins.getAddress());
                        hits.computeIfAbsent(w, k -> new ArrayList<>()).add(
                                String.format("%s  %-40s  [%s]",
                                        ins.getAddress(), ins.toString(),
                                        f == null ? "?" : f.getName()));
                    }
                }
            }
        }

        println("=== PEFindArr ===");
        for (Map.Entry<Integer, List<String>> e : hits.entrySet()) {
            println("");
            println(String.format("--- операнд 0x%04X : %d обращений ---", e.getKey(), e.getValue().size()));
            int n = 0;
            for (String s : e.getValue()) {
                println("  " + s);
                if (++n >= 20) { println("  ... обрезано"); break; }
            }
        }
    }
}
