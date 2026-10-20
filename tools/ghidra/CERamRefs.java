/* Ищет обращения к заданным RAM-адресам (16-битный операнд).
 * Аргументы: -postScript CERamRefs.java 0x1ccf 0x1f5c ...
 * @category opencalib
 */

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.*;
import ghidra.program.model.scalar.Scalar;
import java.util.*;

public class CERamRefs extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        Set<Long> targets = new LinkedHashSet<>();
        for (String a : args) targets.add(Long.decode(a));

        Listing l = currentProgram.getListing();
        Map<Long, List<String>> hits = new LinkedHashMap<>();
        for (long t : targets) hits.put(t, new ArrayList<>());

        InstructionIterator it = l.getInstructions(true);
        while (it.hasNext()) {
            Instruction ins = it.next();
            for (int i = 0; i < ins.getNumOperands(); i++) {
                long v = -1;
                Scalar s = ins.getScalar(i);
                if (s != null) v = s.getUnsignedValue();
                Address oa = ins.getAddress(i);
                if (oa != null) v = oa.getOffset() & 0xFFFF;
                if (!targets.contains(v)) continue;
                Function f = getFunctionContaining(ins.getAddress());
                boolean write = ins.toString().matches("^mov.?\\s+0x[0-9a-f]+,.*");
                hits.get(v).add(String.format("%s  %-34s %s  [%s]",
                        ins.getAddress(), ins.toString(),
                        f == null ? "?" : f.getName(),
                        write ? "ЗАПИСЬ" : "чтение"));
            }
        }

        for (Map.Entry<Long, List<String>> e : hits.entrySet()) {
            println(String.format("%n=== RAM 0x%04X : %d обращений ===",
                    e.getKey(), e.getValue().size()));
            int n = 0;
            for (String s : e.getValue()) {
                println("  " + s);
                if (++n >= 20) { println("  ... (обрезано)"); break; }
            }
        }
    }
}
