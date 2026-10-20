/* Поиск обращений к АЦП и трассировка сигналов лямбда-зондов.
 *
 * ST10 ADC: ADCON 0xFFA0, ADDAT 0xFEA0, ADDAT2 0xF0A0.
 * Ищем чтение результатов АЦП и функции, которые их потребляют.
 *
 * @category opencalib
 */

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.*;
import ghidra.program.model.scalar.Scalar;
import java.util.*;

public class LKAdc extends GhidraScript {

    @Override
    public void run() throws Exception {
        Listing l = currentProgram.getListing();

        // интересующие SFR
        Map<Long, String> sfr = new LinkedHashMap<>();
        sfr.put(0xFFA0L, "ADCON");
        sfr.put(0xFEA0L, "ADDAT");
        sfr.put(0xF0A0L, "ADDAT2");
        sfr.put(0xFFA2L, "ADCON2?");

        Map<String, List<String>> hits = new LinkedHashMap<>();

        InstructionIterator it = l.getInstructions(true);
        while (it.hasNext()) {
            Instruction ins = it.next();
            for (int i = 0; i < ins.getNumOperands(); i++) {
                long v = -1;
                Scalar s = ins.getScalar(i);
                if (s != null) v = s.getUnsignedValue();
                Address oa = ins.getAddress(i);
                if (oa != null) v = oa.getOffset();
                if (v < 0) continue;
                String name = sfr.get(v);
                if (name == null) continue;
                Function f = getFunctionContaining(ins.getAddress());
                String fn = (f == null) ? "?" : f.getName();
                hits.computeIfAbsent(name, k -> new ArrayList<>())
                    .add(String.format("%s  %-34s  in %s", ins.getAddress(), ins.toString(), fn));
            }
        }

        println("=== обращения к регистрам АЦП ===");
        for (Map.Entry<String, List<String>> e : hits.entrySet()) {
            println("\n-- " + e.getKey() + " (" + e.getValue().size() + ") --");
            int n = 0;
            for (String s : e.getValue()) {
                println("   " + s);
                if (++n >= 20) { println("   ..."); break; }
            }
        }
        if (hits.isEmpty()) println("  не найдено — АЦП читается иначе (DMA/PEC или через RAM)");
    }
}
