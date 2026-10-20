/* Диагностика состояния программы: сколько кода, функций, ссылок и куда они ведут.
 * @category opencalib
 */

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import java.util.*;

public class Stats extends GhidraScript {
    @Override
    public void run() throws Exception {
        Listing l = currentProgram.getListing();

        long instr = 0;
        InstructionIterator it = l.getInstructions(true);
        Address firstIns = null, lastIns = null;
        while (it.hasNext()) {
            Instruction i = it.next();
            if (firstIns == null) firstIns = i.getAddress();
            lastIns = i.getAddress();
            instr++;
        }

        int fns = currentProgram.getFunctionManager().getFunctionCount();

        println("=== Stats ===");
        println("память      : " + currentProgram.getMemory().getMinAddress()
                + " .. " + currentProgram.getMemory().getMaxAddress());
        println("инструкций  : " + instr);
        println("диапазон    : " + firstIns + " .. " + lastIns);
        println("функций     : " + fns);

        // распределение целей всех ссылок по старшему байту адреса
        Map<Long, Integer> buckets = new TreeMap<>();
        int totalRefs = 0;
        it = l.getInstructions(true);
        while (it.hasNext()) {
            Instruction i = it.next();
            for (Reference r : i.getReferencesFrom()) {
                Address a = r.getToAddress();
                if (a == null) continue;
                buckets.merge(a.getOffset() >>> 16, 1, Integer::sum);
                totalRefs++;
            }
        }
        println("всего ссылок: " + totalRefs);
        println("распределение целей по сегментам (segment: count):");
        for (Map.Entry<Long, Integer> e : buckets.entrySet()) {
            println(String.format("   0x%02X____ : %d", e.getKey(), e.getValue()));
        }
    }
}
