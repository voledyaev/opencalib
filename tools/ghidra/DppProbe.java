/* Identify writers to RAM 0xC052 / 0xC054, which supply DPP0/DPP2 to interrupt
 * handlers. A constant write determines the page statically.
 *
 * Group unresolved 16-bit addresses by quadrant. DPP0 covers 0x0000-0x3FFF, DPP1
 * 0x4000-0x7FFF, DPP2 0x8000-0xBFFF and DPP3 0xC000-0xFFFF. Dense clusters in
 * DPP0/DPP2 suggest calibration pages.
 * @category opencalib
 */

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.*;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.Reference;
import java.util.*;

public class DppProbe extends GhidraScript {
    @Override
    public void run() throws Exception {
        Listing l = currentProgram.getListing();

        List<String> touch52 = new ArrayList<>();
        List<String> touch54 = new ArrayList<>();
        int[] quad = new int[4];
        // Histogram by 1 KiB block within each quadrant.
        Map<Long, Integer> fine = new TreeMap<>();
        long unresolved = 0;

        InstructionIterator it = l.getInstructions(true);
        while (it.hasNext()) {
            if (monitor.isCancelled()) break;
            Instruction ins = it.next();
            String txt = ins.toString();

            // --- (1) References to 0xC052 / 0xC054 ---
            for (int i = 0; i < ins.getNumOperands(); i++) {
                Address oa = ins.getAddress(i);
                Scalar s = ins.getScalar(i);
                long v = -1;
                if (oa != null) v = oa.getOffset();
                else if (s != null) v = s.getUnsignedValue();
                if (v == 0xC052 || v == 0x00C052) touch52.add(ins.getAddress() + "  " + txt);
                if (v == 0xC054 || v == 0x00C054) touch54.add(ins.getAddress() + "  " + txt);
            }

            // --- (2) Unresolved references (segment 0x00) ---
            for (Reference r : ins.getReferencesFrom()) {
                Address ta = r.getToAddress();
                if (ta == null) continue;
                long t = ta.getOffset();
                if (t > 0xFFFF) continue;          // Skip resolved references.
                unresolved++;
                quad[(int) (t >>> 14) & 3]++;
                fine.merge(t & ~0x3FFL, 1, Integer::sum);
            }
        }

        println("=== DppProbe ===");
        println("--- запись/чтение 0xC052 (источник DPP0) ---");
        int n = 0;
        for (String s : touch52) { println("   " + s); if (++n >= 25) { println("   ..."); break; } }
        if (touch52.isEmpty()) println("   не найдено");

        println("\n--- запись/чтение 0xC054 (источник DPP2) ---");
        n = 0;
        for (String s : touch54) { println("   " + s); if (++n >= 25) { println("   ..."); break; } }
        if (touch54.isEmpty()) println("   не найдено");

        println("\n--- неразрешённые 16-битные адреса: " + unresolved + " ---");
        String[] qn = {"DPP0 (0x0000-0x3FFF)", "DPP1 (0x4000-0x7FFF)",
                       "DPP2 (0x8000-0xBFFF)", "DPP3 (0xC000-0xFFFF)"};
        for (int i = 0; i < 4; i++) {
            println(String.format("   %-24s : %d", qn[i], quad[i]));
        }

        println("\n--- топ-25 блоков по 1 КБ ---");
        List<Map.Entry<Long, Integer>> top = new ArrayList<>(fine.entrySet());
        top.sort((a, b) -> b.getValue() - a.getValue());
        n = 0;
        for (Map.Entry<Long, Integer> e : top) {
            println(String.format("   0x%04X : %d", e.getKey(), e.getValue()));
            if (++n >= 25) break;
        }
    }
}
