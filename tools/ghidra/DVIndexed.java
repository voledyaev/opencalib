/* Find indexed accesses to candidates.
 *
 * Calibrations can be read as arrays via movb RL1,[r12+#0x94ef]. Only the base is
 * explicit. For candidate C, look for immediate offsets satisfying base <= C < base +
 * WINDOW.
 * @category opencalib
 */

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.*;
import ghidra.program.model.scalar.Scalar;
import java.util.*;

public class DVIndexed extends GhidraScript {

    // Candidate 16-bit addresses without direct references.
    static final long[][] CANDS = {
        {0x4238L, 0x80238L},
        {0x425EL, 0x8025EL},
        {0x4428L, 0x80428L},
        {0x44CAL, 0x804CAL},
        {0x4812L, 0x80812L},
        {0x94FEL, 0x894FEL},
        {0x950EL, 0x8950EL},
    };
    static final long WINDOW = 320;   // Maximum distance to the base.

    @Override
    public void run() throws Exception {
        Listing l = currentProgram.getListing();

        // Collect immediate values resembling array bases.
        Map<Long, List<String>> bases = new TreeMap<>();
        InstructionIterator it = l.getInstructions(true);
        while (it.hasNext()) {
            Instruction ins = it.next();
            String txt = ins.toString();
            // Only indexed [rX+#imm] accesses matter.
            if (!txt.contains("[") || !txt.contains("+#")) continue;

            for (int i = 0; i < ins.getNumOperands(); i++) {
                for (Object rep : ins.getDefaultOperandRepresentationList(i)) {
                    if (!(rep instanceof Scalar)) continue;
                    long v = ((Scalar) rep).getUnsignedValue();
                    if (v < 0x100 || v > 0xFFFF) continue;
                    bases.computeIfAbsent(v, k -> new ArrayList<>())
                         .add(ins.getAddress() + "  " + txt);
                }
            }
        }

        println("=== DVIndexed ===");
        println("уникальных баз-кандидатов: " + bases.size());

        for (long[] c : CANDS) {
            long a16 = c[0], foff = c[1];
            println("");
            println(String.format("--- кандидат file 0x%05X (16-бит 0x%04X) ---", foff, a16));
            boolean found = false;
            for (Map.Entry<Long, List<String>> e : bases.entrySet()) {
                long base = e.getKey();
                if (base <= a16 && a16 < base + WINDOW) {
                    long idx = a16 - base;
                    println(String.format("  база 0x%04X, индекс %d:", base, idx));
                    for (String s : e.getValue()) {
                        println("      " + s);
                    }
                    found = true;
                }
            }
            if (!found) println("  индексированных обращений не найдено");
        }
    }
}
