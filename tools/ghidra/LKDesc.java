/* Find consumers of specific map descriptors.
 *
 * The interpolator receives the descriptor in r12. Find instructions loading its
 * 16-bit address and identify their containing functions.
 * @category opencalib
 */

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.*;
import ghidra.program.model.scalar.Scalar;
import java.util.*;

public class LKDesc extends GhidraScript {

    @Override
    public void run() throws Exception {
        // Target 16-bit descriptor addresses (DPP1 window, file-0x80000+0x4000).
        Map<Long, String> want = new LinkedHashMap<>();
        want.put(0x5EBAL, "деск A -> data 0x8A2F8 (обороты 500-4000)");
        want.put(0x65E4L, "деск B -> data 0x8ACB3 (обороты 1000-3000, сдвиг -15)");
        want.put(0x657EL, "деск C -> data 0x8AE75 (обороты 1000-3000, в ноль)");
        // Include data addresses for direct access.
        want.put(0xA2F8L, "data A");
        want.put(0xACB3L, "data B");
        want.put(0xAE75L, "data C");

        Listing l = currentProgram.getListing();
        Map<String, List<String>> hits = new LinkedHashMap<>();

        InstructionIterator it = l.getInstructions(true);
        while (it.hasNext()) {
            Instruction ins = it.next();
            for (int i = 0; i < ins.getNumOperands(); i++) {
                long v = -1;
                Scalar s = ins.getScalar(i);
                if (s != null) v = s.getUnsignedValue();
                Address oa = ins.getAddress(i);
                if (oa != null) v = oa.getOffset() & 0xFFFF;
                String name = want.get(v);
                if (name == null) continue;
                Function f = getFunctionContaining(ins.getAddress());
                String fn = (f == null) ? "?" : f.getName();
                hits.computeIfAbsent(name, k -> new ArrayList<>())
                    .add(String.format("%s  %-36s  in %s", ins.getAddress(), ins.toString(), fn));
            }
        }

        println("=== использование дескрипторов ===");
        for (Map.Entry<Long, String> w : want.entrySet()) {
            List<String> h = hits.get(w.getValue());
            println("\n-- " + w.getValue() + " (0x" + Long.toHexString(w.getKey()) + ") --");
            if (h == null) { println("   не найдено"); continue; }
            for (String s : h) println("   " + s);
        }
    }
}
