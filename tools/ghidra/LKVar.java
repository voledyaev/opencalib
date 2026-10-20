/* Кто читает/пишет конкретные RAM-переменные лямбда-контура.
 * Аргументы: список 16-битных адресов через пробел.
 * @category opencalib
 */

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.*;
import ghidra.program.model.scalar.Scalar;
import java.util.*;

public class LKVar extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        Set<Long> want = new LinkedHashSet<>();
        for (String a : args) want.add(Long.decode(a));
        if (want.isEmpty()) { want.add(0x1BA2L); want.add(0x1194L); }

        Listing l = currentProgram.getListing();
        Map<Long, List<String>> hits = new LinkedHashMap<>();

        InstructionIterator it = l.getInstructions(true);
        while (it.hasNext()) {
            Instruction ins = it.next();
            for (int i = 0; i < ins.getNumOperands(); i++) {
                long v = -1;
                Scalar s = ins.getScalar(i);
                if (s != null) v = s.getUnsignedValue();
                Address oa = ins.getAddress(i);
                if (oa != null) v = oa.getOffset() & 0xFFFF;
                if (!want.contains(v)) continue;
                Function f = getFunctionContaining(ins.getAddress());
                String fn = (f == null) ? "?" : f.getName();
                boolean write = ins.toString().matches("^(mov|movb|movbz)\\s+0x[0-9a-f]+,.*");
                hits.computeIfAbsent(v, k -> new ArrayList<>())
                    .add(String.format("%s %s %-34s in %s",
                        ins.getAddress(), write ? "W" : "r", ins.toString(), fn));
            }
        }

        for (Long w : want) {
            println("\n=== 0x" + Long.toHexString(w) + " ===");
            List<String> h = hits.get(w);
            if (h == null) { println("  нет обращений"); continue; }
            int n = 0;
            for (String s : h) { println("  " + s); if (++n >= 18) { println("  ..."); break; } }
        }
    }
}
