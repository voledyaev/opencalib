/* Ищет, где код инициализирует DPP0..DPP3.
 *
 * Без известных значений DPP все обращения к данным висят в сегменте 0x0000 и
 * зона калибровок остаётся невидимой. Значения задаются кодом (обычно в reset),
 * поэтому находим соответствующие записи.
 *
 * @category opencalib
 */

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.*;
import ghidra.program.model.scalar.Scalar;
import java.util.*;

public class FindDPPInit extends GhidraScript {
    @Override
    public void run() throws Exception {
        Listing l = currentProgram.getListing();
        InstructionIterator it = l.getInstructions(true);

        List<String> hits = new ArrayList<>();
        Map<String, Set<Long>> valuesPerDpp = new TreeMap<>();

        while (it.hasNext()) {
            Instruction ins = it.next();
            String txt = ins.toString();

            // DPP0..DPP3 -- SFR по адресам 0xFE00,0xFE02,0xFE04,0xFE06.
            // SLEIGH не именует их в тексте, поэтому ищем по операнду-адресу.
            String dpp = null;
            for (String d : new String[]{"DPP0", "DPP1", "DPP2", "DPP3"}) {
                if (txt.contains(d)) { dpp = d; break; }
            }
            if (dpp == null) {
                for (int i = 0; i < ins.getNumOperands(); i++) {
                    Scalar s = ins.getScalar(i);
                    long v = -1;
                    if (s != null) v = s.getUnsignedValue();
                    Address oa = ins.getAddress(i);
                    if (oa != null) v = oa.getOffset();
                    if (v >= 0xFE00 && v <= 0xFE07) {
                        dpp = "DPP" + ((v - 0xFE00) / 2);
                        break;
                    }
                }
            }
            if (dpp == null) continue;

            // ищем непосредственный операнд
            Long imm = null;
            for (int i = 0; i < ins.getNumOperands(); i++) {
                Scalar s = ins.getScalar(i);
                if (s != null) { imm = s.getUnsignedValue(); break; }
            }

            hits.add(String.format("%s  %-40s  imm=%s",
                    ins.getAddress(), txt,
                    imm == null ? "-" : "0x" + Long.toHexString(imm)));

            if (imm != null) {
                valuesPerDpp.computeIfAbsent(dpp, k -> new TreeSet<>()).add(imm);
            }
        }

        println("=== FindDPPInit ===");
        println("инструкций, упоминающих DPP: " + hits.size());
        println();
        int n = 0;
        for (String h : hits) {
            println("  " + h);
            if (++n >= 60) { println("  ... (обрезано)"); break; }
        }

        println();
        println("--- значения по регистрам ---");
        for (Map.Entry<String, Set<Long>> e : valuesPerDpp.entrySet()) {
            StringBuilder sb = new StringBuilder();
            for (long v : e.getValue()) {
                sb.append(String.format("0x%X (страница -> phys 0x%06X)  ", v, v * 0x4000L));
            }
            println("  " + e.getKey() + " : " + sb);
        }
    }
}
