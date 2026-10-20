/* Ищет потребителей RAM-переменных, которые выставляет обработчик неисправности.
 *
 * При подтверждении ошибки класса 4 (P0601) код пишет:
 *   [0x2540+idx] -- декремент счётчика
 *   [0x24ec+idx] -- сброс бита 3
 *   [0x2f2c+idx] := 5
 *   [0x2875+idx] := 40
 *
 * Вопрос: читает ли кто-то эти переменные и накладывает ли ограничения на
 * работу двигателя. Разделяем обращения на запись и чтение.
 *
 * @category opencalib
 */

import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.scalar.Scalar;
import java.util.*;

public class PEConsumers extends GhidraScript {

    @Override
    public void run() throws Exception {
        int[] wanted = {0x2540, 0x24EC, 0x2F2C, 0x2875, 0x27D1, 0x2335};

        Listing l = currentProgram.getListing();
        Map<Integer, List<String>> hits = new TreeMap<>();

        InstructionIterator it = l.getInstructions(true);
        while (it.hasNext()) {
            if (monitor.isCancelled()) break;
            Instruction ins = it.next();
            String txt = ins.toString();

            for (int i = 0; i < ins.getNumOperands(); i++) {
                Scalar s = ins.getScalar(i);
                if (s == null) continue;
                long v = s.getUnsignedValue();
                for (int w : wanted) {
                    if (v != w) continue;
                    Function f = getFunctionContaining(ins.getAddress());
                    // грубо определяем направление: [reg] слева = запись
                    String dir = txt.matches(".*\\[[^\\]]+\\],.*") ? "ЗАПИСЬ" : "чтение?";
                    hits.computeIfAbsent(w, k -> new ArrayList<>()).add(
                            String.format("%s  %-38s %-8s [%s]",
                                    ins.getAddress(), txt, dir,
                                    f == null ? "?" : f.getName()));
                }
            }
        }

        println("=== PEConsumers ===");
        for (Map.Entry<Integer, List<String>> e : hits.entrySet()) {
            println("");
            println(String.format("--- RAM 0x%04X : %d обращений ---", e.getKey(), e.getValue().size()));
            Set<String> fns = new TreeSet<>();
            for (String s : e.getValue()) {
                println("  " + s);
                int p = s.lastIndexOf('[');
                if (p > 0) fns.add(s.substring(p));
            }
            println("  функции: " + fns);
        }
    }
}
