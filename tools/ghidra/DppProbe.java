/* Две вещи сразу:
 *
 * 1) Кто пишет в RAM-переменные 0xC052 / 0xC054, из которых ISR грузят DPP0/DPP2.
 *    Если найдём запись константы -- узнаем номер страницы статически.
 *
 * 2) Распределение НЕРАЗРЕШЁННЫХ 16-битных адресов по DPP-квадрантам:
 *       0x0000-0x3FFF -> DPP0
 *       0x4000-0x7FFF -> DPP1
 *       0x8000-0xBFFF -> DPP2
 *       0xC000-0xFFFF -> DPP3
 *    Плотный кластер в квадранте DPP0/DPP2 -- косвенное подтверждение, что
 *    именно они указывают на страницы калибровок.
 *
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
        // гистограмма по 1К-блокам внутри каждого квадранта
        Map<Long, Integer> fine = new TreeMap<>();
        long unresolved = 0;

        InstructionIterator it = l.getInstructions(true);
        while (it.hasNext()) {
            if (monitor.isCancelled()) break;
            Instruction ins = it.next();
            String txt = ins.toString();

            // --- (1) обращения к 0xC052 / 0xC054 ---
            for (int i = 0; i < ins.getNumOperands(); i++) {
                Address oa = ins.getAddress(i);
                Scalar s = ins.getScalar(i);
                long v = -1;
                if (oa != null) v = oa.getOffset();
                else if (s != null) v = s.getUnsignedValue();
                if (v == 0xC052 || v == 0x00C052) touch52.add(ins.getAddress() + "  " + txt);
                if (v == 0xC054 || v == 0x00C054) touch54.add(ins.getAddress() + "  " + txt);
            }

            // --- (2) неразрешённые ссылки (сегмент 0x00) ---
            for (Reference r : ins.getReferencesFrom()) {
                Address ta = r.getToAddress();
                if (ta == null) continue;
                long t = ta.getOffset();
                if (t > 0xFFFF) continue;          // уже разрешённые -- пропуск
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
