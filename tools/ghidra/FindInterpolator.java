/* Поиск общей функции интерполяции (просмотр карт).
 *
 * Идея: вызывающий код загружает указатель на таблицу непосредственным
 * значением (MOV Rw,#imm16, где imm попадает в квадрант калибровок) и затем
 * вызывает интерполятор. Собираем пары (вызываемая функция; указатели,
 * загруженные непосредственно перед вызовом). Функция, которую чаще всего
 * вызывают после загрузки указателей на калибровки, и есть интерполятор.
 *
 * Исключаем 0x7FFF/0x8000 -- это константы насыщения int16, а не указатели.
 *
 * @category opencalib
 */

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.*;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.*;
import java.io.*;
import java.util.*;

public class FindInterpolator extends GhidraScript {

    static final long CAL_LO = 0xC80000L, CAL_HI = 0xC8C000L;
    static final int WINDOW = 8;   // сколько инструкций назад смотрим

    static long map16(long a16) {
        long page;
        switch ((int) ((a16 >>> 14) & 3)) {
            case 0: page = 0x321; break;
            case 1: page = 0x320; break;
            case 2: page = 0x322; break;
            default: page = 0x003; break;
        }
        return (page << 14) | (a16 & 0x3FFF);
    }

    static boolean bogus(long imm) {
        return imm == 0x7FFF || imm == 0x8000 || imm == 0x4000 || imm == 0xBFFF;
    }

    static class Site {
        String callee; long from; List<long[]> ptrs = new ArrayList<>(); // {phys, a16}
    }

    @Override
    public void run() throws Exception {
        String out = System.getProperty("opencalib.out", "data/re/I444GI04");
        new File(out).mkdirs();

        Listing l = currentProgram.getListing();
        ArrayDeque<Instruction> win = new ArrayDeque<>();
        Map<String, Integer> calleeScore = new HashMap<>();
        Map<String, Integer> calleeCalls = new HashMap<>();
        List<Site> sites = new ArrayList<>();

        InstructionIterator it = l.getInstructions(true);
        while (it.hasNext()) {
            if (monitor.isCancelled()) break;
            Instruction ins = it.next();
            String mn = ins.getMnemonicString().toLowerCase();

            if (mn.startsWith("call")) {
                // куда зовём
                String callee = null;
                for (Reference r : ins.getReferencesFrom()) {
                    if (r.getReferenceType().isCall() && r.getToAddress() != null) {
                        Function tf = getFunctionAt(r.getToAddress());
                        callee = (tf != null) ? tf.getName()
                                : String.format("sub_%06X", r.getToAddress().getOffset());
                        break;
                    }
                }
                if (callee != null) {
                    calleeCalls.merge(callee, 1, Integer::sum);
                    Site s = new Site();
                    s.callee = callee;
                    s.from = ins.getAddress().getOffset();
                    for (Instruction p : win) {
                        String ptxt = p.toString();
                        if (!ptxt.contains("#")) continue;
                        for (int i = 0; i < p.getNumOperands(); i++) {
                            Scalar sc = p.getScalar(i);
                            if (sc == null) continue;
                            long v = sc.getUnsignedValue();
                            if (v < 0x4000 || v > 0xBFFF || bogus(v)) continue;
                            long phys = map16(v);
                            if (phys >= CAL_LO && phys < CAL_HI) {
                                s.ptrs.add(new long[]{phys, v});
                            }
                        }
                    }
                    if (!s.ptrs.isEmpty()) {
                        sites.add(s);
                        calleeScore.merge(callee, s.ptrs.size(), Integer::sum);
                    }
                }
            }

            win.addLast(ins);
            if (win.size() > WINDOW) win.removeFirst();
        }

        println("=== FindInterpolator ===");
        println("вызовов с указателями на калибровки: " + sites.size());

        List<String> names = new ArrayList<>(calleeScore.keySet());
        names.sort((a, b) -> calleeScore.get(b) - calleeScore.get(a));

        println("\n--- кандидаты в интерполяторы ---");
        println(String.format("%-22s %8s %8s %8s", "функция", "ptr-хиты", "вызовов", "доля"));
        int n = 0;
        for (String nm : names) {
            int sc = calleeScore.get(nm);
            int tc = calleeCalls.getOrDefault(nm, 0);
            println(String.format("%-22s %8d %8d %7.0f%%",
                    nm, sc, tc, tc == 0 ? 0.0 : 100.0 * sc / tc));
            if (++n >= 20) break;
        }

        // выгрузка всех площадок вызова
        PrintWriter w = new PrintWriter(new FileWriter(out + "/callsites.csv"));
        w.println("callee,from,ptr_phys,ptr_a16");
        for (Site s : sites) {
            for (long[] p : s.ptrs) {
                w.printf("%s,0x%06X,0x%06X,0x%04X%n", s.callee, s.from, p[0], p[1]);
            }
        }
        w.close();
        println("\nвыгружено: " + out + "/callsites.csv");
    }
}
