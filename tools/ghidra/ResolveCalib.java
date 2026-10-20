/* Разрешение DPP-адресации и выгрузка обращений к калибровкам.
 *
 * Значения DPP установлены не гипотетически, а найдены в коде инициализации
 * (0xC0221E-0xC02398, прямые MOV DPPn,#imm):
 *     DPP0 = 0x321 -> 0xC84000   (16-бит 0x0000-0x3FFF)
 *     DPP1 = 0x320 -> 0xC80000   (16-бит 0x4000-0x7FFF)
 *     DPP2 = 0x322 -> 0xC88000   (16-бит 0x8000-0xBFFF)
 *     DPP3 = 0x003 -> 0x00C000   (16-бит 0xC000-0xFFFF, RAM/SFR)
 *
 * ОГОВОРКА: в отдельных участках DPP переопределяются (DPP0=0x300 в загрузчике,
 * DPP2=0x030E на 0xC04744). Для таких мест результат неверен. Поэтому:
 *   - обращения через DPP1 наиболее надёжны: DPP1=0x320 ставится глобально и
 *     не сохраняется/не восстанавливается в ISR;
 *   - DPP0/DPP2 в ISR перезагружаются из RAM (0xC052/0xC054), т.е. значение
 *     динамическое -- помечаем такие ссылки как менее надёжные.
 *
 * Выгружает calib_refs.csv и сводку по функциям.
 *
 * @category opencalib
 */

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.*;
import ghidra.program.model.scalar.Scalar;
import java.io.*;
import java.util.*;

public class ResolveCalib extends GhidraScript {

    static final long P_DPP0 = 0x321, P_DPP1 = 0x320, P_DPP2 = 0x322, P_DPP3 = 0x003;
    static final long CAL_LO = 0xC80000L, CAL_HI = 0xC8C000L;

    /** 16-битный адрес -> физический, по найденной конфигурации DPP. */
    static long map16(long a16) {
        long page;
        switch ((int) ((a16 >>> 14) & 3)) {
            case 0: page = P_DPP0; break;
            case 1: page = P_DPP1; break;
            case 2: page = P_DPP2; break;
            default: page = P_DPP3; break;
        }
        return (page << 14) | (a16 & 0x3FFF);
    }

    static String quadName(long a16) {
        switch ((int) ((a16 >>> 14) & 3)) {
            case 0: return "DPP0";
            case 1: return "DPP1";
            case 2: return "DPP2";
            default: return "DPP3";
        }
    }

    @Override
    public void run() throws Exception {
        String out = System.getProperty("opencalib.out", "data/re/I444GI04");
        new File(out).mkdirs();

        PrintWriter w = new PrintWriter(new FileWriter(out + "/calib_refs.csv"));
        w.println("phys,a16,quad,from,function,mnemonic,kind");

        // кто сколько разных калибровочных адресов трогает
        Map<String, TreeSet<Long>> fnTargets = new HashMap<>();
        Map<Long, Integer> targetHits = new TreeMap<>();
        // кандидаты в указатели на таблицы: MOV Rw, #imm где imm в квадранте калибровок
        Map<Long, Integer> ptrCandidates = new TreeMap<>();
        long nMem = 0, nPtr = 0;

        InstructionIterator it = currentProgram.getListing().getInstructions(true);
        while (it.hasNext()) {
            if (monitor.isCancelled()) break;
            Instruction ins = it.next();
            Function f = getFunctionContaining(ins.getAddress());
            String fname = (f == null) ? "?" : f.getName();
            String txt = ins.toString();

            for (int i = 0; i < ins.getNumOperands(); i++) {
                // (а) операнд-адрес: прямое чтение/запись памяти
                Address oa = ins.getAddress(i);
                if (oa != null) {
                    long a16 = oa.getOffset();
                    if (a16 <= 0xFFFF) {
                        long phys = map16(a16);
                        if (phys >= CAL_LO && phys < CAL_HI) {
                            w.printf("0x%06X,0x%04X,%s,0x%06X,%s,%s,mem%n",
                                    phys, a16, quadName(a16),
                                    ins.getAddress().getOffset(), fname,
                                    ins.getMnemonicString());
                            fnTargets.computeIfAbsent(fname, k -> new TreeSet<>()).add(phys);
                            targetHits.merge(phys, 1, Integer::sum);
                            nMem++;
                        }
                    }
                }
                // (б) непосредственное значение -- возможный указатель на таблицу
                Scalar s = ins.getScalar(i);
                if (s != null && txt.contains("#")) {
                    long v = s.getUnsignedValue();
                    if (v >= 0x4000 && v <= 0xBFFF) {     // квадранты DPP1/DPP2
                        long phys = map16(v);
                        if (phys >= CAL_LO && phys < CAL_HI) {
                            w.printf("0x%06X,0x%04X,%s,0x%06X,%s,%s,ptr%n",
                                    phys, v, quadName(v),
                                    ins.getAddress().getOffset(), fname,
                                    ins.getMnemonicString());
                            ptrCandidates.merge(phys, 1, Integer::sum);
                            fnTargets.computeIfAbsent(fname, k -> new TreeSet<>()).add(phys);
                            nPtr++;
                        }
                    }
                }
            }
        }
        w.close();

        println("=== ResolveCalib ===");
        println("прямых обращений к памяти калибровок : " + nMem);
        println("кандидатов в указатели на таблицы    : " + nPtr);
        println("уникальных адресов (mem)             : " + targetHits.size());
        println("уникальных адресов (ptr)             : " + ptrCandidates.size());

        // функции по числу разных калибровочных адресов
        List<String> names = new ArrayList<>(fnTargets.keySet());
        names.sort((a, b) -> fnTargets.get(b).size() - fnTargets.get(a).size());
        println("\n--- топ-20 функций по числу разных калибровочных адресов ---");
        int n = 0;
        PrintWriter cw = new PrintWriter(new FileWriter(out + "/calib_functions.csv"));
        cw.println("function,distinct_targets,min,max");
        for (String nm : names) {
            TreeSet<Long> ts = fnTargets.get(nm);
            cw.printf("%s,%d,0x%06X,0x%06X%n", nm, ts.size(), ts.first(), ts.last());
            if (n < 20) {
                println(String.format("   %-24s %4d разных  [0x%06X .. 0x%06X]",
                        nm, ts.size(), ts.first(), ts.last()));
            }
            n++;
        }
        cw.close();

        println("\n--- топ-25 указателей на таблицы (по числу загрузок) ---");
        List<Map.Entry<Long, Integer>> tp = new ArrayList<>(ptrCandidates.entrySet());
        tp.sort((a, b) -> b.getValue() - a.getValue());
        n = 0;
        for (Map.Entry<Long, Integer> e : tp) {
            println(String.format("   0x%06X (file 0x%05X) x%d",
                    e.getKey(), e.getKey() - 0xC00000L, e.getValue()));
            if (++n >= 25) break;
        }
        println("\nзаписано: " + out + "/calib_refs.csv, calib_functions.csv");
    }
}
