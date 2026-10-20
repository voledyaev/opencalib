/* Разрешение ссылок код -> калибровки через известную раскладку DPP.
 *
 * Ghidra оставляет обращения к данным как 16-битные адреса в сегменте 0x00,
 * потому что DPP статически не вычисляются. Но инициализация DPP найдена
 * (константы в коде на 0xC02280-0xC023A0):
 *
 *   DPP0 = 0x321 -> phys 0xC84000  => 16-bit 0x0000-0x3FFF -> file 0x84000+off
 *   DPP1 = 0x320 -> phys 0xC80000  => 16-bit 0x4000-0x7FFF -> file 0x80000+off
 *   DPP2 = 0x322 -> phys 0xC88000  => 16-bit 0x8000-0xBFFF -> file 0x88000+off
 *   DPP3 = 3     -> RAM/SFR        => 16-bit 0xC000-0xFFFF -- не калибровки
 *
 * Скрипт remap'ит все такие ссылки и выгружает,
 * какой код к какому месту калибровок обращается.
 *
 * Аргументы (-scriptArgs): [lo_file_off_hex] [hi_file_off_hex]
 *   если заданы -- печатает подробно только обращения в этот диапазон.
 *
 * @category opencalib
 */

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.Reference;
import java.io.*;
import java.util.*;

public class E2CalibXrefs extends GhidraScript {

    static long remap(long a16) {
        if (a16 < 0x4000) return 0x84000L + a16;              // DPP0 = 0x321
        if (a16 < 0x8000) return 0x80000L + (a16 - 0x4000);   // DPP1 = 0x320
        if (a16 < 0xC000) return 0x88000L + (a16 - 0x8000);   // DPP2 = 0x322
        return -1;                                            // DPP3 -> RAM
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        long lo = -1, hi = -1;
        if (args.length >= 2) { lo = Long.decode(args[0]); hi = Long.decode(args[1]); }

        String outDir = System.getProperty("opencalib.out", "data/re/I444GI04");
        new File(outDir).mkdirs();
        PrintWriter w = new PrintWriter(new FileWriter(outDir + "/e2_calib_xrefs.csv"));
        w.println("calib_file_off,addr16,from,function,mnemonic");

        Map<Long, List<String>> byTarget = new TreeMap<>();
        Map<String, Set<Long>> byFunc = new HashMap<>();
        int total = 0;

        InstructionIterator it = currentProgram.getListing().getInstructions(true);
        while (it.hasNext()) {
            if (monitor.isCancelled()) break;
            Instruction ins = it.next();
            for (Reference r : ins.getReferencesFrom()) {
                Address ta = r.getToAddress();
                if (ta == null) continue;
                long t = ta.getOffset();
                if (t >= 0x10000L) continue;          // не 16-битный операнд данных
                long f = remap(t);
                if (f < 0) continue;                   // RAM

                Function fn = getFunctionContaining(ins.getAddress());
                String fname = (fn == null) ? "?" : fn.getName();

                w.printf("0x%05X,0x%04X,0x%06X,%s,%s%n",
                        f, t, ins.getAddress().getOffset(), fname, ins.getMnemonicString());

                byTarget.computeIfAbsent(f, k -> new ArrayList<>())
                        .add(String.format("0x%06X %s (%s)",
                                ins.getAddress().getOffset(), ins.getMnemonicString(), fname));
                byFunc.computeIfAbsent(fname, k -> new TreeSet<>()).add(f);
                total++;
            }
        }
        w.close();

        println("=== E2CalibXrefs ===");
        println("разрешено ссылок в калибровки : " + total);
        println("различных адресов калибровок  : " + byTarget.size());
        println("функций-потребителей          : " + byFunc.size());
        println("csv -> " + outDir + "/e2_calib_xrefs.csv");

        if (lo >= 0) {
            println("");
            println(String.format("--- обращения в диапазон 0x%05X-0x%05X ---", lo, hi));
            int shown = 0;
            for (Map.Entry<Long, List<String>> e : byTarget.entrySet()) {
                long t = e.getKey();
                if (t < lo || t > hi) continue;
                println(String.format("  калибровка 0x%05X  <- %d обращений", t, e.getValue().size()));
                for (String s : e.getValue()) {
                    println("       " + s);
                    if (++shown > 400) { println("  ...(обрезано)"); return; }
                }
            }
            if (shown == 0) println("  (обращений не найдено)");
        } else {
            // топ функций по числу разных калибровочных адресов
            println("");
            println("--- топ функций по числу разных калибровочных адресов ---");
            List<String> names = new ArrayList<>(byFunc.keySet());
            names.sort((a, b) -> byFunc.get(b).size() - byFunc.get(a).size());
            for (int i = 0; i < Math.min(20, names.size()); i++) {
                String n = names.get(i);
                println(String.format("  %-28s distinct=%d", n, byFunc.get(n).size()));
            }
        }
    }
}
