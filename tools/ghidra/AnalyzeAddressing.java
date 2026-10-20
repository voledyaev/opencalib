/* Разбор механизма адресации данных: EXTP/EXTS против DPP.
 *
 * Модуль C166 при декодировании EXTP/EXTS выставляет контекстные регистры
 * (ExtpEn/Extp/ExtsEn/Exts). Спрашиваем их у Ghidra, а не декодируем опкоды
 * вручную -- так исключаем свои ошибки в разборе кодировки.
 *
 * Считает:
 *   - сколько инструкций выполняются под активным EXTP / EXTS
 *   - какие страницы/сегменты при этом заданы
 *   - куда попадают эффективные адреса (гистограмма по сегментам)
 *   - все записи в DPP0..DPP3 с НЕПОСРЕДСТВЕННЫМ значением (важно: если DPP
 *     задаётся константой, страницу можно узнать статически)
 *
 * @category opencalib
 */

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.*;
import ghidra.program.model.scalar.Scalar;
import java.math.BigInteger;
import java.util.*;

public class AnalyzeAddressing extends GhidraScript {

    private BigInteger ctx(Register r, Address a) {
        if (r == null) return null;
        try {
            return currentProgram.getProgramContext().getValue(r, a, false);
        } catch (Exception e) {
            return null;
        }
    }

    @Override
    public void run() throws Exception {
        Register rExtpEn = currentProgram.getRegister("ExtpEn");
        Register rExtp   = currentProgram.getRegister("Extp");
        Register rExtsEn = currentProgram.getRegister("ExtsEn");
        Register rExts   = currentProgram.getRegister("Exts");

        println("=== AnalyzeAddressing ===");
        println("контекстные регистры найдены: ExtpEn=" + (rExtpEn != null)
                + " Extp=" + (rExtp != null) + " ExtsEn=" + (rExtsEn != null)
                + " Exts=" + (rExts != null));

        long total = 0, extpActive = 0, extsActive = 0;
        Map<Long, Integer> extpPages = new TreeMap<>();
        Map<Long, Integer> extsSegs  = new TreeMap<>();
        Map<Long, Integer> effSeg    = new TreeMap<>();
        // записи в DPP с непосредственным значением
        List<String> dppImm = new ArrayList<>();
        // инструкции под EXTP, попавшие в зону калибровок
        List<String> calibHits = new ArrayList<>();

        InstructionIterator it = currentProgram.getListing().getInstructions(true);
        while (it.hasNext()) {
            if (monitor.isCancelled()) break;
            Instruction ins = it.next();
            Address a = ins.getAddress();
            total++;

            // --- DPP с непосредственным значением ---
            String txt = ins.toString();
            if (txt.startsWith("mov") && txt.contains("#")) {
                for (int i = 0; i < ins.getNumOperands(); i++) {
                    Address oa = ins.getAddress(i);
                    long dst = (oa != null) ? oa.getOffset() : -1;
                    if (dst >= 0xFE00 && dst <= 0xFE07) {
                        dppImm.add(a + "  " + txt);
                        break;
                    }
                }
            }

            BigInteger pEn = ctx(rExtpEn, a);
            BigInteger sEn = ctx(rExtsEn, a);
            boolean pOn = pEn != null && pEn.signum() != 0;
            boolean sOn = sEn != null && sEn.signum() != 0;
            if (!pOn && !sOn) continue;

            long eff = -1;
            // 16-битный операнд-адрес
            long off16 = -1;
            for (int i = 0; i < ins.getNumOperands(); i++) {
                Address oa = ins.getAddress(i);
                if (oa != null && oa.getOffset() <= 0xFFFF) { off16 = oa.getOffset(); break; }
                Scalar s = ins.getScalar(i);
                if (s != null && s.getUnsignedValue() <= 0xFFFF) { off16 = s.getUnsignedValue(); }
            }

            if (pOn) {
                extpActive++;
                BigInteger pv = ctx(rExtp, a);
                if (pv != null) {
                    long page = pv.longValue() & 0x3FF;
                    extpPages.merge(page, 1, Integer::sum);
                    if (off16 >= 0) eff = (page << 14) | (off16 & 0x3FFF);
                }
            }
            if (sOn) {
                extsActive++;
                BigInteger sv = ctx(rExts, a);
                if (sv != null) {
                    long seg = sv.longValue() & 0xFF;
                    extsSegs.merge(seg, 1, Integer::sum);
                    if (off16 >= 0) eff = (seg << 16) | (off16 & 0xFFFF);
                }
            }

            if (eff >= 0) {
                effSeg.merge(eff >>> 16, 1, Integer::sum);
                if (eff >= 0xC80000L && eff < 0xC8C000L && calibHits.size() < 40) {
                    calibHits.add(String.format("%s  eff=0x%06X  %s", a, eff, txt));
                }
            }
        }

        println("инструкций всего      : " + total);
        println("под активным EXTP     : " + extpActive);
        println("под активным EXTS     : " + extsActive);

        println("\n--- страницы EXTP (page -> phys base) ---");
        for (Map.Entry<Long, Integer> e : extpPages.entrySet()) {
            println(String.format("   page 0x%03X -> 0x%06X : %d раз",
                    e.getKey(), e.getKey() * 0x4000L, e.getValue()));
        }
        println("\n--- сегменты EXTS ---");
        for (Map.Entry<Long, Integer> e : extsSegs.entrySet()) {
            println(String.format("   seg 0x%02X -> 0x%06X : %d раз",
                    e.getKey(), e.getKey() * 0x10000L, e.getValue()));
        }
        println("\n--- эффективные адреса по сегментам ---");
        for (Map.Entry<Long, Integer> e : effSeg.entrySet()) {
            println(String.format("   0x%02X____ : %d", e.getKey(), e.getValue()));
        }

        println("\n--- попадания в зону калибровок (первые 40) ---");
        for (String s : calibHits) println("   " + s);
        if (calibHits.isEmpty()) println("   нет");

        println("\n--- записи в DPP с непосредственным значением (первые 30) ---");
        int n = 0;
        for (String s : dppImm) { println("   " + s); if (++n >= 30) break; }
        if (dppImm.isEmpty()) println("   нет -- DPP задаются только из памяти");
    }
}
