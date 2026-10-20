/* Дизассемблирует код за инструкциями JMPA с битом предсказания.
 *
 * Почему: у C166SV2 второй байт JMPA — `cc<<4 | p`, где младший бит p —
 * статическое предсказание перехода (JMPA+/JMPA-). Модуль C166 для Ghidra
 * декодирует только p = 0; на `EA x1 lo hi` дизассемблер останавливается,
 * и всё, что за ней (ветка «не перешли») и по её адресу (ветка «перешли»),
 * остаётся данными. ИЗМЕРЕНО на I444GI04: неразобранные куски кода почти
 * все начинаются с `ea 31`, `ea 71`, `ea f1`, `ea 81` …; детектор пропусков
 * воспламенения (0xC26DEC…) лежал именно в таком куске.
 *
 * Сама инструкция остаётся неразобранной (4 байта); скрипт размечает
 * продолжение (адрес + 4) и цель (сегмент текущего адреса : lo hi) и
 * повторяет до неподвижной точки. Условие перехода в листинге не видно —
 * его читать по байту: старшая тетрада второго байта, коды cc_* C166.
 *
 * Аргументы: [начало_hex] [конец_hex]. Нужен проект без -readOnly.
 * @category opencalib
 */

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.Memory;

public class MFJmpa extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] a = getScriptArgs();
        long lo = a.length > 0 ? Long.decode(a[0]) : 0xC00400L;
        long hi = a.length > 1 ? Long.decode(a[1]) : 0xC80000L;
        Listing l = currentProgram.getListing();
        Memory mem = currentProgram.getMemory();
        int before = count(l, lo, hi), pass = 0, added;
        do {
            added = 0;
            pass++;
            for (long p = lo; p < hi - 4; p++) {
                Address at = toAddr(p);
                if ((mem.getByte(at) & 0xFF) != 0xEA) continue;
                int b1 = mem.getByte(at.add(1)) & 0xFF;
                if ((b1 & 0x0F) != 0x01) continue;
                if (l.getInstructionContaining(at) != null) continue;
                // Только если перед ней разобранный код: иначе это байты данных.
                Instruction prev = l.getInstructionContaining(at.subtract(1));
                if (prev == null) continue;
                int tlo = mem.getByte(at.add(2)) & 0xFF, thi = mem.getByte(at.add(3)) & 0xFF;
                Address next = at.add(4);
                Address tgt = toAddr((p & 0xFF0000L) | (thi << 8) | tlo);
                for (Address t : new Address[]{next, tgt}) {
                    if (t.getOffset() < lo || t.getOffset() >= hi) continue;
                    if (l.getInstructionAt(t) != null) continue;
                    new DisassembleCommand(t, null, true).applyTo(currentProgram, monitor);
                    if (l.getInstructionAt(t) != null) added++;
                }
            }
            println(String.format("проход %d: новых точек %d", pass, added));
        } while (added > 0 && pass < 30);
        println(String.format("инструкций в [%x,%x): было %d, стало %d", lo, hi, before, count(l, lo, hi)));
    }

    private int count(Listing l, long lo, long hi) {
        int n = 0;
        for (Instruction i : l.getInstructions(new AddressSet(toAddr(lo), toAddr(hi - 1)), true)) n++;
        return n;
    }
}
