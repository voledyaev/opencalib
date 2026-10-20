/* Точки входа для raw-дампа M74 (ST10F276).
 *
 * Ghidra не знает, где в сыром бинарнике код. Векторная таблица лежит в начале
 * флеша: 128 записей по 4 байта, каждая -- JMPS (opcode 0xFA) в сегмент 0xC0.
 * Декодируем их, дизассемблируем цели и создаём там функции. Дальше
 * авто-анализ раскрутит остальное по вызовам.
 *
 * @category opencalib
 */

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Function;
import ghidra.program.model.mem.Memory;

import java.util.TreeSet;

public class BootstrapC166 extends GhidraScript {

    static final long FLASH_BASE = 0xC00000L;
    static final int  VECTORS    = 128;   // 0x200 байт таблицы

    @Override
    public void run() throws Exception {
        Memory mem = currentProgram.getMemory();
        AddressSpace sp = currentProgram.getAddressFactory().getDefaultAddressSpace();

        TreeSet<Long> targets = new TreeSet<>();
        int jmps = 0;

        for (int i = 0; i < VECTORS; i++) {
            long va = FLASH_BASE + i * 4L;
            Address a = sp.getAddress(va);
            if (!mem.contains(a)) continue;

            int b0 = mem.getByte(a) & 0xFF;
            if (b0 != 0xFA) continue;               // не JMPS -- пропускаем

            int seg = mem.getByte(a.add(1)) & 0xFF;
            int lo  = mem.getByte(a.add(2)) & 0xFF;
            int hi  = mem.getByte(a.add(3)) & 0xFF;
            long tgt = ((long) seg << 16) | (hi << 8) | lo;

            jmps++;
            if (tgt >= FLASH_BASE && tgt < FLASH_BASE + 0xD0000L) {
                targets.add(tgt);
            }
            // сам вектор тоже сделаем кодом
            disassemble(a);
        }

        println("=== BootstrapC166 ===");
        println("векторов с JMPS      : " + jmps);
        println("уникальных целей     : " + targets.size());

        int made = 0, failed = 0;
        for (long t : targets) {
            if (monitor.isCancelled()) break;
            Address a = sp.getAddress(t);
            try {
                disassemble(a);
                Function f = getFunctionAt(a);
                if (f == null) {
                    f = createFunction(a, null);
                }
                if (f != null) made++; else failed++;
            } catch (Exception e) {
                failed++;
            }
        }

        println("создано функций      : " + made);
        println("не удалось           : " + failed);
    }
}
