/* Точки входа для образов М73 / М74К (ST10F27x, флеш с физического 0x000000).
 *
 * У этих семейств, в отличие от М74 (XC2765X, база 0xC00000), флеш лежит с
 * нуля: векторы -- JMPS в сегмент 0 (сброс 0x000202), остальные ведут во
 * вторую таблицу 0x004000 приложения, а та -- JMPS в сегменты 1..7.
 * Окно 0x008000-0x017FFF флешем не является (IRAM/XRAM/SFR сегмента 0) и
 * в образе заполнено FF или 00.
 *
 * Аргументы через -scriptArgs: адреса таблиц векторов (hex), по умолчанию
 * 0x0 и 0x4000. У Автэл-вариантов «бошевской» линии вторая таблица своя
 * (вектор сброса JMPS 0x00,0x5002) -- её адрес передаётся явно.
 * @category opencalib
 */

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.mem.Memory;

import java.util.ArrayList;
import java.util.List;
import java.util.TreeSet;

public class BootstrapC166Fam extends GhidraScript {

    static final int VECTORS = 128;

    @Override
    public void run() throws Exception {
        Memory mem = currentProgram.getMemory();
        List<Long> tables = new ArrayList<>();
        for (String s : getScriptArgs()) tables.add(Long.decode(s));
        if (tables.isEmpty()) {
            tables.add(0x0L);
            tables.add(0x4000L);
        }
        TreeSet<Long> targets = new TreeSet<>();
        for (long base : tables) {
            int jmps = 0;
            for (int i = 0; i < VECTORS; i++) {
                Address a = toAddr(base + i * 4L);
                if (!mem.contains(a) || (mem.getByte(a) & 0xFF) != 0xFA) continue;
                int seg = mem.getByte(a.add(1)) & 0xFF;
                int lo = mem.getByte(a.add(2)) & 0xFF;
                int hi = mem.getByte(a.add(3)) & 0xFF;
                long tgt = ((long) seg << 16) | (hi << 8) | lo;
                jmps++;
                if (mem.contains(toAddr(tgt)) && !(tgt >= 0x8000 && tgt < 0x18000)) targets.add(tgt);
                disassemble(a);
            }
            println(String.format("таблица 0x%06X: JMPS %d", base, jmps));
        }
        int made = 0, failed = 0;
        for (long t : targets) {
            Address a = toAddr(t);
            try {
                disassemble(a);
                Function f = getFunctionAt(a);
                if (f == null) f = createFunction(a, null);
                if (f != null) made++; else failed++;
            } catch (Exception e) {
                failed++;
            }
        }
        println("целей " + targets.size() + ", функций создано " + made + ", не удалось " + failed);
    }
}
