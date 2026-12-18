/* Find M73 / M74K entry points (ST10F27x, flash at physical 0x000000).
 *
 * M74 (XC2765X) has base 0xC00000. Here flash starts at zero. JMPS vectors target
 * segment 0 (reset 0x000202), with the others leading to the application vector table
 * at 0x004000 and then segments 1..7. Segment 0 IRAM/XRAM/SFR occupies
 * 0x008000-0x017FFF, represented by FF or 00 in the file.
 *
 * Pass hex vector table addresses via -scriptArgs, default 0x0 and 0x4000. For Avtel
 * variants of Bosch M73, supply their second table explicitly (reset vector JMPS
 * 0x00,0x5002).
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
