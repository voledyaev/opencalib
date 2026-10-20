/* Неразобранные участки кодовой области: размер, начало, первые байты.
 * Аргументы: [начало_hex] [конец_hex] [мин_размер]
 * @category opencalib
 */

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;

public class Gaps extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] a = getScriptArgs();
        Address lo = toAddr(Long.decode(a.length > 0 ? a[0] : "0xC00400"));
        Address hi = toAddr(Long.decode(a.length > 1 ? a[1] : "0xC6B388"));
        int min = a.length > 2 ? Integer.decode(a[2]) : 64;
        Listing l = currentProgram.getListing();
        AddressSet gaps = new AddressSet(lo, hi);
        for (Instruction ins : l.getInstructions(new AddressSet(lo, hi), true)) {
            gaps.delete(ins.getMinAddress(), ins.getMaxAddress());
        }
        long total = 0, big = 0, blank = 0;
        for (AddressRange r : gaps) {
            total += r.getLength();
            byte[] b = getBytes(r.getMinAddress(), (int) Math.min(r.getLength(), 4096));
            boolean empty = true;
            for (byte x : b) if (x != 0 && x != (byte) 0xFF) { empty = false; break; }
            if (empty) { blank += r.getLength(); continue; }
            if (r.getLength() >= min) {
                big += r.getLength();
                StringBuilder sb = new StringBuilder();
                for (int i = 0; i < Math.min(12, b.length); i++) sb.append(String.format("%02x ", b[i]));
                println(String.format("%s +%d  %s", r.getMinAddress(), r.getLength(), sb));
            }
        }
        println(String.format("не разобрано: %d байт, из них пусто (00/FF) %d, крупных кусков >=%d: %d байт",
                total, blank, min, big));
    }
}
