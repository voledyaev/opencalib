/* Все инструкции, упоминающие калибровки набора dk1 — любым способом.
 *
 * Почему не E2CalibXrefs: тот видит только ссылки Ghidra, а смещение в
 * операнде [rX+#off] и непосредственную константу-базу (mov rX,#0x5978 —
 * загрузка указателя на таблицу) Ghidra ссылкой не оформляет. Здесь
 * разбирается текст каждой инструкции: любое hex-число в операнде, попадающее
 * в 16-битное окно DPP целевого диапазона, считается упоминанием.
 *
 * Аргументы: пары <file_lo> <file_hi> (смещения в образе), сколько угодно.
 * @category opencalib
 */
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.Reference;
import java.util.*;
import java.util.regex.*;

public class DK1Refs extends GhidraScript {
    static long a16(long file) {
        if (file >= 0x84000 && file < 0x88000) return file - 0x84000;
        if (file >= 0x80000 && file < 0x84000) return file - 0x80000 + 0x4000;
        if (file >= 0x88000 && file < 0x8C000) return file - 0x88000 + 0x8000;
        return -1;
    }
    public void run() throws Exception {
        String[] a = getScriptArgs();
        List<long[]> rng = new ArrayList<>();
        for (int i = 0; i + 1 < a.length; i += 2)
            rng.add(new long[]{a16(Long.decode(a[i])), a16(Long.decode(a[i + 1])), Long.decode(a[i])});
        Pattern hex = Pattern.compile("0x([0-9a-fA-F]+)");
        InstructionIterator it = currentProgram.getListing().getInstructions(true);
        while (it.hasNext()) {
            Instruction ins = it.next();
            String txt = ins.toString();
            Set<Long> vals = new TreeSet<>();
            Matcher m = hex.matcher(txt);
            while (m.find()) vals.add(Long.parseLong(m.group(1), 16));
            for (Reference r : ins.getReferencesFrom()) {
                long t = r.getToAddress().getOffset();
                if (t < 0x10000) vals.add(t);
            }
            for (long v : vals) for (long[] r : rng) {
                if (v >= r[0] && v <= r[1]) {
                    Function f = getFunctionContaining(ins.getAddress());
                    long fo = v < 0x4000 ? 0x84000 + v : v < 0x8000 ? 0x80000 + v - 0x4000 : 0x88000 + v - 0x8000;
                    println(String.format("HIT file=0x%05X  %s  %-36s  %s", fo, ins.getAddress(), txt,
                            f == null ? "?" : f.getName()));
                }
            }
        }
    }
}
