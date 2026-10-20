/* Кто читает и пишет заданные переменные RAM (16-битные смещения под
 * extp 0x380 или прямые адреса 0xC000+). Текстовый поиск по операндам, а не
 * по ссылкам Ghidra: ссылки теряются на [rX+#off], а нам важен полный список
 * писателей — от него зависит, чей сигнал лежит в переменной.
 * Помечает W, если адрес — первый (целевой) операнд mov/movb/add/sub/... .
 * Аргументы: 16-битные адреса.
 * @category opencalib
 */
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import java.util.*;

public class DK1Ram extends GhidraScript {
    public void run() throws Exception {
        String[] a = getScriptArgs();
        InstructionIterator it = currentProgram.getListing().getInstructions(true);
        while (it.hasNext()) {
            Instruction ins = it.next();
            String t = ins.toString().toLowerCase();
            for (String s : a) {
                String h = "0x" + Long.toHexString(Long.decode(s));
                int i = t.indexOf(h);
                if (i < 0) continue;
                int e = i + h.length();
                if (e < t.length() && Character.isLetterOrDigit(t.charAt(e))) continue;
                String m = ins.getMnemonicString().toLowerCase();
                int sp = t.indexOf(' ');
                boolean first = sp >= 0 && t.substring(sp + 1).startsWith(h) || t.substring(sp+1).startsWith("[r") && t.indexOf(h) < t.indexOf(',');
                boolean w = first && !m.startsWith("cmp") && !m.startsWith("j") && !m.startsWith("calls");
                Function f = getFunctionContaining(ins.getAddress());
                println(String.format("VAR %s %s %s  %-36s %s", h, w ? "W" : "r", ins.getAddress(), t,
                        f == null ? "?" : f.getName()));
            }
        }
    }
}
