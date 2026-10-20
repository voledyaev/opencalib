/* Все вхождения 16-битных значений в банке кода (0xC00000-0xC7FFFF) байтовым
 * поиском, с пометкой: внутри какой инструкции (и функции) или вне кода.
 * Зачем: ссылки Ghidra не видят смещений [rX+#off] и обращений из
 * недоразобранного кода. Байтовый поиск ловит все места, где адрес вообще
 * записан в коде; вхождение вне инструкции надо дизассемблировать
 * (DK2Dis.java), прежде чем считать его данными.
 * Аргументы: <a16_hex> [<a16_hex> ...]   (16-битный адрес, как в операнде)
 * @category opencalib
 */
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.*;

public class DK2ByteRefs extends GhidraScript {
    @Override
    public void run() throws Exception {
        Address lo = toAddr(0xC00000L), hi = toAddr(0xC7FFFFL);
        Listing l = currentProgram.getListing();
        for (String s : getScriptArgs()) {
            int v = Integer.decode(s);
            byte[] pat = {(byte) (v & 0xff), (byte) (v >> 8)};
            Address p = lo;
            while (true) {
                Address h = currentProgram.getMemory().findBytes(p, hi, pat, null, true, monitor);
                if (h == null) break;
                Instruction ins = l.getInstructionContaining(h);
                if (ins != null && !ins.contains(h.add(1))) {
                    // два байта в разных инструкциях — совпадение, не операнд
                    println(String.format("%04x %s SPLIT @%s", v, h, ins.getAddress()));
                } else if (ins != null) {
                    Function f = getFunctionContaining(h);
                    println(String.format("%04x %s INS %s @%s %s", v, h,
                            f == null ? "-" : f.getName(), ins.getAddress(), ins));
                } else {
                    println(String.format("%04x %s NO-INS", v, h));
                }
                p = h.add(1);
            }
        }
    }
}
