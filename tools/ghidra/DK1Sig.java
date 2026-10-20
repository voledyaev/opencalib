/* Байтовые сигнатуры кода-потребителей калибровок набора dk1 — вход для
 * tools/derive_dk1.py.
 *
 * Почему маска такая: в других версиях ПО тот же код скомпилирован с
 * другими адресами RAM, калибровок, флагов и функций, а форма инструкций
 * и константы-литералы (#imm) те же. Поэтому у 4-байтной инструкции с
 * адресом памяти (mem, [rX+#off]) маскируются байты 2-3, у битовых — всё,
 * кроме опкода (bitoff у разных версий свой), у calls/jmpa — адрес, у jmpr
 * — смещение (блоки могут сдвигаться). Остаётся каркас: опкоды, регистры,
 * условия, литералы.
 *
 * Аргументы: name:start_hex:n_instr:target_hex ... ; target — инструкция,
 * из байтов 2-3 которой берётся 16-битный адрес калибровки.
 * Печатает строки SIG name off pattern (pattern — hex, '..' = любой байт).
 * @category opencalib
 */
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;

public class DK1Sig extends GhidraScript {
    public void run() throws Exception {
        for (String spec : getScriptArgs()) {
            String[] p = spec.split(":");
            long start = Long.decode(p[1]); int n = Integer.parseInt(p[2]); long tgt = Long.decode(p[3]);
            Instruction ins = getInstructionAt(toAddr(start));
            StringBuilder sb = new StringBuilder();
            int off = 0, tgtOff = -1;
            for (int i = 0; i < n && ins != null; i++, ins = ins.getNext()) {
                byte[] b = ins.getBytes();
                String t = ins.toString().toLowerCase();
                String m = ins.getMnemonicString().toLowerCase();
                boolean[] mask = new boolean[b.length];
                boolean bit = t.matches(".*0x[0-9a-f]+\\.0x[0-9a-f].*") || t.matches(".*r\\d+\\.0x[0-9a-f].*");
                if (ins.getAddress().getOffset() == tgt) tgtOff = off;
                if (bit) { for (int k = 1; k < b.length; k++) mask[k] = true; }
                else if (m.startsWith("calls") || m.startsWith("jmpa") || m.startsWith("jmps")) { for (int k = 1; k < b.length; k++) mask[k] = true; }
                else if (m.startsWith("jmpr")) { mask[1] = true; }
                else if (b.length == 4 && (t.contains("+#0x") || t.matches(".*[ ,]0x[0-9a-f]+.*") || t.matches(".*#0x[0-9a-f]{3,}.*"))) { mask[2] = true; mask[3] = true; }
                for (int k = 0; k < b.length; k++) sb.append(mask[k] ? ".." : String.format("%02x", b[k] & 0xff));
                off += b.length;
            }
            println("SIG " + p[0] + " " + tgtOff + " " + sb);
        }
    }
}
