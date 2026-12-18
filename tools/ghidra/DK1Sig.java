/* Extract dk1 consumer signatures for tools/derive_dk1.py.
 *
 * RAM, calibration, flag and function addresses vary by version. Instruction forms
 * and #imm literals remain stable. Mask bytes 2–3 of four-byte memory instructions
 * (mem, [rX+#off]), all but the opcode in bit operations (variable bitoff),
 * calls/jmpa addresses and jmpr offsets. Retain opcodes, registers, conditions and
 * literals.
 *
 * Pass name:start_hex:n_instr:target_hex ... where bytes 2–3 of the target
 * instruction give the 16-bit calibration address. Output SIG name off pattern in hex
 * with '..' matching any byte.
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
