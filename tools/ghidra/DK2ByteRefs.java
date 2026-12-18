/* Search code bank 0xC00000-0xC7FFFF for 16-bit values by byte pattern. Show the
 * containing instruction and function or mark a match outside known code.
 *
 * Ghidra omits [rX+#off] and incomplete code. Disassemble unmatched regions with
 * DK2Dis.java before classifying them as data.
 *
 * Pass <a16_hex> [<a16_hex> ...] in operand form.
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
                    // Bytes in separate instructions form an accidental match.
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
