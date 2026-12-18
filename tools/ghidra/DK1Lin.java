/* Disassemble a range linearly, handling the C166 module's unknown JMPA form.
 *
 * In EA c1 lo hi, the low bit of byte two predicts branches on C166SV2. Decoding
 * stops there, truncating FUN_c2d246 and the λ controller tail. Run with -readOnly.
 * The script clears this bit in memory and marks each affected branch with '*' in the
 * listing.
 *
 * Arguments are <start_hex> <end_hex>.
 * @category opencalib
 */
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.Memory;

public class DK1Lin extends GhidraScript {
    public void run() throws Exception {
        long s = Long.decode(getScriptArgs()[0]), e = Long.decode(getScriptArgs()[1]);
        Memory mem = currentProgram.getMemory();
        Listing l = currentProgram.getListing();
        java.util.Set<Long> patched = new java.util.HashSet<>();
        for (long a = s; a < e; a += 2) {
            Address ad = toAddr(a);
            if ((mem.getByte(ad) & 0xFF) == 0xEA && (mem.getByte(toAddr(a + 1)) & 1) == 1) {
                l.clearCodeUnits(ad, toAddr(a + 3), false);
                mem.setByte(toAddr(a + 1), (byte) (mem.getByte(toAddr(a + 1)) & 0xFE));
                patched.add(a);
            }
        }
        l.clearCodeUnits(toAddr(s), toAddr(e), false);
        long a = s;
        while (a < e) {
            Address ad = toAddr(a);
            Instruction ins = l.getInstructionAt(ad);
            if (ins == null) { disassemble(ad); ins = l.getInstructionAt(ad); }
            if (ins == null) { println(String.format("%06x  ??", a)); a += 2; continue; }
            println(String.format("%06x%s %s", a, patched.contains(a) ? "*" : " ", ins.toString()));
            a += ins.getLength();
        }
    }
}
