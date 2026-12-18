/* Disassemble code after JMPA instructions carrying the prediction bit.
 *
 * On C166SV2 the second JMPA byte combines cc<<4 with the low static prediction bit p
 * (JMPA+/JMPA-). Ghidra's C166 module decodes only p = 0. EA x1 lo hi stops decoding
 * and leaves both the fall-through and taken paths as data. On I444GI04 almost all
 * missed blocks started with ea 31, ea 71, ea f1, ea 81, etc., including misfire
 * detection at 0xC26DEC.
 *
 * Leave the four-byte instruction undecoded. Mark its continuation (address + 4) and
 * target (current segment and lo hi) until coverage stabilizes. Read the condition
 * from the high nibble of byte two using C166 cc_* codes.
 *
 * Pass [start_hex] [end_hex]. Use a project without -readOnly.
 * @category opencalib
 */

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.Memory;

public class MFJmpa extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] a = getScriptArgs();
        long lo = a.length > 0 ? Long.decode(a[0]) : 0xC00400L;
        long hi = a.length > 1 ? Long.decode(a[1]) : 0xC80000L;
        Listing l = currentProgram.getListing();
        Memory mem = currentProgram.getMemory();
        int before = count(l, lo, hi), pass = 0, added;
        do {
            added = 0;
            pass++;
            for (long p = lo; p < hi - 4; p++) {
                Address at = toAddr(p);
                if ((mem.getByte(at) & 0xFF) != 0xEA) continue;
                int b1 = mem.getByte(at.add(1)) & 0xFF;
                if ((b1 & 0x0F) != 0x01) continue;
                if (l.getInstructionContaining(at) != null) continue;
                // Require preceding disassembled code to avoid interpreting data.
                Instruction prev = l.getInstructionContaining(at.subtract(1));
                if (prev == null) continue;
                int tlo = mem.getByte(at.add(2)) & 0xFF, thi = mem.getByte(at.add(3)) & 0xFF;
                Address next = at.add(4);
                Address tgt = toAddr((p & 0xFF0000L) | (thi << 8) | tlo);
                for (Address t : new Address[]{next, tgt}) {
                    if (t.getOffset() < lo || t.getOffset() >= hi) continue;
                    if (l.getInstructionAt(t) != null) continue;
                    new DisassembleCommand(t, null, true).applyTo(currentProgram, monitor);
                    if (l.getInstructionAt(t) != null) added++;
                }
            }
            println(String.format("проход %d: новых точек %d", pass, added));
        } while (added > 0 && pass < 30);
        println(String.format("инструкций в [%x,%x): было %d, стало %d", lo, hi, before, count(l, lo, hi)));
    }

    private int count(Listing l, long lo, long hi) {
        int n = 0;
        for (Instruction i : l.getInstructions(new AddressSet(toAddr(lo), toAddr(hi - 1)), true)) n++;
        return n;
    }
}
