/* Disassemble missed call targets and report code coverage before and after.
 *
 * Analysis starts at interrupt vectors. Routines reached only from unanalyzed code
 * remain data, as happened to the ROM checksum routine.
 *
 * Follow call references from known instructions and search unparsed code for CALLS
 * seg,addr (DA ss lo hi) until no new targets appear. Then try typical initial
 * instructions at the start of each gap. Require adjacent code or clean decoding to
 * avoid false functions from data resembling CALLS.
 *
 * Optional hex end of code defaults to 0xC80000, the start of calibrations.
 * @category opencalib
 */

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.symbol.Reference;
import java.util.*;

public class Coverage extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] a = getScriptArgs();
        long end = a.length > 0 ? Long.decode(a[0]) : 0xC80000L;
        Address lo = toAddr(0xC00000L), hi = toAddr(end - 1);
        AddressSet code = new AddressSet(lo, hi);
        Listing l = currentProgram.getListing();
        Memory mem = currentProgram.getMemory();

        println(String.format("до: инструкций %d, функций %d", count(l, code),
                currentProgram.getFunctionManager().getFunctionCount()));

        for (int pass = 1; pass <= 20; pass++) {
            Set<Address> targets = new TreeSet<>();
            // 1. Follow calls from disassembled code.
            for (Instruction ins : l.getInstructions(code, true)) {
                for (Reference r : ins.getReferencesFrom()) {
                    if (r.getReferenceType().isCall() && code.contains(r.getToAddress())
                            && l.getInstructionAt(r.getToAddress()) == null) {
                        targets.add(r.getToAddress());
                    }
                }
            }
            // 2. Find CALLS in unparsed regions.
            byte[] buf = new byte[(int) (end - 0xC00000L)];
            mem.getBytes(lo, buf);
            for (int i = 0; i + 4 <= buf.length; i += 2) {
                if ((buf[i] & 0xFF) != 0xDA) continue;
                int seg = buf[i + 1] & 0xFF;
                if (seg < 0xC0 || seg > 0xC7) continue;
                Address at = lo.add(i);
                if (l.getInstructionContaining(at) != null) continue;
                long t = ((long) seg << 16) | ((buf[i + 2] & 0xFF) | ((buf[i + 3] & 0xFF) << 8));
                if ((t & 1) != 0 || t >= end) continue;
                Address ta = toAddr(t);
                if (l.getInstructionAt(ta) == null) targets.add(ta);
            }
            int added = 0;
            for (Address t : targets) {
                if (l.getInstructionAt(t) != null) continue;
                DisassembleCommand cmd = new DisassembleCommand(t, null, true);
                if (!cmd.applyTo(currentProgram, monitor) || l.getInstructionAt(t) == null) continue;
                if (getFunctionAt(t) == null) {
                    new CreateFunctionCmd(t).applyTo(currentProgram, monitor);
                }
                added++;
            }
            // 3. Inspect gaps in the code region that begin with a typical
            // instruction (jmpa, extp, memory/register mov, calls).
            // These can be missed continuations of functions reached through
            // jump tables or branches after jmpa.
            if (added == 0) {
                AddressSet gaps = new AddressSet(lo, hi);
                for (Instruction ins : l.getInstructions(code, true)) {
                    gaps.delete(ins.getMinAddress(), ins.getMaxAddress());
                }
                for (AddressRange r : gaps) {
                    if (r.getLength() < 16) continue;
                    Address st = r.getMinAddress();
                    if ((st.getOffset() & 1) != 0) st = st.add(1);
                    int op = mem.getByte(st) & 0xFF;
                    if (op != 0xEA && op != 0xD7 && op != 0xDA && op != 0xE6 && op != 0xF2
                            && op != 0xF6 && op != 0xE7 && op != 0xF7 && op != 0xF3) continue;
                    DisassembleCommand cmd = new DisassembleCommand(st, null, true);
                    if (cmd.applyTo(currentProgram, monitor) && l.getInstructionAt(st) != null) {
                        added++;
                    }
                }
            }
            println(String.format("проход %d: целей %d, разобрано новых %d, инструкций %d",
                    pass, targets.size(), added, count(l, code)));
            if (added == 0) break;
        }
        println(String.format("после: инструкций %d, функций %d", count(l, code),
                currentProgram.getFunctionManager().getFunctionCount()));
    }

    private long count(Listing l, AddressSetView set) {
        long n = 0;
        for (Instruction ins : l.getInstructions(set, true)) n++;
        return n;
    }
}
