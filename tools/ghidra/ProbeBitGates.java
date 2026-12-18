/* Execute actual MOVB / BMOV / JMPA gate tails with controlled source bits.
 * Args: EXTP instruction addresses, found from each image's own bytes.
 * Source is injected into r1 as after MOVB; no I/O or engine model is emulated.
 * Both initial destination states must give the same source-dependent branch.
 * Requires c166-bitmove.patch. Run read-only.
 * @category opencalib
 */
import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;

public class ProbeBitGates extends GhidraScript {
    @Override
    public void run() throws Exception {
        int cases = 0;
        for (String arg : getScriptArgs()) {
            Address prefix = toAddr(Long.decode(arg));
            byte[] b = getBytes(prefix, 16);
            if ((b[0] & 255) != 0xd7 || b[1] != 0x40 || (b[4] & 255) != 0xf3
                    || (b[5] & 255) != 0xf2 || b[8] != 0x4a || (b[9] & 255) != 0xf1
                    || (b[10] & 255) != 0xf8 || (b[11] & 0xf0) != 0
                    || (b[12] & 255) != 0xea || b[13] != 0x70)
                throw new Exception("not the expected EXTP/MOVB/BMOV/JMPA NN gate: " + prefix);
            Address entry = prefix.add(8);
            disassemble(entry);
            disassemble(prefix.add(12));
            long fallthrough = prefix.add(16).getOffset();
            long target = (entry.getOffset() & 0xff0000)
                | ((b[14] & 255) | ((b[15] & 255) << 8));
            int bit = b[11] & 15;
            for (int source = 0; source < 2; source++) {
                for (int prior = 0; prior < 2; prior++) {
                    EmulatorHelper emu = new EmulatorHelper(currentProgram);
                    try {
                        emu.writeRegister(emu.getPCRegister(), entry.getOffset());
                        emu.writeRegister("r1", source);
                        emu.writeRegister("r8", prior << bit);
                        emu.writeRegister("PSW", 0xffff);
                        for (int step = 0; step < 2; step++)
                            if (!emu.step(monitor)) throw new Exception(emu.getLastError());
                        long pc = emu.getExecutionAddress().getOffset();
                        long expected = source == 0 ? target : fallthrough;
                        if (pc != expected) throw new Exception("incorrect gate branch " + prefix);
                        println(String.format("GATE %s source=%d prior=%d pc=%06X expected=%06X PASS",
                            prefix, source, prior, pc, expected));
                        cases++;
                    } finally { emu.dispose(); }
                }
            }
        }
        println("RESULT " + cases + "/" + cases + " gate cases passed");
    }
}
