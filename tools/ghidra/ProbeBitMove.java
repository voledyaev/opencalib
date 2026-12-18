/* Executable check of BMOV/BMOVN against C166 Instruction Set Manual p45-46.
 * Synthetic instructions in a temporary memory block; run with -readOnly.
 * Checks all source/destination-bit combinations, flags and untouched bits.
 * @category opencalib
 */
import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import java.io.ByteArrayInputStream;

public class ProbeBitMove extends GhidraScript {
    @Override
    public void run() throws Exception {
        Address base = toAddr(0x100000);
        byte[] bytes = new byte[16];
        // (N)BMOV r8.6,r1.0. Each instruction uses independent context.
        bytes[0] = 0x4a; bytes[1] = (byte)0xf1; bytes[2] = (byte)0xf8; bytes[3] = 0x06;
        bytes[8] = 0x3a; bytes[9] = (byte)0xf1; bytes[10] = (byte)0xf8; bytes[11] = 0x06;
        currentProgram.getMemory().createInitializedBlock("bitmove_probe", base,
            new ByteArrayInputStream(bytes), bytes.length, monitor, false);
        int failed = 0;
        for (int neg = 0; neg < 2; neg++) {
            Address entry = base.add(neg * 8);
            disassemble(entry);
            for (int source = 0; source < 2; source++) {
                for (int prior = 0; prior < 2; prior++) {
                    EmulatorHelper emu = new EmulatorHelper(currentProgram);
                    try {
                        emu.writeRegister(emu.getPCRegister(), entry.getOffset());
                        emu.writeRegister("r1", 0xAA00 | source);
                        emu.writeRegister("r8", 0xA500 | (prior << 6));
                        emu.writeRegister("PSW", 0xFFFF);
                        if (!emu.step(monitor)) throw new Exception(emu.getLastError());
                        long flags = emu.readRegister("PSW").longValue() & 0x1F;
                        long value = emu.readRegister("r8").longValue() & 0xFFFF;
                        long expectedFlags = source | ((1 - source) << 3);
                        long expectedValue = 0xA500 | ((source ^ neg) << 6);
                        boolean ok = flags == expectedFlags && value == expectedValue
                            && (emu.readRegister("r1").longValue() & 0xFFFF) == (0xAA00 | source);
                        if (!ok) failed++;
                        println(String.format("%s source=%d prior=%d flags=%02X expected=%02X r8=%04X expected=%04X %s",
                            neg == 0 ? "BMOV" : "BMOVN", source, prior, flags, expectedFlags,
                            value, expectedValue, ok ? "PASS" : "FAIL"));
                    } finally { emu.dispose(); }
                }
            }
        }
        println("RESULT " + (8 - failed) + "/8 passed");
        if (failed != 0) throw new Exception("C166 BMOV/BMOVN flag semantics differ from manual");
    }
}
