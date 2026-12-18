/* Execute the actual 0x7722C bit-0 output gate in an isolated emulator.
 * Args: EXTP/MOVB prefix, found independently for each image.
 * Only this straight-line gate is modelled; no ADC, scheduler or engine.
 * @category opencalib
 */
import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.memstate.MemoryState;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Instruction;

public class ProbeSignalGate extends GhidraScript {
    private int extpLeft;
    private long page;

    @Override
    public void run() throws Exception {
        Address prefix = toAddr(Long.decode(getScriptArgs()[0]));
        byte[] b = getBytes(prefix, 32);
        if ((b[8] & 255) != 0x4a || (b[9] & 255) != 0xf7 || (b[10] & 255) != 0xfc
                || (b[11] & 255) != 0x0f || (b[12] & 255) != 0x7d
                || (b[18] & 255) != 0xf6 || (b[19] & 255) != 0xfd
                || (b[28] & 255) != 0xf6 || (b[29] & 255) != 0x8e)
            throw new Exception("unexpected signal-gate encoding");
        long output = ((b[16] & 255) << 14) | ((b[20] & 255) | ((b[21] & 255) << 8));
        Address entry = prefix.add(8), stop = prefix.add(32);
        disassemble(entry);
        int cases = 0;
        for (int mask : new int[] {0xff, 2, 0, 1}) {
            for (int prior = 0; prior < 2; prior++) {
                extpLeft = 0; page = 0;
                EmulatorHelper emu = new EmulatorHelper(currentProgram);
                try {
                    emu.registerCallOtherCallback("GetPagedOffset", new Translate());
                    emu.writeRegister(emu.getPCRegister(), entry.getOffset());
                    emu.writeRegister("r7", mask);
                    emu.writeRegister("r12", prior << 15);
                    emu.writeRegister("r13", 0x1234);
                    emu.writeRegister("PSW", 0xffff);
                    emu.writeMemory(toAddr(output), new byte[] {(byte)0xef, (byte)0xbe});
                    emu.writeMemory(toAddr(0xff1c), new byte[] {0, 0});
                    int steps = 0;
                    while (!emu.getExecutionAddress().equals(stop) && steps++ < 20) {
                        Address pc = emu.getExecutionAddress();
                        Instruction ins = getInstructionAt(pc);
                        if (ins == null) { disassemble(pc); ins = getInstructionAt(pc); }
                        if (ins == null) throw new Exception("cannot decode " + pc);
                        byte[] op = ins.getBytes();
                        boolean extp = (op[0] & 255) == 0xd7 && op.length == 4;
                        if (extp) {
                            page = (op[2] & 255) | ((op[3] & 255) << 8);
                            extpLeft = ((op[1] >> 4) & 3) + 1;
                        }
                        if (!emu.step(monitor)) throw new Exception(emu.getLastError());
                        if (!extp && extpLeft > 0) extpLeft--;
                    }
                    if (!emu.getExecutionAddress().equals(stop)) throw new Exception("step limit");
                    byte[] actual = emu.readMemory(toAddr(output), 2);
                    long value = (actual[0] & 255) | ((actual[1] & 255) << 8);
                    long expected = (mask & 1) != 0 ? 0x1234 : 0;
                    if (value != expected) throw new Exception("incorrect signal-gate result");
                    println(String.format("SIGNAL %s mask=%02X prior=%d output=%06X value=%04X PASS",
                        prefix, mask, prior, output, value));
                    cases++;
                } finally { emu.dispose(); }
            }
        }
        println("RESULT " + cases + "/" + cases + " signal cases passed");
    }

    private class Translate extends BreakCallBack {
        @Override
        public boolean pcodeCallback(PcodeOpRaw op) {
            if (extpLeft <= 0) throw new IllegalStateException("unexpected access without EXTP");
            MemoryState state = emulate.getMemoryState();
            long offset = state.getValue(op.getInput(1)) & 0x3fff;
            state.setValue(op.getOutput(), (page << 14) | offset);
            return true;
        }
    }
}
