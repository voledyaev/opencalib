// Execute the three instructions that select each ordinary inline branch slot.
// @category opencalib
import ghidra.app.emulator.EmulatorHelper;

public class Probe797SlotJumps extends Probe797Maps2d {
    public void run() throws Exception {
        for (String arg : getScriptArgs()) {
            int start = Integer.parseInt(arg);
            int first = start + 8;
            EmulatorHelper cpu = fresh(0);
            try {
                for (int state = 0; state < 8; state++) {
                    cpu.writeRegister("r1", state);
                    int slot = first + 8 * state;
                    runTo(cpu, start, slot);
                    require((cpu.readRegister("r1").intValue() & 0xffff) == (slot & 0xffff),
                            "computed slot at " + start);
                }
            } finally {
                cpu.dispose();
            }
            println("INLINE_SLOTS " + start + " 8 PASS");
        }
    }
}
