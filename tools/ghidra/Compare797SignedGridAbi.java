// Compare normal near caller and explicit far entry on the same stock descriptor.
// @category opencalib
import ghidra.app.emulator.EmulatorHelper;
import java.util.ArrayList;
import java.util.Arrays;

public class Compare797SignedGridAbi extends Probe797Maps2d {
    @Override public void run() throws Exception {
        long[] t = Arrays.stream(getScriptArgs()).mapToLong(Long::parseLong).toArray();
        long desc = t[0], setup = t[1], near = t[2], far = t[5], lookupCall = t[8];
        calls.put(setup + 12, near);
        calls.put(near + 12, t[3]);
        calls.put(near + 30, t[4]);
        calls.put(far + 14, t[6]);
        calls.put(lookupCall - 16, t[7]);
        calls.put(lookupCall, t[9]);
        EmulatorHelper e = fresh(0);
        try {
            long rowInput = physical(word(e, setup + 6)), colInput = physical(word(e, setup + 10));
            require(by(e, desc) == 5 && by(e, desc + 1) == 4, "shape");
            ArrayList<int[]> inputs = new ArrayList<>();
            for (int r = 0; r < 5; r++) {
                int a = (byte)by(e, desc + 2 + r);
                for (int c = 0; c < 4; c++) {
                    int x = by(e, desc + 7 + c);
                    inputs.add(new int[]{a, x});
                    if (r < 4 && c < 3) {
                        int b = (byte)by(e, desc + 3 + r), y = by(e, desc + 8 + c);
                        inputs.add(new int[]{(a + b) / 2, (x + y) / 2});
                    }
                }
                inputs.add(new int[]{a, 0});
                inputs.add(new int[]{a, 255});
            }
            for (int[] xy : inputs) {
                by(e, rowInput, xy[0]);
                by(e, colInput, xy[1]);
                runTo(e, setup, setup + 16);
                int normal = e.readRegister("r4").intValue() & 65535;
                e.writeRegister("r12", desc & 0x3fff);
                e.writeRegister("r13", desc >>> 14);
                e.writeRegister("r14", xy[0] & 65535);
                e.writeRegister("r15", xy[1]);
                runTo(e, far, lookupCall + 6);
                require((e.readRegister("r4").intValue() & 65535) == normal, "result differs");
                require(e.readRegister("r0").intValue() == 0xa000, "stack");
            }
            println("GRID_ABI_MATCH " + inputs.size());
        } finally { e.dispose(); }
    }
}
