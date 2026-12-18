// Exercise each lookup-axis ABI observed in the remaining 797 direct-grid callers.
// @category opencalib
import ghidra.app.emulator.EmulatorHelper;

public class Probe797GridAxisHelpers extends Probe797Maps2d {
    @Override public void run() throws Exception {
        for (String arg : getScriptArgs()) {
            String[] f = arg.split(",");
            long caller = Long.decode(f[0]), target = Long.decode(f[1]);
            boolean far = Integer.parseInt(f[2]) == 1;
            int width = Integer.parseInt(f[3]);
            boolean cached = Integer.parseInt(f[4]) == 1;
            int[] points = width == 1 ? new int[]{7, 42, 128, 220}
                                      : new int[]{0x12, 0x301, 0x8001, 0xf9aa};
            // Use a true direct CALL to this helper with a synthetic counted axis.
            // The near ABI accesses the test array through startup DPP0=0x2e.
            long offset = 0x2600, physical = (0x2eL << 14) + offset;
            calls.put(caller, target);
            int count = 0;
            EmulatorHelper e = fresh(0);
            try {
                if (width == 1) by(e, physical, 4); else word(e, physical, 4);
                for (int i = 0; i < 4; i++) {
                    long at = physical + width*(i + 1);
                    if (width == 1) by(e, at, points[i]); else word(e, at, points[i]);
                }
                int limit = width == 1 ? 255 : 65535;
                for (int q : new int[]{0, points[0], points[0]+1, points[1]-1, points[1],
                           points[2]-1, points[2], points[2]+1, points[3]-1, points[3], limit}) {
                    int expected;
                    if (q <= points[0]) expected = 0;
                    else if (q >= points[3]) expected = 3 << 8;
                    else {
                        int cell = 0;
                        while (q >= points[cell+1]) cell++;
                        expected = 256*cell + 256*(q-points[cell])/(points[cell+1]-points[cell]);
                    }
                    for (int previous : cached ? new int[]{0,256,512,768} : new int[]{0}) {
                        e.writeRegister("r12",offset);
                        if (far) e.writeRegister("r13",0x2e);
                        e.writeRegister(far ? "r14" : "r13", q);
                        if (cached) e.writeRegister(far ? "r15" : "r14", previous);
                        runTo(e, caller, caller + 4);
                        int actual = e.readRegister("r4").intValue() & 65535;
                        require(actual == expected,"axis " + Long.toHexString(target) + " input " + q
                                + " cache " + previous + " expected " + expected + " actual " + actual);
                        count++;
                    }
                }
                println("AXIS_CONTROL " + target + " " + count);
            } finally { e.dispose(); }
        }
    }
}
