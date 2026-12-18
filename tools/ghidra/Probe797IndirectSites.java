// Verify conditional indexed operands and wrapper argument handoff at the lookup boundary.
// @category opencalib
import ghidra.app.emulator.EmulatorHelper;
import java.util.Arrays;

public class Probe797IndirectSites extends Probe797Maps2d {
    private int register(EmulatorHelper e, int n) {
        return e.readRegister("r" + n).intValue() & 0xffff;
    }

    private void indexed(int[] row, int selector) throws Exception {
        int call = row[0], wanted = row[2 + selector], stride = row[4];
        EmulatorHelper e = fresh(0);
        try {
            by(e, row[1], selector);
            runTo(e, call - 22, call);
            require(register(e, 2) == 4 * selector, "scaled selector");
            require(register(e, 12) == (wanted & 0x3fff) && register(e, 13) == (wanted >> 14),
                    "data pointer");
            require(register(e, 14) == (stride & 0x3fff) && register(e, 15) == (stride >> 14)
                    && by(e, stride) == row[5], "stride pointer and byte");
        } finally {
            e.dispose();
        }
    }

    private void wrapper(int call, int variant) throws Exception {
        EmulatorHelper e = fresh(0);
        try {
            int x = 0x1234 + variant, y = 0x4567 - variant, old = 0x103 + 17 * variant;
            int delta = 0x16 + variant, base = 0x40 + 3 * variant, page = 0x2c + variant;
            e.writeRegister("r4", x);
            e.writeRegister("r10", y);
            e.writeRegister("r12", old);
            e.writeRegister("r14", delta);
            e.writeRegister("r1", base);
            e.writeRegister("r13", page);
            runTo(e, call - 12, call);
            require(register(e, 0) == 0x9ffc && word(e, 0x9ffc) == y
                    && word(e, 0x9ffe) == x, "stack handoff");
            require(register(e, 12) == old + delta && register(e, 13) == page
                    && register(e, 14) == base + 1 && register(e, 15) == page, "wrapper pointers");
        } finally {
            e.dispose();
        }
    }

    @Override
    public void run() throws Exception {
        for (String arg : getScriptArgs()) {
            int[] row = Arrays.stream(arg.split(",")).mapToInt(Integer::parseInt).toArray();
            for (int stimulus = 0; stimulus < 2; stimulus++) {
                if (row.length == 1) wrapper(row[0], stimulus);
                else indexed(row, stimulus);
            }
            println("INDIRECT_SITE " + row[0] + " 2 PASS");
        }
    }
}
