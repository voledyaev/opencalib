// C166 producer -> five stock grid argument slices. No lookup or ECU execution.
// @category opencalib
import ghidra.app.emulator.EmulatorHelper;
import java.util.Arrays;

public class Probe797GridSelector extends Probe797Maps2d {
    private int reg(EmulatorHelper e, int n) {
        return e.readRegister("r" + n).intValue() & 0xffff;
    }

    public void run() throws Exception {
        String[] args = getScriptArgs();
        int[] writer = numbers(args[0]);
        int start = writer[0], stop = writer[1], src = writer[2], out = writer[3];
        int flag = writer[4], bit = writer[5];
        int[][] sites = new int[args.length - 1][];
        for (int i = 0; i < sites.length; i++) sites[i] = numbers(args[i + 1]);
        int consumers = 0;
        EmulatorHelper e = fresh(0);
        try {
            for (int input = 0; input < 256; input++) {
                int expected = input == 0 ? 0 : 1;
                int alternate = (input & 1) == 0 ? 0xa55a : 0x5aa5;
                int initial = (alternate & ~(1 << bit)) | ((expected ^ 1) << bit);
                word(e, flag, initial);
                by(e, src, input);
                by(e, out, 0xc5);
                by(e, out + 1, 0x35);
                e.writeRegister("r4", 0xad7c);
                runTo(e, start, stop);
                require(by(e, out) == expected && by(e, src) == input
                        && by(e, out + 1) == 0x35, "selector result, source or next byte");
                require(((word(e, flag) >> bit) & 1) == expected, "intermediate source bit");
                for (int[] site : sites) {
                    int call = site[0], address = site[1 + expected], stride = site[3];
                    runTo(e, call - 22, call);
                    require(reg(e, 2) == 4 * expected && reg(e, 12) == (address & 0x3fff)
                            && reg(e, 13) == (address >> 14) && reg(e, 14) == (stride & 0x3fff)
                            && reg(e, 15) == (stride >> 14) && by(e, stride) == site[4],
                            "selector/ROM pointer/stride at " + Long.toHexString(call));
                    consumers++;
                }
            }
        } finally { e.dispose(); }
        println("GRID_SELECTOR " + start + " 256 " + consumers + " PASS");
    }

    private int[] numbers(String row) {
        return Arrays.stream(row.split(",")).mapToInt(Integer::parseInt).toArray();
    }
}
