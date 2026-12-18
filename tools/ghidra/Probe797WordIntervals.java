// Check stock word-grid interpolation between adjacent signed row breakpoints.
// @category opencalib
import ghidra.app.emulator.EmulatorHelper;
import java.util.Arrays;

public class Probe797WordIntervals extends Probe797Maps2d {
    @Override public void run() throws Exception {
        for (String argument : getScriptArgs()) {
            long[] t = Arrays.stream(argument.split(",")).mapToLong(Long::parseLong).toArray();
            long caller = t[0], entry = t[1], desc = t[5], values = t[12];
            require(t[6] == 8 && t[7] == 6 && t[9] == 2 && t[11] == 1, "grid dimensions");
            calls.clear();
            calls.put(entry + 14, t[2]);
            calls.put(entry + 34, t[3]);
            calls.put(entry + 56, t[4]);
            int cases = 0;
            calls.put(caller, entry);
            EmulatorHelper e = fresh(0);
            try {
                long y = physical(word(e, caller - 6)), x = physical(word(e, caller - 2));
                for (int row = 0; row < 7; row++) {
                    int low = (short)word(e, t[8] + row * 2);
                    int high = (short)word(e, t[8] + (row + 1) * 2);
                    for (int input : new int[]{low + 1, low + (high - low) / 4,
                            low + (high - low) / 2, high - (high - low) / 4, high - 1}) {
                        int fraction = (input - low) * 256 / (high - low);
                        for (int col = 0; col < 6; col++) {
                            int a = (short)word(e, values + 2 * (row * 6 + col));
                            int b = (short)word(e, values + 2 * ((row + 1) * 6 + col));
                            int expected = a + (b - a) * fraction / 256;
                            word(e, y, input);
                            require(by(e, t[10] + col) == col, "column axis");
                            by(e, x, col);
                            runTo(e, caller - 16, caller + 4);
                            int actual = e.readRegister("r4").shortValue();
                            require(actual == expected, "row " + row + " input " + input
                                + " col " + col + " expected " + expected + " actual " + actual);
                            require(e.readRegister("r0").intValue() == 0xa000, "stack");
                            cases++;
                        }
                    }
                }
            } finally { e.dispose(); }
            println("WORDGRID " + caller + " " + desc + " " + cases);
        }
    }
}
