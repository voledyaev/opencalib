// Replay literal-pointer grid consumers with controlled Q8 cache words in private emulator RAM.
// @category opencalib
import ghidra.app.emulator.EmulatorHelper;
import java.util.Arrays;

public class Probe797LiteralConsumers extends Probe797Maps2d {
    private int register(EmulatorHelper cpu, int index) {
        return cpu.readRegister("r" + index).intValue() & 0xffff;
    }

    private int pointer(EmulatorHelper cpu, int index) {
        return register(cpu, index + 1) * 0x4000 + register(cpu, index);
    }

    private int blend(int left, int right, int fraction) {
        return left + Math.floorDiv((right - left) * fraction, 256);
    }

    @Override public void run() throws Exception {
        for (String argument : getScriptArgs()) {
            int[] args = Arrays.stream(argument.split(",")).mapToInt(Integer::parseInt).toArray();
            int start = args[0], call = args[1], values = args[3], stride = args[4];
            int rows = args[5], cols = args[6], rowRam = args[7], colRam = args[8];
            calls.put((long) call, (long) args[2]);
            byte[] rom = getBytes(toAddr(values), rows * cols);
            int nodes = 0, interiors = 0;
            EmulatorHelper cpu = fresh(0);
            try {
                for (int y = 0; y < rows; y++) {
                    for (int x = 0; x < cols; x++) {
                        int index = y * cols + x;
                        boolean inner = x + 1 < cols && y + 1 < rows;
                        for (int sample = 0; sample < (inner ? 2 : 1); sample++) {
                            // Unequal fractions exercise the coordinate order, including flat stock maps.
                            int fy = sample * 173, fx = sample * 61;
                            int row = y * 256 + fy, col = x * 256 + fx;
                            word(cpu, rowRam, row);
                            word(cpu, colRam, col);
                            cpu.writeRegister("r0", 0xa000);
                            runTo(cpu, start, call);
                            require(register(cpu, 0) == 0x9ffc && word(cpu, 0x9ffc) == row
                                    && word(cpu, 0x9ffe) == col, "stack at " + call);
                            require(pointer(cpu, 12) == values && pointer(cpu, 14) == stride
                                    && by(cpu, stride) == cols, "pointers at " + call);
                            int expected = rom[index] & 255;
                            if (sample == 1) {
                                int top = blend(expected, rom[index + 1] & 255, fx);
                                int bottom = blend(rom[index + cols] & 255, rom[index + cols + 1] & 255, fx);
                                expected = blend(top, bottom, fy);
                                interiors++;
                            } else {
                                nodes++;
                            }
                            runTo(cpu, call, call + 4);
                            require(register(cpu, 4) == expected, "cell " + index + " at " + call);
                        }
                    }
                }
            } finally {
                cpu.dispose();
            }
            println("LITERAL_GRID " + call + " " + nodes + " " + interiors + " PASS");
        }
    }
}
