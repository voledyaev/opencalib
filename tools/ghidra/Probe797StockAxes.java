// Check stock 8- and 16-bit axis helpers and their writes to the actual coordinate cache.
// @category opencalib
import ghidra.app.emulator.EmulatorHelper;
import java.util.Arrays;
import java.util.TreeSet;

public class Probe797StockAxes extends Probe797Maps2d {
    private int coordinate(int[] points, int input) {
        if (input <= points[0]) return 0;
        int last = points.length - 1;
        if (input >= points[last]) return last * 256;
        int i = 0;
        while (points[i + 1] <= input) i++;
        return i * 256 + (input - points[i]) * 256 / (points[i + 1] - points[i]);
    }

    @Override public void run() throws Exception {
        for (String argument : getScriptArgs()) {
            int[] a = Arrays.stream(argument.split(",")).mapToInt(Integer::parseInt).toArray();
            int call = a[0], target = a[1], end = a[2], ram = a[3], header = a[4];
            int width = a[5], count = a[6];
            boolean far = a[7] != 0, cached = a[8] != 0;
            calls.put((long) call, (long) target);
            int[] points = new int[count];
            TreeSet<Integer> inputs = new TreeSet<>();
            inputs.add(0);
            inputs.add(width == 2 ? 65535 : 255);
            byte[] axis = getBytes(toAddr(header + width), count * width);
            for (int i = 0; i < count; i++) {
                points[i] = width == 2 ? u16(axis, 2 * i) : axis[i] & 255;
                inputs.add(points[i]);
                if (i != 0) inputs.add((points[i - 1] + points[i]) / 2);
            }
            int cases = 0;
            EmulatorHelper cpu = fresh(0);
            try {
                int logical = far ? header & 0x3fff : header - (0x2e << 14);
                require(far || (logical >= 0 && logical < 0x8000), "near axis address");
                for (int input : inputs) {
                    for (int old : cached ? new int[]{0, (count - 1) * 256} : new int[]{0}) {
                        int want = coordinate(points, input);
                        word(cpu, ram, want ^ 0xffff);
                        cpu.writeRegister("r12", logical);
                        if (far) cpu.writeRegister("r13", header >> 14);
                        cpu.writeRegister(far ? "r14" : "r13", input);
                        if (cached) cpu.writeRegister(far ? "r15" : "r14", old);
                        runTo(cpu, call, end);
                        require(word(cpu, ram) == want, "coordinate store at " + call + " for input " + input);
                        cases++;
                    }
                }
            } finally {
                cpu.dispose();
            }
            println("STOCK_AXIS " + call + " " + cases + " PASS");
        }
    }
}
