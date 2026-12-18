// Distinguish signed 16-bit differences from signed/unsigned endpoint arithmetic.
// @category opencalib
import ghidra.app.emulator.EmulatorHelper;
import java.util.*;

public class ProbeM73BoschWordOrder extends ProbeM73BoschMapGroups {
    // Start, end, packed fraction and independently calculated 16-bit output.
    private static final int[][] PAIRS = {
        {0x7ff0, 0x8010, 128, 0x8000},
        {0xfff0, 0x0010, 128, 0x0000},
        {0x0000, 0x8000, 128, 0xc000},
        {0x8000, 0x0000, 128, 0x4000},
        {0x1000, 0x0fff,   1, 0x0fff},
    };

    private void check(EmulatorHelper emu, long caller, Set<Long> allowed, int expected)
            throws Exception {
        execute(emu, caller, caller + 8, allowed);
        int result = emu.readRegister("r4").intValue() & 65535;
        if (result != expected || !operandStack.isEmpty())
            throw new Exception("map output at " + Long.toHexString(caller)
                                + ": expected " + expected + ", got " + result);
    }

    @Override public void run() throws Exception {
        String[] args = getScriptArgs();
        long[] c = Arrays.stream(args[0].split(",")).mapToLong(Long::parseLong).toArray();
        long init = c[0], lookup = c[1], dispatch = c[2], axis = c[3], one = c[4], two = c[5];
        long base = c[6], global = c[7];
        axisSpecial = axis + 0x54;
        mapSpecial = two + (c[8] == 1 ? 0x58 : 0x4c);
        pushAt = axis + 8;
        popAt = axis + 0x86;
        Set<Long> allowed = new HashSet<>(Arrays.asList(lookup, dispatch, one, two));
        for (int i = 1; i < args.length; i++) {
            long[] t = Arrays.stream(args[i].split(",")).mapToLong(Long::parseLong).toArray();
            long caller = t[0], index = t[1], descriptor = t[2], xp = t[3], yp = t[4], data = t[5];
            int nx = (int)t[6], ny = (int)t[7];
            if (nx < 3 || (ny != 1 && ny < 3))
                throw new Exception("geometry too small for asymmetric witness");
            EmulatorHelper emu = fresh();
            try {
                execute(emu, init, -1, Collections.emptySet());
                long slot = base + 4 * index;
                if ((word(emu, global) | (word(emu, global+2) << 16)) != base
                    || (word(emu, slot) | (word(emu, slot+2) << 16)) != descriptor)
                    throw new Exception("initializer base or descriptor mismatch");
                // Every cell has a distinct marker on the reviewed geometries.
                if (13L*(nx*ny-1)+0x9000 > 0xffff)
                    throw new Exception("sentinel would overflow; review geometry");
                for (int j = 0; j < nx*ny; j++) word(emu, data+2*j, 0x9000+13*j);
                int cases = 0;
                int[][] nodes = {{0, 0}, {1, ny == 1 ? 0 : 2}, {2, ny == 1 ? 0 : 1}, {nx-1, ny-1}};
                for (int[] node : nodes) {
                    word(emu, xp, node[0] << 8);
                    if (ny != 1) word(emu, yp, node[1] << 8);
                    check(emu, caller, allowed, 0x9000 + 13*(nx*node[1]+node[0]));
                    cases++;
                }
                for (int[] pair : PAIRS) {
                    for (int direction = 0; direction < (ny == 1 ? 1 : 2); direction++) {
                        word(emu, data, pair[0]);
                        word(emu, data+2*(direction == 0 ? 1 : nx), pair[1]);
                        word(emu, xp, direction == 0 ? pair[2] : 0);
                        if (ny != 1) word(emu, yp, direction == 0 ? 0 : pair[2]);
                        check(emu, caller, allowed, pair[3]);
                        cases++;
                    }
                }
                println("WORD_ORDER " + caller + " " + index + " " + descriptor + " "
                        + data + " " + nx + " " + ny + " " + cases);
            } finally { emu.dispose(); }
        }
    }
}
