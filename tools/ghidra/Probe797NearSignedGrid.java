// Execute the near-pointer s8/u8 callsite on the reference factory ROM.
// @category opencalib
import ghidra.app.emulator.EmulatorHelper;
import java.security.MessageDigest;
import java.util.HexFormat;

public class Probe797NearSignedGrid extends Probe797Maps2d {
    private int wordOperand(long address) throws Exception {
        return u16(getBytes(toAddr(address), 2), 0);
    }
    @Override public void run() throws Exception {
        String sha = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
            .digest(getBytes(toAddr(0), 0xd0000)));
        String[] args = getScriptArgs();
        require(sha.equals(args[0]), "factory SHA");
        long desc = Long.parseLong(args[1]), setup = Long.parseLong(args[2]);
        long entry = Long.parseLong(args[3]);
        calls.put(setup + 12, entry);
        calls.put(entry + 12, Long.parseLong(args[4]));
        calls.put(entry + 30, Long.parseLong(args[5]));
        long rowInput = wordOperand(setup + 6), colInput = wordOperand(setup + 10);
        int rows = 5, cols = 4;
        EmulatorHelper e = fresh(0);
        int count = 0;
        try {
            for (int variant = 0; variant < 2; variant++) {
                byte[] cells = getBytes(toAddr(desc + 2 + rows + cols), rows * cols);
                if (variant == 1) {
                    for (int j = 0; j < cells.length; j++) cells[j] = (byte)(j * 37 + 17);
                    e.writeMemory(toAddr(desc + 2 + rows + cols), cells);
                }
                for (int r = 0; r < rows; r++) {
                    for (int c = 0; c < cols; c++) {
                        by(e, physical(rowInput), by(e, desc + 2 + r));
                        by(e, physical(colInput), by(e, desc + 2 + rows + c));
                        runTo(e, setup, setup + 16);
                        int value = e.readRegister("r4").intValue() & 65535;
                        require(value == (cells[r * cols + c] & 255), "node " + r + "," + c);
                        count++;
                    }
                }
                by(e, physical(rowInput), -25);
                by(e, physical(colInput), by(e, desc + 2 + rows));
                runTo(e, setup, setup + 16);
                int left = cells[cols] & 255, right = cells[2 * cols] & 255;
                int fraction = (26 * 256) / 51;
                int expected = left + Math.floorDiv((right - left) * fraction, 256);
                int value = e.readRegister("r4").intValue() & 65535;
                require(value == expected, "interior: " + value + " expected " + expected);
                println("NEAR_INTERIOR " + variant + " " + left + " " + right + " " + value);
                count++;
            }
            println("NEAR_SIGNED_GRID " + sha + " cases=" + count);
        } finally {
            e.dispose();
        }
    }
}
