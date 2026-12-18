// Run the stock byte-axis producer slices and observe data reads of the stock lookup.
// @category opencalib
import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.emulator.MemoryAccessFilter;
import ghidra.program.model.address.AddressSpace;
import java.security.MessageDigest;
import java.util.*;

public class Probe797HighByteIndex extends Probe797Maps2d {
    boolean trace;
    List<Long> reads = new ArrayList<>();

    class DataReads extends MemoryAccessFilter {
        protected void processRead(AddressSpace space, long at, int size, byte[] bytes) {
            if (trace && space.equals(currentProgram.getAddressFactory().getDefaultAddressSpace())
                    && at >= 0xb0000 && at < 0xc0000) {
                reads.add(size == 1 ? at : -at);
            }
        }
        protected void processWrite(AddressSpace space, long at, int size, byte[] bytes) {}
    }

    @Override public void run() throws Exception {
        String[] args = getScriptArgs();
        String sha = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                .digest(getBytes(toAddr(0), 0xd0000)));
        require(sha.equals(args[0]), "image");
        long[] p = Arrays.stream(args).skip(1).mapToLong(Long::parseLong).toArray();
        long values = p[0], lookup = p[1], axisAt = p[2], ram = p[3], rawAt = p[4];
        calls.put(lookup + 16, p[5]);
        byte[] xs = getBytes(toAddr(axisAt + 1), 16);
        int cases = 0;
        for (int j = 7; j < p.length; j++) {
            long producer = p[j];
            calls.put(producer + 12, p[6]);
            EmulatorHelper e = fresh(0);
            try {
                e.getEmulator().addMemoryAccessFilter(new DataReads());
                for (int raw = 0; raw <= 255; raw++) {
                    by(e, physical(rawAt), raw);
                    word(e, ram, 0xffff);
                    runTo(e, producer, producer + 24);
                    int expected = axis(xs, raw);
                    require(word(e, ram) == expected, "Q8 at " + raw + ": got "
                            + word(e, ram) + ", expected " + expected);
                    reads.clear();
                    trace = true;
                    runTo(e, lookup, lookup + 20);
                    trace = false;
                    long address = values + (expected >> 8);
                    require(reads.equals(List.of(address)), "reads " + reads);
                    require((e.readRegister("r4").intValue() & 255) == by(e, address), "return");
                    cases++;
                }
            } finally {e.dispose();}
        }
        println("HIGH_BYTE " + sha + " cases=" + cases);
    }
}
