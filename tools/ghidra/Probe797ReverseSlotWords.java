// Test the two residual page/offset coincidences in the stock B13KSS02 word grids.
// @category opencalib
import ghidra.app.emulator.EmulatorHelper;
import java.security.MessageDigest;
import java.util.HexFormat;

public class Probe797ReverseSlotWords extends Probe797Maps2d {
    @Override public void run() throws Exception {
        String hash = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
            .digest(getBytes(toAddr(0), 0xd0000)));
        require(hash.equals("0486dac80f4d1f1ef66cdc55134b109c8013b2d2b7f878c7f16c331ab2aba076"), "B13KSS02");
        int cases = 0;
        for (long setup : new long[]{0x2e416, 0x3b9ac}) {
            long call = setup + 22;
            calls.put(call, 0x22dd0L);
            EmulatorHelper e = fresh(0);
            try {
                for (int index = 0; index < 2; index++) {
                    long desc = index == 0 ? 0xb3ba2 : 0xb3c92;
                    long cells = desc + 4 + 2 * (16 + 6);
                    by(e, physical(word(e, setup + 2)), index);
                    require(word(e, desc) == 16 && word(e, desc + 2) == 6, "shape");
                    for (int variant = 0; variant < 2; variant++) {
                        if (variant == 1) {
                            for (int n = 0; n < 96; n++) word(e, cells + 2*n, 773*n + 31);
                        }
                        for (int r = 0; r < 16; r++) {
                            for (int c = 0; c < 6; c++) {
                                word(e, physical(word(e, setup + 16)), word(e, desc + 4 + 2*r));
                                word(e, physical(word(e, setup + 20)), word(e, desc + 36 + 2*c));
                                runTo(e, setup, call);
                                int off = e.readRegister("r12").intValue() & 0xffff;
                                int page = e.readRegister("r13").intValue() & 0xffff;
                                require((page << 14) + off == desc, "normal selector");
                                runTo(e, call, call + 4);
                                int actual = e.readRegister("r4").intValue() & 0xffff;
                                require(actual == word(e, cells + 2*(r*6+c)), "word at " + r + "," + c);
                                require(e.readRegister("r0").intValue() == 0xa000, "stack");
                                cases++;
                            }
                        }
                    }
                }
            } finally { e.dispose(); }
        }
        println("REVERSE_SLOT_WORDS " + cases + " PASS");
    }
}
