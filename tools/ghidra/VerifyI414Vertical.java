// Replay the two RPM-row grids and the arithmetic immediately consuming their results.
// @category opencalib
import ghidra.app.emulator.EmulatorHelper;

public class VerifyI414Vertical extends VerifyI414Tables {
    private int products, offsets, boundaries, caps, aggregates;

    private int grid(boolean offset, int row, int col) throws Exception {
        reset();
        int call = offset ? 0xc315d8 : 0xc31286;
        int ptr = offset ? 0x6f4e : 0x6f44;
        long descriptor = physical(ptr);
        long cells = offset ? 0xc86265 : 0xc86325;
        require(word(active, descriptor) == 16 && word(active, descriptor + 4) == 12
                && physical(word(active, descriptor + 8)) == cells, "shape and cells");
        int rpm = word(active, 0xc873d2 + 2*row), input = word(active, 0xc873f2 + 2*col);
        word(active, 0xbbdc, rpm);
        word(active, 0xbc02, input);
        slice(call - 20, call);
        require(reg(2) == ptr && reg(3) == rpm && reg(4) == input, "arguments");
        lookup(call, 0xc474c8);
        int value = by(active, cells + 12*row + col);
        require((reg(2) & 255) == value, "lookup at node");
        return value;
    }

    private void product(int row, int col, int curveNode) throws Exception {
        int value = grid(false, row, col);
        active.writeRegister("r7", by(active, 0xc87d7e + curveNode));
        slice(0xc3128a, 0xc31292);
        require(reg(8) == value && reg(2) == 0x7780, "preserved grid");
        lookup(0xc31292, 0xc4f9b2);
        int term = (byte)by(active, 0xc87dbe + curveNode);
        require((byte)reg(2) == term, "signed curve node");
        slice(0xc31296, 0xc312b6);
        int product = (short)(term * value);
        require(word(active, 0xbd52) == (product > 16383 ? 32767 : (2*product & 65535)),
                "BD52: " + term + " * " + value);
        products++;
    }

    private void offset(int row, int col, int weight, int other) throws Exception {
        int cell = grid(true, row, col);
        active.writeRegister("r9", weight);
        active.writeRegister("r10", other & 65535);
        slice(0xc315dc, 0xc31650);
        int base = (32768 + ((cell - 128)*weight >> 7)) & 65535;
        int second = (short)(other * weight >> 15);
        int expected = Math.min(65535, base + second) & 65535;
        require(word(active, 0xbd54) == expected, "BD54 expected " + expected
                + " got " + word(active,0xbd54) + " cell " + cell);
        require(((word(active,0xfdb0) & 4096) != 0) == (expected < 32768), "threshold flag");
        offsets++;
    }

    @Override public void run() throws Exception {
        require("dcbe56fe371c777fb6523274244d5a3bb5badddaf471cde6fab28d13dbfe90ce"
                .equalsIgnoreCase(currentProgram.getExecutableSHA256()), "stock SHA");
        active = new EmulatorHelper(currentProgram);
        try {
            active.registerCallOtherCallback("GetPagedOffset", new Translate(1,-1));
            active.registerCallOtherCallback("segment", new Translate(2,-1));
            active.registerCallOtherCallback("c166_reg_offset_addr", new Translate(1,2));
            reset();
            word(active, 0xfe06, 3);
            runTo(active, 0xc515b0, 0xc515bc);
            active.writeMemory(toAddr(0x8000), new byte[0x4000]);
            // The module translates MOVB but not CMPB [Rn] at the curve endpoints.
            active.writeMemory(toAddr(0x3d7e), active.readMemory(toAddr(0xc87d7e), 8));
            // CMP [Rn] in the downstream RPM curves also uses the unpaged alias.
            active.writeMemory(toAddr(0x340a), active.readMemory(toAddr(0xc8740a), 0x38));
            for (int row=0; row<16; row++) for (int col=0; col<12; col++) {
                product(row, col, (row+col) % 8);
                offset(row, col, 16384, 0);
            }
            for (int weight : new int[]{0, 1, 127, 32768, 65535})
                for (int other : new int[]{-16384, 0, 16384})
                    offset(15,11,weight,other);
            for (int current : new int[]{0,16383,16384,16512,32768,49024,65535}) {
                word(active,0xbd54,current);
                slice(0xc44b26,0xc44b4e);
                require(reg(0) == Math.min(255,Math.max(0,current-16384) >> 7), "consumer");
                boundaries++;
            }
            for (int level : new int[]{0,6,14,20,63,64,255}) {
                for (int k=0;k<4;k++) by(active,0xba92+k,level);
                slice(0xc3123a,0xc31272);
                require(reg(7) == Math.min(255,4*level)/4, "four-byte input");
                aggregates++;
            }
            // Follow the compact BD54 value through intervening calls to both minima.
            for (int current : new int[]{16384, 24576, 32768, 65535}) {
                reset();
                word(active,0xbd54,current);
                word(active,0xbbdc,6000);
                word(active,0xbc02,2400);
                by(active,0xe00cfd,255);
                by(active,0xe00d56,255);
                int start = 0xc44b26;
                for (int[] site : new int[][]{{0xc44b5a,0xc4f3b6},{0xc44b6c,0xc5081e},
                                              {0xc44b88,0xc474c8},{0xc44ba2,0xc474c8}}) {
                    slice(start,site[0]);
                    lookup(site[0],site[1]);
                    start=site[0]+4;
                }
                slice(start,0xc44c24);
                int cap = Math.min(128,(current-16384) >> 7);
                require((reg(2)&255)==cap && (reg(4)>>8)==cap, "E00BEC target cap");
                caps++;
            }
            // Control: raise a signed curve endpoint in emulator memory to exercise positive saturation.
            by(active,0xc87dbe,127);
            product(15,11,0);
            println("I414_VERTICAL_OK products=" + products + " offsets=" + offsets + " compact=" + boundaries
                    + " aggregates=" + aggregates + " caps=" + caps);
        } finally {
            active.dispose();
        }
    }
}
