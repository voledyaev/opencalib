// Factory ST10 1D curves with stack- and register-based argument loads.
// @category opencalib
import ghidra.app.emulator.EmulatorHelper;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.memstate.MemoryState;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import java.util.HexFormat;

public class ProbeSt10FactoryCurves extends ProbeSt10AuxSets {
    int cell(byte value, boolean signed) {
        return signed ? value : value & 255;
    }

    int value(int[] axes, byte[] values, int x, int width, boolean signed) {
        if (x <= axes[0]) return cell(values[0], signed);
        for (int i = 1; i < axes.length; i++) {
            if (x <= axes[i]) {
                int lo = cell(values[i-1], signed), hi = cell(values[i], signed);
                // The byte-axis helpers MUL/DIVL the signed value delta, then
                // add the left endpoint. The word-axis helper sums two unsigned
                // products before DIVLU. A descending slope distinguishes them.
                if (width == 1) return lo + (hi-lo) * (x-axes[i-1]) / (axes[i]-axes[i-1]);
                return blend(lo, hi, axes[i-1], axes[i], x);
            }
        }
        return cell(values[values.length-1], signed);
    }

    void source(EmulatorHelper e, String load, int x) throws Exception {
        switch (load) {
            case "f4600400c06e": word(e, 0xa004, 0xa500 | x); break;
            case "f4203a00c02e": word(e, 0xa03a, 0xa500 | x); break;
            case "f4204c00c02e": word(e, 0xa04c, 0xa500 | x); break;
            case "f016c02e": e.writeRegister("r6", 0xa500 | x); break;
            case "f019c02e": e.writeRegister("r9", 0xa500 | x); break;
            case "a8e0": word(e, 0xa000, x); break;
            default: throw new Exception("unknown input sequence " + load);
        }
    }

    @Override public void run() throws Exception {
        for (String arg : getScriptArgs()) {
            String[] fields = arg.split(",");
            long site = Long.decode(fields[0]), desc = Long.decode(fields[1]);
            long helper = Long.decode(fields[2]), callPC = Long.decode(fields[3]);
            int width = Integer.parseInt(fields[4]);
            boolean signed = false;
            if (width == 1) {
                String lo = HexFormat.of().formatHex(getBytes(toAddr(helper + 0x5e), 2));
                String hi = HexFormat.of().formatHex(getBytes(toAddr(helper + 0x72), 2));
                signed = lo.equals("d08c") && hi.equals("d02f");
                require(signed || (lo.equals("c08c") && hi.equals("c02f")), "curve cell extensions");
            } else {
                require(width == 2 && u16(getBytes(toAddr(helper + 0x62), 2), 0) == 0x8ac0
                        && u16(getBytes(toAddr(helper + 0x68), 2), 0) == 0x4dc0, "word-axis cell extensions");
            }
            String load = HexFormat.of().formatHex(getBytes(toAddr(site + 8), (int)(callPC - site - 8)));
            require(width == (load.equals("a8e0") ? 2 : 1), "axis/input width");
            byte[] call = getBytes(toAddr(callPC), 4);
            require((call[0] & 255) == 0xda && ((call[1] & 255) << 16 | u16(call, 2)) == helper,
                    "CALLS target");
            byte[] header = getBytes(toAddr(desc), 10);
            int n = u16(header, 0);
            long axis = far(header, 2), values = far(header, 6);
            byte[] points = getBytes(toAddr(axis), n * width);
            byte[] stock = getBytes(toAddr(values), n);
            int[] axes = new int[n];
            for (int i = 0; i < n; i++) axes[i] = width == 1 ? points[i] & 255 : u16(points, 2*i);
            int max = width == 2 ? 65535 : 255;
            int last = width == 2 ? Math.min(max, axes[n-1] + 1) : max;
            int total = 0;
            EmulatorHelper e = fresh();
            if (width == 2) {
                require(u16(getBytes(toAddr(helper + 0x36), 2), 0) == 0x44a8
                        && u16(getBytes(toAddr(helper + 0x76), 2), 0) == 0xffa8, "indexed loads");
                e.registerCallOtherCallback("c166_switch_load", new BreakCallBack() {
                    public boolean pcodeCallback(PcodeOpRaw op) {
                        long pc = e.getExecutionAddress().getOffset();
                        if (left <= 0 || (pc != helper + 0x36 && pc != helper + 0x76))
                            throw new IllegalStateException("unexpected indexed load");
                        MemoryState state = emulate.getMemoryState();
                        long physical = (page << 14) | (state.getValue(op.getInput(1)) & 0x3fff);
                        if (physical < axis || physical + 2 > axis + 2*n)
                            throw new IllegalStateException("load outside curve axis");
                        state.setValue(op.getOutput(), word(e, physical));
                        return true;
                    }
                });
            }
            try {
                for (int variant = 0; variant < 2; variant++) {
                    byte[] cells = stock.clone();
                    if (variant == 1) {
                        // Alternating slopes expose reversed, repeated and signed reads
                        // even when an entire stock curve is zero.
                        for (int i = 0; i < n; i++) cells[i] = (byte)(i % 2 == 0 ? i : 255-i);
                        e.writeMemory(toAddr(values), cells);
                    }
                    for (int i = 0; i <= last + (last < max ? 1 : 0); i++) {
                        int x = i > last ? max : i;
                        e.writeRegister("r12", 0xeeee);
                        e.writeRegister("r13", 0xdddd);
                        e.writeRegister("r14", 0xcccc);
                        source(e, load, x);
                        runTo(e, site, callPC);
                        require(e.readRegister("r12").intValue() == (desc & 0x3fff)
                                && e.readRegister("r13").intValue() == (desc >> 14)
                                && e.readRegister("r14").intValue() == x, "caller args " + load + " input " + x);
                        runTo(e, helper, -1);
                        int got = cell(e.readRegister("r4").byteValue(), signed);
                        int want = value(axes, cells, x, width, signed);
                        require(got == want, "curve " + Long.toHexString(site) + " variant " + variant
                                + " x " + x + " expected " + want + " got " + got);
                        require(e.readRegister("r0").intValue() == 0xa000, "stack");
                        total++;
                    }
                }
                println("ST10_CURVE " + site + " " + desc + " " + helper + " " + axis + " "
                        + values + " " + width + " " + n + " " + (signed ? 1 : 0) + " " + total);
            } finally {
                e.dispose();
            }
        }
    }
}
