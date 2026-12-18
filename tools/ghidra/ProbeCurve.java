/* Run the firmware's u8-axis/u16-value interpolator, including its division.
 * Args: descriptor, helper. The three modified variants reconstruct only the
 * observed curve/axis edits, not an entire engine calibration or a safe recipe.
 * All changes live exclusively in EmulatorHelper memory. Run read-only.
 * @category opencalib
 */
import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.memstate.MemoryState;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Instruction;

public class ProbeCurve extends GhidraScript {
    private long page;
    private int left;

    private long far(byte[] b, int i) {
        int off = (b[i] & 255) | ((b[i+1] & 255) << 8);
        int pg = (b[i+2] & 255) | ((b[i+3] & 255) << 8);
        return ((long)pg << 14) | (off & 0x3fff);
    }

    @Override
    public void run() throws Exception {
        long descriptor = Long.decode(getScriptArgs()[0]);
        Address helper = toAddr(Long.decode(getScriptArgs()[1]));
        boolean keepAxis=getScriptArgs().length==3 && getScriptArgs()[2].equals("keep_axis");
        if(getScriptArgs().length>2 && !keepAxis)throw new Exception("unknown curve mode");
        byte[] desc = getBytes(toAddr(descriptor), 10);
        if ((desc[0] & 255) != 8 || desc[1] != 0) throw new Exception("expected eight points");
        long axis = far(desc, 2), values = far(desc, 6);
        byte[] stockAxis = getBytes(toAddr(axis), 8), stockValues = getBytes(toAddr(values), 16);
        int cases = 0;
        String[] variants=keepAxis?new String[]{"stock","original_recipe","full_curve_zeroed"}:
            new String[]{"stock", "original_recipe", "axis_only_repaired", "full_curve_zeroed"};
        for (String variant : variants) {
            for (int input = 0; input < 256; input++) {
                EmulatorHelper emu = new EmulatorHelper(currentProgram);
                try {
                    left = 0; page = 0;
                    emu.registerCallOtherCallback("GetPagedOffset", new Translate(1, -1));
                    emu.registerCallOtherCallback("segment", new Translate(2, -1));
                    emu.registerCallOtherCallback("c166_reg_offset_addr", new Translate(1, 2));
                    emu.writeRegister(emu.getPCRegister(), helper.getOffset());
                    emu.writeRegister("r12", descriptor & 0x3fff);
                    emu.writeRegister("r13", descriptor >> 14);
                    emu.writeRegister("r14", input);
                    byte[] a = stockAxis.clone(), v = stockValues.clone();
                    if (!variant.equals("stock")) {
                        for (int i = 0; i < v.length; i++) if (i != 13) v[i] = 0;
                        if (variant.equals("original_recipe") && !keepAxis) a[2] = 0;
                        if (variant.equals("full_curve_zeroed")) v[13] = 0;
                    }
                    emu.writeMemory(toAddr(axis), a);
                    emu.writeMemory(toAddr(values), v);
                    int steps = 0;
                    while (true) {
                        Address pc = emu.getExecutionAddress();
                        Instruction ins = getInstructionAt(pc);
                        if (ins == null) { disassemble(pc); ins = getInstructionAt(pc); }
                        if (ins == null) throw new Exception("cannot decode " + pc);
                        if (ins.getMnemonicString().equalsIgnoreCase("rets")) break;
                        if (++steps > 4000) throw new Exception("interpolator step limit");
                        byte[] op = ins.getBytes();
                        boolean extp = ins.getMnemonicString().equalsIgnoreCase("extp");
                        if (extp) {
                            if ((op[0] & 255) == 0xdc)
                                page = emu.readRegister("r" + (op[1] & 15)).longValue() & 0x3ff;
                            else if ((op[0] & 255) == 0xd7 && op.length == 4)
                                page = (op[2] & 255) | ((op[3] & 255) << 8);
                            else throw new Exception("unsupported EXTP form " + ins);
                            left = ((op[1] >> 4) & 3) + 1;
                        }
                        if (!emu.step(monitor)) throw new Exception(emu.getLastError());
                        if (!extp && left > 0) left--;
                    }
                    long value = emu.readRegister("r4").longValue() & 0xffff;
                    if (variant.equals("stock") && value != 2700) throw new Exception("stock curve mismatch");
                    if (variant.equals("full_curve_zeroed") && value != 0) throw new Exception("zeroed curve mismatch");
                    if ((variant.equals("axis_only_repaired") || (keepAxis && variant.equals("original_recipe"))) && value != interpolate(a, v, input))
                        throw new Exception("independent interpolation mismatch");
                    if ((variant.equals("original_recipe") || variant.equals("axis_only_repaired"))
                            && input == 125 && value != 2560) throw new Exception("retained point mismatch");
                    println(String.format("CURVE descriptor=%06X variant=%s input=%d result=%d steps=%d PASS",
                        descriptor, variant, input, value, steps));
                    cases++;
                } finally { emu.dispose(); }
            }
        }
        println("RESULT " + cases + "/" + cases + " curve cases passed");
    }

    private long interpolate(byte[] axis, byte[] values, int input) {
        int hi = 0;
        while (hi < 7 && (axis[hi] & 255) < input) hi++;
        long upper = (values[2*hi] & 255) | ((values[2*hi+1] & 255) << 8);
        if (hi == 0 || input >= (axis[7] & 255)) return upper;
        int lo = hi - 1, x0 = axis[lo] & 255, x1 = axis[hi] & 255;
        long lower = (values[2*lo] & 255) | ((values[2*lo+1] & 255) << 8);
        return (lower * (x1 - input) + upper * (input - x0)) / (x1 - x0);
    }

    private class Translate extends BreakCallBack {
        private final int a, b;
        Translate(int a, int b) { this.a = a; this.b = b; }
        @Override
        public boolean pcodeCallback(PcodeOpRaw op) {
            MemoryState st = emulate.getMemoryState();
            long off = st.getValue(op.getInput(a)) + (b >= 0 ? st.getValue(op.getInput(b)) : 0);
            off &= 0xffff;
            // The leaf interpolator accesses MDH/MDL directly. DPP3=3 maps
            // the SFR window to itself; reject other unmodelled DPP accesses.
            if (left <= 0 && off < 0xfe00)
                throw new IllegalStateException("unexpected access without EXTP: " + Long.toHexString(off));
            st.setValue(op.getOutput(), left > 0 ? (page << 14) | (off & 0x3fff) : off);
            return true;
        }
    }
}
