// Classify ST10 curve operands on synthetic axis/cell copies. No ECU I/O.
// @category opencalib
import ghidra.app.emulator.EmulatorHelper;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.memstate.MemoryState;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import ghidra.program.model.listing.Instruction;
import java.util.TreeSet;

public class ProbeSt10CurveTypes extends ProbeSt10AuxSets {
    TreeSet<String> extensions = new TreeSet<>();
    boolean nestedDivision;

    void put(EmulatorHelper e, long address, int width, int value) throws Exception {
        if (width == 2) word(e, address, value);
        else e.writeMemory(toAddr(address), new byte[]{(byte)value});
    }

    int lookup(EmulatorHelper e, int helper, int descriptor, int x) throws Exception {
        e.writeRegister("r12", descriptor & 0x3fff);
        e.writeRegister("r13", descriptor >> 14);
        e.writeRegister("r14", x);
        e.writeRegister(e.getPCRegister(), helper);
        left = 0;
        page = 0;
        long returnPC = -1;
        for (int steps = 0; steps < 5000; steps++) {
            var pc = e.getExecutionAddress();
            Instruction ins = getInstructionAt(pc);
            if (ins == null) {
                disassemble(pc);
                ins = getInstructionAt(pc);
            }
            require(ins != null, "decode " + pc);
            String name = ins.getMnemonicString().toLowerCase();
            if (name.equals("calls")) {
                // Both CF06 images call the same integer division routine. Bridge
                // only the call/return frame; run the callee body and its data stack.
                require(returnPC < 0 && helper == 0x3250c && pc.getOffset() == 0x325a6
                        && java.util.Arrays.equals(ins.getBytes(),
                                new byte[]{(byte)0xda, 4, (byte)0xf8, (byte)0xfe}), "unexpected call");
                nestedDivision = true;
                returnPC = pc.getOffset() + 4;
                e.writeRegister(e.getPCRegister(), 0x4fef8);
                continue;
            }
            if (name.equals("rets")) {
                if (returnPC < 0) {
                    require(e.readRegister("r0").intValue() == 0xa000, "data stack imbalance");
                    return e.readRegister("r4").intValue() & 65535;
                }
                e.writeRegister(e.getPCRegister(), returnPC);
                returnPC = -1;
                continue;
            }
            if (name.equals("movbs") || name.equals("movbz"))
                extensions.add(Long.toHexString(pc.getOffset()) + "=" + name);
            boolean ext = name.equals("extp");
            if (ext) {
                byte[] op = ins.getBytes();
                require((op[0] & 255) == 0xdc || (op[0] & 255) == 0xd7, "unexpected EXTP");
                page = (op[0] & 255) == 0xdc ? e.readRegister("r"+(op[1]&15)).longValue() & 1023
                                             : u16(op, 2);
                left = ((op[1] >> 4) & 3) + 1;
            }
            require(e.step(monitor), "p-code at " + pc + ": " + e.getLastError());
            if (!ext && left > 0) left--;
        }
        throw new IllegalStateException("instruction budget");
    }

    @Override public void run() throws Exception {
        for (String arg : getScriptArgs()) {
            String[] parts = arg.split(",");
            int helper = Integer.parseInt(parts[0]), desc = Integer.parseInt(parts[1]);
            int aw = Integer.parseInt(parts[2]), vw = Integer.parseInt(parts[3]);
            byte[] header = getBytes(toAddr(desc), 10);
            int n = u16(header, 0), dataHigh = 1 << (8 * vw - 1), mask = 2 * dataHigh - 1;
            long axis = far(header, 2), values = far(header, 6);
            require(n >= 3 && n <= 32 && (aw == 1 || aw == 2) && (vw == 1 || vw == 2)
                    && (axis + aw*n <= values || values + vw*n <= axis), "fixture geometry");
            EmulatorHelper e = fresh();
            extensions.clear();
            nestedDivision = false;
            try {
                e.registerCallOtherCallback("c166_switch_load", new BreakCallBack() {
                    public boolean pcodeCallback(PcodeOpRaw op) {
                        MemoryState state = emulate.getMemoryState();
                        long physical = (page << 14) | (state.getValue(op.getInput(1)) & 0x3fff);
                        if (left <= 0 || !((physical >= axis && physical + 2 <= axis + aw*n)
                                || (physical >= values && physical + 2 <= values + vw*n)))
                            throw new IllegalStateException("word load outside curve");
                        state.setValue(op.getOutput(), word(e, physical));
                        return true;
                    }
                });
                StringBuilder observed = new StringBuilder();
                for (int i = 0; i < n; i++) put(e, axis + i*aw, aw, 4*i);
                for (int direction = 0; direction < 2; direction++) {
                    int first = direction == 0 ? dataHigh-4 : dataHigh+4;
                    int second = direction == 0 ? dataHigh+4 : dataHigh-4;
                    for (int i = 0; i < n; i++) put(e, values+i*vw, vw, i == 0 ? first : second);
                    for (int x : new int[]{0, 2, 4}) {
                        int actual = lookup(e, helper, desc, x) & mask;
                        observed.append(" ").append(actual);
                    }
                }
                // Place every breakpoint above the axis sign bit. For x=1
                // unsigned axes clamp left, sign-extended axes clamp right.
                int axisHigh = 1 << (8*aw-1);
                for (int i = 0; i < n; i++) {
                    put(e, axis+i*aw, aw, axisHigh+i);
                    put(e, values+i*vw, vw, 11+i);
                }
                int lower = lookup(e, helper, desc, 1) & mask;
                int upper = lookup(e, helper, desc, axisHigh+n) & mask;
                println("CURVE_TYPE " + helper + " " + desc + observed + " " + lower + " " + upper
                        + " " + (nestedDivision ? 1 : 0) + " "
                        + (extensions.isEmpty() ? "-" : String.join(",", extensions)));
            } finally { e.dispose(); }
        }
    }
}
