/* Check the three direct consumers of I444GI04 curve 0x898CA. @category opencalib */
import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Instruction;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.memstate.MemoryState;
import ghidra.pcode.pcoderaw.PcodeOpRaw;

public class VerifyI444WarmCurve extends GhidraScript {
    private int checked;
    private int trials;

    private void block(long pc, String... expected) throws Exception {
        for (String value : expected) {
            disassemble(toAddr(pc));
            Instruction ins = getInstructionAt(toAddr(pc));
            if (ins == null || !value.equals(ins.toString())) {
                throw new IllegalStateException(String.format("%06X expected %s, got %s", pc, value, ins));
            }
            pc += ins.getLength();
            checked++;
        }
    }

    private void arithmetic(long start, long end, String input, int value, String coeff,
                            int gain, String output, int expected) throws Exception {
        EmulatorHelper emu = new EmulatorHelper(currentProgram);
        try {
            // Only the two multiplier-result SFRs occur in these slices.
            emu.registerCallOtherCallback("GetPagedOffset", new BreakCallBack() {
                @Override public boolean pcodeCallback(PcodeOpRaw op) {
                    MemoryState state = emulate.getMemoryState();
                    long addr = state.getValue(op.getInput(1)) & 0xffff;
                    if (addr != 0xfe0c && addr != 0xfe0e) throw new IllegalStateException("unexpected SFR");
                    state.setValue(op.getOutput(), addr);
                    return true;
                }
            });
            emu.writeRegister(emu.getPCRegister(), start);
            emu.writeRegister(input, value);
            if (coeff != null) emu.writeRegister(coeff, gain);
            for (int i = 0; i < 16 && emu.getExecutionAddress().getOffset() != end; i++) {
                if (!emu.step(monitor)) throw new IllegalStateException(emu.getLastError());
            }
            if (emu.getExecutionAddress().getOffset() != end
                    || emu.readRegister(output).intValue() != expected) {
                throw new IllegalStateException(String.format("%06X value %d gain %d", start, value, gain));
            }
            trials++;
        } finally {
            emu.dispose();
        }
    }

    @Override public void run() throws Exception {
        if (!"166bbdd475930e5fc2f15035435505fc999e07d8a2d915595246f45fe0bff59b"
                .equalsIgnoreCase(currentProgram.getExecutableSHA256())) {
            throw new IllegalStateException("requires stock I444GI04");
        }
        String page = "extp 0x380, #0x1";
        block(0xc1406a, "jnb 0xfd6e.0x0,0xc14090", "mov r12,#0x5d96", page,
                "movbz r13,0x2114", "calls 0xc165c4", "cmp r4,#0x7fff", "jmpr cc_ULE,0xc1408a",
                "mov r8,#0xffff", "jmpr cc_UC,0xc140de", "shl r4,#0x1", "mov r8,r4", "jmpr cc_UC,0xc140de");
        block(0xc140de, page, "mov 0x2220,r8");
        block(0xc1767e, "jnb 0xfd6e.0x0,0xc17696", "mov r12,#0x5e74", page,
                "movbz r13,0x2114", "calls 0xc165c4", "mov r9,r4", "jmpr cc_UC,0xc176b2");
        block(0xc176de, "movbz r12,RL4", "mulu r12,r9", "mov r12,0xfe0e", "mov r14,0xfe0c",
                "shr r12,#0x8", "shl r14,#0x8", "or r12,r14", "mulu r7,r12");
        block(0xc17730, page, "mov r6,0x14c8", "mov r7,r6", "ashr r7,#0xf", "add r12,r6",
                "addc r9,r7", page, "mov r7,0x1942", "mov r14,r7", "ashr r14,#0xf",
                "add r12,r7", "addc r9,r14");
        block(0xc1779c, page, "mov 0x1e74,r12");
        block(0xc3d314, "jnb 0xfd6e.0x0,0xc3d32c", "mov r12,#0x67b6", page,
                "movbz r13,0x2114", "calls 0xc165c4", "mov r7,r4", "jmpr cc_UC,0xc3d348");
        block(0xc3d37a, "movbz r12,RL4", "mulu r12,r7", "mov r12,0xfe0e", "mov r7,0xfe0c",
                "shr r12,#0x8", "shl r7,#0x8", "or r12,r7", "mulu r9,r12");
        block(0xc3d3b2, page, "mov r6,0x14c8", "mov r7,r6", "ashr r7,#0xf", "add r12,r6",
                "addc r9,r7", page, "mov r7,0x1942", "mov r14,r7", "ashr r14,#0xf",
                "add r12,r7", "addc r9,r14");
        block(0xc3d452, page, "mov 0x1e74,r9");
        block(0xc3d45a, "movb RL6,0x4416", "jmpr cc_EQ,0xc3d478");
        if (getByte(toAddr(0xc80416)) != 0) throw new IllegalStateException("stock selector");
        block(0xc3d478, "mov [r0],r9");
        block(0xc3d4ee, "mov r9,[r0]", "add r12,r9", "addc r13,#0x0");
        block(0xc3d50e, page, "mov 0x213e,r9");
        block(0xc3d93c, "mov r9,[r0]", page, "mov 0x15d0,r9");
        block(0xc16612, "mov r15,[r14]", "mulu r15,r13");
        block(0xc16620, "mov r2,[r14+#0x2]", "mulu r2,r12");
        block(0xc16638, "divlu r12", "mov r4,0xfe0e", "rets");
        for (int value : new int[]{0, 2816, 32767, 32768, 36045, 37530, 65535}) {
            arithmetic(0xc1407e, 0xc140de, "r4", value, null, 0, "r8", Math.min(65535, 2 * value));
            for (int gain : new int[]{0, 1, 128, 255}) {
                int expected = (value * gain) >> 8;
                arithmetic(0xc176e0, 0xc176f0, "r9", value, "r12", gain, "r12", expected);
                arithmetic(0xc3d37c, 0xc3d38c, "r7", value, "r12", gain, "r12", expected);
            }
        }
        println("I444_WARM_CURVE_OK " + checked + " decoded instructions; " + trials + " arithmetic trials");
    }
}
