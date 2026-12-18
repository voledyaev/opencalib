/* Verify the stock I444GI04 speed-reference calculation. @category opencalib */
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Instruction;

public class VerifyI444IdlePair extends GhidraScript {
    private int checked;

    private void block(long pc, String... expected) throws Exception {
        for (String text : expected) {
            disassemble(toAddr(pc));
            Instruction ins = getInstructionAt(toAddr(pc));
            if (ins == null || !text.equals(ins.toString())) {
                throw new IllegalStateException(String.format("%06X: expected %s, got %s", pc, text, ins));
            }
            checked++;
            pc += ins.getLength();
        }
    }

    @Override public void run() throws Exception {
        if (!"166bbdd475930e5fc2f15035435505fc999e07d8a2d915595246f45fe0bff59b"
                .equalsIgnoreCase(currentProgram.getExecutableSHA256())) {
            throw new IllegalStateException("requires stock I444GI04");
        }
        String page = "extp 0x380, #0x1";
        block(0xc1472c, page, "movbz r12,0x1f18", page, "cmp r12,0x1e34",
                "jmpr cc_ULE,0xc14742", "mov r6,r12", "jmpr cc_UC,0xc1474a",
                page, "mov r6,0x1e34", "jb 0xfd28.0x6,0xc14752", "jnb 0xfd34.0xb,0xc14766",
                "mov r12,#0x5d30", page, "movbz r13,0x2114", "calls 0xc165c4", "mov r9,r4",
                "jmpr cc_UC,0xc14778", "mov r12,#0x5d2a", page, "movbz r13,0x2114",
                "calls 0xc165c4", "mov r9,r4", "add r9,r6", "mov [r0+#0xa],r9");
        block(0xc150ca, "mov r6,[r0+#0xa]", "add r6,r12", "mov r12,r6", "jmpr cc_UC,0xc150d8",
                "mov r12,[r0+#0xa]", "cmp r12,r7", "jmpr cc_ULE,0xc150de", "jmpr cc_UC,0xc150e0",
                "mov r12,r7", page, "cmp r12,0x18a4", "jmpr cc_NC,0xc150f2",
                page, "mov r12,0x18a4", "mov r6,[r0+#0x8]", "cmp r6,r12",
                "jmpr cc_ULE,0xc150fc", "mov r12,r6");
        block(0xc15122, "mov r15,r12", page, "movb RL6,0x182d", "cmpb RL6,#0x1", "jmpr cc_C,0xc15142");
        block(0xc15142, "mov r14,r15");
        block(0xc15190, "mov [-r0],r14");
        block(0xc151b6, "mov r14,[r0+]");
        block(0xc151f6, "jmpr cc_UC,0xc15262");
        block(0xc15278, page, "mov 0x21fe,r14");
        block(0xc14858, page, "mov r12,0x1c34", page, "mov r6,0x21fe", "sub r12,r6", "subc r13,#0x0");
        println("I444_IDLE_PAIR_OK " + checked + " decoded instructions");
    }
}
