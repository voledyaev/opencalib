// Check axis comparisons, cell interpolation and caller result types in stock code.
// @category opencalib
import ghidra.app.script.GhidraScript;
import ghidra.app.util.PseudoDisassembler;

public class AuditI444GridCorrections extends GhidraScript {
    private PseudoDisassembler decoder;
    private int count;

    private void check(int pc, String... expected) throws Exception {
        for (String text : expected) {
            var instruction = decoder.disassemble(toAddr(pc));
            if (instruction == null || !instruction.toString().equals(text)) {
                throw new IllegalStateException(String.format("%06X expected %s, got %s", pc, text, instruction));
            }
            count++;
            pc += instruction.getLength();
        }
    }

    @Override public void run() throws Exception {
        if (!currentProgram.getExecutableSHA256().equalsIgnoreCase(
                "166bbdd475930e5fc2f15035435505fc999e07d8a2d915595246f45fe0bff59b")) {
            throw new IllegalArgumentException("requires stock I444GI04");
        }
        decoder = new PseudoDisassembler(currentProgram);
        check(0xc162ec, "cmpb RL3,[r2]", "jmpr cc_NC,0xc162f2");
        check(0xc16316, "cmpb RL1,[r2]", "jmpr cc_NC,0xc1631c");
        check(0xc16324, "mulu r12,r10");
        check(0xc16360, "cmpb RL1,RL2", "jmpr cc_SGE,0xc1637c");
        check(0xc16398, "cmpb RL1,RL2", "jmpr cc_SGE,0xc163b8");
        check(0xc163de, "cmpb RL3,RL1", "jmpr cc_SGE,0xc16404");
        check(0xc16440, "cmp r13,[r3]", "jmpr cc_NC,0xc16446");
        check(0xc16468, "mulu r12,r10", "cmp r14,[r1]", "jmpr cc_NC,0xc16470");
        check(0xc164b0, "movb RL5,[r2]", "movbz r5,RL5");
        check(0xc164c0, "movb RL7,[r2+#0x1]", "movbz r7,RL7");
        check(0xc164e4, "movb RL4,[r2]", "movbz r4,RL4");
        check(0xc164f4, "movb RL6,[r2+#0x1]", "movbz r6,RL6");
        for (int start : new int[] {0xc14552, 0xc158fe}) {
            check(start, "calls 0xc1642c", "movbz r12,RL4");
            check(start + 28, "calls 0xc162ce", "movbs r12,RL4", "mov r13,[r0+]",
                  "mul r13,r12", "mov r1,0xfe0e", "ashr r1,#0x8", "movbs r12,RL1",
                  "movbs r1,RL6", "add r1,r12", "movb RL6,RL1");
        }
        println("GRID_CORRECTION_TYPES_OK checked=" + count);
    }
}
