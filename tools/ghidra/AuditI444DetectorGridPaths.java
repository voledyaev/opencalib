// Decode three ordinary detector-grid result paths in the factory image.
// @category opencalib
import ghidra.app.script.GhidraScript;
import ghidra.app.util.PseudoDisassembler;

public class AuditI444DetectorGridPaths extends GhidraScript {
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
        check(0xc23ab2,
              "calls 0xc1642c", "movbz r6,RL4", "mov r1,r9",
              "movbz r9,RL1", "mulu r6,r9", "cmp 0xfe0e,#0x7f80",
              "jmpr cc_ULE,0xc23aca", "mov r6,#0xff", "jmpr cc_UC,0xc23ad0",
              "mov r6,0xfe0e", "shr r6,#0x7", "movb [r0+#0x1],RL6");
        check(0xc23d76,
              "calls 0xc1642c", "movbz r7,RL4", "mov r1,r6",
              "movbz r6,RL1", "mulu r7,r6", "cmp 0xfe0e,#0x7f80",
              "jmpr cc_ULE,0xc23d8e", "mov r6,#0xff", "jmpr cc_UC,0xc23d94",
              "mov r6,0xfe0e", "shr r6,#0x7", "movb RL7,RL6");
        check(0xc23ddc,
              "movbz r12,RL1", "shl r12,#0x8", "extp 0x380, #0x1",
              "cmp r12,0x1e40", "jmpr cc_ULE,0xc23dec");
        check(0xc23e0e,
              "mov 0x1e40,r12", "jnb 0xfd72.0x3,0xc23e1c", "movb [r0],0x45ce",
              "jmpr cc_UC,0xc23e50", "shr r12,#0x8", "mov r6,r12",
              "extp 0x380, #0x1", "mov r7,0x17e0", "shr r7,#0x8",
              "cmpb RL6,RL7", "jmpr cc_C,0xc23e36");
        check(0xc23e4a,
              "calls 0xc1642c", "movb [r0],RL4", "movb RL6,[r0]",
              "extp 0x380, #0x1", "movb 0x16fa,RL6");
        check(0xc24022,
              "movb RL1,[r0+#0x1]", "addb RL1,RL7", "movb RL7,[r0+#0x1]",
              "cmpb RL1,RL7", "jmpr cc_NC,0xc24034", "movb RL1,#0xff",
              "movb RL7,RL1", "extp 0x380, #0x1", "movb 0x1d98,RL7");
        check(0xc2406c,
              "movbz r12,RL1", "shl r12,#0x8", "extp 0x380, #0x1",
              "mov 0x1baa,r12");
        check(0xc240a4,
              "mov 0x21ca,r12", "mov r8,r12", "mov r12,r13",
              "ashr r13,#0xf", "shr r8,#0x1", "add r12,r8",
              "addc r13,#0x0", "mov r7,r13");
        check(0xc240be,
              "extp 0x380, #0x1", "mov 0x2018,r8");
        check(0xc241d8,
              "mov 0x1d96,r12", "movb RL6,[r0]", "add r0,#0x6",
              "movbz r8,RL6", "mulu r8,r12", "mov r8,0xfe0e",
              "mov r7,0xfe0c", "shr r8,#0x8", "shl r7,#0x8",
              "or r8,r7", "extp 0x380, #0x1", "mov 0x1eb0,r8",
              "shr r8,#0x1", "extp 0x380, #0x1", "mov 0x1898,r8");
        check(0xc27e80,
              "mov r12,0x2018", "cmp r9,r12", "subc r7,#0x0",
              "jmpr cc_SLT,0xc27e8e");
        check(0xc27f4c,
              "mov r13,0x2018", "cmp r9,r13", "subc r7,#0x0",
              "jmpr cc_SLT,0xc27f5a");
        check(0xc2800a,
              "mov r15,0x2018", "cmp r13,r15", "subc r14,#0x0",
              "jmpr cc_SLT,0xc28018");
        check(0xc280bc,
              "mov r1,0x2018", "cmp r15,r1", "subc r6,#0x0",
              "jmpr cc_SLT,0xc280ca");
        println("DETECTOR_GRID_PATHS_OK checked=" + count);
    }
}
