// Static checks for the stock I444GI04 phase request and its four consumers.
// @category opencalib
import ghidra.app.script.GhidraScript;
import ghidra.app.util.PseudoDisassembler;

public class AuditI444PhaseConsumer extends GhidraScript {
    private PseudoDisassembler decoder;
    private int checked;

    private void block(int pc, String... expected) throws Exception {
        for (String text : expected) {
            var op = decoder.disassemble(toAddr(pc));
            if (op == null || !text.equals(op.toString())) {
                throw new IllegalStateException(String.format("%06X expected %s; got %s", pc, text, op));
            }
            pc += op.getLength();
            checked++;
        }
    }

    @Override public void run() throws Exception {
        if (!"166bbdd475930e5fc2f15035435505fc999e07d8a2d915595246f45fe0bff59b"
                .equalsIgnoreCase(currentProgram.getExecutableSHA256())) {
            throw new IllegalArgumentException("stock I444GI04 required");
        }
        decoder = new PseudoDisassembler(currentProgram);
        String page = "extp 0x380, #0x1";
        block(0xc21ed8, page, "movbs r9,0x133a", page, "movbs r8,0x19ec", "sub r9,r8");
        block(0xc21f04, "movb [r0+#0x11],RL6");
        block(0xc22522, "jnb 0xfd12.0xe,0xc22530", page, "movb RL1,0x133a",
              "jmpr cc_UC,0xc2253e");
        block(0xc2253e, page, "movb 0x1cd2,RL1", "movb RL7,[r0+#0x11]",
              "cmpb RL7,RL1", "jmpr cc_SGE,0xc22552");
        block(0xc22556, page, "movb 0x1933,RL1", "movbs r9,RL1", "movbs r7,0x43fb", "add r9,r7");
        block(0xc22586, "cmpb RL7,0x483a");
        block(0xc225a4, "cmpb RL7,0x4024");
        block(0xc225aa, "movb RL1,0x4024");
        block(0xc225b0, "cmpb RL7,0x4036");
        block(0xc225c0, page, "movb 0x2162,RL7", "movbs r9,RL7");
        block(0xc21fe2, "mov [r0+#0x2],r8", page, "mov 0x2160,r8");
        int[] correction = {0xc2212e, 0xc22116, 0xc220fe, 0xc220e6};
        int[] slot = {15, 10, 19, 11};
        for (int i = 0; i < 4; i++)
            block(correction[i], page, String.format("movb RL1,0x%x", 0x195d+i),
                  String.format("movb [r0+#0x%x],RL1", slot[i]));
        block(0xc225e4, "movb RL1,[r0+#0xa]", "movbz r12,RL1", "sub r9,r12");
        block(0xc2264c, "movb RL2,[r0+#0xf]", "movbz r13,RL2", "sub r9,r13");
        block(0xc226c8, "movb RL1,[r0+#0x13]", "movbz r12,RL1", "sub r9,r12");
        block(0xc22730, "movb RL2,[r0+#0xb]", "movbz r13,RL2", "sub r9,r13");
        int[] calc = {0xc22634, 0xc22718, 0xc22780};
        int[] basis = {384, 624, 864};
        int[] out = {0x1f92, 0x1faa, 0x1f62};
        for (int i = 0; i < 3; i++)
            block(calc[i], String.format("mov r12,#0x%x", basis[i]), "movbs r9,RL1",
                  "sub r12,r9", "mov r9,[r0+#0x2]", "sub r12,r9", page,
                  String.format("mov 0x%x,r12", out[i]));
        block(0xc2269c, "mov r9,#0x90", "movbs r12,RL1", "sub r9,r12", "mov r12,r9",
              "mov r9,[r0+#0x2]", "sub r12,r9", "cmp r12,#0x0", "jmpr cc_SLT,0xc226ba",
              page, "mov 0x1fc6,r12", "jmpr cc_UC,0xc226c6", "add r12,#0x3c0", page,
              "mov 0x1fc6,r12");
        block(0xc05dce, page, "mov 0xfe60,0x1fc6", page, "mov 0xfe62,0x1f62",
              page, "mov 0xfe64,0x1f92", page, "mov 0xfe66,0x1faa");
        block(0xc06410, page, "mov 0x22c4,0xff1c");
        block(0xc0644c, "mov r12,#0x1e0", page, "mov 0x22c4,r12");
        block(0xc06770, "mov r12,#0x8", page, "add 0x22c4,r12", "extp 0x380, #0x2",
              "sub 0x1840,0xff1e", "mov r13,0x1840");
        block(0xc06d36, page, "mov 0xfe0e,0x1840", "mov r13,#0x1e", "divu r13",
              "cmp 0xfe0c,#0x3", "jmpa- cc_NE,0xc06f0e");
        block(0xc06e3a, "extp 0x380, #0x2", "mov r12,0x15d8", "mov 0x15da,r12");
        block(0xc06e6c, "movb RL7,#0x1", page, "movb 0x22cd,RL7");
        block(0xc06e82, "movb RL7,#0x2", page, "movb 0x22cd,RL7");
        block(0xc06e98, "movb RL7,#0x3", page, "movb 0x22cd,RL7");
        block(0xc06eae, page, "movb 0x22cd,0xff1c");
        println("I444_PHASE_CONSUMER_OK instructions=" + checked);
    }
}
