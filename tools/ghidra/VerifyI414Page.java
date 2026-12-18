// Replay the page access around E00D24. The external call at the loop head is not executed.
// @category opencalib
import ghidra.app.emulator.EmulatorHelper;
import java.util.Arrays;

public class VerifyI414Page extends VerifyI414Tables {
    private int instructions;

    private void stepAt(int pc) throws Exception {
        require(active.getExecutionAddress().getOffset() == pc, "unexpected PC before " + toAddr(pc));
        if (getInstructionAt(toAddr(pc)) == null) disassemble(toAddr(pc));
        var ins = getInstructionAt(toAddr(pc));
        require(ins != null, "cannot decode " + toAddr(pc));
        boolean ext = ins.getMnemonicString().equals("extp");
        if (ext) {
            byte[] op = ins.getBytes();
            require((op[0] & 255) == 0xdc && (op[1] & 15) == 9 && left == 0, "EXTP R9");
            page = reg(9);
            left = ((op[1] >> 4) & 3) + 1;
        }
        require(active.step(monitor), "step " + toAddr(pc) + " " + active.getLastError());
        if (!ext && left > 0) left--;
        instructions++;
    }

    private void exercise(int offset, int original) throws Exception {
        reset();
        left = 0;
        int base = 0xe00000 + (offset & 0x3fff);
        // An alias on the normal DPP must remain untouched throughout.
        int alias = (int)physical(offset);
        byte[] neighbors = {(byte)0xa7, 0x1b, (byte)original, (byte)(original >>> 8), 0x2a, 0x3c};
        active.writeMemory(toAddr(base-2), neighbors);
        word(active, alias, 0x70cb);
        active.writeRegister("r8", offset);
        active.writeRegister("r9", 0x380);
        active.writeRegister(active.getPCRegister(), 0xc51d1c);
        int[] pcs = {0xc51d1c,0xc51d1e,0xc51d20,0xc51d22,0xc51d26,0xc51d28,
                     0xc51d2a,0xc51d2e,0xc51d30,0xc51d32,0xc51d34,0xc51d36,
                     0xc51d38,0xc51d3a,0xc51d3e,0xc51d42};
        for (int pc : pcs) {
            stepAt(pc);
            int expected = pc < 0xc51d28 || pc >= 0xc51d32 ? original :
                           pc < 0xc51d30 ? 0x5555 : 0xaaaa;
            byte[] window = neighbors.clone();
            window[2] = (byte)expected;
            window[3] = (byte)(expected >>> 8);
            require(Arrays.equals(window, active.readMemory(toAddr(base-2),6)), "RAM at " + toAddr(pc));
            require(word(active,alias) == 0x70cb, "wrong page written at " + toAddr(pc));
            if (pc >= 0xc51d20 && pc < 0xc51d38) require(reg(11) == original, "saved word");
        }
        require(left == 0 && reg(8) == ((offset+2)&65535) && reg(9) == 0x380
                && reg(11) == ((offset+2)&0x3fff)
                && active.getExecutionAddress().getOffset() == 0xc51d18, "loop back edge");
    }

    @Override public void run() throws Exception {
        require("dcbe56fe371c777fb6523274244d5a3bb5badddaf471cde6fab28d13dbfe90ce"
                .equalsIgnoreCase(currentProgram.getExecutableSHA256()), "stock SHA");
        active = new EmulatorHelper(currentProgram);
        try {
            active.registerCallOtherCallback("GetPagedOffset",new Translate(1,-1));
            active.registerCallOtherCallback("segment",new Translate(2,-1));
            active.registerCallOtherCallback("c166_reg_offset_addr",new Translate(1,2));
            reset();
            word(active,0xfe06,3);
            runTo(active,0xc515b0,0xc515bc);
            slice(0xc51d06,0xc51d18);
            require(reg(8) == 0 && reg(9) == 0x380, "initial page");
            require(word(active,0xc51d18) == 0xc5da && word(active,0xc51d1a) == 0x49cc, "loop call");
            byte[] code = active.readMemory(toAddr(0xc00000),0x60000);
            for (int i=0;i<=code.length-4;i+=2)
                require(u16(code,i)!=0xc5da || u16(code,i+2)!=0x1d02, "direct CALLS at " + i);
            int cases = 0;
            for (int off : new int[]{0x0d22,0x0d24,0x0d26,0x3ffe,0x4d24})
                for (int value : new int[]{0x0000,0xffff,0x9b35,0x359b}) {
                    exercise(off,value);
                    cases++;
                }
            println("I414_PAGE_OK cases=" + cases + " steps=" + instructions + " direct_calls=0");
        } finally { active.dispose(); }
    }
}
