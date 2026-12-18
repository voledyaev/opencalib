// Offline observation of the prototype's air temperature filter and J1979 parameter values.
// @category opencalib
import ghidra.app.emulator.EmulatorHelper;
import ghidra.program.model.listing.Instruction;

public class VerifyI414AirChannel extends VerifyI414Tables {
    private int parameterCases, filterCases;

    private void parameterPath(int stop) throws Exception {
        active.writeRegister(active.getPCRegister(), 0xc14934);
        left = 0;
        for (int steps=0; steps<300; steps++) {
            long pc = active.getExecutionAddress().getOffset();
            if (pc == stop && left == 0) return;
            require(pc >= 0xc14934 && pc < 0xc156b8, "outside local parameter formatter");
            if (getInstructionAt(toAddr(pc)) == null) disassemble(toAddr(pc));
            Instruction ins = getInstructionAt(toAddr(pc));
            require(ins != null && !ins.getFlowType().isCall(), "unexpected call or missing instruction");
            boolean extended = ins.getMnemonicString().equals("extp");
            if (extended) {
                byte[] op = ins.getBytes();
                page = (op[0]&255) == 0xdc ? reg(op[1]&15) : u16(op,2);
                require(page == 2 || page == 3 || page == 0x380, "unexpected data page");
                left = ((op[1]>>4)&3)+1;
            }
            require(active.step(monitor), ins+" "+active.getLastError());
            if (!extended && left>0) left--;
        }
        throw new Exception("formatter instruction bound");
    }

    private void parameter(int pid, int input, int source, int stop, boolean twoBytes) throws Exception {
        reset();
        word(active,0xbc02,0x3456);
        int[] sources = {0xe00e27,0xe00c1b,0xe00c1e,0xe00c1c,0xe00c45};
        for (int other : sources) by(active,other,input^0x5a);
        if (twoBytes) word(active,source,input);
        else by(active,source,input);
        by(active,0xc5bc,1);
        by(active,0xc5b4,pid);
        word(active,0xc61e,0xa55a);
        parameterPath(stop);
        require(by(active,0xc61c)==0x41 && by(active,0xc61d)==pid,"service and parameter");
        int expected = pid==0x10 ? ((input*25)&65535)/9 : pid==0x0c ? input*4 : input;
        int actual = by(active,0xc61e);
        if (twoBytes) actual = actual*256+by(active,0xc61f);
        require(actual==expected,"PID "+pid+" input "+input+" got "+actual+" expected "+expected);
        parameterCases++;
    }

    private void filter(int raw, int previous, int flags) throws Exception {
        reset();
        bit(active,0xfd90,8,(flags&1)!=0);
        bit(active,0xfd4e,11,(flags&2)!=0);
        word(active,0xc324,previous);
        active.writeRegister("r2",raw);
        slice(0xc35cac,0xc35d08);
        long q8 = (raw*256L*3277 + previous*(65536L-3277) + 32768) >> 16;
        if (flags==1) q8 = raw*256L;
        require(reg(13)==q8 && by(active,0xe00c1c)==((q8+128)>>8),"filter "+raw+"/"+previous+"/"+flags);
        filterCases++;
    }

    @Override public void run() throws Exception {
        require("dcbe56fe371c777fb6523274244d5a3bb5badddaf471cde6fab28d13dbfe90ce"
                .equalsIgnoreCase(currentProgram.getExecutableSHA256()),"factory SHA");
        active=new EmulatorHelper(currentProgram);
        try {
            active.registerCallOtherCallback("GetPagedOffset",new Translate(1,-1));
            active.registerCallOtherCallback("segment",new Translate(2,-1));
            active.registerCallOtherCallback("c166_reg_offset_addr",new Translate(1,2));
            reset();
            word(active,0xfe06,3);
            runTo(active,0xc515b0,0xc515bc);
            require(word(active,0xc8063c)==3277,"filter gain");
            for (int raw=0; raw<256; raw++) {
                parameter(0x04,raw,0xe00e27,0xc14a9e,false);
                parameter(0x05,raw,0xe00c1b,0xc14ae2,false);
                parameter(0x0d,raw,0xe00c1e,0xc14c54,false);
                parameter(0x0f,raw,0xe00c1c,0xc14ce0,false);
                parameter(0x11,raw,0xe00c45,0xc14d6e,false);
            }
            for (int input : new int[]{0,1,9,36,255,2621,2622,3000,16000}) {
                parameter(0x0c,input,0xbbdc,0xc15580,true);
                parameter(0x10,input,0xbc36,0xc15580,true);
            }
            // All breakpoints used by the three factory BC36 axes, including
            // 3600 beyond the first 16-bit product wrap.
            for(int[] axis:new int[][]{{0xc87b30,7},{0xc87bb2,6},{0xc87b82,6}})
                for(int i=0;i<axis[1];i++)
                    parameter(0x10,word(active,axis[0]+2*i),0xbc36,0xc15580,true);
            by(active,0xc5bc,2);
            by(active,0xc61c,0xa5);
            parameterPath(0xc14f2c);
            require(by(active,0xc61c)==0xa5,"other service wrote output");
            for (int raw : new int[]{0,1,40,73,128,140,255})
                for (int state : new int[]{0,1,127,128,40<<8,140<<8,255<<8})
                    for (int flags=0;flags<4;flags++) filter(raw,state,flags);
            println("I414_AIR_OK parameters="+parameterCases+" filter="+filterCases+" other-service=1");
        } finally {
            active.dispose();
        }
    }
}
