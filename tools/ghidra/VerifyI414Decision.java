// Execute the two event-mask fragments, grid lookup, conditional addition and word sum.
// @category opencalib
import ghidra.app.emulator.EmulatorHelper;
import ghidra.program.model.listing.Instruction;

public class VerifyI414Decision extends Probe797Maps2d {
    private static final int[] COUNTERS = {0xbe8a, 0xbe90, 0xbe92, 0xbe94};
    private static final int SP = 0xe800;
    private EmulatorHelper cpu;

    private void fragment(int start, int stop) throws Exception {
        left = 0;
        cpu.writeRegister(cpu.getPCRegister(),start);
        for (int n=0;n<120;n++) {
            long pc=cpu.getExecutionAddress().getOffset();
            if (pc==stop && left==0) return;
            require(pc>=start && pc<stop,"outside slice "+Long.toHexString(pc));
            if (getInstructionAt(toAddr(pc))==null) disassemble(toAddr(pc));
            Instruction ins=getInstructionAt(toAddr(pc));
            require(ins!=null,"decode "+Long.toHexString(pc));
            boolean ext=ins.getMnemonicString().equals("extp");
            if (ext) {
                byte[] op=ins.getBytes();
                page=(op[0]&255)==0xdc ? cpu.readRegister("r"+(op[1]&15)).intValue() : u16(op,2);
                require(page==2 || page==0x380,"unexpected RAM page");
                left=((op[1]>>4)&3)+1;
            }
            require(cpu.step(monitor),Long.toHexString(pc)+" "+ins+" "+cpu.getLastError());
            if (!ext && left>0) left--;
        }
        throw new Exception("step bound");
    }

    private void resetRegs() {
        for(int i=0;i<15;i++) cpu.writeRegister("r"+i,0);
        cpu.writeRegister("r15",SP);
        cpu.writeRegister("PSW",0);
        cpu.writeRegister("MDC",0);
        cpu.writeRegister("MDL",0);
    }

    private void check(int index, int node, int signal, int threshold, int mode) throws Exception {
        resetRegs();
        cpu.writeMemory(toAddr(0xfd00),new byte[256]);
        word(cpu,0xbc02,word(cpu,0xc87232+2*node));
        word(cpu,0xbbdc,word(cpu,0xc87392+2*node));
        fragment(0xc28342,0xc28356);
        require(cpu.readRegister("r2").intValue()==0x6eae && word(cpu,0xc28356)==0xc4da
                && word(cpu,0xc28358)==0x74c8,"grid call");
        runTo(cpu,0xc474c8,0xc475de);
        fragment(0xc2835a,0xc28362);
        int weight=by(cpu,0xc88ba2+node*17);
        require(by(cpu,0xe00ccb)==weight,"grid result");

        resetRegs();
        int flag=1<<index;
        by(cpu,0xe00ce2,index);
        word(cpu,SP+10,signal);
        word(cpu,SP+2,0x3000);
        cpu.writeRegister("r13",2);
        word(cpu,0xbe78,threshold);
        boolean detected=signal>=threshold;
        by(cpu,0xe00cc3,detected ? 0 : flag|16);
        fragment(0xc0e086,0xc0e188);
        int mask=detected ? flag|16 : 0;
        require(by(cpu,0xe00cc3)==mask,"decision "+index+" "+signal+"/"+threshold+
                " got "+by(cpu,0xe00cc3)+" expected "+mask);

        resetRegs();
        int secondary=mode==1 ? flag : 0;
        int enabled=mode==2 ? (255^flag) : 255;
        by(cpu,0xe00cc2,secondary);
        cpu.writeRegister("r6",enabled<<8);
        if (mode==3) bit(cpu,index<2 ? 0xfdec : 0xfdea,new int[]{2,0,14,12}[index],true);
        int sum=0;
        for (int i=0;i<4;i++) word(cpu,COUNTERS[i],65530+i);
        fragment(0xc27808,0xc278aa);
        int combined=(mask|secondary)&enabled;
        require(by(cpu,0xe00ccc)==combined,"combined mask "+by(cpu,0xe00ccc)+" expected "+combined);
        for (int i=0;i<4;i++) {
            boolean add=i==index && (combined&flag)!=0 && mode!=3;
            int wanted=(65530+i+(add ? weight : 0))&65535;
            require(word(cpu,COUNTERS[i])==wanted,"index "+index+" counter "+i+" mode "+mode+
                    " got "+word(cpu,COUNTERS[i])+" expected "+wanted);
            sum+=wanted;
        }
        require(word(cpu,0xc278aa)==0xc4da && word(cpu,0xc278ac)==0x507e,"sum call");
        fragment(0xc4507e,0xc450a8);
        require(word(cpu,0xc150)==(sum&65535) && word(cpu,0xc152)==0,"sum");
    }

    @Override public void run() throws Exception {
        require("dcbe56fe371c777fb6523274244d5a3bb5badddaf471cde6fab28d13dbfe90ce"
                .equalsIgnoreCase(currentProgram.getExecutableSHA256()),"wrong ROM");
        active=cpu=new EmulatorHelper(currentProgram);
        try {
            cpu.registerCallOtherCallback("GetPagedOffset",new Translate(1,-1));
            cpu.registerCallOtherCallback("segment",new Translate(2,-1));
            cpu.registerCallOtherCallback("c166_reg_offset_addr",new Translate(1,2));
            resetRegs();
            word(cpu,0xfe06,3);
            runTo(cpu,0xc515b0,0xc515bc);
            for(int index=0;index<4;index++)
                for(int node:new int[]{0,9,15})
                    for(int signal:new int[]{-1,0,99,100,101,32767})
                        for(int threshold:new int[]{0,100,32768})
                            for(int mode=0;mode<4;mode++) {
                                check(index,node,signal,threshold,mode);
                                cases++;
                            }
            println("DECISION_CHECK "+cases);
        } finally { cpu.dispose(); }
    }
}
