// Check transfer of the helper result across two local slices. External calls return a zero correction.
// @category opencalib
import ghidra.app.emulator.EmulatorHelper;
import ghidra.program.model.listing.Instruction;

public class VerifyM74Reference extends Probe797Maps2d {
    private static final int STACK=0xe800;

    private void execute(EmulatorHelper e, long start, int size) throws Exception {
        left=0;
        e.writeRegister(e.getPCRegister(),start);
        for (int n=0;n<240;n++) {
            long pc=e.getExecutionAddress().getOffset();
            if (pc==start+size) return;
            require(pc>=start && pc<start+size, "outside slice "+Long.toHexString(pc));
            Instruction ins=getInstructionAt(toAddr(pc));
            if(ins==null) {
                disassemble(toAddr(pc));
                ins=getInstructionAt(toAddr(pc));
            }
            require(ins!=null,"decode at "+Long.toHexString(pc));
            byte[] op=ins.getBytes();
            String mn=ins.getMnemonicString();
            if (mn.equals("calls")) {
                require(left==0,"extp at CALLS");
                e.writeRegister("r4",0);
                e.writeRegister(e.getPCRegister(),pc+4);
                continue;
            }
            boolean ext=mn.equals("extp");
            if(ext) {
                require((op[0]&255)==0xd7,"unexpected page");
                page=u16(op,2);
                left=((op[1]>>4)&3)+1;
            }
            require(e.step(monitor),Long.toHexString(pc)+" "+ins+" "+e.getLastError());
            if(!ext && left>0) left--;
        }
        throw new Exception("step bound");
    }

    private void check(long base, int variant, int marker) throws Exception {
        EmulatorHelper e=new EmulatorHelper(currentProgram);
        try {
            active=e;
            e.registerCallOtherCallback("GetPagedOffset",new Translate(1,-1));
            e.registerCallOtherCallback("segment",new Translate(2,-1));
            e.registerCallOtherCallback("c166_reg_offset_addr",new Translate(1,2));
            int[] pages={0x321,0x320,0x322,3};
            for(int i=0;i<4;i++)word(e,0xfe00+2*i,pages[i]);
            e.writeMemory(toAddr(0xe00000),new byte[0x4000]);
            e.writeMemory(toAddr(0xc80000),new byte[0xc000]);
            e.writeMemory(toAddr(0xfd00),new byte[256]);
            e.writeMemory(toAddr(STACK-64),new byte[256]);
            e.writeRegister("PSW",0);
            e.writeRegister("MDC",0);
            for(int i=1;i<=15;i++)e.writeRegister("r"+i,0);
            e.writeRegister("r0",STACK);
            e.writeRegister("r4",marker);
            int slot=word(e,base+2);
            execute(e,base+32+variant,word(e,base+4)-variant);
            require(word(e,STACK+slot)==marker,"first store "+word(e,STACK+slot));
            for(int i=1;i<=15;i++)e.writeRegister("r"+i,0);
            execute(e,base+256,word(e,base+6));
            int result=word(e,0xe00000+word(e,base));
            require(result==marker,"reference "+result);
            word(e,0xe00000+word(e,base+10),1100);
            execute(e,base+160,word(e,base+12));
            require((short)e.readRegister("r12").intValue()==1100-marker,"RPM difference");
        } finally { e.dispose(); }
    }

    @Override public void run() throws Exception {
        require("b8f3bd67f0d6cb74173c5c83f8ed749c2c534925e55b540d7ab9627b1cfc1685"
                .equalsIgnoreCase(currentProgram.getExecutableSHA256()), "wrong reference slices");
        int passed=0;
        for(int i=0;i<119;i++) {
            long base=0xc00000L+i*1024;
            try {
                for(int delta=0;delta<=(getByte(toAddr(base+8))&255);delta+=20)
                    for(int value:new int[]{840,1300}) {
                        check(base,delta,value);
                        passed++;
                    }
            } catch(Exception error) {println("failed "+i+" "+error);}
        }
        require(passed==462,"failed transfer checks "+passed);
        println("REFERENCE_CHECKS "+passed);
    }
}
