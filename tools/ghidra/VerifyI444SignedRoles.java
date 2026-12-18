// Execute local coefficient selection and consumption with fixed incoming scratch state.
// @category opencalib
import ghidra.app.emulator.EmulatorHelper;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.memstate.MemoryState;
import ghidra.pcode.pcoderaw.PcodeOpRaw;

public class VerifyI444SignedRoles extends Probe797Maps2d {
    private static final int STACK = 0xe800;

    private int signedRole(boolean secondPair, boolean secondCaller, boolean alternate,
                           int x, int gain) throws Exception {
        EmulatorHelper e=new EmulatorHelper(currentProgram);
        try {
            active=e;
            e.registerCallOtherCallback("GetPagedOffset",new Translate(1,-1));
            e.registerCallOtherCallback("segment",new Translate(2,-1));
            e.registerCallOtherCallback("c166_reg_offset_addr",new Translate(1,2));
            e.registerCallOtherCallback("c166_switch_load",new BreakCallBack() {
                @Override public boolean pcodeCallback(PcodeOpRaw op) {
                    MemoryState state=emulate.getMemoryState();
                    long ptr=state.getValue(op.getInput(1))&65535;
                    if(e.getExecutionAddress().getOffset()!=0xc1f9ce || ptr<0x8d76 || ptr>0x8d8a)
                        throw new IllegalStateException("unexpected indirect word read");
                    state.setValue(op.getOutput(),word(e,physical(ptr))); return true;
                }
            });
            int[] pages={0x321,0x320,0x322,3};
            for(int i=0;i<4;i++) {
                word(e,0xfe00+2*i,pages[i]);
                if(i<3)e.writeMemory(toAddr(0x4000*i),getBytes(toAddr(0x4000*pages[i]),0x4000));
            }
            e.writeRegister("r0",STACK);
            e.writeMemory(toAddr(STACK-32),new byte[512]);
            e.writeRegister("r8",alternate?0x4000:0);
            word(e,0xfd76,alternate?512:0);
            word(e,0xfd40,alternate?4096:0);
            int weight=secondPair?0x8d5f:0x272d;
            if(gain!=0) {
                for(int i=0;i<6;i++) {
                    by(e,physical(weight+i),gain);
                    by(e,weight+i,gain);
                }
            }
            int out;
            if(!secondPair) {
                e.writeRegister("r7",x&65535);
                word(e,STACK+6,x);
                int start=secondCaller?0xc40bac:0xc209f8;
                int stop=secondCaller?0xc40c14:0xc20a5e;
                runTo(e,start,stop);
                out=(short)e.readRegister(secondCaller?"r9":"r12").intValue();
            } else {
                e.writeRegister("r6",x&65535);
                e.writeRegister("r12",x&65535);
                word(e,STACK+(secondCaller?0xc0:0x72),32767);
                // Signed non-map term: 8 * 3 / 2 = 12 in both routes.
                by(e,STACK+(secondCaller?0xbe:0x84),8);
                by(e,STACK+2,3);
                if(!secondCaller)e.writeRegister("r6",3);
                runTo(e,secondCaller?0xc412f0:0xc20ecc,secondCaller?0xc41354:0xc20f40);
                out=secondCaller?(short)e.readRegister("r9").intValue():(short)word(e,STACK+0x2e);
                int kept=(short)e.readRegister(secondCaller?"r6":"r12").intValue();
                require(kept==x,"RAM 219C input was replaced");
            }
            return out;
        } finally {e.dispose();}
    }

    private void decoded(long pc, String... expected) throws Exception {
        for(String text:expected) {
            disassemble(toAddr(pc));
            var ins=getInstructionAt(toAddr(pc));
            require(ins!=null && ins.toString().equals(text),"input/source instruction "+Long.toHexString(pc));
            pc+=ins.getLength();
        }
    }

    private int checkSelectionAndGate() throws Exception {
        int tested=0;
        String page="extp 0x380, #0x1";
        for(long pc:new long[]{0xc2097a,0xc40ad8,0xc20e40,0xc41266})
            decoded(pc,page,"mov r4,0x1168","mov r5,r4","ashr r5,#0xf");
        decoded(0xc209f0,page,"mov 0x2228,r7");
        decoded(0xc40b50,page,"mov 0x2228,r1");
        decoded(0xc20a5e,page,"mov 0x13d6,r12");
        decoded(0xc40c14,page,"mov 0x13d6,r9");
        decoded(0xc20f40,page,"mov 0x219c,r12");
        decoded(0xc41354,page,"mov 0x219c,r6");
        require((getByte(toAddr(0xc80474))&255)==2,"factory smoothing coefficient");
        for(int i=0;i<6;i++)require(getByte(toAddr(0xc8672d+i))==0 &&
                getByte(toAddr(0xc88d5f+i))==0,"expected native weighting rows");
        EmulatorHelper e=new EmulatorHelper(currentProgram);
        try {
            active=e;
            e.registerCallOtherCallback("GetPagedOffset",new Translate(1,-1));
            e.registerCallOtherCallback("segment",new Translate(2,-1));
            e.registerCallOtherCallback("c166_reg_offset_addr",new Translate(1,2));
            word(e,0xfe06,3);
            for(int mask=0;mask<8;mask++) {
                word(e,0xfd64,(mask&1)<<14);
                word(e,0xfd40,((mask>>1)&1)<<12);
                word(e,0xfd42,((mask>>2)&1)<<2);
                runTo(e,0xc400f4,0xc40114);
                int want=mask==2?1:0;
                require(((word(e,0xfd76)>>9)&1)==want &&
                        ((e.readRegister("r8").intValue()>>14)&1)==want,"mode selection");
                tested++;
            }
            for(boolean high:new boolean[]{false,true})for(boolean blocked:new boolean[]{false,true}) {
                e.writeRegister("r0",STACK);
                int off=high?0x9e:0x8a;
                word(e,STACK+off,0x3456);
                word(e,STACK+off+2,0xffff);
                word(e,0xfd7a,blocked?256:0);
                runTo(e,high?0xc412d8:0xc20eb4,high?0xc412f0:0xc20ecc);
                require((e.readRegister(high?"r6":"r12").intValue()&65535)==(blocked?0:0xff34),
                        "zero-input gate");
                tested++;
            }
        } finally {e.dispose();}
        return tested;
    }

    @Override public void run() throws Exception {
        require("166bbdd475930e5fc2f15035435505fc999e07d8a2d915595246f45fe0bff59b"
                .equalsIgnoreCase(currentProgram.getExecutableSHA256()),"factory SHA");
        for(long pc:new long[]{0xc20a02,0xc20a10,0xc40bb8,0xc40bc8})calls.put(pc,0xc1f9f4L);
        for(long pc:new long[]{0xc20ed8,0xc20eea,0xc412fa,0xc41308})calls.put(pc,0xc1f98cL);
        for(long pc:new long[]{0xc20a22,0xc40bd8,0xc20f00,0xc41318})calls.put(pc,0xc1fa64L);
        for(long pc:new long[]{0xc20a30,0xc20a42,0xc40be8,0xc40bf8,0xc20f0e,0xc41326})
            calls.put(pc,0xc4ffa2L);
        int tested=checkSelectionAndGate();
        for(boolean second:new boolean[]{false,true})for(boolean caller:new boolean[]{false,true})
            for(boolean alt:new boolean[]{false,true})for(int gain:new int[]{0,128})
                for(int x:new int[]{-2048,2048}) {
                    int expected;
                    if(second) expected=12+(((alt?0:(x<0?328:-328))*gain)>>8);
                    else expected=-(((x*gain>>8)*(alt?4:62))>>3);
                    int actual=signedRole(second,caller,alt,x,gain);
                    require(actual==expected,"pair="+second+" caller="+caller+" alt="+alt+
                            " x="+x+" gain="+gain+" got="+actual+" expected="+expected);
                    tested++;
                }
        println("I444_SIGNED_ROLES_OK "+tested+" stock and isolated control cases");
    }
}
