// I414DA01: calculated BC02 input and conditional coolant-temperature sample E00C24.
// @category opencalib
import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.util.PseudoDisassembler;
import java.util.*;

public class VerifyI414AxisState extends VerifyI414Fan {
    int feedback, selection, snapshot;
    int low(int a) { return word(active,a); }

    void selectors() throws Exception {
        var e=active;
        for (int source:new int[]{0,601,2700,0xfffe,0xffff}) {
            for(int mode:new int[]{0,1}) for(int policy:new int[]{0,1}) {
                int previous=900,tentative=1300,limit=925,alternative=2050;
                word(e,0xbc00,previous); word(e,0xbbfc,source); by(e,0xc808bd,policy);
                by(e,0xe814,128); e.writeRegister("r8",tentative); e.writeRegister("r0",limit);
                e.writeRegister("r13",alternative); bit(e,0xfdfe,13,mode==1);
                execute(0xc1f42e,0xc1f4ae);
                int filtered=mode==1?source:limit;
                int expected=source!=65535?source:(policy==0?filtered:(mode==1?source:alternative));
                require(low(0xbc02)==expected && low(0xbc00)==filtered,"BC02 selector");
                selection++;
            }
        }
        by(e,0xc808bd,1);
        for(int base:new int[]{0,600,1700,2700,65535}) for(int candidate:new int[]{0,800,2300,65535}) {
            for(int w:new int[]{0,1,128,254,255}) {
                word(e,0xbc02,base); e.writeRegister("r12",candidate); e.writeRegister("r15",0xe800);
                e.writeRegister("r4",w); // Run from MOVB 0xc566,RL4; its Z flag selects the sentinel.
                execute(0xc43868,0xc438ba);
                int expected=w==0?65535:(w==255?candidate:((candidate*w)>>8)+((base*(255-w))>>8));
                require(low(0xbbfc)==expected && by(e,0xc566)==w,"feedback "+base+"/"+candidate+"/"+w);
                feedback++;
            }
        }
        for(int[] values:new int[][]{{0,128,255},{80,128,160},{255,255,255}}) {
            e.writeRegister("r2",values[0]); by(e,0xe00dfd,values[1]); e.writeRegister("r8",values[2]);
            execute(0xc437f8,0xc4381a);
            require(e.readRegister("r12").intValue()==(values[0]*values[1]*values[2]>>10),"candidate");
        }
        for(int sw=0;sw<2;sw++) {
            e.writeRegister("r15",0xe800);
            e.writeRegister("r11",700); e.writeRegister("r13",1600); by(e,0xe826,sw);
            // Two hardware-stack operations only preserve R7. The C166 language exposes
            // them as userops, so exercise the selection in three native instruction slices.
            execute(0xc0cca2,0xc0ccaa);
            execute(0xc0ccac,0xc0ccb4);
            execute(0xc0ccb6,0xc0cccc);
            require(low(0xe009b4)==1600 && low(0xbc02)==(sw==0?700:1600) &&
                    low(0xbc04)==low(0xbc02),"second computed selector");
        }
        execute(0xc16a32,0xc16a4e);
        require(low(0xbc02)==2700,"startup 1");
        execute(0xc4422a,0xc4426e);
        require(low(0xbc02)==2700,"startup 2");
    }

    void coolant() throws Exception {
        var e=active;
        for(int adc:new int[]{0,416,640,1023}) {
            word(e,0xbc54,adc); execute(0xc52768,0xc527a2);
            int expected=adc==416?80:adc==640?60:50;
            require(by(e,0xe00c1b)==expected && by(e,0xe00c24)==expected,"same initial sample");
        }
        // Full stock path from the current temperature store; R8.10 makes the other update request zero.
        for(int t:new int[]{0,10,40,60,80,150,255}) for(int old:new int[]{10,60,150}) {
            for(int replace=0;replace<2;replace++) {
                e.writeRegister("r4",0xa500|t); e.writeRegister("r8",0x400|(replace<<6));
                by(e,0xe00c24,old);
                execute(0xc29428,0xc2958a);
                require(by(e,0xe00c1b)==t && by(e,0xe00c24)==(replace==1?t:old),"held or current sample");
                snapshot++;
            }
        }
        for(int mask=0;mask<4;mask++) {
            e.writeRegister("r4",140); e.writeRegister("r8",(mask&1)<<6); e.writeRegister("r11",mask>>1);
            by(e,0xe00c24,60); execute(0xc2957a,0xc2958a);
            require(by(e,0xe00c24)==(mask==0?60:140),"final sample gate");
        }
    }

    int unchangedByte() throws Exception {
        var decoder=new PseudoDisassembler(currentProgram);
        var low=currentProgram.getRegister("RL4").getAddress();
        var pending=new ArrayDeque<Long>(); var seen=new TreeSet<Long>();
        pending.add(0xc29430L);
        while(!pending.isEmpty()) {
            long pc=pending.remove();
            if(!seen.add(pc) || pc==0xc2958aL) continue;
            require(pc>=0xc29430L && pc<0xc2958aL,"unexpected edge");
            var ins=decoder.disassemble(toAddr(pc));
            require(ins!=null && !ins.getFlowType().isCall() && !ins.getFlowType().isComputed()
                    && !ins.getFlowType().isTerminal(),"code "+toAddr(pc));
            for(var op:ins.getPcode()) {
                var v=op.getOutput();
                require(v==null || !v.getAddress().getAddressSpace().equals(low.getAddressSpace()) ||
                        v.getOffset()>low.getOffset() || v.getOffset()+v.getSize()<=low.getOffset(),
                        "RL4 overwritten "+toAddr(pc));
            }
            for(var a:ins.getFlows()) pending.add(a.getOffset());
            if(ins.getFallThrough()!=null) pending.add(ins.getFallThrough().getOffset());
        }
        require(seen.contains(0xc29586L) && seen.contains(0xc2958aL),"missing sample path");
        return seen.size()-1;
    }

    @Override public void run() throws Exception {
        require("dcbe56fe371c777fb6523274244d5a3bb5badddaf471cde6fab28d13dbfe90ce"
                .equalsIgnoreCase(currentProgram.getExecutableSHA256()),"factory SHA");
        var e=new EmulatorHelper(currentProgram);
        try {
            active=e;
            e.registerCallOtherCallback("GetPagedOffset",new Translate(1,-1));
            e.registerCallOtherCallback("segment",new Translate(2,-1));
            e.registerCallOtherCallback("c166_reg_offset_addr",new Translate(1,2));
            for(int i=0;i<16;i++) e.writeRegister("r"+i,0);
            e.writeRegister("PSW",0); e.writeRegister("MDC",0); e.writeRegister("MDL",0);
            // Explicit surrounding state for the startup and temperature slices.
            e.writeMemory(toAddr(0xfd00),new byte[256]);
            word(e,0xff1c,0); word(e,0xff1e,0xffff);
            word(e,0xe03074,0); by(e,0xe00cd4,0);
            word(e,0x29fe,word(e,0xc869fe)); // Unpaged CMP via R0, as in VerifyI414Fan.
            word(e,0xfe06,3); execute(0xc515b0,0xc515bc); e.writeRegister("r15",0xe800);
            var decoder=new PseudoDisassembler(currentProgram);
            var r11=currentProgram.getRegister("r11").getAddress();
            // Between the first working-word store and the final local selection, including the
            // signed and unsigned division routines reached by its sole CALLS.
            for(long[] range:new long[][]{{0xc0cbaa,0xc0ccb6},{0xc539de,0xc53a04},{0xc4ed6e,0xc4edee}}) {
                for(long pc=range[0];pc<range[1];) {
                    var ins=decoder.disassemble(toAddr(pc));
                    require(ins!=null,"R11 decode at "+toAddr(pc));
                    for(var op:ins.getPcode()) {
                        var v=op.getOutput();
                        require(v==null || !v.getAddress().getAddressSpace().equals(r11.getAddressSpace())
                                || v.getOffset()>=r11.getOffset()+2 || v.getOffset()+v.getSize()<=r11.getOffset(),
                                "R11 overwritten "+toAddr(pc));
                    }
                    if(ins.getFlowType().isCall()) {
                        var t=ins.getFlows();
                        require(t.length==1 && ((pc==0xc0cc5a && t[0].getOffset()==0xc539de) ||
                                (pc==0xc539f4 && t[0].getOffset()==0xc4ed6e)),"R11 call "+toAddr(pc));
                    }
                    pc+=ins.getLength();
                }
            }
            selectors(); coolant();
            println("I414_AXES_OK selection="+selection+" feedback="+feedback+" snapshots="+snapshot+
                    " RL4_instructions="+unchangedByte());
        } finally {e.dispose();}
    }
}
