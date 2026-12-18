/* Isolated actual interpolation and direct consumers; no full controller/device emulation.
 * Args: two descriptors, helper, two consumer entries, timer bit/counter/flag word.
 * @category opencalib
 */
import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.memstate.MemoryState;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Instruction;

public class ProbeM73CurveConsumers extends GhidraScript {
    private long page;
    private int left;

    private long far(byte[] b, int i) {
        int off = (b[i] & 255) | ((b[i+1] & 255) << 8);
        int pg = (b[i+2] & 255) | ((b[i+3] & 255) << 8);
        return ((long)pg << 14) | (off & 0x3fff);
    }

    private void word(EmulatorHelper e,long at,int value){e.writeMemory(toAddr(at),new byte[]{(byte)value,(byte)(value>>8)});}
    private int word(EmulatorHelper e,long at){byte[] b=e.readMemory(toAddr(at),2);return (b[0]&255)|((b[1]&255)<<8);}
    private void runTo(EmulatorHelper e,long stop)throws Exception{
        int steps=0;
        while(stop<0 || e.getExecutionAddress().getOffset()!=stop){
            Address pc=e.getExecutionAddress();Instruction ins=getInstructionAt(pc);
            if(ins==null){disassemble(pc);ins=getInstructionAt(pc);}
            if(ins==null || ++steps>4000)throw new Exception("decode/step failure");
            String mnemonic=ins.getMnemonicString().toLowerCase();
            if(mnemonic.equals("calls"))throw new Exception("unexpected call");
            if(mnemonic.equals("rets")){if(stop<0)return;throw new Exception("unexpected return");}
            byte[] op=ins.getBytes();boolean extp=mnemonic.equals("extp");
            if(extp){
                if((op[0]&255)==0xdc)page=e.readRegister("r"+(op[1]&15)).longValue()&0x3ff;
                else if((op[0]&255)==0xd7 && op.length==4)page=(op[2]&255)|((op[3]&255)<<8);
                else throw new Exception("unsupported EXTP");
                if(page!=0x19 && page!=0x3d && page!=0x11)throw new Exception("unexpected page");
                left=((op[1]>>4)&3)+1;
            }
            if(!e.step(monitor))throw new Exception(e.getLastError());if(!extp && left>0)left--;
        }
    }
    @Override public void run()throws Exception{
        String[] args=getScriptArgs();long helper=Long.decode(args[2]);long counter=Long.decode(args[6]),timerFlags=Long.decode(args[7]);int timerBit=Integer.parseInt(args[5]);if(timerBit!=9 && timerBit!=11)throw new Exception("unsupported timer bit");int cases=0;
        for(int which=0;which<2;which++){
            long descriptor=Long.decode(args[which]),consumer=Long.decode(args[3+which]);
            byte[] desc=getBytes(toAddr(descriptor),10);int n=desc[0]&255;
            if(n!=(which==0?8:5) || desc[1]!=0)throw new Exception("unexpected descriptor");
            long axis=far(desc,2),values=far(desc,6);byte[] a=getBytes(toAddr(axis),n),stock=getBytes(toAddr(values),2*n);
            for(int i=1;i<n;i++)if((a[i]&255)<=(a[i-1]&255))throw new Exception("unordered axis");
            for(int variant=0;variant<2;variant++)for(int input=0;input<256;input++){
                left=0;page=0;EmulatorHelper e=new EmulatorHelper(currentProgram);
                try{
                    e.registerCallOtherCallback("GetPagedOffset",new Translate(1,-1));
                    e.registerCallOtherCallback("segment",new Translate(2,-1));
                    e.registerCallOtherCallback("c166_reg_offset_addr",new Translate(1,2));
                    e.writeRegister(e.getPCRegister(),helper);e.writeRegister("r12",descriptor&0x3fff);
                    e.writeRegister("r13",descriptor>>14);e.writeRegister("r14",input);
                    byte[] v=stock.clone();
                    if(variant==1){if(which==0){for(int i=0;i<v.length;i++)if(i!=13)v[i]=0;}else v[1]=0;}
                    e.writeMemory(toAddr(values),v);runTo(e,-1);
                    int threshold=e.readRegister("r4").intValue()&65535;
                    if(threshold!=interpolate(a,v,input))throw new Exception("curve mismatch");cases++;
                    for(int sample:new int[]{Math.max(0,threshold-1),threshold,Math.min(65535,threshold+1)})for(int prior=0;prior<2;prior++){
                        left=0;page=0;e.writeRegister(e.getPCRegister(),consumer);e.writeRegister("r4",threshold);e.writeRegister("r8",0xa55a);
                        int flags=(0xa55a&~(which==0?0x20:(1<<timerBit)))|(prior<<(which==0?5:timerBit));
                        word(e,which==0?0xfd0c:timerFlags,flags);word(e,which==0?0xf4068:counter,sample);
                        runTo(e,consumer+24);
                        boolean bit=which==0?sample>threshold:sample>=threshold;
                        int expectedFlags=(flags&~(which==0?0x20:(1<<timerBit)))|((bit?1:0)<<(which==0?5:timerBit));
                        int expectedSample=which==0 || bit?sample:sample+1;
                        if(word(e,which==0?0xfd0c:timerFlags)!=expectedFlags
                            || word(e,which==0?0xf4068:counter)!=expectedSample)throw new Exception("consumer mismatch");
                        if(which==0 && e.readRegister("r8").intValue()!=((0xa55a&~0x4000)|((bit?1:0)<<14)))throw new Exception("caller flag mismatch");
                        cases++;
                    }
                    println("CURVE_CONSUMER which="+which+" variant="+variant+" input="+input+" threshold="+threshold+" six_boundaries_checked PASS");
                }finally{e.dispose();}
            }
        }
        println("RESULT "+cases+"/7168 M73-curve-consumer cases passed");
    }

    private long interpolate(byte[] axis, byte[] values, int input) {
        int hi = 0;
        while (hi < axis.length-1 && (axis[hi] & 255) < input) hi++;
        long upper = (values[2*hi] & 255) | ((values[2*hi+1] & 255) << 8);
        if (hi == 0 || input >= (axis[axis.length-1] & 255)) return upper;
        int lo = hi - 1, x0 = axis[lo] & 255, x1 = axis[hi] & 255;
        long lower = (values[2*lo] & 255) | ((values[2*lo+1] & 255) << 8);
        return (lower * (x1 - input) + upper * (input - x0)) / (x1 - x0);
    }

    private class Translate extends BreakCallBack {
        private final int a, b;
        Translate(int a, int b) { this.a = a; this.b = b; }
        @Override
        public boolean pcodeCallback(PcodeOpRaw op) {
            MemoryState st = emulate.getMemoryState();
            long off = st.getValue(op.getInput(a)) + (b >= 0 ? st.getValue(op.getInput(b)) : 0);
            off &= 0xffff;
            // The leaf interpolator accesses MDH/MDL directly. DPP3=3 maps
            // the SFR window to itself; reject other unmodelled DPP accesses.
            if (left <= 0 && off < 0xfe00 && off!=0xa3a8 && off!=0xa3b2)
                throw new IllegalStateException("unexpected access without EXTP: " + Long.toHexString(off));
            st.setValue(op.getOutput(), left > 0 ? (page << 14) | (off & 0x3fff) : off);
            return true;
        }
    }
}
