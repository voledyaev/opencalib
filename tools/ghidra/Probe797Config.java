/* B120EQ16 per-record hold countdown and in-place clearing, parent prefix with actual dynamic DPP0 stores.
 * Explicit CALL/RETS bridges; no hardware call stack or transport.
 * @category opencalib
 */
import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.memstate.MemoryState;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import ghidra.program.model.listing.Instruction;
import java.util.ArrayDeque;
import java.util.Arrays;
public class Probe797Config extends GhidraScript {
    private int left;private long page;
    private EmulatorHelper active;
    private long physical(long a){if(a>=0xfe00 || (a>=0x9fe0 && a<=0xa03f))return a;int page=word(active.readMemory(toAddr(0xfe00+2*(a>>14)),2),0)&0x3ff;return ((long)page<<14)|(a&0x3fff);}
    private int word(byte[] a,int p){return (a[p]&255)|((a[p+1]&255)<<8);}
    private void put(byte[] a,int p,int v){a[p]=(byte)v;a[p+1]=(byte)(v>>8);}
    private void execute(EmulatorHelper e,long stop)throws Exception{
        ArrayDeque<Long> returns=new ArrayDeque<>();int steps=0;
        while(e.getExecutionAddress().getOffset()!=stop && steps++<16000){
            long pc=e.getExecutionAddress().getOffset();if(getInstructionAt(e.getExecutionAddress())==null)disassemble(e.getExecutionAddress());
            Instruction i=getInstructionAt(e.getExecutionAddress());if(i==null)throw new Exception("decode");
            if(i.getMnemonicString().equalsIgnoreCase("calls")){
                if(pc!=0x183dc || !Arrays.equals(i.getBytes(),new byte[]{(byte)0xda,1,(byte)0x92,(byte)0x8c}))throw new Exception("unexpected copy CALL");returns.push(0x183e0L);e.writeRegister(e.getPCRegister(),0x18c92);continue;
            }
            if(i.getMnemonicString().equalsIgnoreCase("rets")){
                if(returns.isEmpty() || pc!=0x18cc8)throw new Exception("unexpected RETS");e.writeRegister(e.getPCRegister(),returns.pop());continue;
            }
            byte[] op=i.getBytes();boolean extp=i.getMnemonicString().equalsIgnoreCase("extp");
            if(extp){if((op[0]&255)==0xdc)page=e.readRegister("r"+(op[1]&15)).longValue()&0x3ff;else if((op[0]&255)==0xd7)page=(op[2]&255)|((op[3]&255)<<8);else throw new Exception("unexpected EXTP");left=((op[1]>>4)&3)+1;if(page!=7 && page!=3 && page!=0x2d && page!=0x3c && page!=0x3d)throw new Exception("unexpected page "+Long.toHexString(page)+" pc="+Long.toHexString(pc));}
            if(!e.step(monitor))throw new Exception(e.getLastError());if(!extp && left>0)left--;
        }
        if(e.getExecutionAddress().getOffset()!=stop || !returns.isEmpty())throw new Exception("step limit/bridge");
    }
    private EmulatorHelper fresh(){
        left=0;page=0;EmulatorHelper e=new EmulatorHelper(currentProgram);active=e;e.registerCallOtherCallback("GetPagedOffset",new Translate(1,-1));e.registerCallOtherCallback("segment",new Translate(2,-1));e.registerCallOtherCallback("c166_reg_offset_addr",new Translate(1,2));
        e.registerCallOtherCallback("__nop",new BreakCallBack(){@Override public boolean pcodeCallback(PcodeOpRaw op){Instruction i=getInstructionAt(e.getExecutionAddress());if(i==null || !i.getMnemonicString().equalsIgnoreCase("nop"))throw new IllegalStateException("unexpected __nop");return true;}});
        e.writeRegister(e.getPCRegister(),0x258);
        try{execute(e,0x268);}catch(Exception x){e.dispose();throw new IllegalStateException(x);}
        int[] dpp={0x2e,0x2f,0x3c,3};for(int j=0;j<4;j++)if(word(e.readMemory(toAddr(0xfe00+2*j),2),0)!=dpp[j])throw new IllegalStateException("startup DPP mismatch");
        e.writeRegister(e.getPCRegister(),0x463d0);e.writeRegister("r0",0xa000);return e;
    }
    @Override public void run()throws Exception{
        int cases=0;byte[] payload=getBytes(toAddr(0x1db86),54);
        for(int d0:new int[]{0,0x2e,0x3d,0x3ff})for(int d2:new int[]{0,0x3c,0x3d,0x3ff})for(int seed:new int[]{0,1,0xa55a,0xffff}){
            EmulatorHelper e=fresh();try{
                byte[] ram=new byte[512];for(int j=0;j<512;j++)ram[j]=(byte)(j*73+seed);byte[] expected=ram.clone();System.arraycopy(payload,0,expected,0x22,54);put(expected,0x58,0x1b74);put(expected,0x5a,7);put(expected,0x5c,0x2e);put(expected,0x5e,0x3c);
                e.writeMemory(toAddr(0xe100),ram);e.writeMemory(toAddr(0xfe00),new byte[]{(byte)d0,(byte)(d0>>8)});e.writeMemory(toAddr(0xfe04),new byte[]{(byte)d2,(byte)(d2>>8)});
                byte[] frame=new byte[16];for(int j=0;j<16;j++)frame[j]=(byte)(seed+73*j);put(frame,6,0x400);put(frame,8,7);e.writeMemory(toAddr(0xa000),frame);e.writeRegister("r0",0xa000);e.writeRegister("r7",0x1234);e.writeRegister("r8",0x5678);e.writeRegister("r9",0xabcd);
                e.writeRegister(e.getPCRegister(),0x180e8);execute(e,0x180fc);if(e.readRegister("r12").intValue()!=0x1b70 || e.readRegister("r13").intValue()!=7)throw new Exception("factory config arguments mismatch");
                // CALLA is bridged explicitly. The full callee and its far copy body run.
                e.writeRegister(e.getPCRegister(),0x18378);execute(e,0x18510);
                if(!Arrays.equals(e.readMemory(toAddr(0xe100),512),expected) || !Arrays.equals(e.readMemory(toAddr(0xa000),16),frame) || e.readRegister("r0").intValue()!=0xa000 || e.readRegister("r7").intValue()!=0x1234 || e.readRegister("r8").intValue()!=0x5678 || e.readRegister("r9").intValue()!=0xabcd || word(e.readMemory(toAddr(0xfe00),2),0)!=0x2e || word(e.readMemory(toAddr(0xfe04),2),0)!=0x3c || word(e.readMemory(toAddr(0xfe02),2),0)!=0x2f || word(e.readMemory(toAddr(0xfe06),2),0)!=3)throw new Exception("factory config mismatch d0="+d0+" d2="+d2+" seed="+seed);
                byte[] initialized=expected.clone();put(initialized,0x62,0x868a);put(initialized,0x64,1);put(initialized,0x66,0);put(initialized,0x68,0);for(int off:new int[]{0x78,0x7a,0x7c,0x7e})put(initialized,off,0);Arrays.fill(initialized,0xb8,0x110,(byte)0);put(initialized,0xbc,0xe162);put(initialized,0x74,0xe162);
                e.writeMemory(toAddr(0xff6a),new byte[]{(byte)seed,(byte)(seed>>8)});e.writeRegister(e.getPCRegister(),0x18192);execute(e,0x1821e);
                if(!Arrays.equals(e.readMemory(toAddr(0xe100),512),initialized) || word(e.readMemory(toAddr(0xff6a),2),0)!=(seed&0xff7f) || e.readRegister("r0").intValue()!=0xa000 || e.readRegister("r7").intValue()!=0x1234 || e.readRegister("r8").intValue()!=0x5678 || e.readRegister("r9").intValue()!=0xabcd || !Arrays.equals(e.readMemory(toAddr(0xa000),16),frame))throw new Exception("factory state initialization mismatch");
                put(initialized,0x74,0xe166);put(initialized,0x76,0xe162);e.writeRegister(e.getPCRegister(),0x1870e);execute(e,0x18726);
                if(!Arrays.equals(e.readMemory(toAddr(0xe100),512),initialized) || e.readRegister("r4").intValue()!=0x868a || e.readRegister("r5").intValue()!=1 || e.readRegister("r10").intValue()!=0xe164 || e.readRegister("r0").intValue()!=0xa000)throw new Exception("initial cursor consumption mismatch");cases++;
            }finally{e.dispose();}
        }
        println("RESULT "+cases+"/64 797-config cases passed");
    }
    private class Translate extends BreakCallBack{private int a,b;Translate(int a,int b){this.a=a;this.b=b;}@Override public boolean pcodeCallback(PcodeOpRaw op){MemoryState s=emulate.getMemoryState();long off=(s.getValue(op.getInput(a))+(b<0?0:s.getValue(op.getInput(b))))&0xffff;s.setValue(op.getOutput(),left>0?(page<<14)|(off&0x3fff):physical(off));return true;}}
}
