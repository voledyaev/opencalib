/* B120EQ16 callback loads and PUSH/PUSH/RETS transfer.
 * CALLS is bridged; push/pop userops use an explicit isolated LIFO, not hardware SP.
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
public class Probe797Callback extends GhidraScript {
    private EmulatorHelper active;private ArrayDeque<Long> stack;private int pushes,pops,left;private long page;
    private int word(byte[] b,int p){return (b[p]&255)|((b[p+1]&255)<<8);}
    private void put(byte[] b,int p,int n){b[p]=(byte)n;b[p+1]=(byte)(n>>8);}
    private long physical(long off){if(off>=0xfe00)return off;int page=word(active.readMemory(toAddr(0xfe00+2*(off>>14)),2),0)&0x3ff;return ((long)page<<14)|(off&0x3fff);}
    private void steps(EmulatorHelper e,long stop)throws Exception{int n=0;while(e.getExecutionAddress().getOffset()!=stop && n++<30){if(getInstructionAt(e.getExecutionAddress())==null)disassemble(e.getExecutionAddress());Instruction i=getInstructionAt(e.getExecutionAddress());if(i==null || i.getMnemonicString().equalsIgnoreCase("calls"))throw new Exception("unexpected decode/CALLS");byte[] op=i.getBytes();boolean extp=i.getMnemonicString().equalsIgnoreCase("extp");if(extp){if((op[0]&255)!=0xdc)throw new Exception("unexpected EXTP");page=e.readRegister("r"+(op[1]&15)).longValue()&1023;left=((op[1]>>4)&3)+1;}if(!e.step(monitor))throw new Exception(e.getLastError());if(!extp && left>0)left--;}if(e.getExecutionAddress().getOffset()!=stop)throw new Exception("step limit");}
    private EmulatorHelper fresh()throws Exception{
        EmulatorHelper e=new EmulatorHelper(currentProgram);active=e;stack=new ArrayDeque<>();pushes=0;pops=0;left=0;page=0;
        e.registerCallOtherCallback("GetPagedOffset",new Translate(1,-1));e.registerCallOtherCallback("segment",new Translate(2,-1));e.registerCallOtherCallback("c166_reg_offset_addr",new Translate(1,2));
        e.registerCallOtherCallback("push",new BreakCallBack(){@Override public boolean pcodeCallback(PcodeOpRaw op){long pc=active.getExecutionAddress().getOffset();if(pc!=0x18c76 && pc!=0x18c78)throw new IllegalStateException("unexpected PUSH");stack.push(emulate.getMemoryState().getValue(op.getInput(1))&65535);pushes++;return true;}});
        e.registerCallOtherCallback("pop",new BreakCallBack(){@Override public boolean pcodeCallback(PcodeOpRaw op){if(active.getExecutionAddress().getOffset()!=0x18c7a || stack.isEmpty())throw new IllegalStateException("unexpected POP");emulate.getMemoryState().setValue(op.getInput(1),stack.pop());pops++;return true;}});
        e.writeRegister(e.getPCRegister(),0x258);steps(e,0x268);int[] dpp={0x2e,0x2f,0x3c,3};for(int j=0;j<4;j++)if(word(e.readMemory(toAddr(0xfe00+2*j),2),0)!=dpp[j])throw new Exception("startup DPP mismatch");return e;
    }
    @Override public void run()throws Exception{
        int cases=0;
        if(!Arrays.equals(getBytes(toAddr(0x18c76),6),new byte[]{(byte)0xec,(byte)0xf5,(byte)0xec,(byte)0xf4,(byte)0xdb,0}))throw new Exception("thunk changed");
        for(int path=0;path<2;path++)for(int slot=0;slot<10;slot++)for(int seed:new int[]{0,1,0xa55a,0xffff}){
            EmulatorHelper e=fresh();try{
                long start=path==0?0x18094:0x18808,call=path==0?0x180a4:0x18818,ret=call+4;int field=path==0?0x72:0x76,logical=0x204e+4*slot;byte[] entry=getBytes(toAddr(0xba04e+4*slot),4);int low=word(entry,0),seg=word(entry,2);long target=((long)seg<<16)|low;
                byte[] ram=new byte[256];for(int j=0;j<ram.length;j++)ram[j]=(byte)(j*73+seed);put(ram,field,logical);byte[] expected=ram.clone();put(expected,field,logical+4);e.writeMemory(toAddr(0xe100),ram);
                int[] before=new int[16];for(int j=0;j<16;j++){before[j]=(seed+73*j)&65535;e.writeRegister("r"+j,before[j]);}e.writeRegister("r0",0xa000);before[0]=0xa000;e.writeRegister("CSP",1);e.writeRegister(e.getPCRegister(),start);steps(e,call);
                if(!Arrays.equals(getBytes(toAddr(call),4),new byte[]{(byte)0xda,1,0x76,(byte)0x8c}))throw new Exception("CALL changed");
                // The producer CALLS is not executed: inject its return frame explicitly.
                stack.push((long)seed);stack.push(1L);stack.push(ret);Long[] frame=stack.toArray(new Long[0]);e.writeRegister(e.getPCRegister(),0x18c76);steps(e,target);
                if(!Arrays.equals(e.readMemory(toAddr(0xe100),256),expected) || !Arrays.equals(stack.toArray(new Long[0]),frame) || pushes!=2 || pops!=2 || e.readRegister("CSP").intValue()!=seg || e.readRegister("r4").intValue()!=low || e.readRegister("r5").intValue()!=seg || e.readRegister("r10").intValue()!=logical+2)throw new Exception("callback transfer mismatch path="+path+" slot="+slot+" seed="+seed);
                for(int j=0;j<16;j++)if(j!=4 && j!=5 && j!=10 && e.readRegister("r"+j).intValue()!=before[j])throw new Exception("callback GPR changed");
                if(!Arrays.equals(e.readMemory(toAddr(0xba04e+4*slot),4),entry))throw new Exception("callback table changed");cases++;
            }finally{e.dispose();}
        }
        for(int seed:new int[]{0,1,0xa55a,0xffff})for(int fill:new int[]{0,1,0xa55a,0xffff})for(int base:new int[]{0x9fe0,0xa000,0xa020}){
            EmulatorHelper e=fresh();try{
                byte[] ram=new byte[256];for(int j=0;j<256;j++)ram[j]=(byte)(j*73+fill);byte[] expected=ram.clone();put(expected,0x72,0x1cba);e.writeMemory(toAddr(0xe100),ram);e.writeRegister("r0",base);e.writeRegister("r12",seed);e.writeRegister("r13",seed^65535);e.writeRegister("CSP",1);
                e.writeRegister(e.getPCRegister(),0x1c590);steps(e,0x1c598);if(e.readRegister("r12").intValue()!=0x400 || e.readRegister("r13").intValue()!=7)throw new Exception("stock caller parameters mismatch");
                byte[] locals=new byte[16];for(int j=0;j<16;j++)locals[j]=(byte)(seed+73*j);put(locals,6,e.readRegister("r12").intValue());put(locals,8,e.readRegister("r13").intValue());e.writeMemory(toAddr(base),locals);
                // Copy the measured arguments into the later local frame explicitly;
                // intervening initialization and registration functions are not run.
                e.writeRegister(e.getPCRegister(),0x18118);steps(e,0x18128);if(word(e.readMemory(toAddr(0xe172),2),0)!=0x1cb6)throw new Exception("root cursor mismatch");
                e.writeRegister(e.getPCRegister(),0x18094);steps(e,0x180a4);stack.push((long)seed);stack.push(1L);stack.push(0x80a8L);Long[] frame=stack.toArray(new Long[0]);e.writeRegister(e.getPCRegister(),0x18c76);steps(e,0x19950);
                if(!Arrays.equals(e.readMemory(toAddr(0xe100),256),expected) || !Arrays.equals(e.readMemory(toAddr(base),16),locals) || !Arrays.equals(stack.toArray(new Long[0]),frame) || pushes!=2 || pops!=2 || e.readRegister("r4").intValue()!=0x9950 || e.readRegister("r5").intValue()!=1 || e.readRegister("CSP").intValue()!=1 || e.readRegister("r10").intValue()!=0x1cb8 || e.readRegister("r0").intValue()!=base)throw new Exception("root composition mismatch seed="+seed+" fill="+fill+" base="+base);cases++;
            }finally{e.dispose();}
        }
        println("ROOT 48/48 passed; native stock arguments and cursor suffix linked with explicit argument-frame injection");
        println("RESULT "+cases+"/128 797-callback cases passed");
    }
    private class Translate extends BreakCallBack{private int a,b;Translate(int a,int b){this.a=a;this.b=b;}@Override public boolean pcodeCallback(PcodeOpRaw op){MemoryState s=emulate.getMemoryState();long off=(s.getValue(op.getInput(a))+(b<0?0:s.getValue(op.getInput(b))))&65535;s.setValue(op.getOutput(),left>0?(page<<14)|(off&0x3fff):physical(off));return true;}}
}
