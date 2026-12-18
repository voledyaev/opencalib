/* B120EQ16 state counters, pre-call report boundary, resets and local clamp.
 * Args: report scan, reset, clamp. CALLS not executed, logical DPP injected.
 * @category opencalib
 */
import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.memstate.MemoryState;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import ghidra.program.model.listing.Instruction;
import java.util.ArrayList;
import java.util.Arrays;

public class Probe797State extends GhidraScript {
    private int left;private long page;
    private int u16(byte[] b,int i){return (b[i]&255)|((b[i+1]&255)<<8);}
    private void word(EmulatorHelper e,long a,int v){e.writeMemory(toAddr(a),new byte[]{(byte)v,(byte)(v>>8)});}
    private void runTo(EmulatorHelper e,long stop)throws Exception{
        int steps=0;
        while(e.getExecutionAddress().getOffset()!=stop && steps++<30000){
            if(getInstructionAt(e.getExecutionAddress())==null)disassemble(e.getExecutionAddress());
            Instruction ins=getInstructionAt(e.getExecutionAddress());
            if(ins==null)throw new Exception("cannot decode");
            byte[] op=ins.getBytes();boolean extp=ins.getMnemonicString().equalsIgnoreCase("extp");
            if(ins.getMnemonicString().equalsIgnoreCase("calls"))throw new Exception("unexpected device/helper call");
            if(extp){
                if((op[0]&255)==0xdc)page=e.readRegister("r"+(op[1]&15)).longValue()&0x3ff;
                else if((op[0]&255)==0xd7 && op.length==4)page=(op[2]&255)|((op[3]&255)<<8);
                else throw new Exception("unexpected EXTP");
                left=((op[1]>>4)&3)+1;
                if(page!=0x3d)throw new Exception("unexpected page");
            }
            if(!e.step(monitor))throw new Exception(e.getLastError());
            if(!extp && left>0)left--;
        }
        if(e.getExecutionAddress().getOffset()!=stop)throw new Exception("transfer step limit");
    }
    private EmulatorHelper fresh(long pc){
        left=0;page=0;EmulatorHelper e=new EmulatorHelper(currentProgram);
        e.registerCallOtherCallback("GetPagedOffset",new Translate(1,-1));
        e.registerCallOtherCallback("segment",new Translate(2,-1));
        e.registerCallOtherCallback("c166_reg_offset_addr",new Translate(1,2));
        e.writeRegister(e.getPCRegister(),pc);e.writeRegister("r0",0xa000);return e;
    }
    @Override public void run()throws Exception{
        String[] args=getScriptArgs();long report=Long.decode(args[0]),reset=Long.decode(args[1]),clamp=Long.decode(args[2]);int cases=0;
        for(int latch:new int[]{0,1,2,3,255})for(int count:new int[]{0,4,5,6,255})for(int status:new int[]{0,0xa55a,0xffff})for(int guard:new int[]{0,0xbeef}){
            EmulatorHelper e=fresh(report);
            try{
                e.writeMemory(toAddr(0xf40ea),new byte[]{(byte)0xa5,(byte)latch,(byte)count,(byte)0x5a});
                word(e,0xb046,status);word(e,0xa000,guard);word(e,0x9ffe,0x1234);
                boolean call=(latch&3)==3 && count>=5;
                runTo(e,call?report+66:report+82);
                int expectedCount=(latch&3)!=3?0:count<5?count+1:count;
                byte[] actual=e.readMemory(toAddr(0xf40ea),4);
                if((actual[0]&255)!=0xa5 || (actual[1]&255)!=latch || (actual[2]&255)!=expectedCount || (actual[3]&255)!=0x5a)
                    throw new Exception("report counter/guard mismatch");
                if(call){
                    if(e.readRegister("r12").intValue()!=0x21 || e.readRegister("r0").intValue()!=0x9ffe
                        || u16(e.readMemory(toAddr(0xa000),2),0)!=(status|0x6002)
                        || u16(e.readMemory(toAddr(0x9ffe),2),0)!=(status|0x6002))throw new Exception("report argument mismatch");
                }else if(e.readRegister("r0").intValue()!=0xa000 || u16(e.readMemory(toAddr(0xa000),2),0)!=guard
                    || u16(e.readMemory(toAddr(0x9ffe),2),0)!=0x1234)throw new Exception("unexpected stack change");
                println("REPORT latch="+latch+" counter="+count+" status="+status+" stack_guard="+guard+" call_boundary="+call+" PASS");cases++;
            }finally{e.dispose();}
        }
        println("REPORT_BOUNDARY 150/150 passed; stops before CALLS");
        for(int latch=0;latch<256;latch++)for(int mask=0;mask<4;mask++)for(int count:new int[]{0,5,255}){
            EmulatorHelper e=fresh(reset);
            try{
                int other=count^0x5a;word(e,0xb046,(mask&1)<<7);word(e,0xb048,((mask>>1)&1)<<7);
                e.writeMemory(toAddr(0xf40ea),new byte[]{(byte)0xa5,(byte)latch,(byte)count,(byte)other,(byte)0x5a});runTo(e,reset+80);
                int expected=latch&~(((mask&1)!=0?3:0)|((mask&2)!=0?12:0));
                byte[] actual=e.readMemory(toAddr(0xf40ea),5);
                if((actual[0]&255)!=0xa5 || (actual[1]&255)!=expected || (actual[2]&255)!=((mask&1)!=0?0:count)
                    || (actual[3]&255)!=((mask&2)!=0?0:other) || (actual[4]&255)!=0x5a)throw new Exception("state reset mismatch");cases++;
            }finally{e.dispose();}
        }
        println("RESET 3072/3072 passed; separate logical source bit7 clears bitpair/counter");
        for(int raw:new int[]{0,1,255,256,0x7fff,0x8000,0xfeff,0xffff})for(int bound:new int[]{0,1,127,128,255})for(int enabled=0;enabled<2;enabled++){
            EmulatorHelper e=fresh(clamp);
            try{
                e.writeRegister("r9",raw);word(e,0x90aa,0xa500|bound);int flags=(0xa55a&~0x400)|(enabled<<10);word(e,0xfd52,flags);
                runTo(e,clamp+20);
                int expected=enabled==1?Math.min(raw,bound<<8):raw;
                if(e.readRegister("r9").intValue()!=expected || u16(e.readMemory(toAddr(0x90aa),2),0)!=(0xa500|bound)
                    || u16(e.readMemory(toAddr(0xfd52),2),0)!=flags)throw new Exception("clamp mismatch");cases++;
            }finally{e.dispose();}
        }
        println("CLAMP 80/80 passed; FD52.10 enables unsigned cap r9 at logical90AA<<8");
        println("RESULT "+cases+"/3302 797-state cases passed");
    }
    private class Translate extends BreakCallBack{
        private final int a,b;Translate(int a,int b){this.a=a;this.b=b;}
        @Override public boolean pcodeCallback(PcodeOpRaw op){
            MemoryState s=emulate.getMemoryState();long off=(s.getValue(op.getInput(a))+(b<0?0:s.getValue(op.getInput(b))))&0xffff;
            if(left>0)s.setValue(op.getOutput(),(page<<14)|(off&0x3fff));
            else{
                if(!(off==0xb046||off==0xb048||off==0x90aa||off==0xa000||off==0x9ffe||off>=0xfe00))throw new IllegalStateException("unmodelled DPP access");
                s.setValue(op.getOutput(),off);
            }
            return true;
        }
    }
}
