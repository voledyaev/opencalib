/* Caller scan, nested reset and flag clearing; CALLS/RETS bridged without hardware stack.
 * Args: reset body, reset wrapper, caller scan. Only the two reset calls are permitted.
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

public class ProbePersistenceRecovery extends GhidraScript {
    private int left;private long page,body,wrapper,scan;
    private int u16(byte[] b,int i){return (b[i]&255)|((b[i+1]&255)<<8);}
    private void word(EmulatorHelper e,long a,int v){e.writeMemory(toAddr(a),new byte[]{(byte)v,(byte)(v>>8)});}
    private void runTo(EmulatorHelper e,long stop)throws Exception{
        int steps=0;java.util.ArrayDeque<Long> returns=new java.util.ArrayDeque<>();
        while(e.getExecutionAddress().getOffset()!=stop && steps++<30000){
            if(getInstructionAt(e.getExecutionAddress())==null)disassemble(e.getExecutionAddress());
            Instruction ins=getInstructionAt(e.getExecutionAddress());
            if(ins==null)throw new Exception("cannot decode");
            byte[] op=ins.getBytes();boolean extp=ins.getMnemonicString().equalsIgnoreCase("extp");
            if(ins.getMnemonicString().equalsIgnoreCase("calls")){
                long pc=e.getExecutionAddress().getOffset();long target=((op[1]&255)<<16)|(op[2]&255)|((op[3]&255)<<8);
                if(!((pc==scan+36 && target==wrapper && returns.isEmpty())
                    || (pc==wrapper && target==body && returns.size()==1)))throw new Exception("unexpected call");
                returns.push(pc+4);e.writeRegister(e.getPCRegister(),target);continue;
            }
            if(ins.getMnemonicString().equalsIgnoreCase("rets")){
                long pc=e.getExecutionAddress().getOffset();
                if(returns.isEmpty() || !(pc==body+0x210 && returns.size()==2 || pc==wrapper+4 && returns.size()==1))throw new Exception("unexpected return");
                e.writeRegister(e.getPCRegister(),returns.pop());continue;
            }
            if(extp){
                if((op[0]&255)==0xdc)page=e.readRegister("r"+(op[1]&15)).longValue()&0x3ff;
                else if((op[0]&255)==0xd7 && op.length==4)page=(op[2]&255)|((op[3]&255)<<8);
                else throw new Exception("unexpected EXTP");
                left=((op[1]>>4)&3)+1;
                if(page!=0xe && page!=0x1d && page!=0x3c && page!=0x3d)throw new Exception("unexpected page");
            }
            if(!e.step(monitor))throw new Exception(e.getLastError());
            if(!extp && left>0)left--;
        }
        if(e.getExecutionAddress().getOffset()!=stop || !returns.isEmpty())throw new Exception("transfer step limit");
    }
    private EmulatorHelper fresh(long pc){
        left=0;page=0;EmulatorHelper e=new EmulatorHelper(currentProgram);
        e.registerCallOtherCallback("GetPagedOffset",new Translate(1,-1));
        e.registerCallOtherCallback("segment",new Translate(2,-1));
        e.registerCallOtherCallback("c166_reg_offset_addr",new Translate(1,2));
        e.writeRegister(e.getPCRegister(),pc);e.writeRegister("r0",0xa000);return e;
    }
    private void put(byte[] b,int at,int value,int size){for(int i=0;i<size;i++)b[at+i]=(byte)(value>>(8*i));}
    @Override public void run()throws Exception{
        body=Long.decode(getScriptArgs()[0]);wrapper=Long.decode(getScriptArgs()[1]);scan=Long.decode(getScriptArgs()[2]);int cases=0;
        int calibrationA=u16(getBytes(toAddr(0x7739a),2),0),calibrationB=u16(getBytes(toAddr(0x773d0),2),0);
        int calibrationC=getByte(toAddr(0x7748b))&255;
        for(int pattern=0;pattern<3;pattern++)for(int changed:new int[]{-1,0,62})for(int prior=0;prior<4;prior++)for(int status:new int[]{1,6}){
            EmulatorHelper e=fresh(scan);
            try{
                byte[] before=new byte[0x4000];for(int i=0;i<before.length;i++)before[i]=(byte)(pattern==0?0:pattern==1?255:(i*73+19)&255);
                Arrays.fill(before,0x400,0x47e,(byte)255);if(changed>=0)before[0x400+changed*2]=0;
                byte[] expected=before.clone();
                if(changed<0){
                Arrays.fill(expected,0x48,0x68,(byte)0x80);
                for(int off:new int[]{0x10,0x12,0x1c,0x20,0x21,0x22,0x23,0x24,0x44,0x45,0x46,0xd0,0xd1,0x82a,0x82b,0xf22})put(expected,off,0,1);
                for(int off:new int[]{0x14,0x16,0x26,0x28,0x30,0x32,0x38,0x3a,0x3c,0x3e,0x40,0x42,0x86,0x88,0x8a,0x8c,0x8e,0xf86})put(expected,off,0,2);
                put(expected,0x11,0x82,1);put(expected,0x18,calibrationA,2);put(expected,0x1a,calibrationA,2);put(expected,0x1e,calibrationB,2);
                for(int off:new int[]{0x2a,0x2c,0x2e})put(expected,off,0x8000,2);
                put(expected,0x34,calibrationC<<15,4);
                Arrays.fill(expected,0x68,0x84,(byte)0);Arrays.fill(expected,0x400,0x47e,(byte)0);Arrays.fill(expected,0x816,0x82a,(byte)0);
                for(int i=0;i<16;i++)put(expected,0x90+4*i,0x80000000,4);
                put(expected,0x47,0x80,1);
                }
                int flags=(0xa55a&~0x180)|(prior<<7);word(e,0xfd70,flags);e.writeRegister("r8",status);
                e.writeMemory(toAddr(0xf0000),before);runTo(e,scan+44);
                if(u16(e.readMemory(toAddr(0xfd70),2),0)!=(changed<0?flags&~0x180:flags)
                    || e.readRegister("r8").intValue()!=status)throw new Exception("recovery flags/status mismatch");
                byte[] actual=e.readMemory(toAddr(0xf0000),0x4000);
                for(int i=0;i<actual.length;i++)if(actual[i]!=expected[i])throw new Exception("reset RAM mismatch at "+Integer.toHexString(0xf0000+i)+" actual="+(actual[i]&255)+" expected="+(expected[i]&255));
                println("RECOVERY pattern="+pattern+" changed="+changed+" prior_flags="+prior+" status="+status+" full_RAM_page_checked PASS");cases++;
            }finally{e.dispose();}
        }
        println("RESULT "+cases+"/72 persistence-recovery cases passed");
    }
    private class Translate extends BreakCallBack{
        private final int a,b;Translate(int a,int b){this.a=a;this.b=b;}
        @Override public boolean pcodeCallback(PcodeOpRaw op){
            MemoryState s=emulate.getMemoryState();long off=(s.getValue(op.getInput(a))+(b<0?0:s.getValue(op.getInput(b))))&0xffff;
            if(left>0)s.setValue(op.getOutput(),(page<<14)|(off&0x3fff));
            else{
                if(!((off>=0xa000 && off<=0xa03f)||off==0xa1f8||off==0xa1fa||off>=0xfe00))throw new IllegalStateException("unmodelled DPP access");
                s.setValue(op.getOutput(),off);
            }
            return true;
        }
    }
}
