/* Actual B120EQ16 direct threshold consumers, synthetic operands only.
 * Args: purge, DK2 counter, two misfire entries. DPP logical operands are
 * injected as isolated cells; physical RAM mapping and callers unverified.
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

public class Probe797Consumers extends GhidraScript {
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
                if(page!=0x2c)throw new Exception("unexpected page");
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
    private void octet(EmulatorHelper e,long at,int value){e.writeMemory(toAddr(at),new byte[]{(byte)value});}
    private void purge(long entry,int threshold,int input,int mask,int prior)throws Exception{
        EmulatorHelper e=fresh(entry);
        try{
            e.writeRegister("r4",input);octet(e,0xb1d46,threshold);octet(e,0xb1d44,(mask>>4)&1);
            word(e,0x9054,mask&1);word(e,0xb074,(mask>>1)&1);word(e,0xb00a,(mask>>2)&1);
            word(e,0xfd68,((mask>>3)&1)<<14);int flags=(0xa55a&~0x100)|(prior<<8);word(e,0xfd52,flags);
            runTo(e,entry+56);
            boolean expected=input>threshold && (mask&1)!=0 && (mask&6)==0 && ((mask&8)==0 || (mask&16)==0);
            if(u16(e.readMemory(toAddr(0xfd52),2),0)!=((flags&~0x100)|((expected?1:0)<<8)))throw new Exception("purge predicate mismatch");
        }finally{e.dispose();}
    }
    @Override public void run()throws Exception{
        String[] args=getScriptArgs();long purge=Long.decode(args[0]),counter=Long.decode(args[1]);int cases=0;
        for(int threshold:new int[]{144,255})for(int input=0;input<256;input++)for(int prior=0;prior<2;prior++){
            purge(purge,threshold,input,1,prior);cases++;
        }
        for(int threshold:new int[]{144,255})for(int input:new int[]{143,145,255})for(int mask=0;mask<32;mask++)for(int prior=0;prior<2;prior++){
            purge(purge,threshold,input,mask,prior);cases++;
        }
        println("PURGE 1408/1408 passed; FD52.8 requires input>threshold and other gates; threshold255 prevents this bit");
        for(int threshold:new int[]{3,2})for(int input=0;input<256;input++)for(int prior=0;prior<2;prior++){
            EmulatorHelper e=fresh(counter);
            try{
                e.writeRegister("r4",input);octet(e,0xb1d3d,threshold);word(e,0x9043,input);
                int flags=(0xa55a&~1)|prior;word(e,0xfd52,flags);runTo(e,counter+28);
                int expected=input<threshold?input+1:input;
                int expectedFlags=input<threshold?flags:flags|1;
                if((e.readMemory(toAddr(0x9043),1)[0]&255)!=expected || u16(e.readMemory(toAddr(0xfd52),2),0)!=expectedFlags)
                    throw new Exception("DK2 counter mismatch");cases++;
            }finally{e.dispose();}
        }
        println("COUNTER 1024/1024 passed; lowering3to2 changes threshold, does not clear sticky flag");
        for(int which=0;which<2;which++)for(int variant=0;variant<2;variant++)for(int input=0;input<256;input++)for(int prior=0;prior<2;prior++){
            long entry=Long.decode(args[2+which]);int bit=1+which;
            int threshold=which==0?(variant==0?12:255):(variant==0?115:0);
            EmulatorHelper e=fresh(entry);
            try{
                e.writeRegister("r4",input);octet(e,0xb2126+which,threshold);
                int flags=(0xa55a&~(1<<bit))|(prior<<bit);word(e,0xfd6c,flags);runTo(e,entry+20);
                boolean expected=which==0?input<threshold:input>threshold;
                if(u16(e.readMemory(toAddr(0xfd6c),2),0)!=((flags&~(1<<bit))|((expected?1:0)<<bit)))throw new Exception("misfire threshold mismatch");cases++;
            }finally{e.dispose();}
        }
        println("MISFIRE 2048/2048 passed; FD6C.1 input<threshold, FD6C.2 input>threshold");
        println("RESULT "+cases+"/4480 797-consumer cases passed");
    }
    private class Translate extends BreakCallBack{
        private final int a,b;Translate(int a,int b){this.a=a;this.b=b;}
        @Override public boolean pcodeCallback(PcodeOpRaw op){
            MemoryState s=emulate.getMemoryState();long off=(s.getValue(op.getInput(a))+(b<0?0:s.getValue(op.getInput(b))))&0xffff;
            if(left>0)s.setValue(op.getOutput(),(page<<14)|(off&0x3fff));
            else{
                if(!(off==0x9054||off==0xb074||off==0xb00a||off==0x9043||off>=0xfe00))throw new IllegalStateException("unmodelled DPP access");
                s.setValue(op.getOutput(),off);
            }
            return true;
        }
    }
}
