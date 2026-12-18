/* Isolated B120EQ16 response primitives; logical injected RAM, no transport.
 * @category opencalib
 */
import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.memstate.MemoryState;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import ghidra.program.model.listing.Instruction;
import java.util.Arrays;
public class Probe797Serialize extends GhidraScript {
    private EmulatorHelper fresh(long pc){
        EmulatorHelper e=new EmulatorHelper(currentProgram);
        e.registerCallOtherCallback("GetPagedOffset",new Identity(1,-1));
        e.registerCallOtherCallback("segment",new Identity(2,-1));
        e.registerCallOtherCallback("c166_reg_offset_addr",new Identity(1,2));
        e.writeRegister(e.getPCRegister(),pc);e.writeRegister("r0",0xa000);return e;
    }
    private void execute(EmulatorHelper e,long stop)throws Exception{
        int n=0;while(e.getExecutionAddress().getOffset()!=stop && n++<200){
            if(getInstructionAt(e.getExecutionAddress())==null)disassemble(e.getExecutionAddress());
            Instruction i=getInstructionAt(e.getExecutionAddress());
            if(i==null || i.getMnemonicString().equalsIgnoreCase("calls") || i.getMnemonicString().equalsIgnoreCase("rets"))throw new Exception("unexpected boundary");
            if(!e.step(monitor))throw new Exception(e.getLastError());
        }
        if(e.getExecutionAddress().getOffset()!=stop)throw new Exception("step limit");
    }
    private void word(byte[] b,int at,int v){b[at]=(byte)v;b[at+1]=(byte)(v>>8);}
    @Override public void run()throws Exception{
        int cases=0;
        for(int high:new int[]{0,1,0x80,0xff})for(int low=0;low<256;low++){
            EmulatorHelper e=fresh(0x46562);try{
                e.writeRegister("r12",(high<<8)|low);e.writeRegister("r6",0xa55a);e.writeRegister("r7",0x5aa5);
                execute(e,0x4658a);
                if((e.readRegister("r4").intValue()&255)!=Integer.bitCount(low) || e.readRegister("r6").intValue()!=0xa55a || e.readRegister("r7").intValue()!=0x5aa5 || e.readRegister("r0").intValue()!=0xa000)throw new Exception("popcount mismatch");cases++;
            }finally{e.dispose();}
        }
        println("POPCOUNT 1024/1024 passed; low byte only");
        for(int position=0;position<3;position++)for(int sample=0;sample<515;sample++){
            int value=sample<256?sample:sample<512?((sample-256)<<8)|0x5a:sample==512?0xffff:sample==513?0xfffe:0xff00;
            EmulatorHelper e=fresh(0x4658c);try{
                byte[] ram=new byte[0x4000];for(int i=0;i<ram.length;i++)ram[i]=(byte)(i*73+19);
                int[] words={0xffff,0x1234,0xffff};words[position]=value;
                for(int i=0;i<3;i++)word(ram,0x1100+2*i,words[i]);
                byte[] expected=ram.clone();
                for(int i=0;i<3;i++){
                    int w=words[i];expected[0x1201+2*i]=(byte)(w==0xffff?0:w>>8);expected[0x1202+2*i]=(byte)(w==0xffff?0:w);
                    if(w!=0xffff)word(expected,0x12d6,w);
                }
                e.writeMemory(toAddr(0x8000),ram);e.writeRegister("r12",0x9100);e.writeRegister("r13",0x9200);
                execute(e,0x4660c);
                if(!Arrays.equals(e.readMemory(toAddr(0x8000),0x4000),expected) || e.readRegister("r4").intValue()!=0x9106 || e.readRegister("r12").intValue()!=0x9106 || e.readRegister("r13").intValue()!=0x9200 || e.readRegister("r0").intValue()!=0xa000)throw new Exception("serializer mismatch position="+position+" value="+value);cases++;
            }finally{e.dispose();}
        }
        println("SERIALIZE 1545/1545 passed; full injected RAM page checked");
        println("RESULT "+cases+"/2569 797-serialize cases passed");
    }
    private class Identity extends BreakCallBack{
        private int a,b;Identity(int a,int b){this.a=a;this.b=b;}
        @Override public boolean pcodeCallback(PcodeOpRaw op){MemoryState s=emulate.getMemoryState();s.setValue(op.getOutput(),(s.getValue(op.getInput(a))+(b<0?0:s.getValue(op.getInput(b))))&0xffff);return true;}
    }
}
