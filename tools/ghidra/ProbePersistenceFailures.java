/* Actual readback comparison, retry decision and caller blank-state scan; no device model.
 * Args: compare entry, retry entry, pack entry, caller scan entry. No CALLS is permitted.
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

public class ProbePersistenceFailures extends GhidraScript {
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
                if(page!=0xe && page!=0x3c && page!=0x3d)throw new Exception("unexpected page");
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
        String[] args=getScriptArgs();long compare=Long.decode(args[0]),retry=Long.decode(args[1]);
        long pack=Long.decode(args[2]),scan=Long.decode(args[3]);int cases=0;
        for(int count:new int[]{1,2,16})for(int mismatch=-1;mismatch<count;mismatch++)for(int prior=0;prior<2;prior++){
            EmulatorHelper e=fresh(compare);
            try{
                byte[] expected=new byte[count];for(int i=0;i<count;i++)expected[i]=(byte)(i*73+19);
                byte[] actual=expected.clone();if(mismatch>=0)actual[mismatch]^=1;
                e.writeMemory(toAddr(0xa012),expected);e.writeMemory(toAddr(0xf0f3a),actual);
                e.writeRegister("r1",0);e.writeRegister("r15",count);e.writeRegister("r8",(prior<<15)|0x55);
                word(e,0xa004,2);runTo(e,compare+36);
                int status=u16(e.readMemory(toAddr(0xa004),2),0);
                if(status!=(mismatch<0?2:3) || e.readRegister("r8").intValue()!=(mismatch<0?(prior<<15)|0x55:0x8003)
                    || (e.readRegister("r1").intValue()&255)!=count)throw new Exception("readback comparison mismatch");
                if(!Arrays.equals(e.readMemory(toAddr(0xa012),count),expected)
                    || !Arrays.equals(e.readMemory(toAddr(0xf0f3a),count),actual))throw new Exception("readback inputs changed");
                println("READBACK length="+count+" mismatch="+mismatch+" prior="+prior+" PASS");cases++;
            }finally{e.dispose();}
        }
        for(int remaining=1;remaining<=3;remaining++)for(int error=0;error<2;error++){
            EmulatorHelper e=fresh(retry);
            try{
                word(e,0xa008,0xa500|remaining);e.writeRegister("r8",error<<15);
                long destination=remaining>1 && error==1?pack:retry+24;
                runTo(e,destination);
                if(u16(e.readMemory(toAddr(0xa008),2),0)!=(0xa500|remaining-1))throw new Exception("retry decrement mismatch");
                println("RETRY remaining="+remaining+" error="+error+" destination="+Long.toHexString(destination)+" PASS");cases++;
            }finally{e.dispose();}
        }
        for(int changed=-1;changed<63;changed++){
            EmulatorHelper e=fresh(scan);
            try{
                byte[] words=new byte[126];Arrays.fill(words,(byte)255);
                if(changed>=0)words[changed*2]=0;
                e.writeMemory(toAddr(0xf0400),words);
                // Stop before the reset CALLS; its effects and physical device are outside this probe.
                runTo(e,changed<0?scan+36:scan+44);
                if((e.readRegister("r1").intValue()&255)!=(changed<0?0:1)
                    || (e.readRegister("r6").intValue()&255)!=63)throw new Exception("caller scan mismatch");
                if(!Arrays.equals(e.readMemory(toAddr(0xf0400),126),words))throw new Exception("scan inputs changed");
                println("CALLER_SCAN changed_word="+changed+" reset_call_reached="+(changed<0)+" PASS");cases++;
            }finally{e.dispose();}
        }
        println("RESULT "+cases+"/114 persistence-failure cases passed");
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
