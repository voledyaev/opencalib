/* Actual RAM/buffer transfer, write-side checksum and read checksum gate; no storage device model.
 * Args: descriptor block, unpack entry, pack entry. No CALLS is permitted.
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

public class ProbePersistenceBuffer extends GhidraScript {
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
    @Override public void run()throws Exception{
        long descriptor=Long.decode(getScriptArgs()[0]);long unpack=Long.decode(getScriptArgs()[1]);
        long pack=Long.decode(getScriptArgs()[2]);ArrayList<int[]> records=new ArrayList<>();int total=0;
        for(int i=1;i<100;i++){
            byte[] b=getBytes(toAddr(descriptor+8*i),8);
            int off=u16(b,0),pg=u16(b,2),size=u16(b,4),position=u16(b,6);
            if(size==0)break;
            if(pg!=0x3c || size>255 || off+size>0x4000 || position!=total)throw new Exception("unsupported descriptor layout");
            records.add(new int[]{off,size,position});total+=size;
        }
        if(records.size()!=45 || total!=340)throw new Exception("unexpected block extent");
        int cases=0;
        for(int mode=0;mode<6;mode++)for(int pattern=0;pattern<3;pattern++){
            left=0;page=0;long entry=mode==1?pack:mode==0?unpack:unpack-44;
            EmulatorHelper e=new EmulatorHelper(currentProgram);
            try{
                e.registerCallOtherCallback("GetPagedOffset",new Translate(1,-1));
                e.registerCallOtherCallback("segment",new Translate(2,-1));
                e.registerCallOtherCallback("c166_reg_offset_addr",new Translate(1,2));
                e.writeRegister(e.getPCRegister(),entry);e.writeRegister("r0",0xa000);
                e.writeRegister("r8",descriptor&0x3fff);e.writeRegister("r9",descriptor>>14);
                word(e,0xa1f8,(int)descriptor&0x3fff);word(e,0xa1fa,(int)(descriptor>>14));
                byte[] payload=new byte[total],ram=new byte[0x4000];Arrays.fill(ram,(byte)0x5a);
                for(int i=0;i<total;i++)payload[i]=(byte)(pattern==0?0:pattern==1?255:(i*73+19)&255);
                byte[] expected=ram.clone();
                for(int[] r:records)System.arraycopy(payload,r[2],expected,r[0],r[1]);
                e.writeMemory(toAddr(0xf0000),mode==1?expected:ram);
                byte[] guarded=new byte[total+2];Arrays.fill(guarded,(byte)0xa5);
                e.writeMemory(toAddr(0xf4c37),guarded);
                if(mode!=1)e.writeMemory(toAddr(0xf4c38),payload);
                if(mode>=2){
                    int mismatch=(mode-2)&1,prior=(mode-2)>>1;
                    word(e,0xa00c,0x1234);word(e,0xa002,0x1234+mismatch);
                    word(e,0xa024,(int)descriptor&0x3fff);word(e,0xa026,(int)(descriptor>>14));
                    word(e,0xfd70,(0xa55a&~0x100)|(prior<<8));
                }
                runTo(e,mode==1?pack+118:unpack+102);
                if(mode>=2){
                    int mismatch=(mode-2)&1,prior=(mode-2)>>1;
                    if(u16(e.readMemory(toAddr(0xa004),2),0)!=(mismatch==0?1:6)
                        || u16(e.readMemory(toAddr(0xfd70),2),0)!=((0xa55a&~0x100)|((prior|mismatch)<<8)))
                        throw new Exception("checksum status/flag mismatch");
                }
                if(!Arrays.equals(e.readMemory(toAddr(0xf0000),0x4000),expected))throw new Exception("RAM transfer or unrelated byte mismatch");
                if(!Arrays.equals(e.readMemory(toAddr(0xf4c38),total),payload))throw new Exception("packed payload mismatch");
                if((e.readMemory(toAddr(0xf4c37),1)[0]&255)!=0xa5 || (e.readMemory(toAddr(0xf4c38+total),1)[0]&255)!=0xa5)
                    throw new Exception("buffer guard mismatch");
                println("TRANSFER mode="+(mode==1?"pack":mode==0?"unpack":"checksum-gate-"+mode)+" pattern="+pattern+" records=45 bytes=340 full_RAM_page_checked PASS");cases++;
            }finally{e.dispose();}
        }
        for(int pattern=0;pattern<3;pattern++){
            left=0;page=0;EmulatorHelper e=new EmulatorHelper(currentProgram);
            try{
                e.registerCallOtherCallback("GetPagedOffset",new Translate(1,-1));
                e.registerCallOtherCallback("segment",new Translate(2,-1));
                e.registerCallOtherCallback("c166_reg_offset_addr",new Translate(1,2));
                e.writeRegister(e.getPCRegister(),pack+118);e.writeRegister("r0",0xa000);
                byte[] payload=new byte[total];int expectedSum=0;
                for(int i=0;i<total;i++){payload[i]=(byte)(pattern==0?0:pattern==1?255:(i*73+19)&255);expectedSum+=payload[i]&255;}
                e.writeMemory(toAddr(0xf4c38),payload);word(e,0xa006,total);
                runTo(e,pack+156);
                if(u16(e.readMemory(toAddr(0xa002),2),0)!=(expectedSum&65535))throw new Exception("checksum mismatch");
                println("CHECKSUM pattern="+pattern+" bytes=340 sum="+(expectedSum&65535)+" PASS");cases++;
            }finally{e.dispose();}
        }
        println("RESULT "+cases+"/21 persistence-buffer cases passed");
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
