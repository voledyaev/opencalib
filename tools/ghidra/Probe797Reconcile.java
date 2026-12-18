/* B120EQ16 cached-state bit12 reconciliation and state-array reset.
 * Executed startup DPP, direct isolated r0 local cells; no CALLS/RETS.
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

public class Probe797Reconcile extends GhidraScript {
    private int left;private long page;private boolean mapped;private EmulatorHelper active;
    // r0 stack operands in this module bypass GetPagedOffset. Keep those
    // isolated cells direct; only record pointers use the executed DPP setup.
    private long physical(long logical){if(!mapped || logical>=0xfe00 || (logical>=0x9fe0 && logical<=0xa03f))return logical;byte[] dpp=active.readMemory(toAddr(0xfe00+2*(logical>>14)),2);long pg=u16(dpp,0)&0x3ff;return (pg<<14)|(logical&0x3fff);}
    private int u16(byte[] b,int i){return (b[i]&255)|((b[i+1]&255)<<8);}
    private void word(EmulatorHelper e,long a,int v){e.writeMemory(toAddr(physical(a)),new byte[]{(byte)v,(byte)(v>>8)});}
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
        e.registerCallOtherCallback("__nop",new BreakCallBack(){
            @Override public boolean pcodeCallback(PcodeOpRaw op){
                Instruction ins=getInstructionAt(active.getExecutionAddress());
                if(ins==null || !ins.getMnemonicString().equalsIgnoreCase("nop"))throw new IllegalStateException("unexpected __nop");
                return true;
            }
        });
        active=e;
        if(mapped){
            e.writeRegister(e.getPCRegister(),0x258);
            try{runTo(e,0x268);}catch(Exception ex){e.dispose();throw new IllegalStateException(ex);}
            int[] expected={0x2e,0x2f,0x3c,3};
            for(int i=0;i<4;i++)if(u16(e.readMemory(toAddr(0xfe00+2*i),2),0)!=expected[i])throw new IllegalStateException("startup DPP mismatch");
        }
        e.writeRegister(e.getPCRegister(),pc);e.writeRegister("r0",0xa000);return e;
    }
    private void execute(EmulatorHelper e,long stop)throws Exception{
        for(int steps=0;e.getExecutionAddress().getOffset()!=stop && steps<3000;steps++){
            if(getInstructionAt(e.getExecutionAddress())==null)disassemble(e.getExecutionAddress());
            Instruction ins=getInstructionAt(e.getExecutionAddress());
            if(ins==null || ins.getMnemonicString().equalsIgnoreCase("calls") || ins.getMnemonicString().equalsIgnoreCase("rets"))throw new Exception("unexpected reconcile boundary");
            if(!e.step(monitor))throw new Exception(e.getLastError());
        }
        if(e.getExecutionAddress().getOffset()!=stop)throw new Exception("reconcile step limit");
    }
    private void put(byte[] ram,int offset,int value){ram[offset]=(byte)value;ram[offset+1]=(byte)(value>>8);}
    @Override public void run()throws Exception{
        mapped=true;int cases=0;
        String[] encoded=getScriptArgs()[0].split(",");int[] indices=new int[encoded.length];
        for(int i=0;i<indices.length;i++)indices[i]=Integer.parseInt(encoded[i]);
        int expectedCases=indices.length*576;
        for(int index:indices)for(int slot:new int[]{-1,0,1,18,19,20})for(int count:new int[]{0,1,19,20})for(int cl:new int[]{0,2,3,255})
        for(int prior=0;prior<2;prior++)for(int seed:new int[]{0,0xa5a5,0xffff}){
            EmulatorHelper e=fresh(0xa958e);
            try{
                byte[] ram=new byte[0x4000];for(int i=0;i<ram.length;i++)ram[i]=(byte)(i*73+19);
                for(int i=0;i<=20;i++)ram[0x2d0c+38*i]=(byte)0x7f;
                if(slot>=0)ram[0x2d0c+38*slot]=(byte)index;
                ram[0x2921]=(byte)index;ram[0x2923]=(byte)count;
                int old=(seed&~0x1000)|(prior<<12),offset=0x3004+2*index;put(ram,offset,old);
                byte[] expected=ram.clone();boolean found=slot>=0 && slot<(prior==1?count+1:count);
                int bit=cl!=0 && found?1:0;put(expected,offset,(old&~0x1000)|(bit<<12));
                e.writeMemory(toAddr(0xf0000),ram);e.writeMemory(toAddr(0xb99fe+index),new byte[]{(byte)cl});
                execute(e,0xa966e);
                if(!Arrays.equals(e.readMemory(toAddr(0xf0000),0x4000),expected))throw new Exception("reconcile mismatch index="+index+" slot="+slot+" count="+count+" class="+cl+" prior="+prior);
                if(e.readRegister("r0").intValue()!=0xa000 || (e.readMemory(toAddr(0xb99fe+index),1)[0]&255)!=cl)throw new Exception("reconcile input changed");
                cases++;
            }finally{e.dispose();}
        }
        println("RECONCILE "+cases+"/"+expectedCases+" passed; class0 clears bit12; nonzero search bound differs with prior bit12");
        for(int pattern=0;pattern<3;pattern++){
            EmulatorHelper e=fresh(0xa9a3c);
            try{
                byte[] ram=new byte[0x4000];for(int i=0;i<ram.length;i++)ram[i]=(byte)(pattern==0?0:pattern==1?255:(i*73+19)&255);
                byte[] expected=ram.clone();for(int i=1;i<=61;i++)put(expected,0x3004+2*i,0);
                e.writeMemory(toAddr(0xf0000),ram);execute(e,0xa9a58);
                if(!Arrays.equals(e.readMemory(toAddr(0xf0000),0x4000),expected) || e.readRegister("r0").intValue()!=0xa000)throw new Exception("state reset mismatch");cases++;
            }finally{e.dispose();}
        }
        println("STATE_RESET 3/3 passed; clears records1..61, whole RAM page checked");
        println("RESULT "+cases+"/"+(expectedCases+3)+" 797-reconcile cases passed");
    }
    private class Translate extends BreakCallBack{
        private final int a,b;Translate(int a,int b){this.a=a;this.b=b;}
        @Override public boolean pcodeCallback(PcodeOpRaw op){
            MemoryState s=emulate.getMemoryState();long off=(s.getValue(op.getInput(a))+(b<0?0:s.getValue(op.getInput(b))))&0xffff;
            if(left>0)s.setValue(op.getOutput(),(page<<14)|(off&0x3fff));
            else{
                if(!((off>=0xad0c && off<0xb004+38)||(off>=0xb004 && off<=0xb081)||(off>=0x19fe && off<=0x1afd)||off==0xa921||off==0xa923||off>=0xfe00))throw new IllegalStateException("unmodelled DPP access");
                s.setValue(op.getOutput(),physical(off));
            }
            return true;
        }
    }
}
