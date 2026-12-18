/* B120EQ16 class0/3 helper through final RETS, with verified leaf call.
 * Actual EXTP/startup DPP, isolated direct stack; one leaf CALLS/RETS bridged.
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

public class Probe797Rules extends GhidraScript {
    private int left;private long page;private boolean mapped;private EmulatorHelper active;
    // r0 stack operands in this module bypass GetPagedOffset. Keep those
    // isolated cells direct; only record pointers use the executed DPP setup.
    private long physical(long logical){if(!mapped || logical>=0xfe00 || (logical>=0x9fe0 && logical<=0xa003))return logical;byte[] dpp=active.readMemory(toAddr(0xfe00+2*(logical>>14)),2);long pg=u16(dpp,0)&0x3ff;return (pg<<14)|(logical&0x3fff);}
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
    private void body(EmulatorHelper e)throws Exception{
        Long returnPC=null;
        for(int steps=0;steps<4000;steps++){
            long pc=e.getExecutionAddress().getOffset();
            if(pc==0x4509a){if(returnPC!=null)throw new Exception("unfinished leaf call");return;}
            if(pc==0x45074){
                byte[] call=getBytes(toAddr(pc),4);
                if(!Arrays.equals(call,new byte[]{(byte)0xda,4,0x1c,0x44}) || returnPC!=null)throw new Exception("unexpected leaf call");
                returnPC=pc+4;e.writeRegister(e.getPCRegister(),0x4441c);continue;
            }
            if(pc==0x4441e){
                if(returnPC==null || !Arrays.equals(getBytes(toAddr(pc),2),new byte[]{(byte)0xdb,0}))throw new Exception("unexpected leaf return");
                e.writeRegister(e.getPCRegister(),returnPC);returnPC=null;continue;
            }
            if(getInstructionAt(e.getExecutionAddress())==null)disassemble(e.getExecutionAddress());
            Instruction ins=getInstructionAt(e.getExecutionAddress());
            if(ins==null)throw new Exception("decode failure");String mnemonic=ins.getMnemonicString().toLowerCase();
            if(mnemonic.equals("calls") || mnemonic.equals("rets"))throw new Exception("unexpected call/return");
            byte[] op=ins.getBytes();boolean extp=mnemonic.equals("extp");
            if(extp){
                if((op[0]&255)!=0xdc)throw new Exception("unexpected EXTP form");
                page=e.readRegister("r"+(op[1]&15)).longValue()&0x3ff;left=((op[1]>>4)&3)+1;
                if(page!=0x2d)throw new Exception("unexpected class page");
            }
            if(!e.step(monitor))throw new Exception(e.getLastError());if(!extp && left>0)left--;
        }
        throw new Exception("helper step limit");
    }
    private void leaf()throws Exception{
        int cases=0;
        if(!Arrays.equals(getBytes(toAddr(0x4441c),4),new byte[]{(byte)0xe0,0x14,(byte)0xdb,0}))throw new Exception("leaf bytes changed");
        for(int seed:new int[]{0,1,0x1234,0xffff})for(int old:new int[]{0,1,0x8000,0xffff})for(int prior:new int[]{0,0xffff}){
            EmulatorHelper e=fresh(0x4441c);
            try{
                byte[] ram=new byte[0x4000];for(int i=0;i<ram.length;i++)ram[i]=(byte)(i*73+seed);
                e.writeMemory(toAddr(0xf0000),ram);
                int[] before=new int[16];for(int i=0;i<16;i++){before[i]=(seed+i*73)&65535;e.writeRegister("r"+i,before[i]);}
                e.writeRegister("r4",old);e.writeRegister("PSW",prior);
                if(!e.step(monitor))throw new Exception(e.getLastError());
                for(int i=0;i<16;i++)if(e.readRegister("r"+i).intValue()!=(i==4?1:before[i]))throw new Exception("leaf register mismatch");
                if(e.getExecutionAddress().getOffset()!=0x4441e || !Arrays.equals(e.readMemory(toAddr(0xf0000),0x4000),ram)
                    || (e.readRegister("PSW").intValue()&65535)!=(prior&~0x19))throw new Exception("leaf state mismatch");
                cases++;
            }finally{e.dispose();}
        }
        println("LEAF "+cases+"/32 passed; r4=1, other GPRs and full RAM page preserved before RETS");
    }
    @Override public void run()throws Exception{
        mapped=true;leaf();int cases=0,matched=0;int index=15;
        for(int slot:new int[]{-1,0,19})for(int active:new int[]{0,1,20,21})for(int cl:new int[]{0,3})for(int state=0;state<2;state++)
        for(int count:new int[]{0,1,2,255})for(int source=0;source<9;source++)for(int flags:new int[]{0,65535})for(int gate=0;gate<2;gate++){
            EmulatorHelper e=fresh(0x44f30);
            try{
                e.writeRegister("r12",index);e.writeRegister("r6",0x1234);e.writeRegister("r7",0x5678);e.writeRegister("r8",0x9abc);e.writeRegister("r9",0xdef0);
                byte[] cache=new byte[20*38];for(int i=0;i<cache.length;i++)cache[i]=(byte)(i*73+19);
                for(int i=0;i<20;i++)cache[38*i]=(byte)0x7f;
                if(slot>=0){int at=38*slot;cache[at]=(byte)index;cache[at+2]=(byte)state;cache[at+3]=(byte)0xa5;
                    cache[at+4]=(byte)flags;cache[at+5]=(byte)(flags>>8);cache[at+6]=(byte)count;cache[at+7]=(byte)count;}
                e.writeMemory(toAddr(physical(0xad0c)),cache);word(e,0xa923,0xa500|active);
                int[] values={source==8?2:source&1,source==8?2:(source>>1)&1,source==8?2:(source>>2)&1};
                long[] inputs={0xa91d,0x8323,0x8334};for(int i=0;i<3;i++)word(e,inputs[i],0xa500|values[i]);
                e.writeMemory(toAddr(0xb9a0d),new byte[]{(byte)cl});int initialFlags=(0xa55a&~0x400)|(gate<<10);word(e,0xfd64,initialFlags);
                boolean found=gate==1 && slot>=0 && slot<Math.min(active,20);
                byte[] expected=cache.clone();
                if(found){int at=slot*38;expected[at+2]=(byte)(state|2);int value=values[cl==3?2:state==1?0:1];
                    if(value==1 && count>0){expected[at+(state==1?6:7)]=(byte)(count-1);
                        if(count==1){int out=state==1?(flags|3|(cl==3?8:0)):(flags&~0x19);expected[at+4]=(byte)out;expected[at+5]=(byte)(out>>8);}}
                }
                body(e);
                if(e.getExecutionAddress().getOffset()!=0x4509a)throw new Exception("class body boundary mismatch");
                if(!Arrays.equals(e.readMemory(toAddr(physical(0xad0c)),20*38),expected))throw new Exception("class body cache mismatch class="+cl+" slot="+slot+" state="+state+" count="+count+" source="+source);
                int expectedFlag=initialFlags;
                if(u16(e.readMemory(toAddr(0xfd64),2),0)!=expectedFlag)throw new Exception("completion flag mismatch");
                if(found){if(e.readRegister("r12").intValue()!=0xad0c+slot*38 || e.readRegister("r13").intValue()!=0xad0c+slot*38)throw new Exception("downstream argument mismatch");matched++;}
                if(e.readRegister("r0").intValue()!=0xa000 || e.readRegister("r4").intValue()!=1
                    || e.readRegister("r6").intValue()!=0x1234 || e.readRegister("r7").intValue()!=0x5678
                    || e.readRegister("r8").intValue()!=0x9abc || e.readRegister("r9").intValue()!=0xdef0)throw new Exception("return state mismatch");
                for(int i=0;i<3;i++)if(u16(e.readMemory(toAddr(physical(inputs[i])),2),0)!=(0xa500|values[i]))throw new Exception("source input changed");
                if(u16(e.readMemory(toAddr(physical(0xa923)),2),0)!=(0xa500|active))throw new Exception("active count changed");
                cases++;
            }finally{e.dispose();}
        }
        println("CLASS_BODY matched_leaf_call_completed="+matched+" completed_without_match="+(cases-matched));
        println("RESULT "+cases+"/6912 797-class-rule cases passed");
    }
    private class Translate extends BreakCallBack{
        private final int a,b;Translate(int a,int b){this.a=a;this.b=b;}
        @Override public boolean pcodeCallback(PcodeOpRaw op){
            MemoryState s=emulate.getMemoryState();long off=(s.getValue(op.getInput(a))+(b<0?0:s.getValue(op.getInput(b))))&0xffff;
            if(left>0)s.setValue(op.getOutput(),(page<<14)|(off&0x3fff));
            else{
                if(!((off>=0xad0c && off<0xad0c+20*38)||(off>=0x19fe && off<=0x1afd)||(off>=0x4600 && off<=0x4605)||(off>=0x9fe0 && off<=0xa003)||off==0xa923||off==0xa91d||off==0x8323||off==0x8334||off>=0xfe00))throw new IllegalStateException("unmodelled DPP access");
                s.setValue(op.getOutput(),physical(off));
            }
            return true;
        }
    }
}
