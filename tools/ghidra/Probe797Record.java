/* B120EQ16 state dispatcher: stop before first helper CALLS or final RETS.
 * Args: dispatcher entry, optional startup_dpp. Executes four startup MOVs
 * in that mode; runtime path to dispatcher remains unverified.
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

public class Probe797Record extends GhidraScript {
    private int left;private long page;private boolean mapped;private EmulatorHelper active;
    // r0 stack operands in this module bypass GetPagedOffset. Keep those
    // isolated cells direct; only record pointers use the executed DPP setup.
    private long physical(long logical){if(!mapped || logical>=0xfe00 || (logical>=0x9ffc && logical<=0xa001))return logical;byte[] dpp=active.readMemory(toAddr(0xfe00+2*(logical>>14)),2);long pg=u16(dpp,0)&0x3ff;return (pg<<14)|(logical&0x3fff);}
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
        active=e;
        if(mapped){
            e.writeRegister(e.getPCRegister(),0x258);
            try{runTo(e,0x268);}catch(Exception ex){e.dispose();throw new IllegalStateException(ex);}
            int[] expected={0x2e,0x2f,0x3c,3};
            for(int i=0;i<4;i++)if(u16(e.readMemory(toAddr(0xfe00+2*i),2),0)!=expected[i])throw new IllegalStateException("startup DPP mismatch");
        }
        e.writeRegister(e.getPCRegister(),pc);e.writeRegister("r0",0xa000);return e;
    }
    private void boundary(EmulatorHelper e,long entry)throws Exception{
        for(int step=0;step<200;step++){
            long pc=e.getExecutionAddress().getOffset();
            if(pc==entry+0x24 || pc==entry+0x5e || pc==entry+0x7c || pc==entry+0xa8 || pc==entry+0xc0)return;
            if(getInstructionAt(e.getExecutionAddress())==null)disassemble(e.getExecutionAddress());
            Instruction ins=getInstructionAt(e.getExecutionAddress());
            if(ins==null || ins.getMnemonicString().equalsIgnoreCase("calls") || ins.getMnemonicString().equalsIgnoreCase("rets"))throw new Exception("unexpected boundary");
            if(!e.step(monitor))throw new Exception(e.getLastError());
        }
        throw new Exception("dispatcher step limit");
    }
    @Override public void run()throws Exception{
        long entry=Long.decode(getScriptArgs()[0]);mapped=getScriptArgs().length==2 && getScriptArgs()[1].equals("startup_dpp");int cases=0;
        int[] counts=new int[5];
        for(int index:new int[]{0,0x21,0x22,0xff,0x121})for(int oldBits=0;oldBits<8;oldBits++)for(int newBits=0;newBits<8;newBits++)for(int[] pair:new int[][]{{0,0},{0,1},{15,0},{15,15}}){
            int previous=(0xa0a4&~0x1f03)|(oldBits&3)|((oldBits&4)<<10)|(pair[0]<<8);
            int argument=0x6000|(newBits&3)|((newBits&4)<<10)|(pair[1]<<8);
            int route;
            if((argument&1)!=0 && ((previous&1)==0 || (argument&0x1000)==0))route=0;
            else if((argument&1)==0 && (previous&1)!=0)route=1;
            else if((argument&2)!=0 && (previous&2)==0)route=2;
            else if(pair[0]!=pair[1] && (argument&1)!=0)route=3;
            else route=4;
            long[] stops={entry+0x24,entry+0x5e,entry+0x7c,entry+0xa8,entry+0xc0};
            EmulatorHelper e=fresh(entry);
            try{
                byte[] records=new byte[512];for(int i=0;i<512;i++)records[i]=(byte)(i*73+19);
                int offset=(index&255)*2;records[offset]=(byte)previous;records[offset+1]=(byte)(previous>>8);
                e.writeMemory(toAddr(physical(0xb004)),records);word(e,0xa000,argument);word(e,0x9ffc,0x1234);word(e,0x9ffe,0x5678);
                e.writeRegister("r12",index);e.writeRegister("r6",0xbeef);boundary(e,entry);
                if(e.getExecutionAddress().getOffset()!=stops[route])throw new Exception("dispatch route mismatch");
                byte[] expected=records.clone();
                if(route==4){
                    expected[offset]=(byte)argument;expected[offset+1]=(byte)(argument>>8);
                    if(e.readRegister("r0").intValue()!=0xa000 || e.readRegister("r6").intValue()!=0xbeef)throw new Exception("dispatcher restoration mismatch");
                }else{
                    int stack=route==2?0x9ffe:0x9ffc;
                    if(e.readRegister("r0").intValue()!=stack || e.readRegister("r12").intValue()!=(index&255))throw new Exception("dispatch argument/index mismatch");
                    if(route!=2 && u16(e.readMemory(toAddr(physical(stack)),2),0)!=argument)throw new Exception("dispatch stack argument mismatch");
                }
                if(!Arrays.equals(e.readMemory(toAddr(physical(0xb004)),512),expected) || u16(e.readMemory(toAddr(physical(0xa000)),2),0)!=argument)
                    throw new Exception("record mutation mismatch");
                cases++;counts[route]++;
            }finally{e.dispose();}
        }
        println("DPP_MODE "+(mapped?"startup_dpp":"logical_cells"));
        println("ROUTES set="+counts[0]+" clear="+counts[1]+" bit1_rise="+counts[2]+" nibble_change="+counts[3]+" direct_store="+counts[4]);
        println("RESULT "+cases+"/1280 797-record cases passed");
    }
    private class Translate extends BreakCallBack{
        private final int a,b;Translate(int a,int b){this.a=a;this.b=b;}
        @Override public boolean pcodeCallback(PcodeOpRaw op){
            MemoryState s=emulate.getMemoryState();long off=(s.getValue(op.getInput(a))+(b<0?0:s.getValue(op.getInput(b))))&0xffff;
            if(left>0)s.setValue(op.getOutput(),(page<<14)|(off&0x3fff));
            else{
                if(!((off>=0xb004 && off<=0xb203)||(off>=0x9ffc && off<=0xa001)||off>=0xfe00))throw new IllegalStateException("unmodelled DPP access");
                s.setValue(op.getOutput(),physical(off));
            }
            return true;
        }
    }
}
