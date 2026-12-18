/* B120EQ16 two helper prefixes using executed startup DPP stores.
 * Args: set helper, bit1-rise helper. Isolated direct r0 stack, no CALLS.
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

public class Probe797Mask extends GhidraScript {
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
        active=e;
        if(mapped){
            e.writeRegister(e.getPCRegister(),0x258);
            try{runTo(e,0x268);}catch(Exception ex){e.dispose();throw new IllegalStateException(ex);}
            int[] expected={0x2e,0x2f,0x3c,3};
            for(int i=0;i<4;i++)if(u16(e.readMemory(toAddr(0xfe00+2*i),2),0)!=expected[i])throw new IllegalStateException("startup DPP mismatch");
        }
        e.writeRegister(e.getPCRegister(),pc);e.writeRegister("r0",0xa000);return e;
    }
    private void prefix(EmulatorHelper e,long stop)throws Exception{
        for(int steps=0;e.getExecutionAddress().getOffset()!=stop && steps<80;steps++){
            if(getInstructionAt(e.getExecutionAddress())==null)disassemble(e.getExecutionAddress());
            Instruction ins=getInstructionAt(e.getExecutionAddress());
            if(ins==null || ins.getMnemonicString().equalsIgnoreCase("calls") || ins.getMnemonicString().equalsIgnoreCase("rets"))throw new Exception("unexpected prefix boundary");
            if(!e.step(monitor))throw new Exception(e.getLastError());
        }
        if(e.getExecutionAddress().getOffset()!=stop)throw new Exception("prefix step limit");
    }
    @Override public void run()throws Exception{
        long set=Long.decode(getScriptArgs()[0]),rise=Long.decode(getScriptArgs()[1]);mapped=true;int cases=0;
        for(int which=0;which<2;which++)for(int index:new int[]{0,15,33,63,255,0x121})for(int value=0;value<256;value++)for(int gate=0;gate<2;gate++){
            EmulatorHelper e=fresh(which==0?set:rise);
            try{
                byte[] stack=new byte[0x24];Arrays.fill(stack,(byte)0xa5);e.writeMemory(toAddr(0x9fe0),stack);
                e.writeRegister("r12",index);e.writeRegister("r6",0x1234);e.writeRegister("r7",0x5678);e.writeRegister("r8",0x9abc);e.writeRegister("r9",0xdef0);
                long calibration=0xb99fe+(index&255);byte[] guard=e.readMemory(toAddr(calibration-1),3);guard[1]=(byte)value;
                e.writeMemory(toAddr(calibration),new byte[]{(byte)value});
                int flags=(0xa55a&~0x400)|(gate<<10);word(e,0xfd64,flags);
                long stop=which==0?(gate==0?0x44d18:value>=1 && value<=39?set+0x2e:0x44d16):(gate==0?0x4508c:rise+0x36);
                prefix(e,stop);
                if(u16(e.readMemory(toAddr(0xfd64),2),0)!=(flags&~0x400))throw new Exception("entry gate flag mismatch");
                if(e.readRegister("r0").intValue()!=(which==0?0x9fec:0x9ff4))throw new Exception("prefix stack mismatch");
                if(which==0 && gate==1 && e.readRegister("r6").intValue()>>8!=(0x1234>>8))throw new Exception("byte register high part mismatch");
                if(gate==1){
                    if(which==0 && (e.readRegister("r6").intValue()&255)!=value)throw new Exception("table value mismatch");
                    if(which==1 && (e.readRegister("r7").intValue()!=0x15d4+14*value || e.readRegister("r8").intValue()!=0x2d
                        || (e.readMemory(toAddr(0x9ff4),1)[0]&255)!=value))throw new Exception("class descriptor mismatch");
                }
                if(!Arrays.equals(e.readMemory(toAddr(calibration-1),3),guard))throw new Exception("calibration/guards changed");
                cases++;
            }finally{e.dispose();}
        }
        int cacheCases=0;
        for(int slot=0;slot<20;slot++)for(int match=0;match<2;match++)for(int status:new int[]{0,1,2,0xffff})for(int classValue:new int[]{0,3}){
            EmulatorHelper e=fresh(0x44f6c);
            try{
                byte[] cache=new byte[20*38];for(int j=0;j<cache.length;j++)cache[j]=(byte)(j*73+19);
                int at=slot*38;cache[at]=(byte)(match==1?0x21:0x22);cache[at+2]=(byte)status;cache[at+3]=(byte)(status>>8);
                e.writeMemory(toAddr(physical(0xad0c)),cache);e.writeRegister("r0",0x9ff4);word(e,0x9ffe,0x21);
                e.writeRegister("r6",slot);e.writeRegister("r7",0x15d4+14*classValue);e.writeRegister("r8",0x2d);
                prefix(e,match==1?0x44f9a:0x4507a);
                byte[] expected=cache.clone();if(match==1){expected[at+2]=(byte)(status|2);expected[at+3]=(byte)((status|2)>>8);}
                if(!Arrays.equals(e.readMemory(toAddr(physical(0xad0c)),20*38),expected))throw new Exception("cache update mismatch slot="+slot+" match="+match+" status="+status+" class="+classValue+" r9="+e.readRegister("r9")+" mdl="+e.readMemory(toAddr(0xfe0e),2)[0]+" actual="+java.util.HexFormat.of().formatHex(e.readMemory(toAddr(physical(0xad0c)+at),8))+" expected="+java.util.HexFormat.of().formatHex(Arrays.copyOfRange(expected,at,at+8)));
                if(e.readRegister("r7").intValue()!=0x15d4+14*classValue || e.readRegister("r8").intValue()!=0x2d)throw new Exception("class pointer changed");
                cacheCases++;
            }finally{e.dispose();}
        }
        println("CACHE "+cacheCases+"/320 passed; matching record sets bit1 at +2 before class rules including class0");
        println("SET_PREFIX 3072/3072 passed; gate1 accepts class1..39, class0 and40..255 bypass main path");
        println("RISE_PREFIX 3072/3072 passed; gate1 selects base15D4+14*class on page2D including class0");
        println("RESULT "+cases+"/6144 797-mask cases passed");
    }
    private class Translate extends BreakCallBack{
        private final int a,b;Translate(int a,int b){this.a=a;this.b=b;}
        @Override public boolean pcodeCallback(PcodeOpRaw op){
            MemoryState s=emulate.getMemoryState();long off=(s.getValue(op.getInput(a))+(b<0?0:s.getValue(op.getInput(b))))&0xffff;
            if(left>0)s.setValue(op.getOutput(),(page<<14)|(off&0x3fff));
            else{
                if(!((off>=0xad0c && off<0xad0c+20*38)||(off>=0x19fe && off<=0x1afd)||(off>=0x9fe0 && off<=0xa003)||off>=0xfe00))throw new IllegalStateException("unmodelled DPP access");
                s.setValue(op.getOutput(),physical(off));
            }
            return true;
        }
    }
}
