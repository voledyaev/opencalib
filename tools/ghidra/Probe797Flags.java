/* Isolated B120EQ16 downstream flags and latch, no scheduler/hardware.
 * Args: purge branch, purge tail, purge copy, DK2 latch entries.
 * DPP logical operand82F1 injected, physical mapping unverified.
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

public class Probe797Flags extends GhidraScript {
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
        String[] args=getScriptArgs();long branch=Long.decode(args[0]),tail=Long.decode(args[1]);
        long copy=Long.decode(args[2]),latch=Long.decode(args[3]);int cases=0;
        for(int mask=0;mask<16;mask++)for(int input:new int[]{0,1,255})for(int prior=0;prior<4;prior++){
            EmulatorHelper e=fresh(branch);
            try{
                int flags=(0xa55a&~0x380)|((mask&1)<<8)|((prior&1)<<9)|(((prior>>1)&1)<<7);
                word(e,0xfd52,flags);word(e,0xfd4a,((mask>>1)&1)<<7);
                word(e,0xf40c9,(mask>>2)&1);word(e,0x82f1,input);word(e,0xfd54,((mask>>3)&1)<<2);
                runTo(e,branch+48);
                boolean bit9=(mask&1)!=0 && (mask&2)!=0 && (mask&4)==0;
                boolean bit7=(input>0 && (mask&8)==0)||bit9;
                int expected=(flags&~0x280)|((bit9?1:0)<<9)|((bit7?1:0)<<7);
                if(u16(e.readMemory(toAddr(0xfd52),2),0)!=expected)throw new Exception("purge downstream mismatch");cases++;
            }finally{e.dispose();}
        }
        println("PURGE_BRANCH 192/192 passed; FD52.7 can be true with FD52.8=false via separate input");
        for(int mask=0;mask<8;mask++)for(int prior=0;prior<2;prior++){
            EmulatorHelper e=fresh(tail);
            try{
                int flags=(0xa55a&~0x500)|((mask&1)<<8)|(prior<<10);word(e,0xfd52,flags);
                word(e,0xfd38,((mask>>1)&1)<<3);word(e,0xfd48,((mask>>2)&1)<<15);
                boolean bit=(mask&1)!=0 && (mask&6)==0;runTo(e,tail+(bit?14:18));
                if(u16(e.readMemory(toAddr(0xfd52),2),0)!=((flags&~0x400)|((bit?1:0)<<10)))throw new Exception("purge tail mismatch");cases++;
            }finally{e.dispose();}
        }
        println("PURGE_TAIL 16/16 passed; FD52.10 requires FD52.8 on this entry path");
        for(int bit=0;bit<2;bit++)for(int prior=0;prior<2;prior++){
            EmulatorHelper e=fresh(copy);
            try{
                int flags=(0xa55a&~0x8100)|(bit<<8)|(prior<<15);word(e,0xfd52,flags);runTo(e,copy+10);
                if(u16(e.readMemory(toAddr(0xfd52),2),0)!=((flags&~0x8000)|(bit<<15)))throw new Exception("copy mismatch");cases++;
            }finally{e.dispose();}
        }
        println("PURGE_COPY 4/4 passed; FD52.15 follows FD52.8");
        for(int flag=0;flag<2;flag++)for(int previous=0;previous<256;previous++){
            EmulatorHelper e=fresh(latch);
            try{
                word(e,0xfd52,flag);word(e,0xf40eb,0xa500|previous);runTo(e,latch+26);
                int first=previous|(flag==1?1:2);
                if(u16(e.readMemory(toAddr(0xf40eb),2),0)!=(0xa500|first))throw new Exception("latch mismatch");
                left=0;page=0;e.writeRegister(e.getPCRegister(),latch);word(e,0xfd52,1-flag);runTo(e,latch+26);
                if(u16(e.readMemory(toAddr(0xf40eb),2),0)!=(0xa500|previous|3))throw new Exception("latch history mismatch");cases++;
            }finally{e.dispose();}
        }
        println("DK2_LATCH 512/512 passed; ORs bit0 for flag1, bit1 for flag0; opposite visits retain both");
        println("RESULT "+cases+"/724 797-flag cases passed");
    }
    private class Translate extends BreakCallBack{
        private final int a,b;Translate(int a,int b){this.a=a;this.b=b;}
        @Override public boolean pcodeCallback(PcodeOpRaw op){
            MemoryState s=emulate.getMemoryState();long off=(s.getValue(op.getInput(a))+(b<0?0:s.getValue(op.getInput(b))))&0xffff;
            if(left>0)s.setValue(op.getOutput(),(page<<14)|(off&0x3fff));
            else{
                if(!(off==0x82f1||off>=0xfe00))throw new IllegalStateException("unmodelled DPP access");
                s.setValue(op.getOutput(),off);
            }
            return true;
        }
    }
}
