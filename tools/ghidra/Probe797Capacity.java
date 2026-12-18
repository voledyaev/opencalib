/* B120EQ16 capacity selection and removal/compaction; synthetic cache inputs.
 * Explicit CALL/RETS bridges; no hardware call stack or transport.
 * @category opencalib
 */
import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.memstate.MemoryState;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import ghidra.program.model.listing.Instruction;
import java.util.ArrayDeque;
import java.util.Arrays;
public class Probe797Capacity extends GhidraScript {
    private int left;private long page;
    private long physical(long a){if(a>=0xfe00 || (a>=0x9fe0 && a<=0xa03f))return a;int[] p={0x2e,0x2f,0x3c,3};return ((long)p[(int)a>>14]<<14)|(a&0x3fff);}
    private int word(byte[] a,int p){return (a[p]&255)|((a[p+1]&255)<<8);}
    private void put(byte[] a,int p,int v){a[p]=(byte)v;a[p+1]=(byte)(v>>8);}
    private void execute(EmulatorHelper e,long stop)throws Exception{
        ArrayDeque<Long> returns=new ArrayDeque<>();int steps=0;
        while(e.getExecutionAddress().getOffset()!=stop && steps++<16000){
            long pc=e.getExecutionAddress().getOffset();if(getInstructionAt(e.getExecutionAddress())==null)disassemble(e.getExecutionAddress());
            Instruction i=getInstructionAt(e.getExecutionAddress());if(i==null)throw new Exception("decode");
            if(i.getMnemonicString().equalsIgnoreCase("calls")){
                long target,ret;
                if(pc==0x45798){target=0x447f8;ret=0x4579c;}
                else if(pc==0x457d4){target=0x447f8;ret=0x457d8;}
                else if(pc==0x44846){target=0x4456e;ret=0x4484a;}
                else if(pc==0x44938){target=0xdf4;ret=0x4493c;}
                else if(pc==0x44940){target=0xaaf0e;ret=0x44944;}
                else if(pc==0x4494c){target=0x444e8;ret=0x44950;}
                else if(pc==0x444f6){target=0xaa418;ret=0x444fa;}
                else if(pc==0x44506){target=0x44420;ret=0x4450a;}
                else if(pc==0x44b6a){target=0x44418;ret=0x44b6e;}
                else if(pc==0x44d1e){target=0x44894;ret=0x44d22;}
                else if(pc==0x46404){target=0x45edc;ret=0x46408;}
                else if(pc==0x45f02){target=0xd18;ret=0x45f06;}
                else if(pc==0x464ce){target=0xabc0c;ret=0x464d2;}
                else throw new Exception("unexpected CALL "+Long.toHexString(pc));
                byte[] b=i.getBytes();long encoded=((b[1]&255)<<16)|(b[2]&255)|((b[3]&255)<<8);
                if(encoded!=target)throw new Exception("CALL target changed");returns.push(ret);e.writeRegister(e.getPCRegister(),target);continue;
            }
            if(i.getMnemonicString().equalsIgnoreCase("rets")){
                if(returns.isEmpty() || !(pc==0x45ee6 || pc==0x45f08 || pc==0xd20 || pc==0xabc2a || pc==0x4489a || pc==0xe02 || pc==0xaafea || pc==0x4452c || pc==0xaa42c || pc==0x444e6 || pc==0x4441a || pc==0x44892 || pc==0x447f6))throw new Exception("unexpected RETS");
                e.writeRegister(e.getPCRegister(),returns.pop());continue;
            }
            byte[] op=i.getBytes();boolean extp=i.getMnemonicString().equalsIgnoreCase("extp");
            if(extp){if((op[0]&255)==0xdc)page=e.readRegister("r"+(op[1]&15)).longValue()&0x3ff;else if((op[0]&255)==0xd7)page=(op[2]&255)|((op[3]&255)<<8);else throw new Exception("unexpected EXTP");left=((op[1]>>4)&3)+1;if(page!=3 && page!=0x2d && page!=0x3c && page!=0x3d)throw new Exception("unexpected page "+Long.toHexString(page)+" pc="+Long.toHexString(pc));}
            if(!e.step(monitor))throw new Exception(e.getLastError());if(!extp && left>0)left--;
        }
        if(e.getExecutionAddress().getOffset()!=stop || !returns.isEmpty())throw new Exception("step limit/bridge");
    }
    private EmulatorHelper fresh(){
        left=0;page=0;EmulatorHelper e=new EmulatorHelper(currentProgram);e.registerCallOtherCallback("GetPagedOffset",new Translate(1,-1));e.registerCallOtherCallback("segment",new Translate(2,-1));e.registerCallOtherCallback("c166_reg_offset_addr",new Translate(1,2));
        e.registerCallOtherCallback("__nop",new BreakCallBack(){@Override public boolean pcodeCallback(PcodeOpRaw op){Instruction i=getInstructionAt(e.getExecutionAddress());if(i==null || !i.getMnemonicString().equalsIgnoreCase("nop"))throw new IllegalStateException("unexpected __nop");return true;}});
        e.writeRegister(e.getPCRegister(),0x258);
        try{execute(e,0x268);}catch(Exception x){e.dispose();throw new IllegalStateException(x);}
        int[] dpp={0x2e,0x2f,0x3c,3};for(int j=0;j<4;j++)if(word(e.readMemory(toAddr(0xfe00+2*j),2),0)!=dpp[j])throw new IllegalStateException("startup DPP mismatch");
        e.writeRegister(e.getPCRegister(),0x463d0);e.writeRegister("r0",0xa000);return e;
    }
    private int localSource;
    private int read(byte[] ram,long at)throws Exception{if(at==0xf8a0)return localSource;if(at==0xf85c)return localSource^0x3c;if(at==0xf85d)return localSource^0xc3;if(at>=0xf0000 && at<0xf8000)return ram[(int)(at-0xf0000)]&255;return getByte(toAddr(at))&255;}
    private int romWord(long at)throws Exception{return word(getBytes(toAddr(at),2),0);}
    private int indirect(byte[] ram,long table)throws Exception{return read(ram,((long)romWord(table+2)<<14)|(romWord(table)&0x3fff));}
    private void snapshot(byte[] ram,int dest,int index)throws Exception{
        int stamp=word(ram,0x3084);ram[dest]=(byte)(stamp>>8);ram[dest+1]=(byte)stamp;
        for(int j=0;j<2;j++){int selector=getByte(toAddr(0xb9a3d+2*index+j))&255;
            long table=selector<100?(selector<(getByte(toAddr(0xbc71a))&255)?0xbc60e+4*selector:0xbc60e):(selector<100+(getByte(toAddr(0xbc5fe))&255)?0xbc466+4*selector:0xbc60e);
            ram[dest+2+j]=(byte)indirect(ram,table);
        }
        for(int j=4;j<16;j++)ram[dest+j]=(byte)255;
    }
    private byte[] initial(int pattern,int count){byte[] ram=new byte[0x8000];for(int j=0;j<ram.length;j++)ram[j]=(byte)(pattern==0?0:pattern==1?255:j*73+19);ram[0x2923]=(byte)count;for(int j=0;j<20;j++)ram[0x2d0c+38*j]=(byte)(j+1);return ram;}
    private void removal(int count,int argument,int selected,int pattern)throws Exception{
        EmulatorHelper e=fresh();try{
            byte[] ram=initial(pattern,count);
            if(argument==255){for(int j=0;j<count;j++)put(ram,0x2d10+38*j,8);if(selected>=0 && selected<count && selected!=19)put(ram,0x2d10+38*selected,0);}
            byte[] expected=ram.clone();
            if(selected>=0){int index=expected[0x2d0c+38*selected]&255;put(expected,0x3004+2*index,word(expected,0x3004+2*index)&~0x1000);expected[0x2d0c+38*selected]=0;for(int slot=selected;slot<count-1;slot++)System.arraycopy(expected,0x2d0c+38*(slot+1),expected,0x2d0c+38*slot,38);expected[0x2923]=(byte)(count-1);Arrays.fill(expected,0x2d0c+38*(count-1),0x2d0c+38*count,(byte)0);}
            e.writeMemory(toAddr(0xf0000),ram);e.writeRegister(e.getPCRegister(),0x4571a);e.writeRegister("r12",argument);e.writeRegister("r6",0x1234);e.writeRegister("r7",0x5678);e.writeRegister("r8",0xabcd);e.writeRegister("r9",0x4321);execute(e,0x457dc);
            byte[] actual=e.readMemory(toAddr(0xf0000),0x8000);if(!Arrays.equals(actual,expected)){int bad=0;while(actual[bad]==expected[bad])bad++;throw new Exception("removal mismatch N="+count+" arg="+argument+" selected="+selected+" pattern="+pattern+" at="+Integer.toHexString(bad));}
            if(e.readRegister("r0").intValue()!=0xa000 || e.readRegister("r6").intValue()!=0x1234 || e.readRegister("r7").intValue()!=0x5678 || e.readRegister("r8").intValue()!=0xabcd || e.readRegister("r9").intValue()!=0x4321)throw new Exception("removal registers mismatch");
        }finally{e.dispose();}
    }
    @Override public void run()throws Exception{
        int cases=0;
        for(int cl=0;cl<40;cl++)for(int victim=-1;victim<19;victim++)for(int alternate=0;alternate<2;alternate++)for(int tie=0;tie<2;tie++){
            EmulatorHelper e=fresh();try{
                byte[] ram=initial(2,19);ram[0x1255]=(byte)0xaa;for(int j=0;j<19;j++)put(ram,0x2d10+38*j,4);if(victim>=0){put(ram,0x2d10+38*victim,0);if(tie==1)put(ram,0x2d10,0);}
                byte[] expected=ram.clone();byte[] rule=getBytes(toAddr(0xb55d4+14*cl),14);int result=0;
                if(rule[6]!=0){if(victim>=0){result=1;expected[0x1255]=(byte)victim;}else{expected[0x1255]=20;if(rule[0]!=0 && (rule[alternate==0?2:3]&255)<=1){result=1;expected[0x1255]=(byte)255;}}}
                e.writeMemory(toAddr(0xf0000),ram);e.writeMemory(toAddr(0xb9afa),new byte[]{(byte)alternate});e.writeRegister(e.getPCRegister(),0x4565e);e.writeRegister("r12",0x1200|cl);e.writeRegister("r13",0x9255);e.writeRegister("r6",0x1234);e.writeRegister("r7",0x5678);execute(e,0x45718);
                if(!Arrays.equals(e.readMemory(toAddr(0xf0000),0x8000),expected) || e.readRegister("r4").intValue()!=result || e.readRegister("r0").intValue()!=0xa000 || e.readRegister("r6").intValue()!=0x1234 || e.readRegister("r7").intValue()!=0x5678)throw new Exception("capacity mismatch class="+cl+" victim="+victim+" alternate="+alternate+" tie="+tie);cases++;
            }finally{e.dispose();}
        }
        println("SELECT 3200/3200 passed; class controls plus highest non-reportable slot");
        for(int count:new int[]{1,19,20})for(int victim=0;victim<count;victim++)for(int pattern=0;pattern<3;pattern++){removal(count,victim,victim,pattern);cases++;}
        for(int count:new int[]{0,1,19,20})for(int pattern=0;pattern<3;pattern++){removal(count,20,-1,pattern);cases++;}
        for(int pattern=0;pattern<3;pattern++){removal(0,255,-1,pattern);cases++;for(int victim:new int[]{0,9,18,19}){removal(20,255,victim,pattern);cases++;}}
        println("REMOVE 147/147 passed; whole RAM and state-bit clearing/compaction");
        println("RESULT "+cases+"/3347 797-capacity cases passed");
    }
    private class Translate extends BreakCallBack{private int a,b;Translate(int a,int b){this.a=a;this.b=b;}@Override public boolean pcodeCallback(PcodeOpRaw op){MemoryState s=emulate.getMemoryState();long off=(s.getValue(op.getInput(a))+(b<0?0:s.getValue(op.getInput(b))))&0xffff;s.setValue(op.getOutput(),left>0?(page<<14)|(off&0x3fff):physical(off));return true;}}
}
