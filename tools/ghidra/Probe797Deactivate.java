/* B120EQ16 deactivation, retention/removal and composed response selection.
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
public class Probe797Deactivate extends GhidraScript {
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
                if(pc==0x44ef4){target=0x447f8;ret=0x44ef8;}
                else if(pc==0x44846){target=0x4456e;ret=0x4484a;}
                else if(pc==0x44efe){target=0x4441c;ret=0x44f02;}
                else if(pc==0x44f1c){target=0x4489c;ret=0x44f20;}
                else if(pc==0x44bf6){target=0x4452e;ret=0x44bfa;}
                else if(pc==0x44550){target=0xaa418;ret=0x44554;}
                else if(pc==0x44564){target=0x44420;ret=0x44568;}
                else if(pc==0x44cfe){target=0x4441c;ret=0x44d02;}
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
                if(returns.isEmpty() || !(pc==0x45ee6 || pc==0x45f08 || pc==0xd20 || pc==0xabc2a || pc==0x4489a || pc==0xe02 || pc==0xaafea || pc==0x4452c || pc==0xaa42c || pc==0x444e6 || pc==0x4441a || pc==0x4456c || pc==0x4441e || pc==0x44892 || pc==0x447f6 || pc==0x448a8))throw new Exception("unexpected RETS");
                e.writeRegister(e.getPCRegister(),returns.pop());continue;
            }
            byte[] op=i.getBytes();boolean extp=i.getMnemonicString().equalsIgnoreCase("extp");
            if(extp){if((op[0]&255)!=0xdc)throw new Exception("unexpected EXTP");page=e.readRegister("r"+(op[1]&15)).longValue()&0x3ff;left=((op[1]>>4)&3)+1;if(page!=3 && page!=0x2d && page!=0x3c && page!=0x3d)throw new Exception("unexpected page "+Long.toHexString(page)+" pc="+Long.toHexString(pc));}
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
    private int deleted,selected3,selected7;
    private void scenario(int index,int cl,int oldState,int status,int counter,int source,int argument,int alternate,int gate,int slot,int notification)throws Exception{
        EmulatorHelper e=fresh();try{
            int active=slot+1;byte[] ram=new byte[0x8000];for(int j=0;j<ram.length;j++)ram[j]=(byte)(j*73+19);
            for(int j=0;j<active;j++){int filler=j+1;if(filler>=index)filler++;ram[0x2d0c+38*j]=(byte)filler;put(ram,0x2d10+38*j,0);}
            int at=0x2d0c+38*slot;ram[0x2923]=(byte)active;ram[0x2922]=(byte)notification;ram[at]=(byte)index;put(ram,at+2,0xa500|oldState);put(ram,at+4,0xa519|((status&1)<<1)|((status&2)<<1));ram[at+6]=(byte)((status&1)==0?0:255);ram[at+7]=(byte)counter;
            byte[] rule=getBytes(toAddr(0xb55d4+14*cl),14);
            for(int off:new int[]{1,4}){int selector=rule[off]&255;long logical=romWord(0xbc600+2*selector);ram[(int)(physical(logical)-0xf0000)]=(byte)source;}
            byte[] expected=ram.clone();boolean remove=false;
            if(gate==1 && oldState==1){
                int flags=word(expected,at+4);boolean confirmed=(flags&2)!=0;expected[at+8]=rule[confirmed?11:10];if(!confirmed)flags&=~4;
                int next=expected[at+6]&255,threshold=rule[alternate==0?2:3]&255;
                if((rule[1]&255)==1)next=threshold;else if(source==1 && (argument&2)!=0 && next<threshold)next++;
                expected[at+6]=(byte)next;int after=counter;if(source==1 && (argument&2)!=0 && after>0)after--;expected[at+7]=(byte)after;
                put(expected,at+2,0xa500|(argument&255));flags&=~16;if(after==0){flags&=~9;remove=(expected[at+8]&255)==0;}put(expected,at+4,flags);
                if(remove){put(expected,0x3004+2*index,word(expected,0x3004+2*index)&~0x1000);expected[0x2923]=(byte)(active-1);Arrays.fill(expected,at,at+38,(byte)0);deleted++;}
            }
            if(notification==index)expected[0x2922]=0;
            e.writeMemory(toAddr(0xf0000),ram);e.writeMemory(toAddr(0xb99fe+index),new byte[]{(byte)cl});e.writeMemory(toAddr(0xb9afa),new byte[]{(byte)alternate});e.writeMemory(toAddr(0xfd64),new byte[]{0x5a,(byte)(0xa1|(gate<<2))});
            e.writeRegister(e.getPCRegister(),0x44d34);e.writeRegister("r12",0x1200|index);e.writeRegister("r6",0x1234);e.writeRegister("r7",0x5678);e.writeRegister("r8",0xabcd);e.writeRegister("r9",0x4321);e.writeMemory(toAddr(0xa000),new byte[]{(byte)argument,(byte)(argument>>8)});execute(e,0x44f2e);
            byte[] actual=e.readMemory(toAddr(0xf0000),0x8000);if(!Arrays.equals(actual,expected)){int bad=0;while(actual[bad]==expected[bad])bad++;throw new Exception("deactivate mismatch idx="+index+" class="+cl+" oldState="+oldState+" status="+status+" count="+counter+" src="+source+" arg="+argument+" alt="+alternate+" gate="+gate+" slot="+slot+" at="+Integer.toHexString(bad)+" got="+(actual[bad]&255)+" expected="+(expected[bad]&255));}
            if(e.readRegister("r4").intValue()!=1 || e.readRegister("r0").intValue()!=0xa000 || e.readRegister("r6").intValue()!=0x1234 || e.readRegister("r7").intValue()!=0x5678 || e.readRegister("r8").intValue()!=0xabcd || e.readRegister("r9").intValue()!=0x4321 || word(e.readMemory(toAddr(0xfd64),2),0)!=(0xa15a|(gate<<10)))throw new Exception("deactivate registers/flag mismatch");
            int remaining=expected[0x2923]&255;
            for(int mode:new int[]{3,7}){
                for(int j=0;j<22;j++)put(expected,0x1284+2*j,0xffff);int results=0;
                for(int j=0;j<remaining;j++){
                    int row=0x2d0c+38*j,idx=expected[row]&255;System.arraycopy(expected,row,expected,0x12b0,38);int flags=word(expected,row+4);boolean excluded=false;for(byte v:getBytes(toAddr(0xbc78a),4))if((v&255)==idx)excluded=true;
                    boolean selected=(flags&4)!=0 && (mode==3?(flags&2)!=0:(flags&2)==0 && !excluded);
                    if(selected){int state=word(expected,row+2),which=(state&0x100)!=0?0:(state&0x200)!=0?1:(state&0x400)!=0?2:3;put(expected,0x1284+2*results,romWord(0xbc2fc+8*idx+2*which));results++;}
                }
                if(mode==3)selected3+=results;else selected7+=results;
                e.writeRegister(e.getPCRegister(),0x463d0);e.writeRegister("r12",mode);execute(e,0x46560);
                if(!Arrays.equals(e.readMemory(toAddr(0xf0000),0x8000),expected) || (e.readRegister("r4").intValue()&255)!=results)throw new Exception("deactivated reply mismatch");
                for(int j=0;j<3;j++){int value=word(expected,0x1284+2*j);expected[0x1301+2*j]=(byte)(value==0xffff?0:value>>8);expected[0x1302+2*j]=(byte)(value==0xffff?0:value);if(value!=0xffff)put(expected,0x12d6,value);}
                e.writeRegister(e.getPCRegister(),0x4658c);e.writeRegister("r12",0x9284);e.writeRegister("r13",0x9300);execute(e,0x4660c);
                if(!Arrays.equals(e.readMemory(toAddr(0xf0000),0x8000),expected) || e.readRegister("r4").intValue()!=0x928a || e.readRegister("r0").intValue()!=0xa000)throw new Exception("deactivated serializer mismatch");
            }
            if((e.readMemory(toAddr(0xb99fe+index),1)[0]&255)!=cl || (e.readMemory(toAddr(0xb9afa),1)[0]&255)!=alternate)throw new Exception("deactivate calibration changed");
        }finally{e.dispose();}
    }
    @Override public void run()throws Exception{
        String[] encoded=getScriptArgs()[0].split(",");int[] indices=new int[encoded.length];for(int i=0;i<indices.length;i++)indices[i]=Integer.parseInt(encoded[i]);int cases=0;
        for(int index:indices)for(int cl:new int[]{0,2,3})for(int oldState=0;oldState<2;oldState++)for(int status=0;status<4;status++)for(int count:new int[]{0,1})for(int source=0;source<2;source++)for(int argument:new int[]{0,0x702})for(int alternate=0;alternate<2;alternate++){scenario(index,cl,oldState,status,count,source,argument,alternate,1,0,index);cases++;}
        for(int index:indices)for(int status=0;status<4;status++)for(int count:new int[]{0,1,2})for(int source=0;source<2;source++)for(int argument:new int[]{0,0x702}){scenario(index,9,1,status,count,source,argument,0,1,0,index);cases++;}
        for(int index:indices)for(int cl:new int[]{0,2,3,9})for(int gate=0;gate<2;gate++)for(int source:new int[]{0,1,2}){scenario(index,cl,1,3,1,source,0x702,0,gate,19,0xff);cases++;}
        println("OUTCOMES deleted="+deleted+" selected3="+selected3+" selected7="+selected7);
        println("RESULT "+cases+"/"+(indices.length*456)+" 797-deactivate cases passed");
    }
    private class Translate extends BreakCallBack{private int a,b;Translate(int a,int b){this.a=a;this.b=b;}@Override public boolean pcodeCallback(PcodeOpRaw op){MemoryState s=emulate.getMemoryState();long off=(s.getValue(op.getInput(a))+(b<0?0:s.getValue(op.getInput(b))))&0xffff;s.setValue(op.getOutput(),left>0?(page<<14)|(off&0x3fff):physical(off));return true;}}
}
