/* B120EQ16 full cleanup parent on controlled record states and sparse lists.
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
public class Probe797HoldSources extends GhidraScript {
    private int left;private long page;
    private EmulatorHelper active;
    private long physical(long a){if(a>=0xfe00 || (a>=0x9fe0 && a<=0xa03f))return a;int pg=word(active.readMemory(toAddr(0xfe00+2*(a>>14)),2),0)&0x3ff;return ((long)pg<<14)|(a&0x3fff);}
    private int word(byte[] a,int p){return (a[p]&255)|((a[p+1]&255)<<8);}
    private void put(byte[] a,int p,int v){a[p]=(byte)v;a[p+1]=(byte)(v>>8);}
    private void execute(EmulatorHelper e,long stop)throws Exception{
        ArrayDeque<Long> returns=new ArrayDeque<>();int steps=0;
        while(e.getExecutionAddress().getOffset()!=stop && steps++<100000){
            long pc=e.getExecutionAddress().getOffset();if(getInstructionAt(e.getExecutionAddress())==null)disassemble(e.getExecutionAddress());
            Instruction i=getInstructionAt(e.getExecutionAddress());if(i==null)throw new Exception("decode");
            if(i.getMnemonicString().equalsIgnoreCase("calls")){
                long target,ret;
                if(pc==0xa9c04){target=0x45102;ret=0xa9c08;}
                else if(pc==0xa9fcc){target=0x4441c;ret=0xa9fd0;}
                else if(pc==0xaa3ae){target=0x4441c;ret=0xaa3b2;}
                else if(pc==0x44ef4){target=0x447f8;ret=0x44ef8;}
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
                if(returns.isEmpty() || !(pc==0x45ee6 || pc==0x45f08 || pc==0xd20 || pc==0xabc2a || pc==0x4489a || pc==0xe02 || pc==0xaafea || pc==0x4452c || pc==0xaa42c || pc==0x444e6 || pc==0x4441a || pc==0x4456c || pc==0x4441e || pc==0x44892 || pc==0x447f6 || pc==0x448a8 || pc==0x45104))throw new Exception("unexpected RETS");
                e.writeRegister(e.getPCRegister(),returns.pop());continue;
            }
            byte[] op=i.getBytes();boolean extp=i.getMnemonicString().equalsIgnoreCase("extp");
            if(extp){if((op[0]&255)==0xdc)page=e.readRegister("r"+(op[1]&15)).longValue()&0x3ff;else if((op[0]&255)==0xd7)page=(op[2]&255)|((op[3]&255)<<8);else throw new Exception("unexpected EXTP");left=((op[1]>>4)&3)+1;if(page!=3 && page!=0x2d && page!=0x3c && page!=0x3d)throw new Exception("unexpected page "+Long.toHexString(page)+" pc="+Long.toHexString(pc));}
            if(!e.step(monitor))throw new Exception(e.getLastError());if(!extp && left>0)left--;
        }
        if(e.getExecutionAddress().getOffset()!=stop || !returns.isEmpty())throw new Exception("step limit/bridge");
    }
    private EmulatorHelper fresh(){
        left=0;page=0;EmulatorHelper e=new EmulatorHelper(currentProgram);active=e;e.registerCallOtherCallback("GetPagedOffset",new Translate(1,-1));e.registerCallOtherCallback("segment",new Translate(2,-1));e.registerCallOtherCallback("c166_reg_offset_addr",new Translate(1,2));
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
    private int cleared,selected3,selected7;
    private int input(byte[] expected,int selector)throws Exception{long logical=romWord(0xbc600+2*selector);return expected[(int)(physical(logical)-0xf0000)]&255;}
    private void modelRecord(byte[] expected,int slot,int source,int alternate)throws Exception{
        int at=0x2d0c+38*slot,index=expected[at]&255,count=expected[at+8]&255;
        int cachedClass=word(expected,at+4)>>8;byte[] rule=getBytes(toAddr(0xb55d4+14*cachedClass),14);
        if(index!=0 && (word(expected,at+2)&1)==0 && (word(expected,0x3004+2*index)&2)!=0){
            int threshold=getByte(toAddr(0xb9abb+index))&255,next=expected[at+6]&255;
            if((expected[at+1]&255)>threshold){if(input(expected,rule[1]&255)==1 && next>0)next--;}
            else if(input(expected,rule[4]&255)==1){int cl=word(expected,at+4)>>8;next=getByte(toAddr(0xb55d4+14*cl+(alternate==0?2:3)))&255;}
            expected[at+6]=(byte)next;
        }
        if((word(expected,at+4)&1)==0 && input(expected,rule[(word(expected,at+2)&1)!=0?7:9]&255)==1 && count>0)count--;expected[at+8]=(byte)count;
        if(count==0){put(expected,0x3004+2*index,word(expected,0x3004+2*index)&~0x1001);Arrays.fill(expected,at,at+38,(byte)0);if(index!=0)cleared++;}
    }
    private void scenario(int index,int cl,int source,int first,int bit8,int layout,int selectors,int enabled,int liveState)throws Exception{
        EmulatorHelper e=fresh();try{
            int count=layout==0?0:layout==1?1:20;byte[] ram=new byte[0x8000];for(int j=0;j<ram.length;j++)ram[j]=(byte)(j*73+19);
            for(int j=0;j<=61;j++)put(ram,0x3004+2*j,j==0?0:(liveState==0?0xbeed:0xbeef));
            ram[0x2923]=(byte)count;ram[0x1258]=(byte)(0xa0|first);int status=(0xa55a&~0x110)|(enabled<<4)|(bit8<<8);put(ram,0x2d06,status);
            for(int j=0;j<20;j++){
                int at=0x2d0c+38*j,idx=j==0?index:j;if(j>0 && idx>=index)idx++;
                if(layout==3 && j%3==0){Arrays.fill(ram,at,at+38,(byte)0);continue;}
                int threshold=getByte(toAddr(0xb9abb+idx))&255,profile=(j+selectors)%4;
                ram[at+1]=(byte)(profile==0?0:profile==1?threshold:profile==2?Math.min(threshold+1,255):255);ram[at+6]=(byte)(new int[]{0,1,2,255}[profile]);
                ram[at]=(byte)idx;put(ram,at+2,0xa500|(liveState==1?1:0));put(ram,at+4,(cl<<8)|0x36|(j%3==2?1:0));ram[at+8]=(byte)(new int[]{0,1,2,255}[(j+selectors)%4]);
            }
            for(int selector=0;selector<6;selector++){long logical=romWord(0xbc600+2*selector);int value=source<64?(source>>selector)&1:source<76?(selector==(source-64)%6?2:(source-64)/6):2;ram[(int)(physical(logical)-0xf0000)]=(byte)value;}
            int alternate=selectors&1;
            for(int j=0;j<3;j++){int high=selectors==0?0:(j==0?index:13+j*8),low=selectors==2?1:0;put(ram,0x434a+2*j,(high<<8)|low);}
            byte[] expected=ram.clone();
            if(enabled==1){
                for(int j=0;j<3;j++){int value=word(expected,0x434a+2*j)|(romWord(0xbc5f0+2*j)<<8);put(expected,0x434a+2*j,(value&~2)|(bit8<<1));}
                if(first==1){expected[0x1258]&=(byte)0xfe;for(int slot=0;slot<count;slot++){int idx=expected[0x2d0c+38*slot]&255;boolean match=false;for(int j=0;j<3;j++)if((word(expected,0x434a+2*j)>>8)==idx)match=true;if(!match)modelRecord(expected,slot,source,alternate);}}
                else{
                    for(int slot=0;slot<count;slot++){int idx=expected[0x2d0c+38*slot]&255;if(idx==0)continue;int which=-1;for(int j=0;j<3;j++)if((word(expected,0x434a+2*j)>>8)==idx){which=j;break;}if(which<0)continue;int value=word(expected,0x434a+2*which);if((value&3)!=0)continue;put(expected,0x434a+2*which,value|1);modelRecord(expected,slot,source,alternate);}
                    if(bit8==0)put(expected,0x2d06,word(expected,0x2d06)&~16);
                }
            }
            e.writeMemory(toAddr(0xf0000),ram);e.writeMemory(toAddr(0xb9afa),new byte[]{(byte)alternate});e.writeRegister(e.getPCRegister(),0xa9b18);e.writeRegister("r6",0x1234);e.writeRegister("r7",0x5678);e.writeRegister("r8",0xabcd);e.writeRegister("r9",0x4321);execute(e,0xaa416);
            byte[] actual=e.readMemory(toAddr(0xf0000),0x8000);if(!Arrays.equals(actual,expected)){int bad=0;while(actual[bad]==expected[bad])bad++;throw new Exception("parent mismatch idx="+index+" class="+cl+" source="+source+" first="+first+" bit8="+bit8+" layout="+layout+" selectors="+selectors+" enabled="+enabled+" at="+Integer.toHexString(bad)+" got="+(actual[bad]&255)+" expected="+(expected[bad]&255));}
            if(e.readRegister("r0").intValue()!=0xa000 || e.readRegister("r6").intValue()!=0x1234 || e.readRegister("r7").intValue()!=0x5678 || e.readRegister("r8").intValue()!=0xabcd || e.readRegister("r9").intValue()!=0x4321 || word(e.readMemory(toAddr(0xfe00),2),0)!=0x2e)throw new Exception("parent register/DPP mismatch");
            int remaining=expected[0x2923]&255;
            for(int mode:new int[]{3,7}){
                for(int j=0;j<22;j++)put(expected,0x1284+2*j,0xffff);int results=0;
                for(int j=0;j<remaining;j++){
                    int row=0x2d0c+38*j,idx=expected[row]&255;System.arraycopy(expected,row,expected,0x12b0,38);int flags=word(expected,row+4);boolean excluded=false;for(byte v:getBytes(toAddr(0xbc78a),4))if((v&255)==idx)excluded=true;
                    boolean selected=(flags&4)!=0 && (mode==3?(flags&2)!=0:(flags&2)==0 && !excluded);
                    if(selected){int bits=word(expected,row+2),which=(bits&0x100)!=0?0:(bits&0x200)!=0?1:(bits&0x400)!=0?2:3;put(expected,0x1284+2*results,romWord(0xbc2fc+8*idx+2*which));results++;}
                }
                if(mode==3)selected3+=results;else selected7+=results;
                e.writeRegister(e.getPCRegister(),0x463d0);e.writeRegister("r12",mode);execute(e,0x46560);
                if(!Arrays.equals(e.readMemory(toAddr(0xf0000),0x8000),expected) || (e.readRegister("r4").intValue()&255)!=results)throw new Exception("hold reply mismatch");
                for(int j=0;j<3;j++){int value=word(expected,0x1284+2*j);expected[0x1301+2*j]=(byte)(value==0xffff?0:value>>8);expected[0x1302+2*j]=(byte)(value==0xffff?0:value);if(value!=0xffff)put(expected,0x12d6,value);}
                e.writeRegister(e.getPCRegister(),0x4658c);e.writeRegister("r12",0x9284);e.writeRegister("r13",0x9300);execute(e,0x4660c);
                if(!Arrays.equals(e.readMemory(toAddr(0xf0000),0x8000),expected) || e.readRegister("r4").intValue()!=0x928a || e.readRegister("r0").intValue()!=0xa000)throw new Exception("hold serializer mismatch");
            }
        }finally{e.dispose();}
    }
    @Override public void run()throws Exception{
        int cases=0;
        for(int liveState=0;liveState<3;liveState++)for(int cl:new int[]{0,2,3})for(int source=0;source<77;source++)for(int first=0;first<2;first++)for(int layout:new int[]{1,2})for(int selectors=0;selectors<2;selectors++){scenario(15,cl,source,first,0,layout,selectors,1,liveState);cases++;}
        println("OUTCOMES cleared="+cleared+" selected3="+selected3+" selected7="+selected7);
        println("RESULT "+cases+"/5544 797-hold-sources cases passed");
    }
    private class Translate extends BreakCallBack{private int a,b;Translate(int a,int b){this.a=a;this.b=b;}@Override public boolean pcodeCallback(PcodeOpRaw op){MemoryState s=emulate.getMemoryState();long off=(s.getValue(op.getInput(a))+(b<0?0:s.getValue(op.getInput(b))))&0xffff;s.setValue(op.getOutput(),left>0?(page<<14)|(off&0x3fff):physical(off));return true;}}
}
