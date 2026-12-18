/* B120EQ16 cache-to-response selection, actual copy and exclusion helpers.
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
public class Probe797Reply extends GhidraScript {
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
                if(pc==0x46404){target=0x45edc;ret=0x46408;}
                else if(pc==0x45f02){target=0xd18;ret=0x45f06;}
                else if(pc==0x464ce){target=0xabc0c;ret=0x464d2;}
                else throw new Exception("unexpected CALL "+Long.toHexString(pc));
                byte[] b=i.getBytes();long encoded=((b[1]&255)<<16)|(b[2]&255)|((b[3]&255)<<8);
                if(encoded!=target)throw new Exception("CALL target changed");returns.push(ret);e.writeRegister(e.getPCRegister(),target);continue;
            }
            if(i.getMnemonicString().equalsIgnoreCase("rets")){
                if(returns.isEmpty() || !(pc==0x45ee6 || pc==0x45f08 || pc==0xd20 || pc==0xabc2a))throw new Exception("unexpected RETS");
                e.writeRegister(e.getPCRegister(),returns.pop());continue;
            }
            if(!e.step(monitor))throw new Exception(e.getLastError());
        }
        if(e.getExecutionAddress().getOffset()!=stop || !returns.isEmpty())throw new Exception("step limit/bridge");
    }
    private EmulatorHelper fresh(){
        EmulatorHelper e=new EmulatorHelper(currentProgram);e.registerCallOtherCallback("GetPagedOffset",new Translate(1,-1));e.registerCallOtherCallback("segment",new Translate(2,-1));e.registerCallOtherCallback("c166_reg_offset_addr",new Translate(1,2));
        e.writeRegister(e.getPCRegister(),0x258);
        try{execute(e,0x268);}catch(Exception x){e.dispose();throw new IllegalStateException(x);}
        int[] dpp={0x2e,0x2f,0x3c,3};for(int j=0;j<4;j++)if(word(e.readMemory(toAddr(0xfe00+2*j),2),0)!=dpp[j])throw new IllegalStateException("startup DPP mismatch");
        e.writeRegister(e.getPCRegister(),0x463d0);e.writeRegister("r0",0xa000);return e;
    }
    @Override public void run()throws Exception{
        int cases=0;String[] args=getScriptArgs();String[] encoded=args[0].split(",");int[] indices=new int[encoded.length];for(int i=0;i<indices.length;i++)indices[i]=Integer.parseInt(encoded[i]);
        byte[] excluded=getBytes(toAddr(0xbc78a),4);
        for(int index:indices)for(int mode:new int[]{0,1,3,7})for(int status=0;status<4;status++)for(int state=0;state<8;state++)for(int cl:new int[]{0,3}){
            EmulatorHelper e=fresh();try{
                byte[] ram=new byte[0x4000];for(int j=0;j<ram.length;j++)ram[j]=(byte)(j*73+19);
                ram[0x2923]=1;ram[0x2d0c]=(byte)index;put(ram,0x2d0e,state<<8);put(ram,0x2d10,((status&1)<<1)|((status&2)<<1));
                byte[] expected=ram.clone();if(mode!=1)for(int j=0;j<22;j++)put(expected,0x1284+2*j,0xffff);
                System.arraycopy(ram,0x2d0c,expected,0x12b0,38);
                boolean blocked=false;for(byte x:excluded)if((x&255)==index)blocked=true;
                boolean present=(status&2)!=0,confirmed=(status&1)!=0;
                boolean selected=present && ((mode==1 && confirmed)||(mode==3 && confirmed)||(mode==7 && !confirmed && !blocked));
                int result=selected?1:0;
                if(selected && mode!=1){int which=(state&1)!=0?0:(state&2)!=0?1:(state&4)!=0?2:3;byte[] val=getBytes(toAddr(0xbc2fc+8*index+2*which),2);expected[0x1284]=val[0];expected[0x1285]=val[1];}
                e.writeMemory(toAddr(0xf0000),ram);e.writeMemory(toAddr(0xb99fe+index),new byte[]{(byte)cl});
                e.writeRegister("r12",mode);e.writeRegister("r6",0x1234);e.writeRegister("r7",0x5678);e.writeRegister("r8",0xabcd);
                execute(e,0x46560);
                if(!Arrays.equals(e.readMemory(toAddr(0xf0000),0x4000),expected) || (e.readRegister("r4").intValue()&255)!=result || e.readRegister("r0").intValue()!=0xa000 || e.readRegister("r6").intValue()!=0x1234 || e.readRegister("r7").intValue()!=0x5678 || e.readRegister("r8").intValue()!=0xabcd || (e.readMemory(toAddr(0xb99fe+index),1)[0]&255)!=cl)throw new Exception("reply mismatch index="+index+" mode="+mode+" status="+status+" state="+state+" class="+cl);
                cases++;
            }finally{e.dispose();}
        }
        for(int count:new int[]{0,1,19,20})for(int mode:new int[]{1,3,7})for(int pattern=0;pattern<4;pattern++){
            EmulatorHelper e=fresh();try{
                byte[] ram=new byte[0x4000];for(int j=0;j<ram.length;j++)ram[j]=(byte)(j*73+19);
                ram[0x2923]=(byte)count;
                for(int slot=0;slot<count;slot++){
                    int index=1+slot*3;int status=pattern==0?3:pattern==1?2:pattern==2?slot%4:0;
                    ram[0x2d0c+38*slot]=(byte)index;put(ram,0x2d0e+38*slot,(slot%8)<<8);put(ram,0x2d10+38*slot,((status&1)<<1)|((status&2)<<1));
                }
                byte[] expected=ram.clone();if(mode!=1)for(int j=0;j<22;j++)put(expected,0x1284+2*j,0xffff);
                int result=0;
                for(int slot=0;slot<count;slot++){
                    int offset=0x2d0c+38*slot,index=ram[offset]&255,state=word(ram,offset+2),status=word(ram,offset+4);
                    System.arraycopy(ram,offset,expected,0x12b0,38);
                    boolean blocked=false;for(byte x:excluded)if((x&255)==index)blocked=true;
                    boolean selected=(status&4)!=0 && ((mode==1 && (status&2)!=0)||(mode==3 && (status&2)!=0)||(mode==7 && (status&2)==0 && !blocked));
                    if(selected){
                        if(mode!=1){int which=(state&0x100)!=0?0:(state&0x200)!=0?1:(state&0x400)!=0?2:3;byte[] val=getBytes(toAddr(0xbc2fc+8*index+2*which),2);expected[0x1284+2*result]=val[0];expected[0x1285+2*result]=val[1];}result++;
                    }
                }
                e.writeMemory(toAddr(0xf0000),ram);e.writeRegister("r12",mode);e.writeRegister("r6",0x1234);e.writeRegister("r7",0x5678);e.writeRegister("r8",0xabcd);execute(e,0x46560);
                if(!Arrays.equals(e.readMemory(toAddr(0xf0000),0x4000),expected) || (e.readRegister("r4").intValue()&255)!=result || e.readRegister("r0").intValue()!=0xa000 || e.readRegister("r6").intValue()!=0x1234 || e.readRegister("r7").intValue()!=0x5678 || e.readRegister("r8").intValue()!=0xabcd)throw new Exception("multi record mismatch");
                if(mode!=1){
                    for(int j=0;j<3;j++){int value=word(expected,0x1284+2*j);expected[0x1301+2*j]=(byte)(value==0xffff?0:value>>8);expected[0x1302+2*j]=(byte)(value==0xffff?0:value);if(value!=0xffff)put(expected,0x12d6,value);}
                    e.writeRegister(e.getPCRegister(),0x4658c);e.writeRegister("r12",0x9284);e.writeRegister("r13",0x9300);execute(e,0x4660c);
                    if(!Arrays.equals(e.readMemory(toAddr(0xf0000),0x4000),expected) || e.readRegister("r4").intValue()!=0x928a || e.readRegister("r12").intValue()!=0x928a || e.readRegister("r13").intValue()!=0x9300)throw new Exception("composed reply mismatch");
                }
                cases++;
            }finally{e.dispose();}
        }
        println("MULTI 48/48 passed; 32 include actual serializer after explicit PC transfer");
        println("RESULT "+cases+"/"+(indices.length*256+48)+" 797-reply cases passed");
    }
    private class Translate extends BreakCallBack{private int a,b;Translate(int a,int b){this.a=a;this.b=b;}@Override public boolean pcodeCallback(PcodeOpRaw op){MemoryState s=emulate.getMemoryState();long off=(s.getValue(op.getInput(a))+(b<0?0:s.getValue(op.getInput(b))))&0xffff;s.setValue(op.getOutput(),physical(off));return true;}}
}
