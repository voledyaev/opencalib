/* B120EQ16 class-zero activation through return and cache-to-response selection.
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
public class Probe797ClassZero extends GhidraScript {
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
                if(pc==0x44d1e){target=0x44894;ret=0x44d22;}
                else if(pc==0x46404){target=0x45edc;ret=0x46408;}
                else if(pc==0x45f02){target=0xd18;ret=0x45f06;}
                else if(pc==0x464ce){target=0xabc0c;ret=0x464d2;}
                else throw new Exception("unexpected CALL "+Long.toHexString(pc));
                byte[] b=i.getBytes();long encoded=((b[1]&255)<<16)|(b[2]&255)|((b[3]&255)<<8);
                if(encoded!=target)throw new Exception("CALL target changed");returns.push(ret);e.writeRegister(e.getPCRegister(),target);continue;
            }
            if(i.getMnemonicString().equalsIgnoreCase("rets")){
                if(returns.isEmpty() || !(pc==0x45ee6 || pc==0x45f08 || pc==0xd20 || pc==0xabc2a || pc==0x4489a))throw new Exception("unexpected RETS");
                e.writeRegister(e.getPCRegister(),returns.pop());continue;
            }
            byte[] op=i.getBytes();boolean extp=i.getMnemonicString().equalsIgnoreCase("extp");
            if(extp){if((op[0]&255)!=0xdc)throw new Exception("unexpected EXTP");page=e.readRegister("r"+(op[1]&15)).longValue()&0x3ff;left=((op[1]>>4)&3)+1;if(page!=0x2d)throw new Exception("unexpected page");}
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
    @Override public void run()throws Exception{
        String[] encoded=getScriptArgs()[0].split(",");int[] indices=new int[encoded.length];for(int i=0;i<indices.length;i++)indices[i]=Integer.parseInt(encoded[i]);int cases=0,replies=0;
        byte[] excluded=getBytes(toAddr(0xbc78a),4);
        for(int index:indices)for(int status=0;status<4;status++)for(int state=0;state<8;state++)for(int gate=0;gate<2;gate++)for(int count=0;count<2;count++){
            EmulatorHelper e=fresh();try{
                byte[] ram=new byte[0x4000];for(int j=0;j<ram.length;j++)ram[j]=(byte)(j*73+19);
                ram[0x2923]=(byte)count;ram[0x2d0c]=(byte)index;put(ram,0x2d0e,state<<8);put(ram,0x2d10,((status&1)<<1)|((status&2)<<1));
                byte[] expected=ram.clone();expected[0x2922]=(byte)index;
                e.writeMemory(toAddr(0xf0000),ram);e.writeMemory(toAddr(0xb99fe+index),new byte[]{0});e.writeMemory(toAddr(0xfd64),new byte[]{0x5a,(byte)(0xa1|(gate<<2))});
                e.writeRegister(e.getPCRegister(),0x448aa);e.writeRegister("r12",0x1200|index);e.writeRegister("r6",0x1234);e.writeRegister("r7",0x5678);e.writeRegister("r8",0xabcd);e.writeRegister("r9",0x4321);execute(e,0x44d32);
                if(!Arrays.equals(e.readMemory(toAddr(0xf0000),0x4000),expected) || e.readRegister("r4").intValue()!=1 || e.readRegister("r0").intValue()!=0xa000 || e.readRegister("r6").intValue()!=0x1234 || e.readRegister("r7").intValue()!=0x5678 || e.readRegister("r8").intValue()!=0xabcd || e.readRegister("r9").intValue()!=0x4321 || word(e.readMemory(toAddr(0xfd64),2),0)!=(0xa15a|(gate<<10)))throw new Exception("class0 activation mismatch");
                for(int mode:new int[]{1,3,7}){
                    if(mode!=1)for(int j=0;j<22;j++)put(expected,0x1284+2*j,0xffff);
                    if(count!=0)System.arraycopy(expected,0x2d0c,expected,0x12b0,38);
                    boolean blocked=false;for(byte x:excluded)if((x&255)==index)blocked=true;
                    boolean selected=count!=0 && (status&2)!=0 && ((mode==1 && (status&1)!=0)||(mode==3 && (status&1)!=0)||(mode==7 && (status&1)==0 && !blocked));
                    if(mode!=1 && selected){int which=(state&1)!=0?0:(state&2)!=0?1:(state&4)!=0?2:3;byte[] value=getBytes(toAddr(0xbc2fc+8*index+2*which),2);expected[0x1284]=value[0];expected[0x1285]=value[1];}
                    e.writeRegister(e.getPCRegister(),0x463d0);e.writeRegister("r12",mode);execute(e,0x46560);
                    if(!Arrays.equals(e.readMemory(toAddr(0xf0000),0x4000),expected) || (e.readRegister("r4").intValue()&255)!=(selected?1:0) || e.readRegister("r0").intValue()!=0xa000)throw new Exception("class0 reply mismatch index="+index+" mode="+mode);
                    if(mode!=1){
                        for(int j=0;j<3;j++){int value=word(expected,0x1284+2*j);expected[0x1301+2*j]=(byte)(value==0xffff?0:value>>8);expected[0x1302+2*j]=(byte)(value==0xffff?0:value);if(value!=0xffff)put(expected,0x12d6,value);}
                        e.writeRegister(e.getPCRegister(),0x4658c);e.writeRegister("r12",0x9284);e.writeRegister("r13",0x9300);execute(e,0x4660c);
                        if(!Arrays.equals(e.readMemory(toAddr(0xf0000),0x4000),expected) || e.readRegister("r4").intValue()!=0x928a)throw new Exception("class0 serialize mismatch");
                    }
                    replies++;
                }
                cases++;
            }finally{e.dispose();}
        }
        println("CLASS_ZERO "+cases+"/"+(indices.length*128)+" passed; "+replies+" composed selection runs, two serializers per scenario");
        for(int cl=0;cl<40;cl++)for(int flags:new int[]{0,4,0xa55a,0xffff}){
            EmulatorHelper e=fresh();try{
                byte[] ram=new byte[0x4000];for(int j=0;j<ram.length;j++)ram[j]=(byte)(j*73+19);put(ram,0x2d10,flags);byte[] expected=ram.clone();int rule=getByte(toAddr(0xb55d4+14*cl+6))&255;put(expected,0x2d10,(flags&~4)|(rule==1?4:0));
                e.writeMemory(toAddr(0xf0000),ram);e.writeRegister(e.getPCRegister(),0x44ae8);e.writeRegister("r7",0x15d4+14*cl);e.writeRegister("r8",0x2d);e.writeRegister("r9",0xad0c);execute(e,0x44b0e);
                if(!Arrays.equals(e.readMemory(toAddr(0xf0000),0x4000),expected))throw new Exception("report bit leaf mismatch class="+cl);cases++;
            }finally{e.dispose();}
        }
        println("REPORT_BIT 160/160 passed; isolated creation-branch leaf, not full creation");
        println("RESULT "+cases+"/"+(indices.length*128+160)+" 797-classzero cases passed");
    }
    private class Translate extends BreakCallBack{private int a,b;Translate(int a,int b){this.a=a;this.b=b;}@Override public boolean pcodeCallback(PcodeOpRaw op){MemoryState s=emulate.getMemoryState();long off=(s.getValue(op.getInput(a))+(b<0?0:s.getValue(op.getInput(b))))&0xffff;s.setValue(op.getOutput(),left>0?(page<<14)|(off&0x3fff):physical(off));return true;}}
}
