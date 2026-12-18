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
public class Probe797DeactivateBounds extends GhidraScript {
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
    @Override public void run()throws Exception{
        String[] encoded=getScriptArgs()[0].split(",");int cases=0;
        for(String value:encoded){int index=Integer.parseInt(value);for(int cl:new int[]{0,2,3,9})for(int count:new int[]{0,1,20,21})for(int gate=0;gate<2;gate++)for(int notification:new int[]{index,255}){
            EmulatorHelper e=fresh();try{
                byte[] ram=new byte[0x8000];for(int j=0;j<ram.length;j++)ram[j]=(byte)(j*73+19);
                for(int slot=0;slot<20;slot++){int filler=slot+1;if(filler>=index)filler++;ram[0x2d0c+38*slot]=(byte)filler;}
                ram[0x2923]=(byte)count;ram[0x2922]=(byte)notification;
                // Slot20 aliases state word0: a synthetic sentinel proves the search cap.
                if(count==21)ram[0x3004]=(byte)index;
                byte[] expected=ram.clone();if(notification==index)expected[0x2922]=0;
                e.writeMemory(toAddr(0xf0000),ram);e.writeMemory(toAddr(0xb99fe+index),new byte[]{(byte)cl});e.writeMemory(toAddr(0xfd64),new byte[]{0x5a,(byte)(0xa1|(gate<<2))});e.writeRegister(e.getPCRegister(),0x44d34);e.writeRegister("r12",0x1200|index);e.writeRegister("r6",0x1234);e.writeRegister("r7",0x5678);e.writeRegister("r8",0xabcd);e.writeRegister("r9",0x4321);execute(e,0x44f2e);
                if(!Arrays.equals(e.readMemory(toAddr(0xf0000),0x8000),expected) || e.readRegister("r4").intValue()!=1 || e.readRegister("r0").intValue()!=0xa000 || e.readRegister("r6").intValue()!=0x1234 || e.readRegister("r7").intValue()!=0x5678 || e.readRegister("r8").intValue()!=0xabcd || e.readRegister("r9").intValue()!=0x4321 || word(e.readMemory(toAddr(0xfd64),2),0)!=(0xa15a|(gate<<10)))throw new Exception("deactivate bound mismatch index="+index+" class="+cl+" N="+count+" gate="+gate+" notification="+notification);cases++;
            }finally{e.dispose();}
        }}
        println("RESULT "+cases+"/"+(encoded.length*64)+" 797-deactivate-bounds cases passed");
    }
    private class Translate extends BreakCallBack{private int a,b;Translate(int a,int b){this.a=a;this.b=b;}@Override public boolean pcodeCallback(PcodeOpRaw op){MemoryState s=emulate.getMemoryState();long off=(s.getValue(op.getInput(a))+(b<0?0:s.getValue(op.getInput(b))))&0xffff;s.setValue(op.getOutput(),left>0?(page<<14)|(off&0x3fff):physical(off));return true;}}
}
