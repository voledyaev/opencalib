/* B120EQ16 per-record hold countdown and in-place clearing, parent prefix with actual dynamic DPP0 stores.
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
public class Probe797HoldEntry extends GhidraScript {
    private int left;private long page;
    private EmulatorHelper active;
    private long physical(long a){if(a>=0xfe00 || (a>=0x9fe0 && a<=0xa03f))return a;int page=word(active.readMemory(toAddr(0xfe00+2*(a>>14)),2),0)&0x3ff;return ((long)page<<14)|(a&0x3fff);}
    private int word(byte[] a,int p){return (a[p]&255)|((a[p+1]&255)<<8);}
    private void put(byte[] a,int p,int v){a[p]=(byte)v;a[p+1]=(byte)(v>>8);}
    private void execute(EmulatorHelper e,long stop)throws Exception{
        ArrayDeque<Long> returns=new ArrayDeque<>();int steps=0;
        while(e.getExecutionAddress().getOffset()!=stop && steps++<16000){
            long pc=e.getExecutionAddress().getOffset();if(getInstructionAt(e.getExecutionAddress())==null)disassemble(e.getExecutionAddress());
            Instruction i=getInstructionAt(e.getExecutionAddress());if(i==null)throw new Exception("decode");
            if(i.getMnemonicString().equalsIgnoreCase("calls")){
                long target,ret;
                if(pc==0xa9fcc){target=0x4441c;ret=0xa9fd0;}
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
                if(returns.isEmpty() || !(pc==0x45ee6 || pc==0x45f08 || pc==0xd20 || pc==0xabc2a || pc==0x4489a || pc==0xe02 || pc==0xaafea || pc==0x4452c || pc==0xaa42c || pc==0x444e6 || pc==0x4441a || pc==0x4456c || pc==0x4441e || pc==0x44892 || pc==0x447f6 || pc==0x448a8))throw new Exception("unexpected RETS");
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
    @Override public void run()throws Exception{
        int cases=0;
        for(int gates=0;gates<4;gates++)for(int seed:new int[]{0,0xa55a,0xffff})for(int control:new int[]{0,1,254,255})for(int pattern=0;pattern<3;pattern++){
            EmulatorHelper e=fresh();try{
                byte[] ram=new byte[0x8000];for(int j=0;j<ram.length;j++)ram[j]=(byte)(pattern==0?0:pattern==1?255:j*73+19);
                int status=(seed&~0x110)|((gates&1)<<4)|((gates&2)<<7);put(ram,0x2d06,status);ram[0x1258]=(byte)control;byte[] expected=ram.clone();
                long stop=0xaa40a;
                if((status&16)!=0){for(int j=0;j<3;j++){int mask=word(getBytes(toAddr(0xbc5f0+2*j),2),0);int value=word(expected,0x434a+2*j)|(mask<<8);put(expected,0x434a+2*j,(value&~2)|((status&0x100)!=0?2:0));}stop=(control&1)!=0?0xa9fd2:0xaa3b4;if((control&1)!=0)expected[0x1258]=(byte)(control&~1);}
                e.writeMemory(toAddr(0xf0000),ram);e.writeRegister(e.getPCRegister(),0xa9b18);execute(e,stop);
                if(!Arrays.equals(e.readMemory(toAddr(0xf0000),0x8000),expected) || e.readRegister("r0").intValue()!=0x9ff0 || word(e.readMemory(toAddr(0xfe00),2),0)!=0x2e)throw new Exception("hold entry mismatch gates="+gates+" seed="+seed+" control="+control+" pattern="+pattern);cases++;
            }finally{e.dispose();}
        }
        println("RESULT "+cases+"/144 797-hold-entry cases passed");
    }
    private class Translate extends BreakCallBack{private int a,b;Translate(int a,int b){this.a=a;this.b=b;}@Override public boolean pcodeCallback(PcodeOpRaw op){MemoryState s=emulate.getMemoryState();long off=(s.getValue(op.getInput(a))+(b<0?0:s.getValue(op.getInput(b))))&0xffff;s.setValue(op.getOutput(),left>0?(page<<14)|(off&0x3fff):physical(off));return true;}}
}
