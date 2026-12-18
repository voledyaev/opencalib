/* Actual full-recipe bytes and narrow B120 aux consumers. No hardware claim.
 * @category opencalib
 */
import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.memstate.MemoryState;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import ghidra.program.model.listing.Instruction;
import java.util.*;
import java.nio.file.*;

public class ProbeB120AuxSets extends GhidraScript {
    private String label="";private int left,calls;private long page;private int[][] ads,mis;
    private void word(EmulatorHelper e,long a,int v){e.writeMemory(toAddr(a),new byte[]{(byte)v,(byte)(v>>8)});}
    private int word(EmulatorHelper e,long a){byte[] b=e.readMemory(toAddr(a),2);return (b[0]&255)|((b[1]&255)<<8);}
    private void octet(EmulatorHelper e,long a,int v){e.writeMemory(toAddr(a),new byte[]{(byte)v});}
    private void put(byte[] b,int a,int v){b[a]=(byte)v;b[a+1]=(byte)(v>>8);}
    private int[][] patches(String path)throws Exception{List<int[]> out=new ArrayList<>();for(String line:Files.readAllLines(Paths.get(path))){String[] p=line.split(" ");out.add(new int[]{Integer.parseInt(p[0],16),Integer.parseInt(p[1],16),Integer.parseInt(p[2],16)});}return out.toArray(new int[0][]);}
    private EmulatorHelper fresh(long pc,int variant,int[][] edits)throws Exception{
        left=0;page=0;calls=0;EmulatorHelper e=new EmulatorHelper(currentProgram);
        e.registerCallOtherCallback("GetPagedOffset",new Translate(e,1,-1));e.registerCallOtherCallback("segment",new Translate(e,2,-1));e.registerCallOtherCallback("c166_reg_offset_addr",new Translate(e,1,2));
        for(int r=0;r<16;r++)e.writeRegister("r"+r,0);e.writeRegister("PSW",0);e.writeRegister(e.getPCRegister(),pc);
        byte[] ram=new byte[0x8000];Arrays.fill(ram,(byte)0x5a);e.writeMemory(toAddr(0xf0000),ram);
        for(int p=0;p<4;p++)word(e,0xfe00+2*p,new int[]{0x2e,0x2f,0x3c,3}[p]);
        for(int a=0xfd00;a<0xfe00;a+=2)word(e,a,0);
        for(int[] p:edits){boolean cls=p[0]>=0xb99fe&&p[0]<0xb9a3d;if(variant==1||(variant==2&&cls)||(variant==3&&!cls))octet(e,p[0],p[2]);}return e;
    }
    private void runTo(EmulatorHelper e,long...ends)throws Exception{
        Long ret=null;
        for(int steps=0;steps<1000;steps++){
            long pc=e.getExecutionAddress().getOffset();for(long end:ends)if(pc==end){if(ret!=null)throw new Exception("unfinished helper");return;}
            Instruction i=getInstructionAt(toAddr(pc));if(i==null){disassemble(toAddr(pc));i=getInstructionAt(toAddr(pc));}if(i==null)throw new Exception("decode");
            byte[] b=i.getBytes();String m=i.getMnemonicString().toLowerCase();
            if(m.equals("calls")){long target=((b[1]&255)<<16)|(b[2]&255)|((b[3]&255)<<8);if(pc!=0x37ca2||target!=0x22590||ret!=null)throw new Exception("unexpected CALLS");ret=pc+4;calls++;e.writeRegister(e.getPCRegister(),target);continue;}
            if(m.equals("rets")){if(ret==null||(pc!=0x225f2&&pc!=0x22602))throw new Exception("unexpected RETS");e.writeRegister(e.getPCRegister(),ret);ret=null;continue;}
            if(i.getFlowType().isCall()||i.getFlowType().isComputed())throw new Exception("unknown flow");
            boolean extp=m.equals("extp");if(extp){if((b[0]&255)==0xdc)page=e.readRegister("r"+(b[1]&15)).longValue()&1023;else if((b[0]&255)==0xd7&&b.length==4)page=(b[2]&255)|((b[3]&255)<<8);else throw new Exception("unknown EXTP");left=((b[1]>>4)&3)+1;if(page!=0x2c&&page!=0x2d&&page!=0x3d)throw new Exception("unknown page");}
            if(!e.step(monitor))throw new Exception(e.getLastError()+" at "+i);if(!extp&&left>0)left--;
        }throw new Exception("step bound");
    }
    private void scope(EmulatorHelper e,byte[] ram,byte[] flags)throws Exception{
        if(!Arrays.equals(ram,e.readMemory(toAddr(0xf0000),0x8000)))throw new Exception("XRAM scope");byte[] got=e.readMemory(toAddr(0xfd00),0x100);if(!Arrays.equals(flags,got)){for(int p=0;p<got.length;p++)if(got[p]!=flags[p])throw new Exception("flags scope "+label+" at="+Integer.toHexString(0xfd00+p)+" actual="+(got[p]&255)+" expected="+(flags[p]&255));}
        for(int p=0;p<4;p++)if(word(e,0xfe00+p*2)!=new int[]{0x2e,0x2f,0x3c,3}[p])throw new Exception("DPP scope");
    }
    private int interpolate(int input,int variant){int[] axis={20,35,50,75,105,108};int[] vals=variant==1||variant==3?new int[]{192,192,192,192,192,127}:new int[]{255,255,255,255,255,153};
        if(input<=axis[0])return vals[0];if(input>=axis[5])return vals[5];int hi=1;while(axis[hi]<input)hi++;int lo=hi-1;return vals[lo]-(vals[lo]-vals[hi])*(input-axis[lo])/(axis[hi]-axis[lo]);}
    @Override public void run()throws Exception{
        ads=patches(getScriptArgs()[0]);mis=patches(getScriptArgs()[1]);int purge=0,curve=0,joint=0,altCount=0;
        for(int variant=0;variant<4;variant++)for(int input:new int[]{143,144,145,255})for(int profile=0;profile<6;profile++)for(int alternate=0;alternate<2;alternate++)for(int prior=0;prior<2;prior++){
            EmulatorHelper e=fresh(0x3cf0c,variant,ads);try{label="purge variant="+variant+" input="+input+" profile="+profile+" alt="+alternate+" prior="+prior;
                octet(e,0xf031d,input);octet(e,0xf1054,0xa4|(profile==2?0:1));word(e,0xf3074,profile==3?1:0);word(e,0xf300a,profile==4?1:0);
                word(e,0xfd68,profile==5?0x4000:0);word(e,0xfd36,0x2000);word(e,0xfd4a,0x80);word(e,0xfd30,0);word(e,0xfd38,0);word(e,0xfd48,0);
                octet(e,0xf02f1,alternate);word(e,0xfd54,0);word(e,0xf0fb2,4000);octet(e,0xf40c9,0xa5);
                int old=0xa01a|(profile==1?0x40:0)|(prior==1?0x780:0);word(e,0xfd52,old);
                byte[] ram=e.readMemory(toAddr(0xf0000),0x8000),flags=e.readMemory(toAddr(0xfd00),0x100);
                boolean b8=(variant==0||variant==2)&&input>144&&profile==0;boolean b7=alternate==1||b8;
                int want=(old&~0x780)|(b8?0x700:0)|(b7?0x80:0);
                ram[0x1054]=(byte)((ram[0x1054]&255)|2);ram[0x40c9]&=(byte)0xfe;put(flags,0x52,want);
                runTo(e,0x3d018,0x3d01c);scope(e,ram,flags);
                if((variant==1||variant==3)&&b7)altCount++;purge++;
            }finally{e.dispose();}
        }
        println("ADSORBER_COMPOSED cases="+purge+" recipe_forces_FD52_8_9_10_clear_but_alt_FD52_7_can_set="+altCount+" PASS");
        for(int variant=0;variant<4;variant++)for(int input:new int[]{0,20,35,50,75,104,105,106,107,108,255})for(int metric:new int[]{0,127,128,191,192,193,255}){
            EmulatorHelper e=fresh(0x37c96,variant,mis);try{label="curve variant="+variant+" input="+input+" metric="+metric;
                octet(e,0xf8a0,input);octet(e,0xf0292,metric);word(e,0xfd40,0xa55a);
                byte[] ram=e.readMemory(toAddr(0xf0000),0x8000),flags=e.readMemory(toAddr(0xfd00),0x100);
                runTo(e,0x37ca6);int expected=interpolate(input,variant);if((e.readRegister("r4").intValue()&65535)!=expected||calls!=1)throw new Exception("curve interpolation");
                runTo(e,0x37cb6);put(flags,0x40,(0xa55a&~0x1000)|(metric>expected?0x1000:0));scope(e,ram,flags);
                if(input==105&&metric==193)println("MISFIRE_CURVE variant="+variant+" input105 output="+expected+" metric193 FD40_12="+(metric>expected)+" PASS");curve++;
            }finally{e.dispose();}
        }
        for(int variant=0;variant<4;variant++)for(int input:new int[]{0,1,11,12,13,114,115,116,254,255})for(int count:new int[]{0,1}){
            EmulatorHelper e=fresh(0x498de,variant,mis);try{label="joint variant="+variant+" input="+input+" counter="+count;
                octet(e,0xf8a0,input);octet(e,0xf14a3,0);octet(e,0xf149e,count);octet(e,0xf0362,7);word(e,0xfd6c,0xa55a);
                byte[] ram=e.readMemory(toAddr(0xf0000),0x8000),flags=e.readMemory(toAddr(0xfd00),0x100);
                int lower=variant==1||variant==3?255:12,upper=variant==1||variant==3?0:115;
                boolean hi=input>upper,lo=input<lower;boolean hold=lo||hi||count>0;int next=lo||hi?7:count>0?count-1:0;
                runTo(e,0x498fe,0x49908);
                // Preserve real FD6C.2 and RAM14A3; caller/order gap is explicit.
                left=0;e.writeRegister(e.getPCRegister(),0x495dc);runTo(e,0x4961a);
                ram[0x14a3]=(byte)(hi?4:0);ram[0x149e]=(byte)next;int want=(0xa55a&~0x86)|(lo?2:0)|(hi?4:0)|(hold?0x80:0);put(flags,0x6c,want);scope(e,ram,flags);joint++;
            }finally{e.dispose();}
        }
        println("MISFIRE_CURVE cases="+curve+" six_u8_values_and_actual_FD40_12_consumer PASS");
        println("MISFIRE_JOINT cases="+joint+" explicit_order_gap=true recipe_reloads_counter7_and_sets_FD6C_7_on_all_tested_inputs PASS");
        println("RESULT cases="+(purge+curve+joint)+" purge="+purge+" curve="+curve+" joint="+joint+" PASS");
    }
    private class Translate extends BreakCallBack{
        private final EmulatorHelper e;private final int a,b;Translate(EmulatorHelper e,int a,int b){this.e=e;this.a=a;this.b=b;}
        @Override public boolean pcodeCallback(PcodeOpRaw op){MemoryState s=emulate.getMemoryState();long off=(s.getValue(op.getInput(a))+(b<0?0:s.getValue(op.getInput(b))))&65535;long physical=off;if(left>0)physical=(page<<14)|(off&0x3fff);else if(off<0xfe00){int p=word(e,0xfe00+2*(int)(off>>14))&1023;physical=((long)p<<14)|(off&0x3fff);}s.setValue(op.getOutput(),physical);return true;}
    }
}
