/* Scalar boundaries with actual SFR DPP values and native EXTP expiry.
 * Synthetic input state; no physical-unit, hardware or runtime-caller proof.
 * @category opencalib
 */
import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.memstate.MemoryState;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import ghidra.program.model.listing.Instruction;
import java.util.*;

public class ProbeB120Scalars extends GhidraScript {
    private int left;private long extPage;private int cases;
    private void word(EmulatorHelper e,long a,int v){e.writeMemory(toAddr(a),new byte[]{(byte)v,(byte)(v>>8)});}
    private int word(EmulatorHelper e,long a){byte[] b=e.readMemory(toAddr(a),2);return(b[0]&255)|((b[1]&255)<<8);}
    private void octet(EmulatorHelper e,long a,int v){e.writeMemory(toAddr(a),new byte[]{(byte)v});}
    private void put(byte[] b,int a,int v){b[a]=(byte)v;b[a+1]=(byte)(v>>8);}
    private long mapped(int p,int off){return ((long)p<<14)|(off&0x3fff);}
    private EmulatorHelper fresh(long pc,int dpp0,int dpp2){
        left=0;extPage=0;EmulatorHelper e=new EmulatorHelper(currentProgram);
        e.registerCallOtherCallback("GetPagedOffset",new Translate(e,1,-1));e.registerCallOtherCallback("segment",new Translate(e,2,-1));e.registerCallOtherCallback("c166_reg_offset_addr",new Translate(e,1,2));
        for(int r=0;r<16;r++)e.writeRegister("r"+r,0);e.writeRegister("PSW",0);e.writeRegister(e.getPCRegister(),pc);
        byte[] ram=new byte[0x8000];for(int p=0;p<ram.length;p++)ram[p]=(byte)(p*73+19);e.writeMemory(toAddr(0xf0000),ram);
        for(int p=0;p<4;p++)word(e,0xfe00+p*2,new int[]{dpp0,0x2f,dpp2,3}[p]);return e;
    }
    private void runTo(EmulatorHelper e,long...ends)throws Exception{
        Long ret=null;
        for(int n=0;n<160;n++){
            long pc=e.getExecutionAddress().getOffset();for(long end:ends)if(pc==end){if(ret!=null)throw new Exception("unfinished call");return;}
            Instruction ins=getInstructionAt(toAddr(pc));if(ins==null){disassemble(toAddr(pc));ins=getInstructionAt(toAddr(pc));}if(ins==null)throw new Exception("decode");
            byte[] b=ins.getBytes();String m=ins.getMnemonicString().toLowerCase();
            if(m.equals("calls")){if(pc!=0x9d314||!Arrays.equals(b,new byte[]{(byte)0xda,2,(byte)0xdc,15})||ret!=null)throw new Exception("unexpected helper");ret=pc+4;e.writeRegister(e.getPCRegister(),0x20fdc);continue;}
            if(m.equals("rets")){if(ret==null||(pc!=0x20fe2&&pc!=0x20fe8))throw new Exception("unexpected return");e.writeRegister(e.getPCRegister(),ret);ret=null;continue;}
            if(ins.getFlowType().isComputed()||ins.getFlowType().isCall())throw new Exception("unexpected flow");
            boolean extp=m.equals("extp");if(extp){if(b.length!=4||(b[0]&255)!=0xd7)throw new Exception("unknown EXTP");extPage=(b[2]&255)|((b[3]&255)<<8);left=((b[1]>>4)&3)+1;if(extPage!=0x2c)throw new Exception("unexpected EXTP page");}
            if(!e.step(monitor))throw new Exception(e.getLastError()+" at "+ins);if(!extp&&left>0)left--;
        }throw new Exception("step bound");
    }
    private void scope(EmulatorHelper e,byte[] expected,int dpp0,int dpp2,int input)throws Exception{
        if(!Arrays.equals(expected,e.readMemory(toAddr(0xf0000),expected.length)))throw new Exception("XRAM scope");
        int[] dp={dpp0,0x2f,dpp2,3};for(int p=0;p<4;p++)if(word(e,0xfe00+p*2)!=dp[p])throw new Exception("DPP modified");
        if(word(e,0xf8a2)!=input)throw new Exception("IRAM source modified");
    }
    @Override public void run()throws Exception{
        int fanCases=0,counterCases=0,selectedCases=0,aliasCases=0;
        for(int channel=0;channel<2;channel++)for(int variant=0;variant<2;variant++){
            long entry=channel==0?0x3c884:0x3c9d0,end=channel==0?0x3c8b2:0x3c9fc;
            long onAt=0xb1d39+channel,offAt=0xb1d3b+channel;
            int on=variant==0?(getByte(toAddr(onAt))&255):100,off=variant==0?(getByte(toAddr(offAt))&255):90;
            Set<Integer> inputs=new LinkedHashSet<>();for(int v:new int[]{0,off-1,off,off+1,on-1,on,on+1,255})inputs.add(v);
            for(int input:inputs)for(int prior=0;prior<2;prior++)for(int dpp0:new int[]{0,0x2e,0x3ff})for(int dpp2:new int[]{0x3c,0x3d}){
                EmulatorHelper e=fresh(entry,dpp0,dpp2);try{
                    octet(e,onAt,on);octet(e,offAt,off);long src=mapped(dpp2,0x831d),dest=mapped(dpp2,0x82d8+channel);
                    octet(e,src,input);int bit=channel==0?7:0;int initial=(0x5a&~(1<<bit))|(prior<<bit);octet(e,dest,initial);word(e,0xf8a2,0x1234);
                    byte[] expected=e.readMemory(toAddr(0xf0000),0x8000);boolean result=input>on?true:input<off?false:prior!=0;
                    expected[(int)(dest-0xf0000)]=(byte)((initial&~(1<<bit))|(result?1<<bit:0));
                    runTo(e,end);scope(e,expected,dpp0,dpp2,0x1234);fanCases++;
                }finally{e.dispose();}
            }
            println("HYSTERESIS channel="+channel+" ON_address="+Long.toHexString(onAt)+" OFF_address="+Long.toHexString(offAt)+" on="+on+" off="+off+" strictly_above_set_strictly_below_clear PASS");
        }
        for(int variant=0;variant<2;variant++){
            int threshold=variant==0?24960:1000,limit=variant==0?300:2;
            for(int input:new int[]{threshold-1,threshold,threshold+1})for(int count:new int[]{limit-1,limit})for(int prior=0;prior<2;prior++)for(int dpp2:new int[]{0x3c,0x3d}){
                EmulatorHelper e=fresh(0x9d282,0x2e,dpp2);try{
                    word(e,0xbad88,threshold);word(e,0xbad8c,limit);word(e,0xf8a2,input);
                    long counter=mapped(dpp2,0x8a82),flags=mapped(dpp2,0x8a84);word(e,counter,count);int old=0xa558|(prior<<2);word(e,flags,old);
                    byte[] expected=e.readMemory(toAddr(0xf0000),0x8000);int next=input<=threshold?0:count<limit?count+1:count;
                    int nextFlags=input<=threshold?old&~4:count<limit?old:old|4;
                    put(expected,(int)(counter-0xf0000),next);put(expected,(int)(flags-0xf0000),nextFlags);
                    runTo(e,0x9d2b2);scope(e,expected,0x2e,dpp2,input);counterCases++;
                }finally{e.dispose();}
            }
        }
        println("COUNTER threshold_BAD88 source_IRAM_F8A2 strictly_greater_sets_after_counter_limit equality_resets PASS");
        for(int[] thresholds:new int[][]{{24960,24960},{1000,2000},{65500,65535}})for(int mode=0;mode<2;mode++)for(int dpp2:new int[]{0x3c,0x3d}){
            int selected=thresholds[mode],sum=Math.min(65535,selected+400);
            Set<Integer> inputs=new LinkedHashSet<>();for(int v:new int[]{sum-1,sum,Math.min(65535,sum+1)})inputs.add(v);
            for(int input:inputs)for(int prior=0;prior<2;prior++){
                EmulatorHelper e=fresh(0x9d2f2,0x2e,dpp2);try{
                    word(e,0xbad86,thresholds[0]);word(e,0xbad88,thresholds[1]);word(e,0xbad84,400);word(e,0xf8a2,input);
                    long out=mapped(dpp2,0x8a80),modeAt=mapped(dpp2,0x8a84),reset=mapped(dpp2,0x8a7c);word(e,modeAt,0xa55a|mode);word(e,out,0xbeef);word(e,reset,0x1234);
                    int flags=(0xa15a&~0xc00)|(prior<<11);word(e,0xfd14,flags);
                    byte[] expected=e.readMemory(toAddr(0xf0000),0x8000);put(expected,(int)(out-0xf0000),selected);boolean above=input>sum;
                    if(above)put(expected,(int)(reset-0xf0000),0);
                    runTo(e,0x9d32c,0x9d464);int want=(flags&~0x800)|(above?0x800:0);if(above)want|=0x400;
                    if(word(e,0xfd14)!=want)throw new Exception("selected threshold output bit");scope(e,expected,0x2e,dpp2,input);selectedCases++;
                }finally{e.dispose();}
            }
        }
        println("SELECTED mode0_BAD86 mode1_BAD88 u16_to_XRAM_0A80 request_FD14_11_requires_IRAM_F8A2_above_saturating_sum_selected_plus_BAD84 PASS");
        for(int dpp0:new int[]{0x2c,0x2f})for(int mode=0;mode<2;mode++){
            EmulatorHelper e=fresh(0x9d2f2,dpp0,0x3c);try{
                word(e,mapped(dpp0,0x2d86),0x1111);word(e,mapped(dpp0,0x2d88),0x2222);word(e,0xf0a84,mode);word(e,0xf8a2,0x1234);
                byte[] expected=e.readMemory(toAddr(0xf0000),0x8000);put(expected,0xa80,mode==0?0x1111:0x2222);runTo(e,0x9d30c);scope(e,expected,dpp0,0x3c,0x1234);aliasCases++;
            }finally{e.dispose();}
        }
        println("ALIAS alternate_DPP0_reads_alternate_physical_ROM_not_BAD86_BAD88 PASS");
        cases=fanCases+counterCases+selectedCases+aliasCases;
        println("RESULT cases="+cases+" fan="+fanCases+" counter="+counterCases+" selected="+selectedCases+" aliases="+aliasCases+" PASS");
    }
    private class Translate extends BreakCallBack{
        private final EmulatorHelper e;private final int a,b;Translate(EmulatorHelper e,int a,int b){this.e=e;this.a=a;this.b=b;}
        @Override public boolean pcodeCallback(PcodeOpRaw op){MemoryState s=emulate.getMemoryState();long off=(s.getValue(op.getInput(a))+(b<0?0:s.getValue(op.getInput(b))))&65535;long physical=off;
            if(left>0)physical=(extPage<<14)|(off&0x3fff);else if(off<0xfe00){int p=word(e,0xfe00+2*(int)(off>>14))&1023;physical=((long)p<<14)|(off&0x3fff);}s.setValue(op.getOutput(),physical);return true;}
    }
}
