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

public class Probe797ScalarGroups extends GhidraScript {
    private long h0,h1,counterEntry,selectedEntry,helper,fuel0,fuel1,limitAt,addendAt;
    private int source,fanSource,fanDest0,fanDest1,counterAt,modeAt,selectedAt,resetAt,flagWord,requestBit,alsoBit;private long aboveTarget;
    private long[] onSlots=new long[2],offSlots=new long[2];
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
            if(m.equals("calls")){if(pc!=selectedEntry+34||b[0]!=(byte)0xda||(((long)(b[1]&255)<<16)|((b[2]&255)|((b[3]&255)<<8)))!=helper||ret!=null)throw new Exception("unexpected helper");ret=pc+4;e.writeRegister(e.getPCRegister(),helper);continue;}
            if(m.equals("rets")){if(ret==null||(pc!=helper+6&&pc!=helper+12))throw new Exception("unexpected return");e.writeRegister(e.getPCRegister(),ret);ret=null;continue;}
            if(ins.getFlowType().isComputed()||ins.getFlowType().isCall())throw new Exception("unexpected flow");
            boolean extp=m.equals("extp");if(extp){if(b.length!=4||(b[0]&255)!=0xd7)throw new Exception("unknown EXTP");extPage=(b[2]&255)|((b[3]&255)<<8);left=((b[1]>>4)&3)+1;if(extPage!=0x2c)throw new Exception("unexpected EXTP page");}
            if(!e.step(monitor))throw new Exception(e.getLastError()+" at "+ins);if(!extp&&left>0)left--;
        }throw new Exception("step bound");
    }
    private void scope(EmulatorHelper e,byte[] expected,int dpp0,int dpp2,int input)throws Exception{
        if(!Arrays.equals(expected,e.readMemory(toAddr(0xf0000),expected.length)))throw new Exception("XRAM scope");
        int[] dp={dpp0,0x2f,dpp2,3};for(int p=0;p<4;p++)if(word(e,0xfe00+p*2)!=dp[p])throw new Exception("DPP modified");
        if(word(e,source)!=input)throw new Exception("IRAM source modified");
    }
    @Override public void run()throws Exception{
        String[] args=getScriptArgs();int k=0;
        h0=Long.decode(args[k++]);h1=Long.decode(args[k++]);counterEntry=Long.decode(args[k++]);selectedEntry=Long.decode(args[k++]);helper=Long.decode(args[k++]);
        fuel0=Long.decode(args[k++]);fuel1=Long.decode(args[k++]);limitAt=Long.decode(args[k++]);addendAt=Long.decode(args[k++]);source=Integer.decode(args[k++]);fanSource=Integer.decode(args[k++]);fanDest0=Integer.decode(args[k++]);fanDest1=Integer.decode(args[k++]);counterAt=Integer.decode(args[k++]);modeAt=Integer.decode(args[k++]);selectedAt=Integer.decode(args[k++]);resetAt=Integer.decode(args[k++]);flagWord=Integer.decode(args[k++]);requestBit=Integer.decode(args[k++]);alsoBit=Integer.decode(args[k++]);aboveTarget=Long.decode(args[k++]);
        for(int i=0;i<2;i++){offSlots[i]=Long.decode(args[k++]);onSlots[i]=Long.decode(args[k++]);}
        measureSlice("hysteresis0",h0,h0+46,new long[]{h0+46});measureSlice("hysteresis1",h1,h1+44,new long[]{h1+44});
        measureSlice("counter",counterEntry,counterEntry+48,new long[]{counterEntry+48});measureSlice("selected",selectedEntry,selectedEntry+58,new long[]{selectedEntry+58,aboveTarget});measureHelper(helper);
        byte[] programBefore=getBytes(toAddr(0),0xd0000);
        int stock0=programWord(fuel0),stock1=programWord(fuel1),stockLimit=programWord(limitAt),stockAdd=programWord(addendAt);
        int fanCases=0,counterCases=0,selectedCases=0,aliasCases=0;
        for(int channel=0;channel<2;channel++)for(int variant=0;variant<2;variant++){
            long entry=channel==0?h0:h1,end=entry+(channel==0?46:44);
            long onAt=onSlots[channel],offAt=offSlots[channel];
            int on=variant==0?(getByte(toAddr(onAt))&255):100,off=variant==0?(getByte(toAddr(offAt))&255):90;
            Set<Integer> inputs=new LinkedHashSet<>();for(int v:new int[]{0,off-1,off,off+1,on-1,on,on+1,255})inputs.add(v);
            for(int input:inputs)for(int prior=0;prior<2;prior++)for(int dpp0:new int[]{0,0x2e,0x3ff})for(int dpp2:new int[]{0x3c,0x3d}){
                EmulatorHelper e=fresh(entry,dpp0,dpp2);try{
                    octet(e,onAt,on);octet(e,offAt,off);long src=mapped(dpp2,fanSource),dest=mapped(dpp2,channel==0?fanDest0:fanDest1);
                    octet(e,src,input);int bit=channel==0?7:0;int initial=(0x5a&~(1<<bit))|(prior<<bit);octet(e,dest,initial);word(e,source,0x1234);
                    byte[] expected=e.readMemory(toAddr(0xf0000),0x8000);boolean result=input>on?true:input<off?false:prior!=0;
                    expected[(int)(dest-0xf0000)]=(byte)((initial&~(1<<bit))|(result?1<<bit:0));
                    runTo(e,end);scope(e,expected,dpp0,dpp2,0x1234);fanCases++;
                }finally{e.dispose();}
            }
            println("HYSTERESIS channel="+channel+" ON_address="+Long.toHexString(onAt)+" OFF_address="+Long.toHexString(offAt)+" on="+on+" off="+off+" strictly_above_set_strictly_below_clear PASS");
        }
        for(int variant=0;variant<2;variant++){
            int threshold=variant==0?stock1:1000,limit=variant==0?stockLimit:2;
            for(int input:new int[]{threshold-1,threshold,threshold+1})for(int count:new int[]{limit-1,limit})for(int prior=0;prior<2;prior++)for(int dpp2:new int[]{0x3c,0x3d}){
                EmulatorHelper e=fresh(counterEntry,0x2e,dpp2);try{
                    word(e,fuel1,threshold);word(e,limitAt,limit);word(e,source,input);
                    long counter=mapped(dpp2,counterAt),flags=mapped(dpp2,modeAt);word(e,counter,count);int old=0xa558|(prior<<2);word(e,flags,old);
                    byte[] expected=e.readMemory(toAddr(0xf0000),0x8000);int next=input<=threshold?0:count<limit?count+1:count;
                    int nextFlags=input<=threshold?old&~4:count<limit?old:old|4;
                    put(expected,(int)(counter-0xf0000),next);put(expected,(int)(flags-0xf0000),nextFlags);
                    runTo(e,counterEntry+48);scope(e,expected,0x2e,dpp2,input);counterCases++;
                }finally{e.dispose();}
            }
        }
        println("COUNTER own_mode1_threshold own_source strictly_greater_sets_after_counter_limit equality_resets PASS");
        for(int[] thresholds:new int[][]{{stock0,stock1},{1000,2000},{65500,65535}})for(int mode=0;mode<2;mode++)for(int dpp2:new int[]{0x3c,0x3d}){
            int selected=thresholds[mode],sum=Math.min(65535,selected+stockAdd);
            Set<Integer> inputs=new LinkedHashSet<>();for(int v:new int[]{sum-1,sum,Math.min(65535,sum+1)})inputs.add(v);
            for(int input:inputs)for(int prior=0;prior<2;prior++){
                EmulatorHelper e=fresh(selectedEntry,0x2e,dpp2);try{
                    word(e,fuel0,thresholds[0]);word(e,fuel1,thresholds[1]);word(e,addendAt,stockAdd);word(e,source,input);
                    long out=mapped(dpp2,selectedAt),modePhysical=mapped(dpp2,modeAt),reset=mapped(dpp2,resetAt);word(e,modePhysical,0xa55a|mode);word(e,out,0xbeef);word(e,reset,0x1234);
                    int flags=(0xa15a&~((1<<requestBit)|(1<<alsoBit)))|(prior<<requestBit);word(e,flagWord,flags);
                    byte[] expected=e.readMemory(toAddr(0xf0000),0x8000);put(expected,(int)(out-0xf0000),selected);boolean above=input>sum;
                    if(above)put(expected,(int)(reset-0xf0000),0);
                    runTo(e,selectedEntry+58,aboveTarget);int want=(flags&~(1<<requestBit))|(above?1<<requestBit:0);if(above)want|=1<<alsoBit;
                    if(word(e,flagWord)!=want)throw new Exception("selected threshold output bit");scope(e,expected,0x2e,dpp2,input);selectedCases++;
                }finally{e.dispose();}
            }
        }
        println("SELECTED own_mode0_mode1 u16_output own_request_flag above_saturating_selected_plus_addend PASS");
        for(int dpp0:new int[]{0x2c,0x2f})for(int mode=0;mode<2;mode++){
            EmulatorHelper e=fresh(selectedEntry,dpp0,0x3c);try{
                word(e,mapped(dpp0,(int)fuel0&0x3fff),0x1111);word(e,mapped(dpp0,(int)fuel1&0x3fff),0x2222);word(e,mapped(0x3c,modeAt),mode);word(e,source,0x1234);
                byte[] expected=e.readMemory(toAddr(0xf0000),0x8000);put(expected,(int)(mapped(0x3c,selectedAt)-0xf0000),mode==0?0x1111:0x2222);runTo(e,selectedEntry+26);scope(e,expected,dpp0,0x3c,0x1234);aliasCases++;
            }finally{e.dispose();}
        }
        println("ALIAS alternate_DPP0_reads_alternate_physical_ROM PASS");
        if(!Arrays.equals(programBefore,getBytes(toAddr(0),0xd0000)))throw new Exception("source program changed");
        cases=fanCases+counterCases+selectedCases+aliasCases;
        println("RESULT cases="+cases+" fan="+fanCases+" counter="+counterCases+" selected="+selectedCases+" aliases="+aliasCases+" PASS");
    }
    private int programWord(long a)throws Exception{byte[] b=getBytes(toAddr(a),2);return(b[0]&255)|((b[1]&255)<<8);}
    private void measureHelper(long entry)throws Exception {measureSlice("helper",entry,entry+14,new long[]{});}
    private void measureSlice(String role,long entry,long end,long[] exits)throws Exception{
        ArrayDeque<Long> queue=new ArrayDeque<>();queue.add(entry);TreeMap<Long,Instruction> seen=new TreeMap<>();Set<Long> allowed=new HashSet<>();for(long a:exits)allowed.add(a);Set<Long> reached=new HashSet<>();int returns=0;
        while(!queue.isEmpty()){
            long pc=queue.remove();if(allowed.contains(pc)){reached.add(pc);continue;}if(seen.containsKey(pc))continue;
            if(pc<entry||pc>=end)throw new Exception("unexpected slice exit "+role+" "+Long.toHexString(pc));
            if(getInstructionAt(toAddr(pc))==null)disassemble(toAddr(pc));Instruction ins=getInstructionAt(toAddr(pc));if(ins==null)throw new Exception("CFG decode");seen.put(pc,ins);
            if(ins.getMnemonicString().equalsIgnoreCase("rets")){returns++;continue;}
            if(ins.getFlowType().isCall()){byte[] b=ins.getBytes();long target=((long)(b[1]&255)<<16)|((b[2]&255)|((b[3]&255)<<8));if(target!=helper)throw new Exception("CFG unexpected helper");}
            else{if(ins.getFlowType().isComputed())throw new Exception("CFG computed flow");for(ghidra.program.model.address.Address a:ins.getFlows())queue.add(a.getOffset());}
            if(ins.getFallThrough()!=null)queue.add(ins.getFallThrough().getOffset());
        }
        Set<Long> covered=new HashSet<>();for(Instruction ins:seen.values()){StringBuilder raw=new StringBuilder();byte[] b=ins.getBytes();for(int i=0;i<b.length;i++){raw.append(String.format("%02x",b[i]&255));covered.add(ins.getAddress().getOffset()+i);}println("CODE "+role+" "+Long.toHexString(ins.getAddress().getOffset())+" "+raw+" "+ins);}
        for(long pc=entry;pc<end;pc++)if(!covered.contains(pc))throw new Exception("CFG uncovered byte "+role);
        if(!reached.equals(allowed))throw new Exception("CFG exits not reached");println("SLICE "+role+" "+Long.toHexString(entry)+" "+Long.toHexString(end)+" "+seen.size()+" "+returns);
    }
    private class Translate extends BreakCallBack{
        private final EmulatorHelper e;private final int a,b;Translate(EmulatorHelper e,int a,int b){this.e=e;this.a=a;this.b=b;}
        @Override public boolean pcodeCallback(PcodeOpRaw op){MemoryState s=emulate.getMemoryState();long off=(s.getValue(op.getInput(a))+(b<0?0:s.getValue(op.getInput(b))))&65535;long physical=off;
            if(left>0)physical=(extPage<<14)|(off&0x3fff);else if(off<0xfe00){int p=word(e,0xfe00+2*(int)(off>>14))&1023;physical=((long)p<<14)|(off&0x3fff);}s.setValue(op.getOutput(),physical);return true;}
    }
}
