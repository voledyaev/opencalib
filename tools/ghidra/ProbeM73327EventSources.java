/* Continuous measured I/A327 misfire window, intermediate gates and joint.
 * No proposed off recipe or full ECU model.
 * @category opencalib
 */
import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.memstate.MemoryState;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import ghidra.program.model.listing.Instruction;
import java.util.*;

public class ProbeM73327EventSources extends GhidraScript {
    long page;int left,cases;long[] a;String[] patches;
    Set<Long> helperEntries=new TreeSet<>();List<long[]> switchRanges=new ArrayList<>();long tracePC=-1,metricPC=-1,windowPC=-1;int windowBit,lastA,lastB,lastMetric,lastWindow;Map<Long,Long> callTargets=new HashMap<>();EmulatorHelper active;long specialLoad;long helper,call;int callCount;Set<Long> executed=new TreeSet<>();ArrayDeque<Long> returns=new ArrayDeque<>();
    int u16(byte[] b,int i){return (b[i]&255)|((b[i+1]&255)<<8);}
    int word(EmulatorHelper e,long at){return u16(e.readMemory(toAddr(at),2),0);}
    void word(EmulatorHelper e,long at,int v){e.writeMemory(toAddr(at),new byte[]{(byte)v,(byte)(v>>8)});}
    int set(int w,int b,boolean v){return (w&~(1<<b))|(v?(1<<b):0);}
    void bit(EmulatorHelper e,long at,int b,boolean v){word(e,at,set(word(e,at),b,v));}
    long far(byte[] b,int i){return ((long)u16(b,i+2)<<14)|(u16(b,i)&0x3fff);}
    void patch(EmulatorHelper e,int which){for(String p:patches[which].split(",")){String[] kv=p.split(":");e.writeMemory(toAddr(Long.parseLong(kv[0],16)),new byte[]{(byte)Integer.parseInt(kv[1],16)});}}
    EmulatorHelper fresh(){EmulatorHelper e=new EmulatorHelper(currentProgram);active=e;e.writeMemory(toAddr(0xf0000),new byte[0x8000]);e.registerCallOtherCallback("c166_switch_load",new SwitchLoad());e.registerCallOtherCallback("GetPagedOffset",new Translate(1,-1));e.registerCallOtherCallback("segment",new Translate(2,-1));e.registerCallOtherCallback("c166_reg_offset_addr",new Translate(1,2));e.writeRegister("r0",0xa000);e.writeRegister("r6",0x1234);e.writeRegister("r7",0x5678);e.writeRegister("r8",0xa55a);e.writeRegister("r9",0x4321);e.writeRegister("r14",0);e.writeRegister("r15",65535);e.writeMemory(toAddr(0xfd00),new byte[256]);return e;}
    void runTo(EmulatorHelper e,long start,long stop)throws Exception{left=0;page=0;returns.clear();e.writeRegister(e.getPCRegister(),start);int steps=0;
        while(e.getExecutionAddress().getOffset()!=stop||!returns.isEmpty()){
            long pc=e.getExecutionAddress().getOffset();if(pc==tracePC){lastA=e.readMemory(toAddr(0xf4450),1)[0]&255;lastB=e.readMemory(toAddr(0xf4446),1)[0]&255;}if(pc==metricPC)lastMetric=(short)e.readRegister("r2").intValue();if(pc==windowPC)lastWindow=(e.readRegister("r8").intValue()>>windowBit)&1;executed.add(pc);Instruction ins=getInstructionAt(toAddr(pc));if(ins==null){disassemble(toAddr(pc));ins=getInstructionAt(toAddr(pc));}if(ins==null||++steps>5000)throw new Exception("decode/steps "+Long.toHexString(pc));String mn=ins.getMnemonicString().toLowerCase();byte[] op=ins.getBytes();
            if(mn.equals("calls")){long target=((long)(op[1]&255)<<16)|u16(op,2);require(callTargets.containsKey(pc)&&callTargets.get(pc)==target,"unvalidated call");callCount++;returns.push(pc+4);e.writeRegister(e.getPCRegister(),target);continue;}
            if(mn.equals("rets")){if(returns.isEmpty()&&stop<0)return;require(!returns.isEmpty(),"unexpected RETS");e.writeRegister(e.getPCRegister(),returns.pop());continue;}
            boolean ext=mn.equals("extp");if(ext){if((op[0]&255)==0xdc)page=e.readRegister("r"+(op[1]&15)).longValue()&1023;else if((op[0]&255)==0xd7)page=(op[2]&255)|((op[3]&255)<<8);else throw new Exception("EXTP");left=((op[1]>>4)&3)+1;}
            if(!e.step(monitor))throw new Exception(e.getLastError());if(!ext&&left>0)left--;
        }
    }
    Set<Long> cfg(long entry,long end)throws Exception{Set<Long> done=new TreeSet<>();ArrayDeque<Long> queue=new ArrayDeque<>();queue.add(entry);while(!queue.isEmpty()){
        long pc=queue.remove();if(pc==end||done.contains(pc))continue;require(done.size()<4096,"CFG cap");Instruction ins=getInstructionAt(toAddr(pc));if(ins==null){disassemble(toAddr(pc));ins=getInstructionAt(toAddr(pc));}require(ins!=null,"CFG decode");done.add(pc);String mn=ins.getMnemonicString().toLowerCase();
        if(mn.equals("calls")){byte[] b=ins.getBytes();long target=(((long)(b[1]&255)<<16)|u16(b,2));require(target<0x60000&&(target&1)==0,"call range");callTargets.put(pc,target);helperEntries.add(target);}
        else for(var flow:ins.getFlows())queue.add(flow.getOffset());
        if(ins.getFallThrough()!=null)queue.add(ins.getFallThrough().getOffset());
        if(ins.getFlowType().isComputed())throw new Exception("computed CFG "+ins);
    }return done;}
    void listing(String name,Set<Long> graph)throws Exception{int total=0,rets=0;for(long pc:graph){Instruction ins=getInstructionAt(toAddr(pc));byte[] b=ins.getBytes();StringBuilder raw=new StringBuilder();for(byte v:b)raw.append(String.format("%02x",v&255));println(String.format("%06x  %s %s",pc,raw,ins));total+=b.length;if(ins.getMnemonicString().equalsIgnoreCase("rets"))rets++;}println("CFG "+name+" instructions="+graph.size()+" bytes="+total+" rets="+rets+" entry="+Long.toHexString(graph.iterator().next())+" last="+Long.toHexString(((TreeSet<Long>)graph).last()));}
    void require(boolean v,String msg)throws Exception{if(!v)throw new Exception(msg);}
    void flags(EmulatorHelper e,byte[] before,int[][] edits)throws Exception{byte[] expected=before.clone();for(int[] ed:edits){int off=ed[0]-0xfd00;int w=set(u16(expected,off),ed[1],ed[2]!=0);expected[off]=(byte)w;expected[off+1]=(byte)(w>>8);}require(Arrays.equals(expected,e.readMemory(toAddr(0xfd00),256)),"flag guard "+e.getExecutionAddress());}
    EmulatorHelper setup(long phase,int threshold,int comparison,boolean inhibit,int window,int divisor)throws Exception{
        EmulatorHelper e=fresh();e.writeMemory(toAddr(0xf4131),new byte[]{3});word(e,0xf4444,threshold);word(e,0xf4234,comparison);word(e,0xf44ae,divisor);bit(e,0xfd1c,12,inhibit);bit(e,0xfd04,3,true);word(e,0xf458c,window);e.writeMemory(toAddr(0xf4591),new byte[]{5});runTo(e,phase,phase+84);require((e.readMemory(toAddr(0xf4593),1)[0]&255)==0,"phase-to-mode binding");return e;
    }
    void pair(EmulatorHelper e,long address)throws Exception{lastA=-1;lastB=-1;lastMetric=-100000;tracePC=address+4;runTo(e,address,address+8);tracePC=-1;require(lastA>=0&&lastB>=0,"actual source returned before event");require(e.readRegister("r0").intValue()==0xa000,"full pair stack return");require((e.readMemory(toAddr(0xf4450),1)[0]&255)==lastA&&(e.readMemory(toAddr(0xf4446),1)[0]&255)==lastB,"source fields preserved through event tail");require((e.readMemory(toAddr(0xf4593),1)[0]&255)==0,"computed mode preserved");}
    @Override public void run()throws Exception{
        String[] a=getScriptArgs();long source=Long.decode(a[0]);specialLoad=Long.decode(a[1])+0x5e;long calls=Long.decode(a[2]),phase=Long.decode(a[3]);boolean inspect=Boolean.parseBoolean(a[4]);metricPC=Long.decode(a[5]);windowPC=Long.decode(a[6]);windowBit=Integer.parseInt(a[7]);long divideHelper=Long.decode(a[8]);for(String range:a[9].split(",")){String[] b=range.split(":");switchRanges.add(new long[]{Long.parseLong(b[0],16),Long.parseLong(b[1],16)});}
        listing("source",cfg(source,-1));listing("actual_call_pair",cfg(calls,calls+8));listing("phase_writer",cfg(phase,phase+84));Set<Long> done=new TreeSet<>();done.add(source);while(true){Long next=null;for(long h:helperEntries)if(!done.contains(h)){next=h;break;}if(next==null)break;require(done.size()<24,"call graph cap");done.add(next);listing("callee_"+Long.toHexString(next),cfg(next,-1));}
        for(var c:callTargets.entrySet())println("CALL "+Long.toHexString(c.getKey())+" "+Long.toHexString(c.getValue()));println("CFG_CLOSURE functions="+done.size()+" calls="+callTargets.size());Map<Long,Long> expectedCalls=new HashMap<>();for(String row:a[10].split(",")){String[] c=row.split(":");expectedCalls.put(Long.parseLong(c[0],16),Long.parseLong(c[1],16));}require(expectedCalls.equals(callTargets),"frozen own call graph");if(inspect)return;
        for(int input:new int[]{0,1,2,3,4,255}){EmulatorHelper e=fresh();try{e.writeMemory(toAddr(0xf4131),new byte[]{(byte)input});e.writeMemory(toAddr(0xf4593),new byte[]{7});runTo(e,phase,phase+84);int expected=input<4?(input+1)%4:7;require((e.readMemory(toAddr(0xf4593),1)[0]&255)==expected,"mode writer boundary");println("PHASE input="+input+" mode="+expected);}finally{e.dispose();}}
        println("RESULT 6 own phase-writer controls passed; full enclosing handler not executed");
        for(int threshold:new int[]{0,65535})for(int inhibited=0;inhibited<2;inhibited++)for(int comparison:new int[]{0,1,65535}){
            EmulatorHelper e=setup(phase,threshold,comparison,inhibited!=0,999,1000);try{pair(e,calls);boolean eventA=inhibited==0&&threshold==0,eventB=inhibited!=0?comparison==0:comparison!=65535;require(((lastA&1)!=0)==eventA&&((lastB&1)!=0)==eventB,"independent RAM threshold contrast");int event=eventA||eventB?1:0;require(word(e,0xf46d0)==(inhibited!=0?event:0)&&word(e,0xf4586)==(inhibited!=0?0:event),"computed fields to raw/capture");println("RAM_CONTROL threshold="+threshold+" comparison="+comparison+" inhibit="+inhibited+" A="+lastA+" B="+lastB+" raw0="+word(e,0xf46d0)+" snapshot0="+word(e,0xf4586));}finally{e.dispose();}
        }
        println("RESULT 12 full source-event RAM controls passed");
        int metric;EmulatorHelper measured=setup(phase,0,65535,false,999,1000);try{pair(measured,calls);metric=lastMetric;require(metric>=0&&metric<65535,"measured metric range");println("METRIC value="+metric);}finally{measured.dispose();}
        for(int threshold:new int[]{Math.max(0,metric-1),metric,metric+1}){EmulatorHelper e=setup(phase,threshold,65535,false,999,1000);try{pair(e,calls);require(lastMetric==metric&&((lastA&1)!=0)==(metric>=threshold)&&(lastB&1)==0,"metric boundary compare");require(word(e,0xf4586)==(metric>=threshold?1:0),"boundary event-to-capture");println("METRIC_BOUNDARY metric="+metric+" threshold="+threshold+" A="+lastA+" snapshot0="+word(e,0xf4586));}finally{e.dispose();}}
        println("RESULT 4 metric-measurement/boundary pairs passed");
        for(int input:new int[]{3500,3501,5499,5500}){EmulatorHelper e=setup(phase,65535,65535,false,999,1000);try{word(e,0xf4062,input);pair(e,calls);require(lastWindow==(input>3500&&input<5500?1:0),"own ROM window boundaries");println("ROM_WINDOW input="+input+" flag="+lastWindow);}finally{e.dispose();}}
        println("RESULT 4 factory ROM window boundary pairs passed");
        for(int divisor:new int[]{1,65535}){EmulatorHelper e=setup(phase,65535,65535,false,999,divisor);try{pair(e,calls);}finally{e.dispose();}}
        EmulatorHelper zero=setup(phase,0,0,false,999,0);boolean rejected=false;try{pair(zero,calls);}catch(Exception x){require(zero.getExecutionAddress().getOffset()==divideHelper+10&&x.getMessage().contains("Remainder by 0"),"unexpected zero-divisor failure");rejected=true;println("EXPECTED_ZERO_BLOCK pc="+Long.toHexString(divideHelper+10)+" field=F44AE; no numeric result fabricated");}finally{zero.dispose();}require(rejected,"zero divisor was not rejected");
        println("RESULT 3 divisor boundary controls passed; zero is an emulator arithmetic blocker");
        EmulatorHelper history=setup(phase,0,0,true,999,1000);try{
            for(int visit=1;visit<=39;visit++){runTo(history,phase,phase+84);pair(history,calls);require((lastA&1)==0&&(lastB&1)==1,"real source creates backlog event");require(word(history,0xf46d0)==visit&&word(history,0xf4586)==0,"native source event backlog");}
            println("SOURCE_HISTORY beforeRelease raw0="+word(history,0xf46d0)+" A="+lastA+" B="+lastB+" mode="+(history.readMemory(toAddr(0xf4593),1)[0]&255));
            word(history,0xf4444,65535);word(history,0xf4234,65535);bit(history,0xfd1c,12,false);runTo(history,phase,phase+84);pair(history,calls);require((lastA&1)==0&&(lastB&1)==0,"native sources clear event on release inputs");require(word(history,0xf46d0)==0&&word(history,0xf4586)==39&&(word(history,0xf0446)&0x200)!=0&&(word(history,0xf0448)&0x200)!=0,"full source-to-monitor history");println("SOURCE_HISTORY afterRelease A="+lastA+" B="+lastB+" raw0="+word(history,0xf46d0)+" snapshot0="+word(history,0xf4586)+" state35="+Integer.toHexString(word(history,0xf0446))+" state36="+Integer.toHexString(word(history,0xf0448)));
        }finally{history.dispose();}
        println("RESULT 40 full source-event-diagnostic history pairs passed; target fields never injected between scopes");
    }
    class SwitchLoad extends BreakCallBack{@Override public boolean pcodeCallback(PcodeOpRaw op){try{long pc=active.getExecutionAddress().getOffset();require(pc==specialLoad&&left>0,"unexpected special MOV");require(Arrays.equals(getBytes(toAddr(pc),2),new byte[]{(byte)0xa8,0x22}),"special MOV opcode");require(Arrays.equals(getBytes(toAddr(pc+2),8),new byte[]{(byte)0xdc,0x41,(byte)0x98,(byte)0xdf,(byte)0xf0,(byte)0xce,0x20,(byte)0xcd}),"special MOV flags consumed before SUB");MemoryState st=emulate.getMemoryState();long off=st.getValue(op.getInput(1))&65535,physical=(page<<14)|(off&0x3fff);boolean valid=false;for(long[] range:switchRanges)if(physical>=range[0]&&physical+2<=range[1])valid=true;require(valid,"special ROM access outside own values");st.setValue(op.getOutput(),word(active,physical));return true;}catch(Exception error){throw new IllegalStateException(error);}}}
    class Translate extends BreakCallBack{int x,y;Translate(int x,int y){this.x=x;this.y=y;}@Override public boolean pcodeCallback(PcodeOpRaw op){MemoryState st=emulate.getMemoryState();long off=(st.getValue(op.getInput(x))+(y>=0?st.getValue(op.getInput(y)):0))&65535;if(left<=0&&off<0xfe00&&!(off>=0x9f00&&off<0xb000))throw new IllegalStateException("unpaged "+Long.toHexString(off));st.setValue(op.getOutput(),left>0?(page<<14)|(off&0x3fff):off);return true;}}
}
