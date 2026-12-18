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

public class ProbeM73327EventFlow extends GhidraScript {
    long page;int left,cases;long[] a;String[] patches;
    Set<Long> helperEntries=new TreeSet<>();Map<Long,Long> callTargets=new HashMap<>();EmulatorHelper active;long specialLoad;long helper,call;int callCount;Set<Long> executed=new TreeSet<>();ArrayDeque<Long> returns=new ArrayDeque<>();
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
            long pc=e.getExecutionAddress().getOffset();executed.add(pc);Instruction ins=getInstructionAt(toAddr(pc));if(ins==null){disassemble(toAddr(pc));ins=getInstructionAt(toAddr(pc));}if(ins==null||++steps>5000)throw new Exception("decode/steps "+Long.toHexString(pc));String mn=ins.getMnemonicString().toLowerCase();byte[] op=ins.getBytes();
            if(mn.equals("calls")){long target=((long)(op[1]&255)<<16)|u16(op,2);require(callTargets.containsKey(pc)&&callTargets.get(pc)==target,"unvalidated call");callCount++;returns.push(pc+4);e.writeRegister(e.getPCRegister(),target);continue;}
            if(mn.equals("rets")){if(returns.isEmpty()&&stop<0)return;require(!returns.isEmpty(),"unexpected RETS");e.writeRegister(e.getPCRegister(),returns.pop());continue;}
            boolean ext=mn.equals("extp");if(ext){if((op[0]&255)==0xdc)page=e.readRegister("r"+(op[1]&15)).longValue()&1023;else if((op[0]&255)==0xd7)page=(op[2]&255)|((op[3]&255)<<8);else throw new Exception("EXTP");left=((op[1]>>4)&3)+1;}
            if(!e.step(monitor))throw new Exception(e.getLastError());if(!ext&&left>0)left--;
        }
    }
    Set<Long> cfg(long entry,long end)throws Exception{Set<Long> done=new TreeSet<>();ArrayDeque<Long> queue=new ArrayDeque<>();queue.add(entry);while(!queue.isEmpty()){
        long pc=queue.remove();if(pc==end||done.contains(pc))continue;require(done.size()<2000,"CFG cap");Instruction ins=getInstructionAt(toAddr(pc));if(ins==null){disassemble(toAddr(pc));ins=getInstructionAt(toAddr(pc));}require(ins!=null,"CFG decode");done.add(pc);String mn=ins.getMnemonicString().toLowerCase();
        if(mn.equals("calls")){byte[] b=ins.getBytes();long target=(((long)(b[1]&255)<<16)|u16(b,2));require(target<0x60000&&(target&1)==0,"call range");callTargets.put(pc,target);helperEntries.add(target);}
        else for(var flow:ins.getFlows())queue.add(flow.getOffset());
        if(ins.getFallThrough()!=null)queue.add(ins.getFallThrough().getOffset());
        if(ins.getFlowType().isComputed())throw new Exception("computed CFG "+ins);
    }return done;}
    void listing(String name,Set<Long> graph)throws Exception{int total=0,rets=0;for(long pc:graph){Instruction ins=getInstructionAt(toAddr(pc));byte[] b=ins.getBytes();StringBuilder raw=new StringBuilder();for(byte v:b)raw.append(String.format("%02x",v&255));println(String.format("%06x  %s %s",pc,raw,ins));total+=b.length;if(ins.getMnemonicString().equalsIgnoreCase("rets"))rets++;}println("CFG "+name+" instructions="+graph.size()+" bytes="+total+" rets="+rets+" entry="+Long.toHexString(graph.iterator().next())+" last="+Long.toHexString(((TreeSet<Long>)graph).last()));}
    void require(boolean v,String msg)throws Exception{if(!v)throw new Exception(msg);}
    void flags(EmulatorHelper e,byte[] before,int[][] edits)throws Exception{byte[] expected=before.clone();for(int[] ed:edits){int off=ed[0]-0xfd00;int w=set(u16(expected,off),ed[1],ed[2]!=0);expected[off]=(byte)w;expected[off+1]=(byte)(w>>8);}require(Arrays.equals(expected,e.readMemory(toAddr(0xfd00),256)),"flag guard "+e.getExecutionAddress());}
    long[] raw={0xf46d0,0xf46d2,0xf46cc,0xf46ce},snap={0xf4586,0xf4588,0xf4582,0xf4584};
    void inputs(EmulatorHelper e,int mode,boolean inhibit,int window){
        e.writeMemory(toAddr(0xf4593),new byte[]{(byte)mode});bit(e,0xfd1c,12,inhibit);word(e,0xf458c,window);e.writeMemory(toAddr(0xf4591),new byte[]{5});bit(e,0xfd04,3,true);word(e,0xf0456,0);
        for(int i=0;i<4;i++){word(e,raw[i],0);word(e,snap[i],0);}word(e,0xf458a,0);for(int i=0;i<5;i++)word(e,0xf0446+2*i,0x1040+16*i);
    }
    void events(EmulatorHelper e,int first,int second){e.writeMemory(toAddr(0xf4450),new byte[]{(byte)first});e.writeMemory(toAddr(0xf4446),new byte[]{(byte)second});}
    void rawExpected(EmulatorHelper e,int mode,int value)throws Exception{for(int i=0;i<4;i++)require(word(e,raw[i])==(mode==i?value:0),"raw counter "+i);}
    @Override public void run()throws Exception{
        String[] args=getScriptArgs();long entry=Long.decode(args[0]);specialLoad=Long.decode(args[1])+0x5e;boolean inspect=Boolean.parseBoolean(args[2]);
        Set<Long> main=cfg(entry,-1);listing("full_event",main);Set<Long> done=new TreeSet<>();done.add(entry);
        while(true){Long next=null;for(long h:helperEntries)if(!done.contains(h)){next=h;break;}if(next==null)break;require(done.size()<24,"call graph cap");done.add(next);listing("callee_"+Long.toHexString(next),cfg(next,-1));}
        for(var c:callTargets.entrySet())println("CALL "+Long.toHexString(c.getKey())+" "+Long.toHexString(c.getValue()));
        println("CFG_CLOSURE functions="+done.size()+" calls="+callTargets.size());
        if(args.length>3){Map<Long,Long> expected=new HashMap<>();for(String row:args[3].split(",")){String[] c=row.split(":");expected.put(Long.parseLong(c[0],16),Long.parseLong(c[1],16));}require(expected.equals(callTargets),"frozen call graph binding");}
        if(inspect)return;
        EmulatorHelper pilot=fresh();try{inputs(pilot,0,true,999);events(pilot,1,0);for(int visit=0;visit<3;visit++){
            runTo(pilot,entry,-1);require(pilot.readRegister("r0").intValue()==0xa000,"full return stack");println("PILOT visit="+visit+" raw0="+word(pilot,raw[0])+" window="+word(pilot,0xf458c)+" mode="+(pilot.readMemory(toAddr(0xf4593),1)[0]&255)+" eventA="+(pilot.readMemory(toAddr(0xf4450),1)[0]&255)+" eventB="+(pilot.readMemory(toAddr(0xf4446),1)[0]&255)+" state35="+Integer.toHexString(word(pilot,0xf0446)));
        }}finally{pilot.dispose();}
        println("RESULT 3 full-function pilot returns passed");
        int visits=0;
        for(int n:new int[]{38,39}){
            EmulatorHelper e=fresh();try{inputs(e,0,false,1000-n);events(e,1,0);
                for(int v=1;v<=n;v++){runTo(e,entry,-1);require(e.readRegister("r0").intValue()==0xa000,"history return stack");if(v<n){rawExpected(e,0,v);require(word(e,0xf4586)==0,"no premature capture");}visits++;}
                rawExpected(e,0,0);require(word(e,0xf4586)==n&&word(e,0xf458a)==n,"native-created capture");require(((word(e,0xf0446)&0x200)!=0)==(n>38)&&((word(e,0xf0448)&0x200)!=0)==(n>38),"ROM event-count threshold to monitors");
                for(int i=2;i<5;i++)require((word(e,0xf0446+2*i)&0x200)==0,"other monitor channels");
                println("FULL_HISTORY events="+n+" raw0="+word(e,raw[0])+" snapshot0="+word(e,snap[0])+" state35="+Integer.toHexString(word(e,0xf0446))+" state36="+Integer.toHexString(word(e,0xf0448)));
            }finally{e.dispose();}
        }
        EmulatorHelper backlog=fresh();try{inputs(backlog,0,true,999);events(backlog,1,0);
            for(int v=1;v<=39;v++){runTo(backlog,entry,-1);require(backlog.readRegister("r0").intValue()==0xa000,"backlog return stack");rawExpected(backlog,0,v);require(word(backlog,0xf4586)==0&&word(backlog,0xf458c)==999,"inhibit stores raw backlog");visits++;}
            require((word(backlog,0xf0446)&0x200)==0,"no report before release");println("FULL_BACKLOG beforeRelease raw0="+word(backlog,raw[0])+" snapshot0="+word(backlog,snap[0])+" state35="+Integer.toHexString(word(backlog,0xf0446)));
            events(backlog,0,0);bit(backlog,0xfd1c,12,false);runTo(backlog,entry,-1);require(backlog.readRegister("r0").intValue()==0xa000,"backlog return stack");visits++;rawExpected(backlog,0,0);require(word(backlog,0xf4586)==39&&(word(backlog,0xf0446)&0x200)!=0&&(word(backlog,0xf0448)&0x200)!=0,"native backlog release to monitors");
            println("FULL_BACKLOG afterRelease raw0="+word(backlog,raw[0])+" snapshot0="+word(backlog,snap[0])+" state35="+Integer.toHexString(word(backlog,0xf0446)));
        }finally{backlog.dispose();}
        EmulatorHelper mode=fresh();try{inputs(mode,1,false,999);events(mode,2,0);for(int v=1;v<=3;v++){runTo(mode,entry,-1);require(mode.readRegister("r0").intValue()==0xa000,"mode return stack");rawExpected(mode,1,v);require(word(mode,0xf458c)==999,"mode-specific capture gate");visits++;}
            mode.writeMemory(toAddr(0xf4593),new byte[]{0});events(mode,0,0);runTo(mode,entry,-1);require(mode.readRegister("r0").intValue()==0xa000,"mode return stack");visits++;rawExpected(mode,1,0);require(word(mode,snap[1])==3&&word(mode,0xf458a)==3,"mode transition captures computed channel1");
            println("FULL_MODE history=1,1,1,0 snapshot1="+word(mode,snap[1])+" raw1="+word(mode,raw[1]));
        }finally{mode.dispose();}
        int clears=0;
        for(int initial:new int[]{198,199,200})for(int profile=0;profile<2;profile++)for(int inhibited=0;inhibited<2;inhibited++){
            EmulatorHelper probe=fresh();try{inputs(probe,0,inhibited!=0,0);events(probe,1,0);word(probe,0xf44be,initial);bit(probe,0xfd68,5,profile==1);word(probe,0xf0456,profile==2?1:0);
                runTo(probe,entry,-1);require(probe.readRegister("r0").intValue()==0xa000,"clear return stack");boolean reset=inhibited==0&&initial==199&&profile!=0;
                rawExpected(probe,0,reset?0:1);int expectedWindow=inhibited!=0?initial:(initial==199?0:initial+1);require(word(probe,0xf44be)==expectedWindow,"secondary window");
                println("TAIL_CLEAR initial="+initial+" inhibit="+inhibited+" profile="+profile+" raw0="+word(probe,raw[0])+" secondWindow="+word(probe,0xf44be));clears++;
            }finally{probe.dispose();}
        }
        println("RESULT "+clears+" real tail reset returns passed; comparison values 199/200/201, ROM window 200");
        if(entry==0x51ffa){EmulatorHelper positive=fresh();try{inputs(positive,0,false,0);events(positive,1,0);bit(positive,0xfd68,5,true);word(positive,0xf44be,0);
            for(int visit=1;visit<=200;visit++){runTo(positive,entry,-1);require(positive.readRegister("r0").intValue()==0xa000,"200-history return stack");rawExpected(positive,0,visit==200?0:visit);require(word(positive,0xf44be)==(visit==200?0:visit),"native secondary counter history");}
            println("FULL_200 raw0="+word(positive,raw[0])+" secondWindow="+word(positive,0xf44be)+" captureWindow="+word(positive,0xf458c)+" snapshot0="+word(positive,snap[0]));
        }finally{positive.dispose();}println("RESULT 200 full-function secondary-window visits passed; zero-seeded native counter");}
        require(visits==121,"visit count");println("RESULT "+visits+" full-function history returns passed; real tail executed on every visit");
    }
    class SwitchLoad extends BreakCallBack{@Override public boolean pcodeCallback(PcodeOpRaw op){try{long pc=active.getExecutionAddress().getOffset();require(pc==specialLoad&&left>0,"unexpected special MOV");require(Arrays.equals(getBytes(toAddr(pc),2),new byte[]{(byte)0xa8,0x22}),"special MOV opcode");require(Arrays.equals(getBytes(toAddr(pc+2),8),new byte[]{(byte)0xdc,0x41,(byte)0x98,(byte)0xdf,(byte)0xf0,(byte)0xce,0x20,(byte)0xcd}),"special MOV flags consumed before SUB");MemoryState st=emulate.getMemoryState();long off=st.getValue(op.getInput(1))&65535,physical=(page<<14)|(off&0x3fff);require(physical>=0x60000&&physical<0x68000,"special ROM access");st.setValue(op.getOutput(),word(active,physical));return true;}catch(Exception error){throw new IllegalStateException(error);}}}
    class Translate extends BreakCallBack{int x,y;Translate(int x,int y){this.x=x;this.y=y;}@Override public boolean pcodeCallback(PcodeOpRaw op){MemoryState st=emulate.getMemoryState();long off=(st.getValue(op.getInput(x))+(y>=0?st.getValue(op.getInput(y)):0))&65535;if(left<=0&&off<0xfe00&&!(off>=0x9f00&&off<0xb000))throw new IllegalStateException("unpaged "+Long.toHexString(off));st.setValue(op.getOutput(),left>0?(page<<14)|(off&0x3fff):off);return true;}}
}
