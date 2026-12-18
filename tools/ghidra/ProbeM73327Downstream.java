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

public class ProbeM73327Downstream extends GhidraScript {
    long page;int left,cases;long[] a;String[] patches;
    Map<Long,Long> callTargets=new HashMap<>();EmulatorHelper active;long specialLoad;long helper,call;Set<Long> executed=new TreeSet<>();ArrayDeque<Long> returns=new ArrayDeque<>();
    int u16(byte[] b,int i){return (b[i]&255)|((b[i+1]&255)<<8);}
    int word(EmulatorHelper e,long at){return u16(e.readMemory(toAddr(at),2),0);}
    void word(EmulatorHelper e,long at,int v){e.writeMemory(toAddr(at),new byte[]{(byte)v,(byte)(v>>8)});}
    int set(int w,int b,boolean v){return (w&~(1<<b))|(v?(1<<b):0);}
    void bit(EmulatorHelper e,long at,int b,boolean v){word(e,at,set(word(e,at),b,v));}
    long far(byte[] b,int i){return ((long)u16(b,i+2)<<14)|(u16(b,i)&0x3fff);}
    void patch(EmulatorHelper e,int which){for(String p:patches[which].split(",")){String[] kv=p.split(":");e.writeMemory(toAddr(Long.parseLong(kv[0],16)),new byte[]{(byte)Integer.parseInt(kv[1],16)});}}
    EmulatorHelper fresh(){EmulatorHelper e=new EmulatorHelper(currentProgram);active=e;e.registerCallOtherCallback("c166_switch_load",new SwitchLoad());e.registerCallOtherCallback("GetPagedOffset",new Translate(1,-1));e.registerCallOtherCallback("segment",new Translate(2,-1));e.registerCallOtherCallback("c166_reg_offset_addr",new Translate(1,2));e.writeRegister("r0",0xa000);e.writeRegister("r6",0x1234);e.writeRegister("r7",0x5678);e.writeRegister("r8",0xa55a);e.writeRegister("r9",0x4321);e.writeRegister("r14",0);e.writeRegister("r15",65535);e.writeMemory(toAddr(0xfd00),new byte[256]);return e;}
    void runTo(EmulatorHelper e,long start,long stop)throws Exception{left=0;page=0;returns.clear();e.writeRegister(e.getPCRegister(),start);int steps=0;
        while(e.getExecutionAddress().getOffset()!=stop||!returns.isEmpty()){
            long pc=e.getExecutionAddress().getOffset();executed.add(pc);Instruction ins=getInstructionAt(toAddr(pc));if(ins==null){disassemble(toAddr(pc));ins=getInstructionAt(toAddr(pc));}if(ins==null||++steps>5000)throw new Exception("decode/steps "+Long.toHexString(pc));String mn=ins.getMnemonicString().toLowerCase();byte[] op=ins.getBytes();
            if(mn.equals("calls")){long target=((long)(op[1]&255)<<16)|u16(op,2);require(callTargets.containsKey(pc)&&callTargets.get(pc)==target,"unvalidated call");returns.push(pc+4);e.writeRegister(e.getPCRegister(),target);continue;}
            if(mn.equals("rets")){if(returns.isEmpty()&&stop<0)return;require(!returns.isEmpty(),"unexpected RETS");e.writeRegister(e.getPCRegister(),returns.pop());continue;}
            boolean ext=mn.equals("extp");if(ext){if((op[0]&255)==0xdc)page=e.readRegister("r"+(op[1]&15)).longValue()&1023;else if((op[0]&255)==0xd7)page=(op[2]&255)|((op[3]&255)<<8);else throw new Exception("EXTP");left=((op[1]>>4)&3)+1;}
            if(!e.step(monitor))throw new Exception(e.getLastError());if(!ext&&left>0)left--;
        }
    }
    Set<Long> cfg(long entry,long end)throws Exception{Set<Long> done=new TreeSet<>();ArrayDeque<Long> queue=new ArrayDeque<>();queue.add(entry);while(!queue.isEmpty()){
        long pc=queue.remove();if(pc==end||done.contains(pc))continue;require(done.size()<2000,"CFG cap");Instruction ins=getInstructionAt(toAddr(pc));if(ins==null){disassemble(toAddr(pc));ins=getInstructionAt(toAddr(pc));}require(ins!=null,"CFG decode");done.add(pc);String mn=ins.getMnemonicString().toLowerCase();
        if(mn.equals("calls")){byte[] b=ins.getBytes();require(callTargets.containsKey(pc)&&callTargets.get(pc)==(((long)(b[1]&255)<<16)|u16(b,2)),"CFG call");}
        else for(var flow:ins.getFlows())queue.add(flow.getOffset());
        if(ins.getFallThrough()!=null)queue.add(ins.getFallThrough().getOffset());
        if(ins.getFlowType().isComputed())throw new Exception("computed CFG "+ins);
    }return done;}
    void listing(String name,Set<Long> graph)throws Exception{int total=0,rets=0;for(long pc:graph){Instruction ins=getInstructionAt(toAddr(pc));byte[] b=ins.getBytes();StringBuilder raw=new StringBuilder();for(byte v:b)raw.append(String.format("%02x",v&255));println(String.format("%06x  %s %s",pc,raw,ins));total+=b.length;if(ins.getMnemonicString().equalsIgnoreCase("rets"))rets++;}println("CFG "+name+" instructions="+graph.size()+" bytes="+total+" rets="+rets+" entry="+Long.toHexString(graph.iterator().next())+" last="+Long.toHexString(((TreeSet<Long>)graph).last()));}
    void require(boolean v,String msg)throws Exception{if(!v)throw new Exception(msg);}
    void flags(EmulatorHelper e,byte[] before,int[][] edits)throws Exception{byte[] expected=before.clone();for(int[] ed:edits){int off=ed[0]-0xfd00;int w=set(u16(expected,off),ed[1],ed[2]!=0);expected[off]=(byte)w;expected[off+1]=(byte)(w>>8);}require(Arrays.equals(expected,e.readMemory(toAddr(0xfd00),256)),"flag guard "+e.getExecutionAddress());}
    void diagnosticInputs(EmulatorHelper e,int pattern,boolean ready,boolean prior){
        int[] counts=new int[4];for(int i=0;i<4;i++)counts[i]=pattern==4||pattern==i?100:0;
        long[] raw={0xf46d0,0xf46d2,0xf46cc,0xf46ce},snap={0xf4586,0xf4588,0xf4582,0xf4584};
        int sum=0,priorPattern=(pattern+1)%5;for(int i=0;i<4;i++){word(e,raw[i],counts[i]);int old=prior&&(priorPattern==4||priorPattern==i)?100:0;word(e,snap[i],old);sum+=old;}
        word(e,0xf458a,sum);word(e,0xf458c,ready?999:998);e.writeMemory(toAddr(0xf4593),new byte[]{0});e.writeMemory(toAddr(0xf4591),new byte[]{5});
        bit(e,0xfd04,3,true);bit(e,0xfd44,6,prior);bit(e,0xfd46,10,false);bit(e,0xfd4e,2,false);bit(e,0xfd68,5,false);word(e,0xf0456,0);
        for(int i=0;i<5;i++)word(e,0xf0446+2*i,0x1040+16*i);
    }
    void snapshotResult(EmulatorHelper e,int pattern)throws Exception{long[] snap={0xf4586,0xf4588,0xf4582,0xf4584};int sum=0;for(int i=0;i<4;i++){int value=pattern==4||pattern==i?100:0;require(word(e,snap[i])==value,"captured event snapshot");sum+=value;}require(word(e,0xf458a)==sum,"captured total");}
    void diagnosticResult(EmulatorHelper e,int pattern,boolean reported)throws Exception{
        for(int i=0;i<5;i++){boolean selected=i==0||pattern==4||pattern==i-1;int expected=(0x1040+16*i)|(reported&&selected?0x200:0);require(word(e,0xf0446+2*i)==expected,"monitor state "+i+" got "+Integer.toHexString(word(e,0xf0446+2*i))+" expected "+Integer.toHexString(expected));}
    }
    @Override public void run()throws Exception{
        String[] a=getScriptArgs();long diagnostic=Long.decode(a[0]),producer=Long.decode(a[1]),producerEnd=Long.decode(a[2]);specialLoad=Long.decode(a[3])+0x5e;
        for(int i=4;i<6;i++){String[] c=a[i].split(":");callTargets.put(Long.parseLong(c[0],16),Long.parseLong(c[1],16));}
        long export=Long.decode(a[6]);boolean late=Boolean.parseBoolean(a[7]);long writer=Long.decode(a[8]),writerCounter=Long.decode(a[9]),translation=Long.decode(a[10]),selector=Long.decode(a[11]);
        listing("diagnostic",cfg(diagnostic,-1));listing("producer",cfg(producer,producerEnd));for(long h:new TreeSet<Long>(callTargets.values()))listing("producer_helper",cfg(h,-1));listing("export",cfg(export,export+16));
        listing("other_flag_writer",cfg(writer,-1));listing("translation",cfg(translation,-1));
        int cases=0,retained=0;
        for(int inhibit=0;inhibit<2;inhibit++)for(int prior=0;prior<2;prior++)for(int ready=0;ready<2;ready++)for(int pattern=0;pattern<5;pattern++){
            EmulatorHelper e=fresh();try{e.writeRegister("r14",0);e.writeRegister("r15",65535);diagnosticInputs(e,pattern,ready!=0,prior!=0);bit(e,0xfd1c,12,inhibit!=0);runTo(e,diagnostic,-1);
                boolean updated=inhibit==0&&ready!=0,reported=prior!=0||updated;diagnosticResult(e,updated?pattern:(pattern+1)%5,reported);
                snapshotResult(e,updated?pattern:(prior!=0?(pattern+1)%5:-1));
                long[] raw={0xf46d0,0xf46d2,0xf46cc,0xf46ce};for(int i=0;i<4;i++)require(word(e,raw[i])==(updated?0:(pattern==4||pattern==i?100:0)),"raw event accounting");
                require(word(e,0xf458c)==(updated?0:(ready!=0?999:998)+(inhibit==0?1:0)),"accounting window counter");if(inhibit!=0&&reported)retained++;cases++;
                if(pattern==0&&ready==1)println("DIAGNOSTIC inhibit="+inhibit+" priorSummary="+prior+" snapshot="+word(e,0xf4586)+" state35="+Integer.toHexString(word(e,0xf0446))+" state36="+Integer.toHexString(word(e,0xf0448))+" state37="+Integer.toHexString(word(e,0xf044a)));
            }finally{e.dispose();}
        }
        require(retained>0,"retained alternative control");println("RESULT "+cases+" downstream monitor cases passed; retainedPriorSummary="+retained);
        EmulatorHelper deferred=fresh();try{
            deferred.writeRegister("r14",0);deferred.writeRegister("r15",65535);diagnosticInputs(deferred,0,true,false);bit(deferred,0xfd04,3,false);bit(deferred,0xfd1c,12,false);
            runTo(deferred,diagnostic,-1);diagnosticResult(deferred,0,false);snapshotResult(deferred,0);require((word(deferred,0xfd44)&0x40)!=0,"ready summary retained before report gate");
            println("DEFERRED visit=0 summary=1 state35="+Integer.toHexString(word(deferred,0xf0446))+" snapshot0="+word(deferred,0xf4586));
            // External report gate and new event inputs change; summary/snapshots are never reinjected.
            bit(deferred,0xfd04,3,true);bit(deferred,0xfd1c,12,true);word(deferred,0xf46d0,0);word(deferred,0xf46d2,100);
            runTo(deferred,diagnostic,-1);diagnosticResult(deferred,0,true);snapshotResult(deferred,0);require((word(deferred,0xfd44)&0x40)==0,"deferred summary consumed");require(word(deferred,0xf46d2)==100,"new event input not captured under inhibit");
            println("DEFERRED visit=1 inhibit=1 summary=0 oldState36="+Integer.toHexString(word(deferred,0xf0448))+" newInputState37="+Integer.toHexString(word(deferred,0xf044a)));
        }finally{deferred.dispose();}
        println("RESULT 2 deferred-summary visits passed; summary and snapshot originate from first native visit");
        int composed=0;
        for(int input:new int[]{600,601})for(int count:new int[]{0,20})for(int pattern=0;pattern<5;pattern++){
            EmulatorHelper e=fresh();try{e.writeRegister("r8",0);e.writeRegister("r6",0);e.writeRegister("r9",0);e.writeRegister("r14",0);e.writeRegister("r15",65535);diagnosticInputs(e,pattern,true,false);
                word(e,0xf4062,input);word(e,0xf4068,1801);e.writeMemory(toAddr(0xf402a),new byte[]{75});e.writeMemory(toAddr(0xf402d),new byte[]{0});e.writeMemory(toAddr(0xf445e),new byte[]{1});e.writeMemory(toAddr(0xf4016),new byte[]{(byte)255});word(e,0xf415e,0);if(late){word(e,0xa148,50);word(e,0xa14a,count);}else word(e,0xa150,count);
                runTo(e,producer,producerEnd);boolean inhibited=((word(e,0xfd1c)>>12)&1)!=0;require(inhibited==(input==600||count==0),"producer output");runTo(e,diagnostic,-1);diagnosticResult(e,pattern,!inhibited);snapshotResult(e,!inhibited?pattern:-1);if(late){int reason=e.readMemory(toAddr(0xf48e4),1)[0]&255;runTo(e,export,export+16);require((e.readMemory(toAddr(0xf4941),1)[0]&255)==reason,"composed reason export");}if(pattern==0)println("COMPOSED input="+input+" initialCounter="+count+" inhibit="+(inhibited?1:0)+" snapshot="+word(e,0xf4586)+" state35="+Integer.toHexString(word(e,0xf0446)));composed++;
            }finally{e.dispose();}
        }
        println("RESULT "+composed+" producer-to-monitor cases passed; inputs only before producer, explicit scope PC transfer");
        for(int value:new int[]{0,1,0x55,0x80,0xff}){EmulatorHelper e=fresh();try{long source=late?0xf48e4:0xf0f3f,dest=late?0xf4941:0xf48e4;e.writeMemory(toAddr(source),new byte[]{(byte)value});e.writeMemory(toAddr(dest),new byte[]{(byte)(value^0xff)});runTo(e,export,export+16);require((e.readMemory(toAddr(dest),1)[0]&255)==value,"export copy");}finally{e.dispose();}}
        println("RESULT 5 export copy cases passed; no transport semantics inferred");
        int translationCases=0;int[] selectorValues={1,2,4,0};
        for(int index=35;index<=39;index++)for(int table=0;table<4;table++){
            EmulatorHelper e=fresh();try{e.writeRegister("r12",index);e.writeMemory(toAddr(selector+index),new byte[]{(byte)selectorValues[table]});runTo(e,translation,-1);int expected=u16(getBytes(toAddr(Long.decode(a[12+table])+2*index),2),0);require((e.readRegister("r4").intValue()&65535)==expected,"native index-to-code binding");translationCases++;}finally{e.dispose();}
        }
        println("RESULT "+translationCases+" native monitor translation cases passed; all four selector branches");
        int writerCases=0;
        for(int temp:new int[]{40,41,169,170})for(int count:new int[]{699,700,701}){
            EmulatorHelper e=fresh();try{bit(e,0xfd10,4,true);e.writeMemory(toAddr(0xf402a),new byte[]{(byte)temp});word(e,writerCounter,count);bit(e,0xfd44,10,true);runTo(e,writer,-1);boolean enabled=temp>40&&temp<170;
                require(((word(e,0xfd44)>>10)&1)==(enabled&&count>=700?1:0),"writer thermal/counter gate");require(word(e,writerCounter)==(!enabled?0:(count<700?count+1:count)),"writer counter");writerCases++;
            }finally{e.dispose();}
        }
        for(int block=0;block<6;block++){
            EmulatorHelper e=fresh();try{bit(e,0xfd10,4,block!=0);bit(e,0xfd44,9,block==1);bit(e,0xfd44,12,block==2);e.writeMemory(toAddr(0xf402d),new byte[]{(byte)(block==3?3:0)});e.writeMemory(toAddr(0xf0478),new byte[]{(byte)(block==4?1:0)});bit(e,0xfd04,0,block==5);e.writeMemory(toAddr(0xf402a),new byte[]{75});word(e,writerCounter,700);bit(e,0xfd44,10,true);runTo(e,writer,-1);require((word(e,0xfd44)&0x400)==0&&word(e,writerCounter)==0,"writer blocking input");writerCases++;}finally{e.dispose();}
        }
        println("RESULT "+writerCases+" FD44.10 writer cases passed; own counter "+Long.toHexString(writerCounter));
        for(int initial:new int[]{699,700}){
            EmulatorHelper e=fresh();try{e.writeRegister("r8",0);e.writeRegister("r6",0);e.writeRegister("r9",0);e.writeRegister("r14",0);e.writeRegister("r15",65535);diagnosticInputs(e,0,true,false);
                bit(e,0xfd10,4,true);e.writeMemory(toAddr(0xf402a),new byte[]{75});e.writeMemory(toAddr(0xf402d),new byte[]{0});e.writeMemory(toAddr(0xf445e),new byte[]{1});e.writeMemory(toAddr(0xf4016),new byte[]{(byte)255});word(e,0xf4062,600);word(e,0xf4068,1801);word(e,0xf415e,0);word(e,writerCounter,initial);if(late){word(e,0xa148,50);word(e,0xa14a,0);}else word(e,0xa150,0);
                runTo(e,writer,-1);boolean other=(word(e,0xfd44)&0x400)!=0;require(other==(initial==700),"real other source flag");runTo(e,producer,producerEnd);boolean inhibited=(word(e,0xfd1c)&0x1000)!=0;require(inhibited==(initial==699),"real writer-to-producer bypass");runTo(e,diagnostic,-1);diagnosticResult(e,0,initial==700);
                println("WRITER_COMPOSED initial="+initial+" FD44.10="+(other?1:0)+" input=600 inhibit="+(inhibited?1:0)+" state35="+Integer.toHexString(word(e,0xf0446)));
            }finally{e.dispose();}
        }
        println("RESULT 2 writer-to-producer-to-monitor cases passed; no mid-scope state injection");


    }
    class SwitchLoad extends BreakCallBack{@Override public boolean pcodeCallback(PcodeOpRaw op){try{long pc=active.getExecutionAddress().getOffset();require(pc==specialLoad&&left>0,"unexpected special MOV");require(Arrays.equals(getBytes(toAddr(pc),2),new byte[]{(byte)0xa8,0x22}),"special MOV opcode");require(Arrays.equals(getBytes(toAddr(pc+2),8),new byte[]{(byte)0xdc,0x41,(byte)0x98,(byte)0xdf,(byte)0xf0,(byte)0xce,0x20,(byte)0xcd}),"special MOV flags consumed before SUB");MemoryState st=emulate.getMemoryState();long off=st.getValue(op.getInput(1))&65535,physical=(page<<14)|(off&0x3fff);require(physical>=0x60000&&physical<0x68000,"special ROM access");st.setValue(op.getOutput(),word(active,physical));return true;}catch(Exception error){throw new IllegalStateException(error);}}}
    class Translate extends BreakCallBack{int x,y;Translate(int x,int y){this.x=x;this.y=y;}@Override public boolean pcodeCallback(PcodeOpRaw op){MemoryState st=emulate.getMemoryState();long off=(st.getValue(op.getInput(x))+(y>=0?st.getValue(op.getInput(y)):0))&65535;if(left<=0&&off<0xfe00&&!(off>=0x9f00&&off<0xb000))throw new IllegalStateException("unpaged "+Long.toHexString(off));st.setValue(op.getOutput(),left>0?(page<<14)|(off&0x3fff):off);return true;}}
}
