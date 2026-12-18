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

public class ProbeM73327Composed extends GhidraScript {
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
            if(mn.equals("rets")){require(!returns.isEmpty(),"unexpected RETS");e.writeRegister(e.getPCRegister(),returns.pop());continue;}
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
    void runEarly(String[] args)throws Exception{
        long entry=Long.decode(args[1]),stop=Long.decode(args[2]),window=Long.decode(args[3]),secondary=Long.decode(args[4]),arithmetic=Long.decode(args[5]),arithmeticStop=Long.decode(args[6]);
        long[] helpers=new long[2];for(int i=0;i<2;i++){String[] a=args[7+i].split(":");long call=Long.parseLong(a[0],16),target=Long.parseLong(a[1],16);callTargets.put(call,target);helpers[i]=target;}specialLoad=helpers[0]+0x5e;
        listing("early_main",cfg(entry,stop));for(int i=0;i<2;i++)listing("early_helper"+i,cfg(helpers[i],-1));listing("early_secondary",cfg(secondary,secondary+20));listing("early_arithmetic",cfg(arithmetic,arithmeticStop));
        byte[] copy=getBytes(toAddr(stop-8),4),mirror=getBytes(toAddr(stop-4),4);require((copy[0]&255)==0x4a&&(copy[2]&255)==0x0e&&(copy[3]&15)==12,"joint copy");require((mirror[0]&255)==0x4a&&(mirror[1]&255)==0xf8&&(mirror[3]&240)==0xe0,"old-state mirror");
        long own=0xfd00+2*(copy[1]&255);int inhibitBit=(copy[3]&255)>>4,barrierBit=mirror[3]&15;require(own==0xfd00+2*(mirror[2]&255),"own word binding");long counter=u16(getBytes(toAddr(window-4),2),0);
        int n=0,permitted=0,bypasses=0;
        for(int input:new int[]{600,601,5500})for(int sample:new int[]{1230,1801})for(int old=0;old<2;old++)for(int other=0;other<2;other++)for(int barrier=0;barrier<2;barrier++)for(int blocked=0;blocked<2;blocked++)for(int alt=0;alt<2;alt++){
            EmulatorHelper e=fresh();try{
                e.writeRegister("r8",0);e.writeRegister("r6",0);e.writeRegister("r9",0);e.writeRegister("r15",1);word(e,0xf4062,input);word(e,0xf4068,sample);e.writeMemory(toAddr(0xf402a),new byte[]{75});e.writeMemory(toAddr(0xf402d),new byte[]{0});e.writeMemory(toAddr(0xf445e),new byte[]{1});e.writeMemory(toAddr(0xf4016),new byte[]{(byte)255});word(e,0xf0456,0);word(e,0xf415e,alt);
                bit(e,0xfd1c,11,old!=0);bit(e,0xfd44,10,other!=0);bit(e,own,barrierBit,barrier!=0);bit(e,0xfd04,7,blocked!=0);word(e,counter,20);
                byte[] before=e.readMemory(toAddr(0xfd00),256),high=e.readMemory(toAddr(0xf0000),0x8000);runTo(e,entry,stop);
                boolean prior=old!=0||other!=0,curve=sample>1230&&blocked==0,first=input==5500?sample==1801:true,gate=alt==0||prior,bypass=prior&&barrier==0;
                boolean permit=bypass||(input>600&&input<5500&&gate&&blocked==0&&first);
                require(((e.readRegister("r8").intValue()>>14)&1)==(prior?1:0),"early old-state source");require(((e.readRegister("r8").intValue()>>13)&1)==(first?1:0),"early first curve");require(((e.readRegister("r8").intValue()>>15)&1)==(gate?1:0),"early alternative gate");
                require(((word(e,own)>>inhibitBit)&1)==(permit?0:1),"early inhibit");require(word(e,counter)==(bypass?10:(permit?20:0)),"early counter");
                flags(e,before,new int[][]{{0xfd1a,1,1},{0xfd64,0,first?1:0},{0xfd1c,11,curve?1:0},{0xfd1c,12,permit?0:1},{(int)own,inhibitBit,permit?0:1},{(int)own,barrierBit,prior?1:0}});
                require(Arrays.equals(high,e.readMemory(toAddr(0xf0000),0x8000)),"early high RAM guard");require(e.readRegister("r0").intValue()==0xa000,"early stack ABI");
                if(permit)permitted++;if(bypass&&(input<=600||input>=5500))bypasses++;n++;
            }finally{e.dispose();}
        }
        println("RESULT "+n+" early continuous cases passed; permitted="+permitted+" bypassOutside="+bypasses);
        int gateCases=0;
        for(int first:new int[]{-1,629,630})for(int second:new int[]{-1,1199,1200}){
            EmulatorHelper e=fresh();try{
                e.writeRegister("r8",0);e.writeRegister("r6",first&65535);e.writeRegister("r9",second&65535);e.writeRegister("r15",1);
                word(e,0xf4062,601);word(e,0xf4068,1801);e.writeMemory(toAddr(0xf402a),new byte[]{75});e.writeMemory(toAddr(0xf402d),new byte[]{0});e.writeMemory(toAddr(0xf445e),new byte[]{1});e.writeMemory(toAddr(0xf4016),new byte[]{(byte)255});word(e,0xf0456,0);word(e,0xf415e,0);word(e,counter,20);
                runTo(e,entry,stop);boolean pass=first<630&&second<1200;
                require(((word(e,0xfd1a)>>1)&1)==(first<630?1:0),"first signed ROM gate");require(((e.readRegister("r8").intValue()>>15)&1)==(pass?1:0),"second signed ROM gate");require(((word(e,own)>>inhibitBit)&1)==(pass?0:1),"signed gate-to-output");gateCases++;
            }finally{e.dispose();}
        }
        println("RESULT "+gateCases+" early signed-gate boundary cases passed");
        int secondaryCases=0;byte[] target=getBytes(toAddr(secondary+16),4);require((target[0]&255)==0x4a&&(target[2]&255)==0xf8,"secondary target");int secondBit=(target[3]&255)&15;
        for(int input:new int[]{0,599,600,601,1799,1800,1801,5499,5500,5501,65535}){
            EmulatorHelper e=fresh();try{e.writeRegister("r9",input);byte[] before=e.readMemory(toAddr(0xfd00),256);runTo(e,secondary,secondary+20);require(e.readRegister("r8").intValue()==set(0xa55a,secondBit,input<5500),"early second upper");flags(e,before,new int[][]{});secondaryCases++;}finally{e.dispose();}
            for(int flag=0;flag<2;flag++){e=fresh();try{word(e,0xf4062,input);bit(e,0xfd10,4,flag!=0);e.writeRegister("r9",123);e.writeRegister("r13",123);byte[] before=e.readMemory(toAddr(0xfd00),256);runTo(e,arithmetic,arithmeticStop);require(e.readRegister("r13").intValue()==(input>600&&input<1800&&flag==0?123:0),"early alternative arithmetic");flags(e,before,new int[][]{});secondaryCases++;}finally{e.dispose();}}
        }
        println("RESULT "+secondaryCases+" early secondary consumer cases passed");
        EmulatorHelper e=fresh();try{
            e.writeRegister("r8",0);e.writeRegister("r6",0);e.writeRegister("r9",0);e.writeRegister("r15",1);e.writeMemory(toAddr(0xf402a),new byte[]{75});e.writeMemory(toAddr(0xf402d),new byte[]{0});e.writeMemory(toAddr(0xf445e),new byte[]{1});e.writeMemory(toAddr(0xf4016),new byte[]{(byte)255});word(e,0xf0456,0);word(e,0xf415e,0);word(e,counter,20);
            for(int visit=0;visit<3;visit++){
                word(e,0xf4062,visit==0?601:600);word(e,0xf4068,visit==0?1801:1230);bit(e,0xfd04,7,visit!=0);runTo(e,entry,stop);
                int current=(word(e,0xfd1c)>>11)&1,inhibit=(word(e,own)>>inhibitBit)&1,barrier=(word(e,own)>>barrierBit)&1;
                require(current==(visit==0?1:0)&&inhibit==(visit==2?1:0)&&barrier==(visit==1?1:0),"early sequential state");require(word(e,counter)==(visit==0?20:(visit==1?10:0)),"early sequential counter");
                println("EARLY_TRANSITION visit="+visit+" current="+current+" counter="+word(e,counter)+" inhibit="+inhibit+" barrier="+barrier);
            }
        }finally{e.dispose();}
        println("RESULT 3 early sequential visits passed; no state reinjection");
        println("EARLY_BINDINGS own="+Long.toHexString(own)+" inhibitBit="+inhibitBit+" barrierBit="+barrierBit+" counter="+Long.toHexString(counter)+" secondBit="+secondBit);
    }
    @Override public void run()throws Exception{
        String[] args=getScriptArgs();if(args[0].equals("early")){runEarly(args);return;}long entry=Long.decode(args[0]),joint=Long.decode(args[1]);long stop=joint+224;
        call=entry+92;byte[] cb=getBytes(toAddr(call),4);require((cb[0]&255)==0xda,"CALLS opcode");helper=((long)(cb[1]&255)<<16)|u16(cb,2);
        callTargets.put(call,helper);long sourceEntry=entry-64,sourceCall=entry-28;byte[] sb=getBytes(toAddr(sourceCall),4);require((sb[0]&255)==0xda,"source CALLS");long sourceHelper=((long)(sb[1]&255)<<16)|u16(sb,2);callTargets.put(sourceCall,sourceHelper);specialLoad=sourceHelper+0x5e;
        Set<Long> main=cfg(entry,stop),sub=cfg(helper,-1);listing("main",main);listing("helper",sub);
        long counter=u16(getBytes(toAddr(joint+82),2),0),reason=0xf4000|u16(getBytes(toAddr(joint+120),2),0);
        byte[] ib=getBytes(toAddr(joint+98),2);long inhibitWord=0xfd00+2*(ib[1]&255);int inhibitBit=(ib[0]&255)>>4;
        long firstCounter=u16(getBytes(toAddr(entry+214),2),0); // operand checked by Python layout guard
        int positive=0,bypassOutside=0;
        for(int input:new int[]{0,599,600,601,5499,5500,5501,65535})for(int temp:new int[]{5,75})for(int sample:new int[]{1229,1230,1801})for(int profile=0;profile<7;profile++){
            EmulatorHelper e=fresh();try{
                // All inputs are set before entry. No mutation during main/helper execution.
                word(e,0xf4062,input);word(e,0xf4068,sample);e.writeMemory(toAddr(0xf402a),new byte[]{(byte)temp});
                e.writeMemory(toAddr(0xf402d),new byte[]{0});e.writeMemory(toAddr(0xf445e),new byte[]{1});
                e.writeMemory(toAddr(0xf4016),new byte[]{(byte)255});word(e,0xf0456,0);word(e,0xf415e,0);
                e.writeRegister("r8",set(set(0,11,profile!=5),12,profile==3||profile==4||profile==6));e.writeRegister("r9",profile==1?0:1200);e.writeRegister("r14",0);e.writeRegister("r15",1);
                bit(e,0xfd04,7,profile==2||profile==6);bit(e,inhibitWord,6,profile==4);word(e,counter,20);word(e,firstCounter,profile==1?0:50);e.writeMemory(toAddr(reason),new byte[]{0x54});
                byte[] flagsBefore=e.readMemory(toAddr(0xfd00),256),ramBefore=e.readMemory(toAddr(0xf0000),0x8000);
                runTo(e,entry,stop);
                boolean high=input<5500,low=input>600,curve=(temp==5?1800:1230)<sample&&profile!=2&&profile!=6;
                boolean bypass=profile==3||profile==6;boolean permit=bypass||(high&&low&&(curve||profile==1)&&profile!=2&&profile!=5);
                require(((word(e,0xfd1c)>>11)&1)==(curve?1:0),"computed curve gate");
                require(((word(e,inhibitWord)>>inhibitBit)&1)==(permit?0:1),"composed inhibit");require(((word(e,0xfd1c)>>12)&1)==(permit?0:1),"copied inhibit");
                if(bypass){require(word(e,counter)==10,"bypass ROM counter");if(!high||!low)bypassOutside++;}
                else if(permit)require(word(e,counter)==20,"permitted counter preserved");
                require(((word(e,reason)&1)!=0)==!low&&((word(e,reason)&2)!=0)==!high,"window reason bits");
                flags(e,flagsBefore,new int[][]{{(int)inhibitWord,4,profile==1?1:0},{(int)inhibitWord,5,permit?0:1},{0xfd1c,11,curve?1:0},{0xfd1c,12,permit?0:1}});
                ramBefore[(int)(reason-0xf0000)]=e.readMemory(toAddr(reason),1)[0];require(Arrays.equals(ramBefore,e.readMemory(toAddr(0xf0000),0x8000)),"high RAM guard");require(e.readRegister("r0").intValue()==0xa000,"stack pointer ABI");
                int expectedReason=0x54|(!low?1:0)|(!high?2:0)|(profile==1?0:8)|((profile==2||profile==6)?32:0)|(permit?128:0);
                require((word(e,reason)&255)==expectedReason,"composed reason byte");
                if(permit)positive++;cases++;
                if(temp==75&&sample==1230&&(input==600||input==601)&&(profile==0||profile==1||profile==3||profile==6))println("OUTPUT input="+input+" profile="+profile+" counter="+word(e,counter)+" reason="+Integer.toHexString(word(e,reason)&255)+" inhibit="+(permit?0:1));
            }finally{e.dispose();}
        }
        listing("source_main",cfg(sourceEntry,stop));listing("source_helper",cfg(sourceHelper,-1));
        int sourceCases=0,sourceBypassOutside=0;
        for(int input:new int[]{600,601,5500})for(int sample:new int[]{1230,1801})for(int old=0;old<2;old++)for(int other=0;other<2;other++)for(int barrier=0;barrier<2;barrier++)for(int blocked=0;blocked<2;blocked++){
            EmulatorHelper e=fresh();try{
                word(e,0xf4062,input);word(e,0xf4068,sample);e.writeMemory(toAddr(0xf402a),new byte[]{75});e.writeMemory(toAddr(0xf402d),new byte[]{0});e.writeMemory(toAddr(0xf445e),new byte[]{1});e.writeMemory(toAddr(0xf4016),new byte[]{(byte)255});word(e,0xf0456,0);word(e,0xf415e,0);
                e.writeRegister("r8",0);e.writeRegister("r9",1200);e.writeRegister("r14",0);e.writeRegister("r15",1);
                bit(e,0xfd1c,11,old!=0);bit(e,0xfd44,10,other!=0);bit(e,inhibitWord,6,barrier!=0);bit(e,0xfd04,7,blocked!=0);word(e,counter,20);word(e,firstCounter,50);e.writeMemory(toAddr(reason),new byte[]{0x54});
                runTo(e,sourceEntry,stop);boolean high=input<5500,low=input>600,prior=old!=0||other!=0,curve=sample>1230&&blocked==0,secondCurve=input==5500?sample==1801:true;
                boolean bypass=prior&&barrier==0,permit=bypass||(high&&low&&(curve||other!=0)&&blocked==0&&secondCurve);
                require(((e.readRegister("r8").intValue()>>12)&1)==(prior?1:0),"source computed r8.12");require(((e.readRegister("r8").intValue()>>11)&1)==(secondCurve?1:0),"source computed r8.11");
                require(((word(e,0xfd1c)>>11)&1)==(curve?1:0),"source recomputed current flag");require(((word(e,inhibitWord)>>inhibitBit)&1)==(permit?0:1)&&((word(e,0xfd1c)>>12)&1)==(permit?0:1),"source composed inhibit");
                if(bypass){require(word(e,counter)==10,"source bypass ROM counter");if(!high||!low)sourceBypassOutside++;}
                if(old==1&&other==0&&barrier==0&&blocked==1&&input==600&&sample==1230)println("SOURCE oldFD1C.11=1 currentFD1C.11=0 input=600 counter="+word(e,counter)+" inhibit="+(permit?0:1)+" reason="+Integer.toHexString(word(e,reason)&255));
                sourceCases++;
            }finally{e.dispose();}
        }
        EmulatorHelper sequence=fresh();try{
            sequence.writeRegister("r8",0);sequence.writeRegister("r9",1200);sequence.writeRegister("r15",1);
            sequence.writeMemory(toAddr(0xf402a),new byte[]{75});sequence.writeMemory(toAddr(0xf402d),new byte[]{0});sequence.writeMemory(toAddr(0xf445e),new byte[]{1});sequence.writeMemory(toAddr(0xf4016),new byte[]{(byte)255});word(sequence,0xf0456,0);word(sequence,0xf415e,0);word(sequence,firstCounter,50);word(sequence,counter,20);sequence.writeMemory(toAddr(reason),new byte[]{0});
            for(int visit=0;visit<3;visit++){
                word(sequence,0xf4062,visit==0?601:600);word(sequence,0xf4068,visit==0?1801:1230);bit(sequence,0xfd04,7,visit!=0);
                runTo(sequence,sourceEntry,stop);
                int current=(word(sequence,0xfd1c)>>11)&1,inhibit=(word(sequence,inhibitWord)>>inhibitBit)&1;
                require(current==(visit==0?1:0)&&inhibit==(visit==2?1:0),"three-visit transition");
                if(visit==1)require(word(sequence,counter)==10,"transition counter");
                println("TRANSITION visit="+visit+" currentFD1C.11="+current+" counter="+word(sequence,counter)+" inhibit="+inhibit+" reason="+Integer.toHexString(word(sequence,reason)&255));
            }
        }finally{sequence.dispose();}
        println("RESULT 3 sequential source visits passed; initial old flag clear, no state reinjection between visits");
        require(sourceBypassOutside>0,"source bypass positive control");println("RESULT "+sourceCases+" source-derived continuous cases passed; bypassOutside="+sourceBypassOutside);
        require(positive>0&&bypassOutside>0,"positive controls");println("RESULT "+cases+" continuous misfire cases passed; permitted="+positive+" bypassOutside="+bypassOutside+" executedInstructions="+executed.size());
    }
    class SwitchLoad extends BreakCallBack{@Override public boolean pcodeCallback(PcodeOpRaw op){try{long pc=active.getExecutionAddress().getOffset();require(pc==specialLoad&&left>0,"unexpected special MOV");require(Arrays.equals(getBytes(toAddr(pc),2),new byte[]{(byte)0xa8,0x22}),"special MOV opcode");require(Arrays.equals(getBytes(toAddr(pc+2),8),new byte[]{(byte)0xdc,0x41,(byte)0x98,(byte)0xdf,(byte)0xf0,(byte)0xce,0x20,(byte)0xcd}),"special MOV flags consumed before SUB");MemoryState st=emulate.getMemoryState();long off=st.getValue(op.getInput(1))&65535,physical=(page<<14)|(off&0x3fff);require(physical>=0x60000&&physical<0x68000,"special ROM access");st.setValue(op.getOutput(),word(active,physical));return true;}catch(Exception error){throw new IllegalStateException(error);}}}
    class Translate extends BreakCallBack{int x,y;Translate(int x,int y){this.x=x;this.y=y;}@Override public boolean pcodeCallback(PcodeOpRaw op){MemoryState st=emulate.getMemoryState();long off=(st.getValue(op.getInput(x))+(y>=0?st.getValue(op.getInput(y)):0))&65535;if(left<=0&&off<0xfe00&&!(off>=0x9f00&&off<0xb000))throw new IllegalStateException("unpaged "+Long.toHexString(off));st.setValue(op.getOutput(),left>0?(page<<14)|(off&0x3fff):off);return true;}}
}
