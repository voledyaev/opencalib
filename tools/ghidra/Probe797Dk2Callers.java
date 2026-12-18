/* Real DK2-index callers and FD52/history/dispatcher code; offline only.
 * @category opencalib
 */
import ghidra.app.script.GhidraScript;
import ghidra.app.emulator.EmulatorHelper;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.memstate.MemoryState;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.address.Address;
import java.util.*;
public class Probe797Dk2Callers extends GhidraScript {
    private void measure(String role,long start)throws Exception{
        ArrayDeque<Long> pending=new ArrayDeque<>();pending.add(start);TreeMap<Long,Instruction> seen=new TreeMap<>();long end=start;HashSet<Long> returns=new HashSet<>();
        while(!pending.isEmpty()){
            long pc=pending.remove();if(seen.containsKey(pc))continue;
            if(pc<start || pc>=start+0x4000)throw new Exception("function flow outside bound "+role+" "+Long.toHexString(pc));
            Address address=toAddr(pc);if(getInstructionAt(address)==null)disassemble(address);Instruction i=getInstructionAt(address);if(i==null)throw new Exception("function decode "+role);seen.put(pc,i);allowedPC.add(pc);end=Math.max(end,pc+i.getLength());
            if(i.getMnemonicString().equalsIgnoreCase("rets")){returns.add(pc);allowedReturns.add(pc);continue;}
            Address[] flows=i.getFlows();if(i.getFlowType().isCall()){
                if(flows.length==0)throw new Exception("indirect call in measured caller");
                for(Address target:flows){allowedCalls.put(pc,target.getOffset());println("FUNCTION_CALL "+role+" "+Long.toHexString(pc)+" "+Long.toHexString(target.getOffset()));if(!measured.contains(target.getOffset()))queue.add(target.getOffset());}
            }else{for(Address target:flows)pending.add(target.getOffset());if(i.getFlowType().isJump() && flows.length==0)throw new Exception("indirect jump in measured function");}
            Address fall=i.getFallThrough();if(fall!=null)pending.add(fall.getOffset());
        }
        if(returns.isEmpty())throw new Exception("no measured returns "+role);
        for(Instruction i:seen.values()){StringBuilder bytes=new StringBuilder();for(byte value:i.getBytes())bytes.append(String.format("%02x",value&255));println("CODE "+role+" "+Long.toHexString(i.getAddress().getOffset())+" "+bytes+" "+i);}
        println("FUNCTION "+role+" "+Long.toHexString(start)+" "+Long.toHexString(end)+" "+seen.size()+" "+returns.size());
    }
    Set<Long> measured=new HashSet<>();ArrayDeque<Long> queue=new ArrayDeque<>();
    Map<Long,Long> allowedCalls=new HashMap<>();Set<Long> allowedReturns=new HashSet<>(),allowedPC=new HashSet<>();
    Map<String,Long> cfg=new HashMap<>();Map<Long,Long> dataMap=new HashMap<>();String software,classesPatch,fullPatch,expectedSHA;int variant,dispatches,activations;long expectedArgument;
    long v(String key){if(!cfg.containsKey(key))throw new IllegalStateException("missing config "+key);return cfg.get(key);}
    long D(long a){return dataMap.getOrDefault(a,a);}
    int R(int a){return(int)(D(0xf0000L+a)-0xf0000);}
    void require(boolean ok,String why)throws Exception{if(!ok)throw new Exception(why);}
    void slice(String role,long start,long end)throws Exception{
        ArrayDeque<Long> pending=new ArrayDeque<>();TreeMap<Long,Instruction> seen=new TreeMap<>();pending.add(start);
        while(!pending.isEmpty()){long pc=pending.remove();if(pc==end||seen.containsKey(pc))continue;require(pc>=start&&pc<end,"slice escape");if(getInstructionAt(toAddr(pc))==null)disassemble(toAddr(pc));Instruction i=getInstructionAt(toAddr(pc));require(i!=null,"slice decode");seen.put(pc,i);allowedPC.add(pc);
            if(i.getFlowType().isCall()){Address[] flows=i.getFlows();require(flows.length==1,"slice indirect call");allowedCalls.put(pc,flows[0].getOffset());}
            else for(Address a:i.getFlows())pending.add(a.getOffset());if(i.getFallThrough()!=null)pending.add(i.getFallThrough().getOffset());
        }
        Set<Long>covered=new HashSet<>();for(Instruction i:seen.values()){StringBuilder raw=new StringBuilder();for(byte b:i.getBytes())raw.append(String.format("%02x",b&255));for(int n=0;n<i.getLength();n++)covered.add(i.getAddress().getOffset()+n);println("CODE "+role+" "+Long.toHexString(i.getAddress().getOffset())+" "+raw+" "+i);}
        for(long pc=start;pc<end;pc++)if(!covered.contains(pc))println("UNREACHED "+role+" "+Long.toHexString(pc));println("SLICE "+role+" "+Long.toHexString(start)+" "+Long.toHexString(end)+" "+seen.size());
    }
    void prepare()throws Exception{
        for(String role:new String[]{"dispatcher","reply","serializer"}){long a=v(role);if(measured.add(a))measure(role,a);}
        while(!queue.isEmpty()){long a=queue.remove();if(!measured.add(a))continue;require(measured.size()<64,"callgraph budget");measure("callee_"+Long.toHexString(a),a);}
        slice("application",v("app_start"),v("app_end"));slice("history_scan",v("history_start"),v("history_end"));
    }
    class Machine{
        EmulatorHelper e;int left;long page;
        int word(long a){byte[] b=e.readMemory(toAddr(a),2);return(b[0]&255)|((b[1]&255)<<8);}
        void word(long a,int n){e.writeMemory(toAddr(a),new byte[]{(byte)n,(byte)(n>>8)});}
        int octet(long a){return e.readMemory(toAddr(a),1)[0]&255;}
        void octet(long a,int n){e.writeMemory(toAddr(a),new byte[]{(byte)n});}
        long physical(long off){if(off>=0xfe00||(off>=0x9f80&&off<0xa080))return off;return((long)(word(0xfe00+2*(int)(off>>14))&1023)<<14)|(off&0x3fff);}
        Machine()throws Exception{
            e=new EmulatorHelper(currentProgram);e.registerCallOtherCallback("GetPagedOffset",new Translate(1,-1));e.registerCallOtherCallback("segment",new Translate(2,-1));e.registerCallOtherCallback("c166_reg_offset_addr",new Translate(1,2));
            e.registerCallOtherCallback("__nop",new BreakCallBack(){public boolean pcodeCallback(PcodeOpRaw op){return true;}});
            for(int r=0;r<16;r++)e.writeRegister("r"+r,0);e.writeRegister("r0",0xa000);run(0x258,0x268);int[] dp={0x2e,0x2f,0x3c,3};for(int j=0;j<4;j++)require(word(0xfe00+2*j)==dp[j],"startup DPP");
            e.writeMemory(toAddr(0xf0000),new byte[0x8000]);byte[] stack=new byte[512];Arrays.fill(stack,(byte)0xa5);e.writeMemory(toAddr(0x9f00),stack);
            if(variant>0)for(String edit:(variant==1?classesPatch:fullPatch).split(",")){String[] kv=edit.split(":");octet(Long.parseLong(kv[0],16),Integer.parseInt(kv[1],16));}
            octet(D(0xf8a0),0xa5);octet(D(0xf85c),0x3c);octet(D(0xf85d),0xc3);
            require(octet(v("source_select"))==1,"factory source selector");require(octet(v("class_base")+33)==3,"class33 changed");for(int index:new int[]{15,16,19,31})require(octet(v("class_base")+index)==(variant==0?3:0),"own changed classes");
        }
        void run(long start,long stop)throws Exception{
            left=0;page=0;ArrayDeque<Long>returns=new ArrayDeque<>();e.writeRegister(e.getPCRegister(),start);
            for(int count=0;count<100000;count++){
                long pc=e.getExecutionAddress().getOffset();if(pc==stop&&returns.isEmpty())return;
                require(allowedPC.contains(pc)||(pc>=0x258&&pc<0x268),"unmeasured native PC "+Long.toHexString(pc));if(getInstructionAt(toAddr(pc))==null)disassemble(toAddr(pc));Instruction i=getInstructionAt(toAddr(pc));require(i!=null,"decode");byte[] b=i.getBytes();String mn=i.getMnemonicString().toLowerCase();
                if(mn.equals("calls")){
                    long target=((long)(b[1]&255)<<16)|(b[2]&255)|((b[3]&255)<<8);require(allowedCalls.containsKey(pc)&&allowedCalls.get(pc)==target&&left==0,"unexpected CALL/extension");
                    int index=e.readRegister("r12").intValue()&255;
                    if(target==v("dispatcher")){dispatches++;require(index==33&&word(e.readRegister("r0").longValue())==expectedArgument,"real dispatcher arguments");}
                    if(target==v("activation")){activations++;require(index==33&&octet(v("class_base")+index)==3,"activation class/index");}
                    returns.push(pc+4);e.writeRegister(e.getPCRegister(),target);continue;
                }
                if(mn.equals("rets")){require(!returns.isEmpty()&&allowedReturns.contains(pc),"unexpected RETS");e.writeRegister(e.getPCRegister(),returns.pop());continue;}
                boolean ext=mn.equals("extp");if(ext){if((b[0]&255)==0xdc)page=e.readRegister("r"+(b[1]&15)).longValue()&1023;else if((b[0]&255)==0xd7)page=(b[2]&255)|((b[3]&255)<<8);else throw new Exception("EXTP");left=((b[1]>>4)&3)+1;}
                if(!e.step(monitor))throw new Exception(e.getLastError());if(!ext&&left>0)left--;long r0=e.readRegister("r0").longValue();require(r0>=0x9f80&&r0<=0xa080,"stack bounds");
            }throw new Exception("native step budget");
        }
        class Translate extends BreakCallBack{int a,b;Translate(int a,int b){this.a=a;this.b=b;}public boolean pcodeCallback(PcodeOpRaw op){MemoryState s=emulate.getMemoryState();long off=(s.getValue(op.getInput(a))+(b>=0?s.getValue(op.getInput(b)):0))&65535;s.setValue(op.getOutput(),left>0?(page<<14)|(off&0x3fff):physical(off));return true;}}
    }
    void put(byte[] bytes,int at,int value){bytes[at]=(byte)value;bytes[at+1]=(byte)(value>>8);}
    int get(byte[] bytes,int at){return(bytes[at]&255)|((bytes[at+1]&255)<<8);}
    String lastBytes3,lastBytes7;int lastSelected3,lastSelected7;
    void report(Machine m)throws Exception{
        for(int mode:new int[]{3,7}){
            byte[] expected=m.e.readMemory(toAddr(0xf0000),0x8000);for(int j=0;j<22;j++)put(expected,R(0x1284)+2*j,0xffff);
            int n=expected[R(0x2923)]&255,selected=0;require(n<=1,"unexpected cache count");
            if(n==1){int at=R(0x2d0c),index=expected[at]&255;System.arraycopy(expected,at,expected,R(0x12b0),38);int flags=get(expected,at+4);boolean blocked=false;for(byte x:getBytes(toAddr(D(0xbc78a)),4))if((x&255)==index)blocked=true;
                if((flags&4)!=0&&(mode==3?(flags&2)!=0:(flags&2)==0&&!blocked)){int bits=get(expected,at+2),which=(bits&0x100)!=0?0:(bits&0x200)!=0?1:(bits&0x400)!=0?2:3;byte[] raw=getBytes(toAddr(D(0xbc2fc)+8*index+2*which),2);put(expected,R(0x1284),(raw[0]&255)|((raw[1]&255)<<8));selected=1;}
            }
            m.e.writeRegister("r12",mode);m.run(v("reply"),v("reply_end")-2);require((m.e.readRegister("r4").intValue()&255)==selected&&Arrays.equals(expected,m.e.readMemory(toAddr(0xf0000),0x8000)),"report selection");
            for(int j=0;j<3;j++){int value=get(expected,R(0x1284)+2*j);expected[R(0x1301)+2*j]=(byte)(value==0xffff?0:value>>8);expected[R(0x1302)+2*j]=(byte)(value==0xffff?0:value);if(value!=0xffff)put(expected,R(0x12d6),value);}
            m.e.writeRegister("r12",(int)D(0x9284));m.e.writeRegister("r13",(int)D(0x9300));m.run(v("serializer"),v("serializer_end")-2);require(Arrays.equals(expected,m.e.readMemory(toAddr(0xf0000),0x8000)),"native serialization");StringBuilder bytes=new StringBuilder();for(byte value:m.e.readMemory(toAddr(D(0xf1301)),6))bytes.append(String.format("%02x",value&255));if(mode==3){lastBytes3=bytes.toString();lastSelected3=selected;}else{lastBytes7=bytes.toString();lastSelected7=selected;}
        }
    }
    int scenarios,visits,totalDispatch,totalActivate;
    void scenario(String name,int cached,int live,int source,int serviceGate)throws Exception{
        boolean oldHistory=name.equals("old_history_inactive"),oneSided=name.equals("one_sided_history");int thermal=name.equals("cold_thermal50")?50:0,gate5=oldHistory?0:1;
        Machine m=new Machine();try{
            int count=0,flag=oneSided?1:0,history=oldHistory?3:oneSided?1:0,scan=oldHistory?5:0;int expectedWord=live,expectedN=cached<0?0:1,firstDispatcher=-1,firstActivation=-1;
            m.octet(v("history"),history);m.octet(v("scan_count"),scan);m.octet(v("app_counter"),count);m.word(v("flag_word"),(0xa55a&~((1<<v("flag0"))|(1<<v("flag1"))))|(flag<<v("flag0")));m.word(0xfd64,(0xa15a&~(1<<v("lock_bit")))|(serviceGate<<v("lock_bit")));m.octet(v("class_source"),source);m.word(v("state33"),live);
            m.octet(D(0xf2923),expectedN);if(cached>=0){m.octet(D(0xf2d0c),33);m.word(D(0xf2d0c)+2,0);m.word(D(0xf2d0c)+4,(cached<<8)|6);m.octet(D(0xf2d0c)+6,2);m.octet(D(0xf2d0c)+8,2);}
            for(int visit=1;visit<=10;visit++){
                m.octet(v("app_state"),(m.octet(v("app_state"))&~0x80));long g5=v("gate5_state");m.octet(g5,(m.octet(g5)&~0x20)|(gate5<<5));if(v("extra_state")!=0)m.octet(v("extra_state"),m.octet(v("extra_state"))&~8);m.word(v("gate_word"),0);m.octet(v("thermal"),thermal);
                byte[] before=m.e.readMemory(toAddr(0xf0000),0x8000),romBefore=m.e.readMemory(toAddr(0),0xd0000);int oldCount=count,oldFlag=flag;
                boolean active=gate5!=0&&((m.octet(v("selector_ROM"))&1)==0||thermal<m.octet(v("thermal_threshold")));
                if(!active){count=0;flag=0;}else if(count<m.octet(v("counter_threshold")))count++;else flag=1;
                history|=flag!=0?1:2;boolean calls=false;if((history&3)==3){if(scan<5)scan++;else calls=true;}else scan=0;
                expectedArgument=expectedWord|0x6002;boolean activates=calls&&(expectedWord&1)!=0&&(expectedWord&0x1000)==0;dispatches=0;activations=0;
                m.run(v("app_start"),v("app_end"));m.run(v("history_start"),v("history_end"));
                require(dispatches==(calls?1:0)&&activations==(activates?1:0),"dispatch/activation predicate "+name+" visit="+visit);totalDispatch+=dispatches;totalActivate+=activations;
                if(calls){if(firstDispatcher<0)firstDispatcher=visit;expectedWord=(int)expectedArgument;if(activates&&firstActivation<0)firstActivation=visit;if(activates&&serviceGate!=0){expectedWord|=0x1000;expectedN=1;}}
                require(m.octet(v("app_counter"))==count&&m.octet(v("history"))==history&&m.octet(v("scan_count"))==scan,"independent app/history counters "+name+" visit="+visit);
                int mask=(1<<v("flag0"))|(1<<v("flag1"));int expectedFlags=(0xa55a&~mask)|(flag<<v("flag0"))|((active&&flag==0?1:0)<<v("flag1"));require(m.word(v("flag_word"))==expectedFlags,"own FD52 flags");require(m.word(v("state33"))==expectedWord&&m.octet(D(0xf2923))==expectedN,"state/cache existence "+name+" visit="+visit);
                if(expectedN==1){require(m.octet(D(0xf2d0c))==33,"cached index33");if(activates&&serviceGate!=0){int actualClass=m.word(D(0xf2d0c)+4)>>8;require(actualClass==(cached<0?3:cached),"cached class preserved");int expectedCounter=cached<0?3-(source==1?1:0):2-(source==1?1:0);require(m.octet(D(0xf2d0c)+6)==expectedCounter,"factory class33 counter");}}
                Set<Integer> allowed=new HashSet<>();for(long address:new long[]{v("app_state"),v("app_counter"),v("history"),v("scan_count"),D(0xf2923),D(0xf2922),D(0xf1255)})allowed.add((int)(address-0xf0000));for(int j=0;j<2;j++)allowed.add((int)(v("state33")-0xf0000)+j);for(int j=0;j<38;j++)allowed.add(R(0x2d0c)+j);
                byte[] after=m.e.readMemory(toAddr(0xf0000),0x8000);for(int j=0;j<after.length;j++)require(after[j]==before[j]||allowed.contains(j),"unrelated RAM write "+Integer.toHexString(j));
                report(m);require(m.e.readRegister("r0").intValue()==0xa000,"caller r0 restored");require(m.word(0xfd64)==((0xa15a&~(1<<v("lock_bit")))|(serviceGate<<v("lock_bit"))),"service-gate word preserved");int[]dp={0x2e,0x2f,0x3c,3};for(int j=0;j<4;j++)require(m.word(0xfe00+2*j)==dp[j],"DPP exit");
                byte[] romAfter=m.e.readMemory(toAddr(0),0xd0000);for(int j=0;j<romAfter.length;j++)if(!(j>=0x9f80&&j<0xa080)&&!(j>=0xfd00&&j<0x10000))require(romAfter[j]==romBefore[j],"Emulator ROM write "+Integer.toHexString(j));visits++;
            }
            StringBuilder bytes=new StringBuilder();for(byte b:m.e.readMemory(toAddr(D(0xf1301)),6))bytes.append(String.format("%02x",b&255));println("CASE variant="+variant+" name="+name+" cached="+cached+" live="+live+" source="+source+" gate="+serviceGate+" firstDispatch="+firstDispatcher+" firstActivation="+firstActivation+" finalState="+Integer.toHexString(expectedWord)+" cacheN="+expectedN+" selected3="+lastSelected3+" bytes3="+lastBytes3+" selected7="+lastSelected7+" bytes7="+lastBytes7);scenarios++;
        }finally{m.e.dispose();}
    }
    public void run()throws Exception{
        String[]args=getScriptArgs();if(!args[0].equals("native")){if(args[0].equals("local")){for(int i=1;i<args.length;i+=2){long a=Long.decode(args[i+1]);clearListing(toAddr(a),toAddr(a+0x4000));measure(args[i],a);queue.clear();}return;}for(int i=1;i<args.length;i+=2){long a=Long.decode(args[i+1]);if(measured.add(a))measure(args[i],a);}while(!queue.isEmpty()){long a=queue.remove();if(!measured.add(a))continue;measure("callee_"+Long.toHexString(a),a);}return;}
        software=args[1];for(String pair:args[2].split(",")){String[]kv=pair.split(":");cfg.put(kv[0],Long.parseLong(kv[1],16));}classesPatch=args[3];fullPatch=args[4];expectedSHA=args[5];for(String pair:args[6].split(",")){String[]kv=pair.split(":");dataMap.put(Long.parseLong(kv[0],16),Long.parseLong(kv[1],16));}
        byte[]program=getBytes(toAddr(0),0xd0000);StringBuilder hash=new StringBuilder();for(byte b:java.security.MessageDigest.getInstance("SHA-256").digest(program))hash.append(String.format("%02x",b&255));require(hash.toString().equals(expectedSHA),"factory hash");prepare();
        for(variant=0;variant<3;variant++){
            for(String name:new String[]{"cold_active_thermal0","cold_thermal50","old_history_inactive","one_sided_history"}){
                for(int cached:new int[]{-1,0,3})for(int source:new int[]{0,1})scenario(name,cached,1,source,1);
                scenario(name,-1,0,0,1);
            }scenario("cold_active_thermal0",-1,1,0,0);
        }
        require(Arrays.equals(program,getBytes(toAddr(0),0xd0000)),"source program changed");println("RESULT scenarios="+scenarios+" visits="+visits+" dispatcher_calls="+totalDispatch+" activation_calls="+totalActivate+" passed software="+software);
    }
}
