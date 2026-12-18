/* Two own firmware class/cache/hold/serialized-result compositions.
 * Adapted from the repository's measured EQ16 native probes; explicit bridges.
 * No hardware, transport, physical DK2-off or runtime caller claim.
 * @category opencalib
 */
import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.memstate.MemoryState;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.address.Address;
import java.util.*;
public class Probe797Dk2Cache extends GhidraScript {
    private void measure(String role,long start)throws Exception{
        ArrayDeque<Long> pending=new ArrayDeque<>();pending.add(start);TreeMap<Long,Instruction> seen=new TreeMap<>();long end=start;HashSet<Long> returns=new HashSet<>();
        while(!pending.isEmpty()){
            long pc=pending.remove();if(seen.containsKey(pc))continue;
            if(pc<start || pc>=start+0x4000)throw new Exception("function flow outside bound "+role+" "+Long.toHexString(pc));
            Address address=toAddr(pc);if(getInstructionAt(address)==null)disassemble(address);Instruction i=getInstructionAt(address);if(i==null)throw new Exception("function decode "+role);seen.put(pc,i);end=Math.max(end,pc+i.getLength());
            if(i.getMnemonicString().equalsIgnoreCase("rets")){returns.add(pc);continue;}
            Address[] flows=i.getFlows();if(i.getFlowType().isCall()){
                if(flows.length==0)throw new Exception("indirect call in measured caller");
                for(Address target:flows){println("FUNCTION_CALL "+role+" "+Long.toHexString(pc)+" "+Long.toHexString(target.getOffset()));if(!measured.contains(target.getOffset()))queue.add(target.getOffset());}
            }else{for(Address target:flows)pending.add(target.getOffset());if(i.getFlowType().isJump() && flows.length==0)throw new Exception("indirect jump in measured function");}
            Address fall=i.getFallThrough();if(fall!=null)pending.add(fall.getOffset());
        }
        if(returns.isEmpty())throw new Exception("no measured returns "+role);
        for(Instruction i:seen.values()){StringBuilder bytes=new StringBuilder();for(byte value:i.getBytes())bytes.append(String.format("%02x",value&255));println("CODE "+role+" "+Long.toHexString(i.getAddress().getOffset())+" "+bytes+" "+i);}
        println("FUNCTION "+role+" "+Long.toHexString(start)+" "+Long.toHexString(end)+" "+seen.size()+" "+returns.size());
    }
    Set<Long> measured=new HashSet<>();ArrayDeque<Long> queue=new ArrayDeque<>();
    ArrayList<long[]> codeRanges=new ArrayList<>();Map<Long,Long> dataMap=new HashMap<>();String indicesCSV,classesPatch,fullPatch;int currentVariant,lockBit,totalScenarios;boolean factoryOnly;String software;
    long C(long old){for(long[] range:codeRanges)if(old>=range[0]&&old<range[1])return range[2]+old-range[0];return old;}
    int R(int old){return (int)D(0xf0000L+old)-0xf0000;}
    long D(long old){return dataMap.getOrDefault(old,old);}
    int lockValue(int gate){return (0xa15a&~(1<<lockBit))|(gate<<lockBit);}
    void seedLock(EmulatorHelper e,int gate){int v=lockValue(gate);e.writeMemory(toAddr(0xfd64),new byte[]{(byte)v,(byte)(v>>8)});}
    void patch(EmulatorHelper e){if(currentVariant==0)return;String selected=currentVariant==1?classesPatch:fullPatch;for(String edit:selected.split(",")){String[] kv=edit.split(":");e.writeMemory(toAddr(Long.parseLong(kv[0],16)),new byte[]{(byte)Integer.parseInt(kv[1],16)});}}
    public void run()throws Exception{
        String[] args=getScriptArgs();if(args[0].equals("measure")){for(int i=1;i<args.length;i+=2){long a=Long.decode(args[i+1]);if(measured.add(a))measure(args[i],a);}while(!queue.isEmpty()){long a=queue.remove();if(!measured.add(a))continue;if(measured.size()>48)throw new Exception("callgraph budget");measure("callee_"+Long.toHexString(a),a);}println("RESULT "+measured.size()+" full routines measured");return;}
        software=args[1];indicesCSV=args[2];classesPatch=args[3];fullPatch=args[4];for(String encoded:args[5].split(",")){String[]v=encoded.split(":");codeRanges.add(new long[]{Long.parseLong(v[0],16),Long.parseLong(v[1],16),Long.parseLong(v[2],16)});}for(String encoded:args[6].split(",")){String[]v=encoded.split(":");dataMap.put(Long.parseLong(v[0],16),Long.parseLong(v[1],16));}lockBit=Integer.parseInt(args[7]);factoryOnly=args.length>9&&args[9].equals("factory");
        byte[] before=getBytes(toAddr(0),0xd0000);StringBuilder digest=new StringBuilder();for(byte v:java.security.MessageDigest.getInstance("SHA-256").digest(before))digest.append(String.format("%02x",v&255));if(!digest.toString().equals(args[8]))throw new Exception("factory program hash differs");
        for(currentVariant=0;currentVariant<3;currentVariant++){
            new Capacity().run();new Update().run();if(!factoryOnly){new Hold().run();if(currentVariant>0)new ClassZero().run();}
            println("VARIANT "+currentVariant+" completed");
        }
        if(!Arrays.equals(before,getBytes(toAddr(0),0xd0000)))throw new Exception("source program modified");
        println("RESULT "+totalScenarios+" two-image-profile DK2 cache scenarios passed; software="+software);
    }
    class Capacity {

    private EmulatorHelper active;

    private int left;private long page;
    private long physical(long a){if(a>=0xfe00 || (a>=0x9fe0 && a<=0xa03f))return a;int p=word(active.readMemory(toAddr(0xfe00+2*((int)a>>14)),2),0)&0x3ff;return ((long)p<<14)|(a&0x3fff);}
    private int word(byte[] a,int p){return (a[p]&255)|((a[p+1]&255)<<8);}
    private void put(byte[] a,int p,int v){a[p]=(byte)v;a[p+1]=(byte)(v>>8);}
    private void execute(EmulatorHelper e,long stop)throws Exception{
        ArrayDeque<Long> returns=new ArrayDeque<>();int steps=0;
        while(e.getExecutionAddress().getOffset()!=stop && steps++<16000){
            long pc=e.getExecutionAddress().getOffset();if(getInstructionAt(e.getExecutionAddress())==null)disassemble(e.getExecutionAddress());
            Instruction i=getInstructionAt(e.getExecutionAddress());if(i==null)throw new Exception("decode");
            if(i.getMnemonicString().equalsIgnoreCase("calls")){
                long target,ret;
                if(pc==C(0x4491e)){target=C(0x4565e);ret=C(0x44922);}
                else if(pc==C(0x44b82)){target=C(0x4571a);ret=C(0x44b86);}
                else if(pc==C(0x45798)){target=C(0x447f8);ret=C(0x4579c);}
                else if(pc==C(0x457d4)){target=C(0x447f8);ret=C(0x457d8);}
                else if(pc==C(0x44846)){target=C(0x4456e);ret=C(0x4484a);}
                else if(pc==C(0x44938)){target=C(0xdf4);ret=C(0x4493c);}
                else if(pc==C(0x44940)){target=C(0xaaf0e);ret=C(0x44944);}
                else if(pc==C(0x4494c)){target=C(0x444e8);ret=C(0x44950);}
                else if(pc==C(0x444f6)){target=C(0xaa418);ret=C(0x444fa);}
                else if(pc==C(0x44506)){target=C(0x44420);ret=C(0x4450a);}
                else if(pc==C(0x44b6a)){target=C(0x44418);ret=C(0x44b6e);}
                else if(pc==C(0x44d1e)){target=C(0x44894);ret=C(0x44d22);}
                else if(pc==C(0x46404)){target=C(0x45edc);ret=C(0x46408);}
                else if(pc==C(0x45f02)){target=C(0xd18);ret=C(0x45f06);}
                else if(pc==C(0x464ce)){target=C(0xabc0c);ret=C(0x464d2);}
                else throw new Exception("unexpected CALL "+Long.toHexString(pc));
                byte[] b=i.getBytes();long encoded=((b[1]&255)<<16)|(b[2]&255)|((b[3]&255)<<8);
                if(encoded!=target)throw new Exception("CALL target changed");returns.push(ret);e.writeRegister(e.getPCRegister(),target);continue;
            }
            if(i.getMnemonicString().equalsIgnoreCase("rets")){
                if(returns.isEmpty() || !(pc==C(0x45ee6) || pc==C(0x45f08) || pc==C(0xd20) || pc==C(0xabc2a) || pc==C(0x4489a) || pc==C(0xe02) || pc==C(0xaafea) || pc==C(0x4452c) || pc==C(0xaa42c) || pc==C(0x444e6) || pc==C(0x4441a) || pc==C(0x45718) || pc==C(0x457dc) || pc==C(0x44892) || pc==C(0x447f6)))throw new Exception("unexpected RETS");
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
        patch(e);e.writeRegister(e.getPCRegister(),C(0x463d0));e.writeRegister("r0",0xa000);return e;
    }
    private int localSource;
    private int read(byte[] ram,long at)throws Exception{if(at==D(0xf8a0))return localSource;if(at==D(0xf85c))return localSource^0x3c;if(at==D(0xf85d))return localSource^0xc3;if(at>=0xf0000 && at<0xf8000)return ram[(int)(at-0xf0000)]&255;return getByte(toAddr(at))&255;}
    private int romWord(long at)throws Exception{return word(getBytes(toAddr(at),2),0);}
    private int indirect(byte[] ram,long table)throws Exception{return read(ram,((long)romWord(table+2)<<14)|(romWord(table)&0x3fff));}
    private void snapshot(byte[] ram,int dest,int index)throws Exception{
        int stamp=word(ram,R(0x3084));ram[dest]=(byte)(stamp>>8);ram[dest+1]=(byte)stamp;
        for(int j=0;j<2;j++){int selector=getByte(toAddr(D(0xb9a3d)+2*index+j))&255;
            long table=selector<100?(selector<(getByte(toAddr(D(0xbc71a)))&255)?D(0xbc60e)+4*selector:D(0xbc60e)):(selector<100+(getByte(toAddr(D(0xbc5fe)))&255)?D(0xbc466)+4*selector:D(0xbc60e));
            ram[dest+2+j]=(byte)indirect(ram,table);
        }
        for(int j=4;j<16;j++)ram[dest+j]=(byte)255;
    }
    public void run()throws Exception{
        String[] encoded=indicesCSV.split(",");int[] indices=new int[encoded.length];for(int i=0;i<indices.length;i++)indices[i]=Integer.parseInt(encoded[i]);int cases=0;
        for(int index:indices)for(int cl:new int[]{currentVariant==0?3:0})for(int victim:new int[]{-1,0,9,18})for(int argument:new int[]{0,0x703})for(int pattern=0;pattern<3;pattern++){
            EmulatorHelper e=fresh();try{
                byte[] ram=new byte[0x8000];for(int j=0;j<ram.length;j++)ram[j]=(byte)(pattern==0?0:pattern==1?255:j*73+19);
                ram[R(0x2923)]=19;ram[R(0x2922)]=(byte)0xff;
                for(int slot=0;slot<19;slot++){int filler=slot+1;if(filler>=index)filler++;ram[R(0x2d0c)+38*slot]=(byte)filler;put(ram,R(0x2d10)+38*slot,slot==victim?2:6);}
                int source=0,alternate=factoryOnly?1:0;
                // Prevent unrelated injected source patterns from deciding the class source gate.
                int sourceSelector=getByte(toAddr(D(0xb55d4)+14*cl+1))&255;long sourceLogical=romWord(D(0xbc600)+2*sourceSelector);ram[(int)(physical(sourceLogical)-0xf0000)]=(byte)source;
                localSource=pattern==0?0:pattern==1?255:0xa5;
                byte[] expected=ram.clone();int at=R(0x2d0c)+19*38;
                if(cl!=0)expected[R(0x1255)]=(byte)(victim<0?20:victim);
                if(cl!=0 && victim>=0){
                    expected[at]=0;expected[R(0x2923)]=20;
                    for(int j=0;j<11;j++){long table=j<6?D(0xbc612)+4*j:j<9?D(0xbc60e):D(0xbc636)+4*(j-9);expected[at+9+j]=(byte)indirect(expected,table);}
                    snapshot(expected,at+20,index);
                    put(expected,at+4,(word(expected,at+4)&255)|(cl<<8));
                    put(expected,R(0x3004)+2*index,word(expected,R(0x3004)+2*index)|0x1000);
                    byte[] rule=getBytes(toAddr(D(0xb55d4)+14*cl),14);
                    int count=rule[alternate==0?2:3]&255;
                    if(source==1 && (argument&2)!=0 && count>0)count--;
                    expected[at+6]=(byte)count;expected[at+7]=rule[5];
                    put(expected,at+2,(argument&0xfff)|((argument&0xf00)<<4));
                    int flags=word(expected,at+4);
                    if(count==0){flags|=3;if(rule[0]!=0)flags|=8;else flags&=~8;if((rule[0]&255)==2)flags|=16;else flags&=~16;flags&=~32;}
                    else flags&=~59;
                    flags=(flags&~4)|((rule[6]&255)==1?4:0);flags=(flags&~64)|((rule[13]&255)==1?64:0);put(expected,at+4,flags);
                    expected[at+8]=(flags&1)!=0?rule[11]:rule[8];expected[at+36]=1;expected[at+1]=0;expected[at]=(byte)index;
                    int removed=expected[R(0x2d0c)+38*victim]&255;put(expected,R(0x3004)+2*removed,word(expected,R(0x3004)+2*removed)&~0x1000);
                    for(int slot=victim;slot<19;slot++)System.arraycopy(expected,R(0x2d0c)+38*(slot+1),expected,R(0x2d0c)+38*slot,38);
                    Arrays.fill(expected,R(0x2d0c)+19*38,R(0x2d0c)+20*38,(byte)0);expected[R(0x2923)]=19;
                }
                expected[R(0x2922)]=(byte)index;
                e.writeMemory(toAddr(D(0xf85c)),new byte[]{(byte)(localSource^0x3c),(byte)(localSource^0xc3)});e.writeMemory(toAddr(D(0xf8a0)),new byte[]{(byte)localSource});e.writeMemory(toAddr(0xf0000),ram);e.writeMemory(toAddr(D(0xb99fe)+index),new byte[]{(byte)cl});e.writeMemory(toAddr(D(0xb9afa)),new byte[]{(byte)alternate});seedLock(e,1);
                e.writeRegister(e.getPCRegister(),C(0x448aa));e.writeRegister("r12",index);e.writeRegister("r6",0x1234);e.writeRegister("r7",0x5678);e.writeRegister("r8",0xabcd);e.writeRegister("r9",0x4321);
                // Caller argument is at original r0; the helper's local +14 resolves here.
                e.writeMemory(toAddr(0xa000),new byte[]{(byte)argument,(byte)(argument>>8)});
                execute(e,C(0x44d32));
                byte[] actual=e.readMemory(toAddr(0xf0000),0x8000);
                if(!Arrays.equals(actual,expected)){int bad=0;while(bad<actual.length && actual[bad]==expected[bad])bad++;throw new Exception("create mismatch index="+index+" class="+cl+" arg="+argument+" src="+source+" alt="+alternate+" pattern="+pattern+" at="+Integer.toHexString(bad)+" got="+(actual[bad]&255)+" expected="+(expected[bad]&255));}
                if(e.readRegister("r4").intValue()!=1 || e.readRegister("r0").intValue()!=0xa000 || e.readRegister("r6").intValue()!=0x1234 || e.readRegister("r7").intValue()!=0x5678 || e.readRegister("r8").intValue()!=0xabcd || e.readRegister("r9").intValue()!=0x4321 || word(e.readMemory(toAddr(0xfd64),2),0)!=lockValue(1))throw new Exception("create registers/flag mismatch");
                if((e.readMemory(toAddr(D(0xf85c)),1)[0]&255)!=(localSource^0x3c) || (e.readMemory(toAddr(D(0xf85d)),1)[0]&255)!=(localSource^0xc3) || (e.readMemory(toAddr(D(0xf8a0)),1)[0]&255)!=localSource || (e.readMemory(toAddr(D(0xb99fe)+index),1)[0]&255)!=cl || (e.readMemory(toAddr(D(0xb9afa)),1)[0]&255)!=alternate)throw new Exception("creation input changed");
                cases++;
            }finally{e.dispose();}
        }
        totalScenarios+=cases;println("MODULE Capacity variant="+currentVariant+" cases="+cases);
    }
    private class Translate extends BreakCallBack{private int a,b;Translate(int a,int b){this.a=a;this.b=b;}@Override public boolean pcodeCallback(PcodeOpRaw op){MemoryState s=emulate.getMemoryState();long off=(s.getValue(op.getInput(a))+(b<0?0:s.getValue(op.getInput(b))))&0xffff;s.setValue(op.getOutput(),left>0?(page<<14)|(off&0x3fff):physical(off));return true;}}

    }
    class Update {

    private EmulatorHelper active;

    private int left;private long page;
    private long physical(long a){if(a>=0xfe00 || (a>=0x9fe0 && a<=0xa03f))return a;int p=word(active.readMemory(toAddr(0xfe00+2*((int)a>>14)),2),0)&0x3ff;return ((long)p<<14)|(a&0x3fff);}
    private int word(byte[] a,int p){return (a[p]&255)|((a[p+1]&255)<<8);}
    private void put(byte[] a,int p,int v){a[p]=(byte)v;a[p+1]=(byte)(v>>8);}
    private void execute(EmulatorHelper e,long stop)throws Exception{
        ArrayDeque<Long> returns=new ArrayDeque<>();int steps=0;
        while(e.getExecutionAddress().getOffset()!=stop && steps++<16000){
            long pc=e.getExecutionAddress().getOffset();if(getInstructionAt(e.getExecutionAddress())==null)disassemble(e.getExecutionAddress());
            Instruction i=getInstructionAt(e.getExecutionAddress());if(i==null)throw new Exception("decode");
            if(i.getMnemonicString().equalsIgnoreCase("calls")){
                long target,ret;
                if(pc==C(0x44bf6)){target=C(0x4452e);ret=C(0x44bfa);}
                else if(pc==C(0x44550)){target=C(0xaa418);ret=C(0x44554);}
                else if(pc==C(0x44564)){target=C(0x44420);ret=C(0x44568);}
                else if(pc==C(0x44cfe)){target=C(0x4441c);ret=C(0x44d02);}
                else if(pc==C(0x44938)){target=C(0xdf4);ret=C(0x4493c);}
                else if(pc==C(0x44940)){target=C(0xaaf0e);ret=C(0x44944);}
                else if(pc==C(0x4494c)){target=C(0x444e8);ret=C(0x44950);}
                else if(pc==C(0x444f6)){target=C(0xaa418);ret=C(0x444fa);}
                else if(pc==C(0x44506)){target=C(0x44420);ret=C(0x4450a);}
                else if(pc==C(0x44b6a)){target=C(0x44418);ret=C(0x44b6e);}
                else if(pc==C(0x44d1e)){target=C(0x44894);ret=C(0x44d22);}
                else if(pc==C(0x46404)){target=C(0x45edc);ret=C(0x46408);}
                else if(pc==C(0x45f02)){target=C(0xd18);ret=C(0x45f06);}
                else if(pc==C(0x464ce)){target=C(0xabc0c);ret=C(0x464d2);}
                else throw new Exception("unexpected CALL "+Long.toHexString(pc));
                byte[] b=i.getBytes();long encoded=((b[1]&255)<<16)|(b[2]&255)|((b[3]&255)<<8);
                if(encoded!=target)throw new Exception("CALL target changed");returns.push(ret);e.writeRegister(e.getPCRegister(),target);continue;
            }
            if(i.getMnemonicString().equalsIgnoreCase("rets")){
                if(returns.isEmpty() || !(pc==C(0x45ee6) || pc==C(0x45f08) || pc==C(0xd20) || pc==C(0xabc2a) || pc==C(0x4489a) || pc==C(0xe02) || pc==C(0xaafea) || pc==C(0x4452c) || pc==C(0xaa42c) || pc==C(0x444e6) || pc==C(0x4441a) || pc==C(0x4456c) || pc==C(0x4441e)))throw new Exception("unexpected RETS");
                e.writeRegister(e.getPCRegister(),returns.pop());continue;
            }
            byte[] op=i.getBytes();boolean extp=i.getMnemonicString().equalsIgnoreCase("extp");
            if(extp){if((op[0]&255)!=0xdc)throw new Exception("unexpected EXTP");page=e.readRegister("r"+(op[1]&15)).longValue()&0x3ff;left=((op[1]>>4)&3)+1;if(page!=3 && page!=0x2d && page!=0x3c && page!=0x3d)throw new Exception("unexpected page "+Long.toHexString(page)+" pc="+Long.toHexString(pc));}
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
        patch(e);e.writeRegister(e.getPCRegister(),C(0x463d0));e.writeRegister("r0",0xa000);return e;
    }
    private int localSource;
    private int read(byte[] ram,long at)throws Exception{if(at==D(0xf8a0))return localSource;if(at==D(0xf85c))return localSource^0x3c;if(at==D(0xf85d))return localSource^0xc3;if(at>=0xf0000 && at<0xf8000)return ram[(int)(at-0xf0000)]&255;return getByte(toAddr(at))&255;}
    private int romWord(long at)throws Exception{return word(getBytes(toAddr(at),2),0);}
    private int indirect(byte[] ram,long table)throws Exception{return read(ram,((long)romWord(table+2)<<14)|(romWord(table)&0x3fff));}
    private void snapshot(byte[] ram,int dest,int index)throws Exception{
        int stamp=word(ram,R(0x3084));ram[dest]=(byte)(stamp>>8);ram[dest+1]=(byte)stamp;
        for(int j=0;j<2;j++){int selector=getByte(toAddr(D(0xb9a3d)+2*index+j))&255;
            long table=selector<100?(selector<(getByte(toAddr(D(0xbc71a)))&255)?D(0xbc60e)+4*selector:D(0xbc60e)):(selector<100+(getByte(toAddr(D(0xbc5fe)))&255)?D(0xbc466)+4*selector:D(0xbc60e));
            ram[dest+2+j]=(byte)indirect(ram,table);
        }
        for(int j=4;j<16;j++)ram[dest+j]=(byte)255;
    }
    public void run()throws Exception{
        String[] encoded=indicesCSV.split(",");int[] indices=new int[encoded.length];for(int i=0;i<indices.length;i++)indices[i]=Integer.parseInt(encoded[i]);int cases=0;
        for(int index:indices)for(int cl:new int[]{currentVariant==0?3:0})for(int oldState=0;oldState<2;oldState++)for(int count:new int[]{0,1,2,255})for(int source=0;source<2;source++)for(int argument:new int[]{0,0x703})for(int pattern=0;pattern<3;pattern++){
            EmulatorHelper e=fresh();try{
                byte[] ram=new byte[0x8000];for(int j=0;j<ram.length;j++)ram[j]=(byte)(pattern==0?0:pattern==1?255:j*73+19);
                int at=R(0x2d0c);ram[R(0x2923)]=1;ram[R(0x2922)]=(byte)255;ram[at]=(byte)index;put(ram,at+2,0xa500|oldState);ram[at+6]=(byte)count;ram[at+36]=(byte)(pattern==0?0:pattern==1?3:255);
                int sourceSelector=getByte(toAddr(D(0xb55d4)+14*cl+1))&255;long sourceLogical=romWord(D(0xbc600)+2*sourceSelector);ram[(int)(physical(sourceLogical)-0xf0000)]=(byte)source;
                localSource=pattern==0?0:pattern==1?255:0xa5;byte[] expected=ram.clone();
                if(cl!=0){
                    put(expected,R(0x3004)+2*index,word(expected,R(0x3004)+2*index)|0x1000);
                    if(oldState==0){
                        byte[] rule=getBytes(toAddr(D(0xb55d4)+14*cl),14);int flags=word(expected,at+4);flags=(flags&~4)|((rule[6]&255)==1?4:0);put(expected,at+4,flags);
                        int oldSnapshots=expected[at+36]&255,stamp=word(expected,R(0x3084)),dest=at+20+4*Math.min(oldSnapshots,3);expected[dest]=(byte)(stamp>>8);expected[dest+1]=(byte)stamp;
                        for(int j=0;j<2;j++){int selector=getByte(toAddr(D(0xb9a3d)+2*index+j))&255;long table=selector<100?(selector<(getByte(toAddr(D(0xbc71a)))&255)?D(0xbc60e)+4*selector:D(0xbc60e)):(selector<100+(getByte(toAddr(D(0xbc5fe)))&255)?D(0xbc466)+4*selector:D(0xbc60e));expected[dest+2+j]=(byte)indirect(expected,table);}
                        int next=count;if(source==1 && (argument&2)!=0 && next>0)next--;expected[at+6]=(byte)next;expected[at+7]=rule[5];put(expected,at+2,0xa000|(argument&0xfff));
                        if(next==0){flags|=3;if(rule[0]!=0)flags|=8;if((rule[0]&255)==2)flags|=16;}
                        expected[at+8]=(flags&1)!=0?rule[11]:rule[8];expected[at+36]=(byte)Math.min(oldSnapshots+1,255);put(expected,at+4,flags|32);
                    }
                }
                expected[R(0x2922)]=(byte)index;
                e.writeMemory(toAddr(D(0xf85c)),new byte[]{(byte)(localSource^0x3c),(byte)(localSource^0xc3)});e.writeMemory(toAddr(D(0xf8a0)),new byte[]{(byte)localSource});e.writeMemory(toAddr(0xf0000),ram);e.writeMemory(toAddr(D(0xb99fe)+index),new byte[]{(byte)cl});e.writeMemory(toAddr(D(0xb9afa)),new byte[]{(byte)(factoryOnly?1:0)});seedLock(e,1);
                e.writeRegister(e.getPCRegister(),C(0x448aa));e.writeRegister("r12",index);e.writeRegister("r6",0x1234);e.writeRegister("r7",0x5678);e.writeRegister("r8",0xabcd);e.writeRegister("r9",0x4321);e.writeMemory(toAddr(0xa000),new byte[]{(byte)argument,(byte)(argument>>8)});execute(e,C(0x44d32));
                byte[] actual=e.readMemory(toAddr(0xf0000),0x8000);
                if(!Arrays.equals(actual,expected)){int bad=0;while(bad<actual.length && actual[bad]==expected[bad])bad++;throw new Exception("update mismatch index="+index+" class="+cl+" oldState="+oldState+" count="+count+" source="+source+" arg="+argument+" pattern="+pattern+" at="+Integer.toHexString(bad)+" got="+(actual[bad]&255)+" expected="+(expected[bad]&255));}
                if(e.readRegister("r4").intValue()!=1 || e.readRegister("r0").intValue()!=0xa000 || e.readRegister("r6").intValue()!=0x1234 || e.readRegister("r7").intValue()!=0x5678 || e.readRegister("r8").intValue()!=0xabcd || e.readRegister("r9").intValue()!=0x4321 || word(e.readMemory(toAddr(0xfd64),2),0)!=lockValue(1))throw new Exception("update registers/flag mismatch");
                for(int mode:new int[]{3,7}){
                    for(int j=0;j<22;j++)put(expected,R(0x1284)+2*j,0xffff);
                    System.arraycopy(expected,at,expected,R(0x12b0),38);
                    boolean excluded=false;for(byte value:getBytes(toAddr(D(0xbc78a)),4))if((value&255)==index)excluded=true;
                    int status=word(expected,at+4);boolean selected=(status&4)!=0 && (mode==3?(status&2)!=0:(status&2)==0 && !excluded);
                    if(selected){int bits=word(expected,at+2),which=(bits&0x100)!=0?0:(bits&0x200)!=0?1:(bits&0x400)!=0?2:3;put(expected,R(0x1284),romWord(D(0xbc2fc)+8*index+2*which));}
                    e.writeRegister(e.getPCRegister(),C(0x463d0));e.writeRegister("r12",mode);execute(e,C(0x46560));
                    if(!Arrays.equals(e.readMemory(toAddr(0xf0000),0x8000),expected) || (e.readRegister("r4").intValue()&255)!=(selected?1:0))throw new Exception("created reply mismatch");
                    for(int j=0;j<3;j++){int value=word(expected,R(0x1284)+2*j);expected[R(0x1301)+2*j]=(byte)(value==0xffff?0:value>>8);expected[R(0x1302)+2*j]=(byte)(value==0xffff?0:value);if(value!=0xffff)put(expected,R(0x12d6),value);}
                    e.writeRegister(e.getPCRegister(),C(0x4658c));e.writeRegister("r12",(int)D(0x9284));e.writeRegister("r13",(int)D(0x9300));execute(e,C(0x4660c));
                    if(!Arrays.equals(e.readMemory(toAddr(0xf0000),0x8000),expected) || e.readRegister("r4").intValue()!=(int)D(0x928a) || e.readRegister("r0").intValue()!=0xa000)throw new Exception("created serializer mismatch");
                }
                if((e.readMemory(toAddr(D(0xf85c)),1)[0]&255)!=(localSource^0x3c) || (e.readMemory(toAddr(D(0xf85d)),1)[0]&255)!=(localSource^0xc3) || (e.readMemory(toAddr(D(0xf8a0)),1)[0]&255)!=localSource || (e.readMemory(toAddr(D(0xb99fe)+index),1)[0]&255)!=cl || (e.readMemory(toAddr(D(0xb9afa)),1)[0]&255)!=(factoryOnly?1:0))throw new Exception("creation input changed");
                cases++;
            }finally{e.dispose();}
        }
        totalScenarios+=cases;println("MODULE Update variant="+currentVariant+" cases="+cases);
    }
    private class Translate extends BreakCallBack{private int a,b;Translate(int a,int b){this.a=a;this.b=b;}@Override public boolean pcodeCallback(PcodeOpRaw op){MemoryState s=emulate.getMemoryState();long off=(s.getValue(op.getInput(a))+(b<0?0:s.getValue(op.getInput(b))))&0xffff;s.setValue(op.getOutput(),left>0?(page<<14)|(off&0x3fff):physical(off));return true;}}

    }
    class Hold {

    private int left;private long page;
    private EmulatorHelper active;
    private long physical(long a){if(a>=0xfe00 || (a>=0x9fe0 && a<=0xa03f))return a;int pg=word(active.readMemory(toAddr(0xfe00+2*(a>>14)),2),0)&0x3ff;return ((long)pg<<14)|(a&0x3fff);}
    private int word(byte[] a,int p){return (a[p]&255)|((a[p+1]&255)<<8);}
    private void put(byte[] a,int p,int v){a[p]=(byte)v;a[p+1]=(byte)(v>>8);}
    private void execute(EmulatorHelper e,long stop)throws Exception{
        ArrayDeque<Long> returns=new ArrayDeque<>();int steps=0;
        while(e.getExecutionAddress().getOffset()!=stop && steps++<100000){
            long pc=e.getExecutionAddress().getOffset();if(getInstructionAt(e.getExecutionAddress())==null)disassemble(e.getExecutionAddress());
            Instruction i=getInstructionAt(e.getExecutionAddress());if(i==null)throw new Exception("decode");
            if(i.getMnemonicString().equalsIgnoreCase("calls")){
                long target,ret;
                if(pc==C(0xa9c04)){target=C(0x45102);ret=C(0xa9c08);}
                else if(pc==C(0xa9fcc)){target=C(0x4441c);ret=C(0xa9fd0);}
                else if(pc==C(0xaa3ae)){target=C(0x4441c);ret=C(0xaa3b2);}
                else if(pc==0x44ef4){target=C(0x447f8);ret=0x44ef8;}
                else if(pc==C(0x44846)){target=C(0x4456e);ret=C(0x4484a);}
                else if(pc==0x44efe){target=C(0x4441c);ret=0x44f02;}
                else if(pc==0x44f1c){target=0x4489c;ret=0x44f20;}
                else if(pc==C(0x44bf6)){target=C(0x4452e);ret=C(0x44bfa);}
                else if(pc==C(0x44550)){target=C(0xaa418);ret=C(0x44554);}
                else if(pc==C(0x44564)){target=C(0x44420);ret=C(0x44568);}
                else if(pc==C(0x44cfe)){target=C(0x4441c);ret=C(0x44d02);}
                else if(pc==C(0x44938)){target=C(0xdf4);ret=C(0x4493c);}
                else if(pc==C(0x44940)){target=C(0xaaf0e);ret=C(0x44944);}
                else if(pc==C(0x4494c)){target=C(0x444e8);ret=C(0x44950);}
                else if(pc==C(0x444f6)){target=C(0xaa418);ret=C(0x444fa);}
                else if(pc==C(0x44506)){target=C(0x44420);ret=C(0x4450a);}
                else if(pc==C(0x44b6a)){target=C(0x44418);ret=C(0x44b6e);}
                else if(pc==C(0x44d1e)){target=C(0x44894);ret=C(0x44d22);}
                else if(pc==C(0x46404)){target=C(0x45edc);ret=C(0x46408);}
                else if(pc==C(0x45f02)){target=C(0xd18);ret=C(0x45f06);}
                else if(pc==C(0x464ce)){target=C(0xabc0c);ret=C(0x464d2);}
                else throw new Exception("unexpected CALL "+Long.toHexString(pc));
                byte[] b=i.getBytes();long encoded=((b[1]&255)<<16)|(b[2]&255)|((b[3]&255)<<8);
                if(encoded!=target)throw new Exception("CALL target changed");returns.push(ret);e.writeRegister(e.getPCRegister(),target);continue;
            }
            if(i.getMnemonicString().equalsIgnoreCase("rets")){
                if(returns.isEmpty() || !(pc==C(0x45ee6) || pc==C(0x45f08) || pc==C(0xd20) || pc==C(0xabc2a) || pc==C(0x4489a) || pc==C(0xe02) || pc==C(0xaafea) || pc==C(0x4452c) || pc==C(0xaa42c) || pc==C(0x444e6) || pc==C(0x4441a) || pc==C(0x4456c) || pc==C(0x4441e) || pc==C(0x44892) || pc==C(0x447f6) || pc==0x448a8 || pc==C(0x45104)))throw new Exception("unexpected RETS");
                e.writeRegister(e.getPCRegister(),returns.pop());continue;
            }
            byte[] op=i.getBytes();boolean extp=i.getMnemonicString().equalsIgnoreCase("extp");
            if(extp){if((op[0]&255)==0xdc)page=e.readRegister("r"+(op[1]&15)).longValue()&0x3ff;else if((op[0]&255)==0xd7)page=(op[2]&255)|((op[3]&255)<<8);else throw new Exception("unexpected EXTP");left=((op[1]>>4)&3)+1;if(page!=3 && page!=0x2d && page!=0x3c && page!=0x3d)throw new Exception("unexpected page "+Long.toHexString(page)+" pc="+Long.toHexString(pc));}
            if(!e.step(monitor))throw new Exception(e.getLastError());if(!extp && left>0)left--;
        }
        if(e.getExecutionAddress().getOffset()!=stop || !returns.isEmpty())throw new Exception("step limit/bridge");
    }
    private EmulatorHelper fresh(){
        left=0;page=0;EmulatorHelper e=new EmulatorHelper(currentProgram);active=e;active=e;e.registerCallOtherCallback("GetPagedOffset",new Translate(1,-1));e.registerCallOtherCallback("segment",new Translate(2,-1));e.registerCallOtherCallback("c166_reg_offset_addr",new Translate(1,2));
        e.registerCallOtherCallback("__nop",new BreakCallBack(){@Override public boolean pcodeCallback(PcodeOpRaw op){Instruction i=getInstructionAt(e.getExecutionAddress());if(i==null || !i.getMnemonicString().equalsIgnoreCase("nop"))throw new IllegalStateException("unexpected __nop");return true;}});
        e.writeRegister(e.getPCRegister(),0x258);
        try{execute(e,0x268);}catch(Exception x){e.dispose();throw new IllegalStateException(x);}
        int[] dpp={0x2e,0x2f,0x3c,3};for(int j=0;j<4;j++)if(word(e.readMemory(toAddr(0xfe00+2*j),2),0)!=dpp[j])throw new IllegalStateException("startup DPP mismatch");
        patch(e);e.writeRegister(e.getPCRegister(),C(0x463d0));e.writeRegister("r0",0xa000);return e;
    }
    private int localSource;
    private int read(byte[] ram,long at)throws Exception{if(at==D(0xf8a0))return localSource;if(at==D(0xf85c))return localSource^0x3c;if(at==D(0xf85d))return localSource^0xc3;if(at>=0xf0000 && at<0xf8000)return ram[(int)(at-0xf0000)]&255;return getByte(toAddr(at))&255;}
    private int romWord(long at)throws Exception{return word(getBytes(toAddr(at),2),0);}
    private int indirect(byte[] ram,long table)throws Exception{return read(ram,((long)romWord(table+2)<<14)|(romWord(table)&0x3fff));}
    private void snapshot(byte[] ram,int dest,int index)throws Exception{
        int stamp=word(ram,R(0x3084));ram[dest]=(byte)(stamp>>8);ram[dest+1]=(byte)stamp;
        for(int j=0;j<2;j++){int selector=getByte(toAddr(D(0xb9a3d)+2*index+j))&255;
            long table=selector<100?(selector<(getByte(toAddr(D(0xbc71a)))&255)?D(0xbc60e)+4*selector:D(0xbc60e)):(selector<100+(getByte(toAddr(D(0xbc5fe)))&255)?D(0xbc466)+4*selector:D(0xbc60e));
            ram[dest+2+j]=(byte)indirect(ram,table);
        }
        for(int j=4;j<16;j++)ram[dest+j]=(byte)255;
    }
    private int cleared,selected3,selected7;
    private void modelRecord(byte[] expected,int slot,int source,int alternate)throws Exception{
        int at=R(0x2d0c)+38*slot,index=expected[at]&255,count=expected[at+8]&255;
        if(index!=0 && (word(expected,at+2)&1)==0 && (word(expected,R(0x3004)+2*index)&2)!=0){
            int threshold=getByte(toAddr(D(0xb9abb)+index))&255,next=expected[at+6]&255;
            if((expected[at+1]&255)>threshold){if(source==1 && next>0)next--;}
            else if(source==1){int cl=word(expected,at+4)>>8;next=getByte(toAddr(D(0xb55d4)+14*cl+(alternate==0?2:3)))&255;}
            expected[at+6]=(byte)next;
        }
        if((word(expected,at+4)&1)==0 && source==1 && count>0)count--;expected[at+8]=(byte)count;
        if(count==0){put(expected,R(0x3004)+2*index,word(expected,R(0x3004)+2*index)&~0x1001);Arrays.fill(expected,at,at+38,(byte)0);if(index!=0)cleared++;}
    }
    private void scenario(int index,int cl,int source,int first,int bit8,int layout,int selectors,int enabled,int liveState)throws Exception{
        EmulatorHelper e=fresh();try{
            int count=layout==0?0:layout==1?1:20;byte[] ram=new byte[0x8000];for(int j=0;j<ram.length;j++)ram[j]=(byte)(j*73+19);
            for(int j=0;j<=61;j++)put(ram,R(0x3004)+2*j,j==0?0:(liveState==0?0xbeed:0xbeef));
            ram[R(0x2923)]=(byte)count;ram[R(0x1258)]=(byte)(0xa0|first);int status=(0xa55a&~0x110)|(enabled<<4)|(bit8<<8);put(ram,R(0x2d06),status);
            for(int j=0;j<20;j++){
                int at=R(0x2d0c)+38*j,idx=j==0?index:j;if(j>0 && idx>=index)idx++;
                if(layout==3 && j%3==0 && j>0){Arrays.fill(ram,at,at+38,(byte)0);continue;}
                int threshold=getByte(toAddr(D(0xb9abb)+idx))&255,profile=(j+selectors)%4;
                ram[at+1]=(byte)(profile==0?0:profile==1?threshold:profile==2?Math.min(threshold+1,255):255);ram[at+6]=(byte)(new int[]{0,1,2,255}[profile]);
                ram[at]=(byte)idx;put(ram,at+2,0xa500|(liveState==1?1:0));put(ram,at+4,(cl<<8)|0x36|(j%3==2?1:0));ram[at+8]=(byte)(new int[]{0,1,2,255}[(j+selectors)%4]);
            }
            for(int selector=0;selector<6;selector++){long logical=romWord(D(0xbc600)+2*selector);ram[(int)(physical(logical)-0xf0000)]=(byte)source;}
            int alternate=selectors&1;
            for(int j=0;j<3;j++){int high=selectors==0?0:(j==0?index:13+j*8),low=selectors==2?1:0;put(ram,R(0x434a)+2*j,(high<<8)|low);}
            byte[] expected=ram.clone();
            if(enabled==1){
                for(int j=0;j<3;j++){int value=word(expected,R(0x434a)+2*j)|(romWord(D(0xbc5f0)+2*j)<<8);put(expected,R(0x434a)+2*j,(value&~2)|(bit8<<1));}
                if(first==1){expected[R(0x1258)]&=(byte)0xfe;for(int slot=0;slot<count;slot++){int idx=expected[R(0x2d0c)+38*slot]&255;boolean match=false;for(int j=0;j<3;j++)if((word(expected,R(0x434a)+2*j)>>8)==idx)match=true;if(!match)modelRecord(expected,slot,source,alternate);}}
                else{
                    for(int slot=0;slot<count;slot++){int idx=expected[R(0x2d0c)+38*slot]&255;if(idx==0)continue;int which=-1;for(int j=0;j<3;j++)if((word(expected,R(0x434a)+2*j)>>8)==idx){which=j;break;}if(which<0)continue;int value=word(expected,R(0x434a)+2*which);if((value&3)!=0)continue;put(expected,R(0x434a)+2*which,value|1);modelRecord(expected,slot,source,alternate);}
                    if(bit8==0)put(expected,R(0x2d06),word(expected,R(0x2d06))&~16);
                }
            }
            e.writeMemory(toAddr(0xf0000),ram);e.writeMemory(toAddr(D(0xb9afa)),new byte[]{(byte)alternate});e.writeRegister(e.getPCRegister(),C(0xa9b18));e.writeRegister("r6",0x1234);e.writeRegister("r7",0x5678);e.writeRegister("r8",0xabcd);e.writeRegister("r9",0x4321);execute(e,C(0xaa416));
            byte[] actual=e.readMemory(toAddr(0xf0000),0x8000);if(!Arrays.equals(actual,expected)){int bad=0;while(actual[bad]==expected[bad])bad++;throw new Exception("parent mismatch idx="+index+" class="+cl+" source="+source+" first="+first+" bit8="+bit8+" layout="+layout+" selectors="+selectors+" enabled="+enabled+" at="+Integer.toHexString(bad)+" got="+(actual[bad]&255)+" expected="+(expected[bad]&255));}
            if(e.readRegister("r0").intValue()!=0xa000 || e.readRegister("r6").intValue()!=0x1234 || e.readRegister("r7").intValue()!=0x5678 || e.readRegister("r8").intValue()!=0xabcd || e.readRegister("r9").intValue()!=0x4321 || word(e.readMemory(toAddr(0xfe00),2),0)!=0x2e)throw new Exception("parent register/DPP mismatch");
            int remaining=expected[R(0x2923)]&255;
            for(int mode:new int[]{3,7}){
                for(int j=0;j<22;j++)put(expected,R(0x1284)+2*j,0xffff);int results=0;
                for(int j=0;j<remaining;j++){
                    int row=R(0x2d0c)+38*j,idx=expected[row]&255;System.arraycopy(expected,row,expected,R(0x12b0),38);int flags=word(expected,row+4);boolean excluded=false;for(byte v:getBytes(toAddr(D(0xbc78a)),4))if((v&255)==idx)excluded=true;
                    boolean selected=(flags&4)!=0 && (mode==3?(flags&2)!=0:(flags&2)==0 && !excluded);
                    if(selected){int bits=word(expected,row+2),which=(bits&0x100)!=0?0:(bits&0x200)!=0?1:(bits&0x400)!=0?2:3;put(expected,R(0x1284)+2*results,romWord(D(0xbc2fc)+8*idx+2*which));results++;}
                }
                if(mode==3)selected3+=results;else selected7+=results;
                e.writeRegister(e.getPCRegister(),C(0x463d0));e.writeRegister("r12",mode);execute(e,C(0x46560));
                if(!Arrays.equals(e.readMemory(toAddr(0xf0000),0x8000),expected) || (e.readRegister("r4").intValue()&255)!=results)throw new Exception("hold reply mismatch");
                for(int j=0;j<3;j++){int value=word(expected,R(0x1284)+2*j);expected[R(0x1301)+2*j]=(byte)(value==0xffff?0:value>>8);expected[R(0x1302)+2*j]=(byte)(value==0xffff?0:value);if(value!=0xffff)put(expected,R(0x12d6),value);}
                e.writeRegister(e.getPCRegister(),C(0x4658c));e.writeRegister("r12",(int)D(0x9284));e.writeRegister("r13",(int)D(0x9300));execute(e,C(0x4660c));
                if(!Arrays.equals(e.readMemory(toAddr(0xf0000),0x8000),expected) || e.readRegister("r4").intValue()!=(int)D(0x928a) || e.readRegister("r0").intValue()!=0xa000)throw new Exception("hold serializer mismatch");
            }
        }finally{e.dispose();}
    }
    public void run()throws Exception{
        int cases=0;
        for(int liveState=0;liveState<3;liveState++){
        for(int index:new int[]{15,16,19,31})for(int cl:new int[]{0,3})for(int source=0;source<3;source++)for(int first=0;first<2;first++)for(int bit8=0;bit8<2;bit8++)for(int layout:new int[]{1,3})for(int selectors:new int[]{0,1}){scenario(index,cl,source,first,bit8,layout,selectors,1,liveState);cases++;}
        for(int index:new int[]{15,16,19,31})for(int cl:new int[]{0,3})for(int first=0;first<2;first++)for(int bit8=0;bit8<2;bit8++){scenario(index,cl,1,first,bit8,3,1,0,liveState);cases++;}
        }
        println("OUTCOMES Hold variant="+currentVariant+" cleared="+cleared+" selected3="+selected3+" selected7="+selected7);
        totalScenarios+=cases;println("MODULE Hold variant="+currentVariant+" cases="+cases);
    }
    private class Translate extends BreakCallBack{private int a,b;Translate(int a,int b){this.a=a;this.b=b;}@Override public boolean pcodeCallback(PcodeOpRaw op){MemoryState s=emulate.getMemoryState();long off=(s.getValue(op.getInput(a))+(b<0?0:s.getValue(op.getInput(b))))&0xffff;s.setValue(op.getOutput(),left>0?(page<<14)|(off&0x3fff):physical(off));return true;}}

    }
    class ClassZero {

    private EmulatorHelper active;

    private int left;private long page;
    private long physical(long a){if(a>=0xfe00 || (a>=0x9fe0 && a<=0xa03f))return a;int p=word(active.readMemory(toAddr(0xfe00+2*((int)a>>14)),2),0)&0x3ff;return ((long)p<<14)|(a&0x3fff);}
    private int word(byte[] a,int p){return (a[p]&255)|((a[p+1]&255)<<8);}
    private void put(byte[] a,int p,int v){a[p]=(byte)v;a[p+1]=(byte)(v>>8);}
    private void execute(EmulatorHelper e,long stop)throws Exception{
        ArrayDeque<Long> returns=new ArrayDeque<>();int steps=0;
        while(e.getExecutionAddress().getOffset()!=stop && steps++<16000){
            long pc=e.getExecutionAddress().getOffset();if(getInstructionAt(e.getExecutionAddress())==null)disassemble(e.getExecutionAddress());
            Instruction i=getInstructionAt(e.getExecutionAddress());if(i==null)throw new Exception("decode");
            if(i.getMnemonicString().equalsIgnoreCase("calls")){
                long target,ret;
                if(pc==C(0x44d1e)){target=C(0x44894);ret=C(0x44d22);}
                else if(pc==C(0x46404)){target=C(0x45edc);ret=C(0x46408);}
                else if(pc==C(0x45f02)){target=C(0xd18);ret=C(0x45f06);}
                else if(pc==C(0x464ce)){target=C(0xabc0c);ret=C(0x464d2);}
                else throw new Exception("unexpected CALL "+Long.toHexString(pc));
                byte[] b=i.getBytes();long encoded=((b[1]&255)<<16)|(b[2]&255)|((b[3]&255)<<8);
                if(encoded!=target)throw new Exception("CALL target changed");returns.push(ret);e.writeRegister(e.getPCRegister(),target);continue;
            }
            if(i.getMnemonicString().equalsIgnoreCase("rets")){
                if(returns.isEmpty() || !(pc==C(0x45ee6) || pc==C(0x45f08) || pc==C(0xd20) || pc==C(0xabc2a) || pc==C(0x4489a)))throw new Exception("unexpected RETS");
                e.writeRegister(e.getPCRegister(),returns.pop());continue;
            }
            byte[] op=i.getBytes();boolean extp=i.getMnemonicString().equalsIgnoreCase("extp");
            if(extp){if((op[0]&255)!=0xdc)throw new Exception("unexpected EXTP");page=e.readRegister("r"+(op[1]&15)).longValue()&0x3ff;left=((op[1]>>4)&3)+1;if(page!=0x2d)throw new Exception("unexpected page");}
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
        patch(e);e.writeRegister(e.getPCRegister(),C(0x463d0));e.writeRegister("r0",0xa000);return e;
    }
    public void run()throws Exception{
        String[] encoded=indicesCSV.split(",");int[] indices=new int[encoded.length];for(int i=0;i<indices.length;i++)indices[i]=Integer.parseInt(encoded[i]);int cases=0,replies=0;
        byte[] excluded=getBytes(toAddr(D(0xbc78a)),4);
        for(int index:indices)for(int status=0;status<4;status++)for(int state=0;state<8;state++)for(int gate=0;gate<2;gate++)for(int count=0;count<2;count++)for(int cachedClass:new int[]{0,3}){
            EmulatorHelper e=fresh();try{
                byte[] ram=new byte[0x4000];for(int j=0;j<ram.length;j++)ram[j]=(byte)(j*73+19);
                ram[R(0x2923)]=(byte)count;ram[R(0x2d0c)]=(byte)index;put(ram,R(0x2d0e),state<<8);put(ram,R(0x2d10),(cachedClass<<8)|((status&1)<<1)|((status&2)<<1));
                byte[] expected=ram.clone();expected[R(0x2922)]=(byte)index;
                e.writeMemory(toAddr(0xf0000),ram);e.writeMemory(toAddr(D(0xb99fe)+index),new byte[]{0});seedLock(e,gate);
                e.writeRegister(e.getPCRegister(),C(0x448aa));e.writeRegister("r12",0x1200|index);e.writeRegister("r6",0x1234);e.writeRegister("r7",0x5678);e.writeRegister("r8",0xabcd);e.writeRegister("r9",0x4321);execute(e,C(0x44d32));
                if(!Arrays.equals(e.readMemory(toAddr(0xf0000),0x4000),expected) || e.readRegister("r4").intValue()!=1 || e.readRegister("r0").intValue()!=0xa000 || e.readRegister("r6").intValue()!=0x1234 || e.readRegister("r7").intValue()!=0x5678 || e.readRegister("r8").intValue()!=0xabcd || e.readRegister("r9").intValue()!=0x4321 || word(e.readMemory(toAddr(0xfd64),2),0)!=lockValue(gate))throw new Exception("class0 activation mismatch");
                for(int mode:new int[]{1,3,7}){
                    if(mode!=1)for(int j=0;j<22;j++)put(expected,R(0x1284)+2*j,0xffff);
                    if(count!=0)System.arraycopy(expected,R(0x2d0c),expected,R(0x12b0),38);
                    boolean blocked=false;for(byte x:excluded)if((x&255)==index)blocked=true;
                    boolean selected=count!=0 && (status&2)!=0 && ((mode==1 && (status&1)!=0)||(mode==3 && (status&1)!=0)||(mode==7 && (status&1)==0 && !blocked));
                    if(mode!=1 && selected){int which=(state&1)!=0?0:(state&2)!=0?1:(state&4)!=0?2:3;byte[] value=getBytes(toAddr(D(0xbc2fc)+8*index+2*which),2);expected[R(0x1284)]=value[0];expected[R(0x1285)]=value[1];}
                    e.writeRegister(e.getPCRegister(),C(0x463d0));e.writeRegister("r12",mode);execute(e,C(0x46560));
                    if(!Arrays.equals(e.readMemory(toAddr(0xf0000),0x4000),expected) || (e.readRegister("r4").intValue()&255)!=(selected?1:0) || e.readRegister("r0").intValue()!=0xa000)throw new Exception("class0 reply mismatch index="+index+" mode="+mode);
                    if(mode!=1){
                        for(int j=0;j<3;j++){int value=word(expected,R(0x1284)+2*j);expected[R(0x1301)+2*j]=(byte)(value==0xffff?0:value>>8);expected[R(0x1302)+2*j]=(byte)(value==0xffff?0:value);if(value!=0xffff)put(expected,R(0x12d6),value);}
                        e.writeRegister(e.getPCRegister(),C(0x4658c));e.writeRegister("r12",(int)D(0x9284));e.writeRegister("r13",(int)D(0x9300));execute(e,C(0x4660c));
                        if(!Arrays.equals(e.readMemory(toAddr(0xf0000),0x4000),expected) || e.readRegister("r4").intValue()!=(int)D(0x928a))throw new Exception("class0 serialize mismatch");
                        if(state==0&&gate==1&&count==1&&cachedClass==3&&((status==3&&mode==3)||(status==2&&mode==7&&(index==15||index==19)))){
                            byte[] nativeBytes=e.readMemory(toAddr(physical(D(0x9300)+1)),6);StringBuilder encodedBytes=new StringBuilder();for(byte value:nativeBytes)encodedBytes.append(String.format("%02x",value&255));
                            println("EXAMPLE variant="+currentVariant+" index="+index+" cachedClass=3 status="+status+" mode="+mode+" selected="+(selected?1:0)+" cacheCount="+(e.readMemory(toAddr(physical(0xa923)),1)[0]&255)+" serialized="+encodedBytes);
                        }

                    }
                    replies++;
                }
                cases++;
            }finally{e.dispose();}
        }
        println("CLASS_ZERO scenarios="+cases+" reply_runs="+replies);
        for(int cl:new int[]{0,3})for(int flags:new int[]{0,4,0xa55a,0xffff}){
            EmulatorHelper e=fresh();try{
                byte[] ram=new byte[0x4000];for(int j=0;j<ram.length;j++)ram[j]=(byte)(j*73+19);put(ram,R(0x2d10),flags);byte[] expected=ram.clone();int rule=getByte(toAddr(D(0xb55d4)+14*cl+6))&255;put(expected,R(0x2d10),(flags&~4)|(rule==1?4:0));
                e.writeMemory(toAddr(0xf0000),ram);e.writeRegister(e.getPCRegister(),C(0x44ae8));e.writeRegister("r7",(int)D(0x15d4)+14*cl);e.writeRegister("r8",0x2d);e.writeRegister("r9",0xad0c);execute(e,C(0x44b0e));
                if(!Arrays.equals(e.readMemory(toAddr(0xf0000),0x4000),expected))throw new Exception("report bit leaf mismatch class="+cl);cases++;
            }finally{e.dispose();}
        }
        println("REPORT_BIT 8 passed; own class0/3 descriptor leaf");
        totalScenarios+=cases;println("MODULE ClassZero variant="+currentVariant+" cases="+cases);
    }
    private class Translate extends BreakCallBack{private int a,b;Translate(int a,int b){this.a=a;this.b=b;}@Override public boolean pcodeCallback(PcodeOpRaw op){MemoryState s=emulate.getMemoryState();long off=(s.getValue(op.getInput(a))+(b<0?0:s.getValue(op.getInput(b))))&0xffff;s.setValue(op.getOutput(),left>0?(page<<14)|(off&0x3fff):physical(off));return true;}}

    }
}
