/* Read-only exact-root CFG inventory; calls are recorded, never guessed.
 * @category opencalib
 */
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Instruction;
import java.util.*;
import ghidra.app.emulator.EmulatorHelper;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.memstate.MemoryState;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
public class ProbeM73BoschMapGate extends GhidraScript {
 private int left; private long segment; private boolean extPage; private EmulatorHelper active;
 private void word(EmulatorHelper e,long a,int v){e.writeMemory(toAddr(a),new byte[]{(byte)v,(byte)(v>>8)});}
 private int word(EmulatorHelper e,long a){byte[] b=e.readMemory(toAddr(a),2);return (b[0]&255)|((b[1]&255)<<8);}
 private class Translate extends BreakCallBack {
  final int a,b; Translate(int a,int b){this.a=a;this.b=b;}
  public boolean pcodeCallback(PcodeOpRaw op){MemoryState s=emulate.getMemoryState();long off=(s.getValue(op.getInput(a))+(b<0?0:s.getValue(op.getInput(b))))&65535;
   long physical=off;if(left>0)physical=extPage?((segment<<14)|(off&0x3fff)):((segment<<16)|off);else if(off<0xfe00){int p=word(active,0xfe00+2*(int)(off>>14))&1023;physical=((long)p<<14)|(off&0x3fff);}s.setValue(op.getOutput(),physical);return true;}
 }
 private long physical(long off){off&=65535;if(left>0)return extPage?((segment<<14)|(off&0x3fff)):((segment<<16)|off);if(off>=0xfe00)return off;return ((long)(word(active,0xfe00+2*(off>>14))&1023)<<14)|(off&0x3fff);}
 private class SwitchLoad extends BreakCallBack {
  public boolean pcodeCallback(PcodeOpRaw op){try{
   long pc=active.getExecutionAddress().getOffset();byte[] b=getBytes(toAddr(pc),2);
   if((b[0]&255)!=0xa8||((b[1]>>4)&15)!=(b[1]&15))throw new IllegalStateException("special MOV bytes");
   MemoryState st=emulate.getMemoryState();int v=word(active,physical(st.getValue(op.getInput(1))));st.setValue(op.getOutput(),v);
   int psw=active.readRegister("PSW").intValue();psw=(psw&~0x19)|(v==0?8:0)|((v&0x8000)!=0?1:0)|(v==0x8000?16:0);active.writeRegister("PSW",psw);return true;
  }catch(Exception ex){throw new IllegalStateException(ex);}}
 }
 private void push(EmulatorHelper e,long value){int sp=(word(e,0xfe12)-2)&65535;word(e,0xfe12,sp);word(e,sp,(int)value);}
 private int pop(EmulatorHelper e){int sp=word(e,0xfe12),v=word(e,sp);word(e,0xfe12,(sp+2)&65535);return v;}
 private EmulatorHelper fresh(){
  EmulatorHelper e=new EmulatorHelper(currentProgram);active=e;left=0;segment=0;
  e.registerCallOtherCallback("push",new BreakCallBack(){public boolean pcodeCallback(PcodeOpRaw op){push(active,emulate.getMemoryState().getValue(op.getInput(1)));return true;}});
  e.registerCallOtherCallback("pop",new BreakCallBack(){public boolean pcodeCallback(PcodeOpRaw op){emulate.getMemoryState().setValue(op.getInput(1),pop(active));return true;}});
  e.registerCallOtherCallback("__service_watchdog",new BreakCallBack(){public boolean pcodeCallback(PcodeOpRaw op){try{byte[] b=getBytes(active.getExecutionAddress(),4);if(active.getExecutionAddress().getOffset()!=0x3fb8c||!Arrays.equals(b,new byte[]{(byte)0xa7,0x58,(byte)0xa7,(byte)0xa7}))throw new IllegalStateException("watchdog opcode/PC");println("WATCHDOG_UNMODELLED pc3FB8C PSW="+Integer.toHexString(active.readRegister("PSW").intValue()&65535)+" reload_and_time_not_emulated");return true;}catch(Exception error){throw new IllegalStateException(error);}}});
  e.registerCallOtherCallback("__atomic",new BreakCallBack(){public boolean pcodeCallback(PcodeOpRaw op){try{byte[] b=getBytes(active.getExecutionAddress(),2);long pc=active.getExecutionAddress().getOffset();if(!Arrays.asList(0x8a980L,0x58eaL,0x5a0cL,0x5a18L,0x8a9a6L,0x58feL).contains(pc)||(b[0]&255)!=0xd1||((b[1]&255)&0xcf)!=0)throw new IllegalStateException("unreviewed atomic opcode");return true;}catch(Exception error){throw new IllegalStateException(error);}}});
  e.registerCallOtherCallback("c166_switch_load",new SwitchLoad());
  e.registerCallOtherCallback("__nop",new BreakCallBack(){public boolean pcodeCallback(PcodeOpRaw op){return true;}});
  e.registerCallOtherCallback("GetPagedOffset",new Translate(1,-1));e.registerCallOtherCallback("segment",new Translate(2,-1));e.registerCallOtherCallback("c166_reg_offset_addr",new Translate(1,2));
  for(int k=0;k<16;k++)e.writeRegister("r"+k,0);e.writeRegister("PSW",0);word(e,0xff1c,0);word(e,0xff1e,65535);word(e,0xfe12,0x9f00);for(int k=0;k<4;k++)word(e,0xfe00+2*k,k);return e;
 }
 private void execute(EmulatorHelper e,long start,long end,Set<Long> allowed)throws Exception {
  ArrayDeque<Long> returns=new ArrayDeque<>();e.writeRegister(e.getPCRegister(),start);
  for(int steps=0;steps<1500;steps++){
   long pc=e.getExecutionAddress().getOffset();if(pc==end){if(!returns.isEmpty())throw new Exception("unfinished calls");return;}
   Instruction i=getInstructionAt(toAddr(pc));if(i==null){disassemble(toAddr(pc));i=getInstructionAt(toAddr(pc));}if(i==null)throw new Exception("decode "+Long.toHexString(pc));
   byte[] b=i.getBytes();String m=i.getMnemonicString().toLowerCase();
   if(m.equals("calls")){long target=((b[1]&255)<<16)|(b[2]&255)|((b[3]&255)<<8);if(!allowed.contains(target))throw new Exception("unexpected call "+i);returns.push(pc+4);e.writeRegister(e.getPCRegister(),target);continue;}
   if(m.equals("rets")||m.equals("ret")){if(returns.isEmpty()){if(end==-1)return;throw new Exception("unexpected return");}e.writeRegister(e.getPCRegister(),returns.pop());continue;}
   boolean ext=m.equals("exts")||m.equals("extp");if(ext){extPage=m.equals("extp");if((b[0]&255)==0xdc)segment=e.readRegister("r"+(b[1]&15)).longValue()&(extPage?1023:255);else if((b[0]&255)==0xd7)segment=(b[2]&255)|((b[3]&255)<<8);else throw new Exception("EXTS form");left=((b[1]>>4)&3)+1;}
   if(!e.step(monitor))throw new Exception(e.getLastError()+" at "+i);if(!ext&&left>0)left--;
  }throw new Exception("step bound");
 }
 private void pc(EmulatorHelper e,long target){word(e,0xfe08,(int)(target>>16));e.writeRegister(e.getPCRegister(),target);}
 private int priorValue(int input){return input==0?0:Integer.numberOfLeadingZeros(input&65535)-16;}
 private int priorFlags(int prior,int input){return (prior&~31)|(input==0?8:0);}
 private void priorControls()throws Exception{
  long base=0x110100;currentProgram.getMemory().createInitializedBlock("prior_alias_controls",toAddr(base),4,(byte)0,monitor,false);setBytes(toAddr(base),new byte[]{0x2b,0x12,0x2b,0x22});disassemble(toAddr(base));
  int[] values=new int[18];values[0]=0;for(int k=0;k<16;k++)values[k+1]=1<<k;values[17]=65535;int distinct=0,aliasWrong=0,bridged=0;
  for(int input:values)for(int alias=0;alias<2;alias++){
   EmulatorHelper e=fresh();try{
    e.writeRegister("r1",0x5aa5);e.writeRegister("r2",input);e.writeRegister("r3",0xa55a);int before=0xa5ff;e.writeRegister("PSW",before);e.writeRegister(e.getPCRegister(),base+alias*2);
    byte[] guard=e.readMemory(toAddr(0xf0000),0x8000);if(!e.step(monitor))throw new Exception(e.getLastError());
    int expected=0,tmp=input;while(tmp!=0&&(tmp&0x8000)==0){tmp=(tmp<<1)&65535;expected++;}int flags=(before&~31)|(input==0?8:0);
    int got=e.readRegister(alias==0?"r1":"r2").intValue()&65535,psw=e.readRegister("PSW").intValue()&65535;
    boolean pass=got==expected&&psw==flags;if(alias==0){if(!pass)throw new Exception("PRIOR distinct backend unexpected");distinct++;}else if(!pass)aliasWrong++;
    if(e.readRegister("r3").intValue()!=0xa55a||!Arrays.equals(guard,e.readMemory(toAddr(0xf0000),guard.length)))throw new Exception("PRIOR guard");
    if(priorValue(input)!=expected||priorFlags(before,input)!=flags)throw new Exception("manual bridge model");bridged++;
    println("PRIOR_CONTROL input="+Integer.toHexString(input)+" alias="+alias+" result="+got+" PSW="+Integer.toHexString(psw)+" expected="+expected+" expectedPSW="+Integer.toHexString(flags)+" backend="+(pass?"PASS":"KNOWN_ALIAS_DEFECT"));
   }finally{e.dispose();}
  }
  if(distinct!=18||aliasWrong!=17||bridged!=36)throw new Exception("PRIOR control scope changed");println("PRIOR_CONTROLS distinct=18 alias_native_failures=17 manual_bridge_checks=36 guards=36 PASS");
 }
 private void priorBridge(EmulatorHelper e,long at,byte[] bytes)throws Exception{
  if(at!=0x596e||!Arrays.equals(bytes,new byte[]{0x2b,0x22}))throw new Exception("unreviewed PRIOR bridge");
  byte[] body=getBytes(toAddr(0x595a),0xe0);byte[] hash=java.security.MessageDigest.getInstance("SHA-256").digest(body);String hex="";for(byte v:hash)hex+=String.format("%02x",v&255);
  if(!hex.equals("d9ed82f72a4eff08a2fd89e739f55ebb596a8a2988f228117abd2d6fce8cdc76"))throw new Exception("scheduler body guard");int input=e.readRegister("r2").intValue()&65535;int psw=e.readRegister("PSW").intValue();int result=priorValue(input);e.writeRegister("r2",result);e.writeRegister("PSW",priorFlags(psw,input));pc(e,at+2);println("PRIOR_BRIDGE pc="+Long.toHexString(at)+" input="+Integer.toHexString(input)+" result="+result);
 }
 private void prepare(EmulatorHelper e)throws Exception{
  e.writeMemory(toAddr(0xc000),new byte[0x3e00]);e.writeMemory(toAddr(0xec000),new byte[0xc000]);for(int r=0;r<16;r++)e.writeRegister("r"+r,0);e.writeRegister("r0",0xbef0);word(e,0xfe12,0xfd80);
  execute(e,0x426a,0x4288,Collections.emptySet());e.writeRegister("r0",0xbef0);execute(e,0x19382,-1,Collections.emptySet());execute(e,0x8d20c,-1,Collections.emptySet());
 }
 private void timerProof()throws Exception{
  EmulatorHelper e=fresh();try{prepare(e);Set<Long> allowed=new HashSet<>(Arrays.asList(0x58d8L));
   if(word(e,0xe0ea)!=2)throw new Exception("native dt initializer");
   for(int tick=1;tick<=100;tick++){
    execute(e,0x8d274,-1,allowed);
    int a=word(e,0xe002),b=word(e,0xe004);int wantA=1,wantB=(tick>=2?0x8000:0)|(tick>=10?0x4000:0)|(tick>=100?0x800:0);
    if(a!=wantA||b!=wantB)throw new Exception("native periodic queue tick "+tick+" actual="+Integer.toHexString(a)+","+Integer.toHexString(b));
    if(Arrays.asList(1,2,9,10,99,100).contains(tick))println("TIMER tick="+tick+" E002="+Integer.toHexString(a)+" E004="+Integer.toHexString(b)+" E0EA="+word(e,0xe0ea));
   }
   println("TIMER_PROOF native_invocations=100 own_initializer_dt=2 requests15_every1_16_every2_17_every10_20_every100 PASS");
  }finally{e.dispose();}
 }
 private void counterProof(EmulatorHelper e)throws Exception{
  int dt=word(e,0xe0ea),initial=word(e,0xf05fc);if(dt!=2||initial!=0)throw new Exception("counter native init differs");
  long[] forbidden={0xf2478,0xf247c,0xf0cf8,0xf0cf4};byte[] saved=new byte[4];for(int k=0;k<4;k++)saved[k]=e.readMemory(toAddr(forbidden[k]),1)[0];
  Set<Long> none=Collections.emptySet();int signal=word(e,0xf04e2);
  if(signal!=93)throw new Exception("stock init signal differs");
  println("COUNTER_INIT F04E2="+signal+" F0486="+(e.readMemory(toAddr(0xf0486),1)[0]&255)+" E0EA="+dt+" F0CAC="+(e.readMemory(toAddr(0xf0cac),1)[0]&255));
  for(int n=1;n<=3;n++){
   execute(e,0x28408,0x2847c,none);int counter=word(e,0xf05fc);if(counter!=0)throw new Exception("stock hysteresis/counter result");
   execute(e,0x286d0,0x286f2,none);int factor=e.readRegister("r4").intValue()&65535;if(factor!=0)throw new Exception("stock first factor");
   println("COUNTER n="+n+" F05FC="+counter+" first_factor="+factor);
  }
  for(int k=0;k<4;k++)if(e.readMemory(toAddr(forbidden[k]),1)[0]!=saved[k])throw new Exception("forbidden gate guard");
  println("COUNTER_PROOF stock_signal93_inside41_123 dt2 counter0 first_factor0 no_gate_or_counter_seeds unchanged_F2478_F247C_F0CF8_F0CF4 PASS");
  int x=word(e,0xf0c36),threshold=getShort(toAddr(0x7298c));execute(e,0x1da36,0x1da4a,none);
  int produced=e.readMemory(toAddr(0xf0cac),1)[0]&255,want=threshold>=(short)x?1:0;if(produced!=want)throw new Exception("F0CAC producer signed predicate");
  println("CAC_PRODUCER native_leaf=1DA36..1DA4A F0C36="+x+" ROM7298C="+threshold+" F0CAC="+produced+" no_RAM_patch PASS");
  if(word(e,0xf053c)!=0)throw new Exception("native enable counter init");int sp=word(e,0xfe12);
  Set<Long> allowed=new HashSet<>(Arrays.asList(0x6002L,0x5a3aL,0x6bc0L,0x669aL,0x6736L));
  for(int n=1;n<=150;n++){
   execute(e,0x22fb4,0x23042,allowed);int count=word(e,0xf2374),flag=e.readMemory(toAddr(0xf0e80),1)[0]&255;
   if(count!=n||flag!=(n>=150?1:0)||word(e,0xfe12)!=sp)throw new Exception("enable source native prefix "+n+" count="+count+" flag="+flag+" sp="+word(e,0xfe12)+" wantsp="+sp);
   if(Arrays.asList(1,149,150).contains(n))println("ENABLE_PREFIX n="+n+" F2374="+count+" F0E80="+flag+" stock_lookup675=150");
  }
  for(int k=0;k<4;k++)if(e.readMemory(toAddr(forbidden[k]),1)[0]!=saved[k])throw new Exception("gate guard after native enable producer");
  println("ENABLE_PROOF native_prefix_iterations=150 inclusive_threshold150 no_gate_RAM_patch ABI_guard PASS");
 }
 private void flow()throws Exception{
  EmulatorHelper e=fresh();try{
   prepare(e);String mode=getScriptArgs().length>1?getScriptArgs()[1]:"baseline";
   word(e,0xe002,mode.equals("baseline")?0x1040:(mode.equals("upstream17")?0x1041:0x1000));word(e,0xe004,mode.equals("upstream17")?0xc000:(mode.equals("baseline")?0x8000:0));word(e,0xe042,0);e.writeRegister("PSW",0);pc(e,0x595a);

   byte[] romBaseline=e.readMemory(toAddr(0),0x90000);Set<Long> visited=new TreeSet<>();Set<Long> targets=new TreeSet<>();long task=0;int axisIndex=-1;int dispatched=0;String status="step-bound";
   for(int step=0;step<100000;step++){
    long at=e.getExecutionAddress().getOffset();
    if(mode.equals("upstream17")&&at==0x414f8&&(e.readRegister("r4").intValue()&65535)==0){if(!Arrays.equals(getBytes(toAddr(at),2),new byte[]{0x7b,0x44}))throw new Exception("DIVLU guard");println("DIVLU_UNDEFINED pc414F8 divisorF04FE="+word(e,0xf04fe)+" next414FA_readsMDL_intoF061E no_V_branch_no_numeric_continuation");status="undefined-DIVLU pc414F8 divisorF04FE=0";break;}
    if(mode.equals("upstream17")&&at==0x422ee){int raw=word(e,0xf0404),prior=e.readMemory(toAddr(0xf062a),1)[0]&255;execute(e,0x2857a,0x28594,Collections.emptySet());int got=e.readMemory(toAddr(0xf062a),1)[0]&255,expected=(short)raw<=4800?1:prior;if(got!=expected)throw new Exception("native enable latch");println("UPSTREAM17 fieldF0404="+raw+" F062A_prior="+prior+" F062A_after="+got+" native_store422EA native_latch2857A PASS");status="upstream17-store-and-unit-latch";break;}
    if(at==0x2002e){println("FLOW_RESULT RAM_F2312="+word(e,0xf2312)+" RAM_F0F38="+word(e,0xf0f38)+" r4="+e.readRegister("r4")+" X="+Integer.toHexString(word(e,0xf0064))+" Y="+Integer.toHexString(word(e,0xf0068)));status="map-return";break;}
    Instruction i=getInstructionAt(toAddr(at));if(i==null){disassemble(toAddr(at));i=getInstructionAt(toAddr(at));}if(i==null){status="decode "+Long.toHexString(at);break;}
    byte[] bytes=i.getBytes();String mn=i.getMnemonicString().toLowerCase();
    if(visited.add(at)){String hex="";for(byte v:bytes)hex+=String.format("%02x",v&255);println("TRACE "+Long.toHexString(at)+" "+hex+" "+i);}
    if(mn.equals("prior")&&at==0x596e){priorBridge(e,at,bytes);continue;}
    if(mn.equals("prior")&&((bytes[1]>>4)&15)==(bytes[1]&15)){status="unreviewed PRIOR alias "+Long.toHexString(at);break;}
    if(at==0x8d166&&Arrays.equals(getBytes(toAddr(at),4),new byte[]{(byte)0x9a,(byte)0xb1,(byte)0xfe,0x70})&&(word(e,0xff62)&0x80)==0){status="peripheral-wait pc8D166 FF62.7=0";println("PERIPHERAL_WAIT FF62="+Integer.toHexString(word(e,0xff62))+" FF42="+Integer.toHexString(word(e,0xff42))+" FE42="+Integer.toHexString(word(e,0xfe42)));break;}
    if(at==0x2880e)println("MAP_GATE F0CF4="+(e.readMemory(toAddr(0xf0cf4),1)[0]&255)+" F247C="+(e.readMemory(toAddr(0xf247c),1)[0]&255)+" F0CF8="+(e.readMemory(toAddr(0xf0cf8),1)[0]&255)+" RL6="+(e.readRegister("r6").intValue()&255));
    if(at==0x6002)axisIndex=e.readRegister("r8").intValue()&65535;
    if(at==0x608c)println("AXIS_STORE task="+Long.toHexString(task)+" index="+Integer.toHexString(axisIndex)+" at="+Long.toHexString(physical(e.readRegister("r3").longValue()))+" packed="+Integer.toHexString(e.readRegister("r2").intValue()&65535)+" input="+Integer.toHexString(e.readRegister("r9").intValue()&65535));
    if(mn.equals("calls")){long target=((bytes[1]&255)<<16)|(bytes[2]&255)|((bytes[3]&255)<<8);targets.add(target);push(e,at>>16);push(e,(at+4)&65535);pc(e,target);continue;}
    if(mn.equals("calla")&&!i.getFlowType().isComputed()){Address[] f=i.getFlows();if(f.length!=1){status="CALLA target";break;}push(e,(at+i.getLength())&65535);pc(e,f[0].getOffset());continue;}
    if(mn.equals("rets")){int ip=pop(e),cs=pop(e);pc(e,((long)cs<<16)|ip);continue;}
    if(mn.equals("ret")){pc(e,(at&0xff0000)|pop(e));continue;}
    if(mn.equals("reti")){
     if(at!=0x59f8){status="outer RETI "+Long.toHexString(at);break;}int ip=pop(e),cs=pop(e),psw=pop(e);long target=((long)cs<<16)|ip;println("DISPATCH "+Long.toHexString(target)+" PSW="+Integer.toHexString(psw)+" r7byteindex="+e.readRegister("r7"));
     if(mode.equals("counter")&&target==0x6fd62&&dispatched==1){counterProof(e);status="counter-unit-proof-complete";break;}
     if(target!=0x6fcc8&&target!=0x6fd24&&target!=0x6fc66&&target!=0x6fd62&&target!=0x6fd42&&target!=0x6fd04){status="other-task "+Long.toHexString(target);break;}dispatched++;task=target;e.writeRegister("PSW",psw);pc(e,target);continue;
    }
    if(mn.equals("calli")&&at==0x44ea&&Arrays.equals(bytes,new byte[]{(byte)0xab,0x02})){
     int index=e.readMemory(toAddr(0xe58a),1)[0]&255,target=e.readRegister("r2").intValue()&65535;
     if(index>7||target!=(getShort(toAddr(0x307f0+2*index))&65535)){status="CALLI task-phase table differs";break;}
     println("CALLI_BRIDGE pc=44ea table=307f0 index="+index+" target="+Integer.toHexString(target));targets.add((long)target);push(e,(at+2)&65535);pc(e,target);continue;
    }
    if(mn.equals("calli")&&Arrays.equals(bytes,new byte[]{(byte)0xab,0x04})){
     byte[] setup=getBytes(toAddr(at-14),14),expectedSetup=new byte[]{(byte)0xc2,(byte)0xf1,0x66,(byte)0xe4,0x5c,0x11,(byte)0xd7,0,3,0,(byte)0xd4,0x41,(byte)0x94,8};
     int index=e.readMemory(toAddr(0xe466),1)[0]&255,target=e.readRegister("r4").intValue()&65535;
     if(!Arrays.equals(setup,expectedSetup)||index>6||target!=(getShort(toAddr(0x30894+2*index))&65535)){status="CALLI index/table differs";break;}
     long dest=(at&0xff0000)|target;println("CALLI_BRIDGE pc="+Long.toHexString(at)+" table=30894 index="+index+" target="+Long.toHexString(dest));targets.add(dest);push(e,(at+2)&65535);pc(e,dest);continue;
    }
    if(i.getFlowType().isComputed()){status="computed "+i;break;}
    boolean ext=mn.equals("exts")||mn.equals("extp");if(ext){extPage=mn.equals("extp");if((bytes[0]&255)==0xdc)segment=e.readRegister("r"+(bytes[1]&15)).longValue()&(extPage?1023:255);else if((bytes[0]&255)==0xd7)segment=(bytes[2]&255)|((bytes[3]&255)<<8);else throw new Exception("ext form");left=((bytes[1]>>4)&3)+1;}
    if(!e.step(monitor)){status="emulator "+Long.toHexString(at)+" "+e.getLastError();break;}if(!ext&&left>0)left--;
   }
   byte[] romAfter=e.readMemory(toAddr(0),romBaseline.length);for(int k=0;k<romBaseline.length;k++)if((k<0x8000||k>=0x18000)&&romBaseline[k]!=romAfter[k])throw new Exception("protected ROM write "+Integer.toHexString(k));
   println("FLOW_ROM_GUARD unchanged_outside_8000_17fff PASS");println("TABLE_BASE ram="+Integer.toHexString(word(e,0xe678))+":"+Integer.toHexString(word(e,0xe676))+" relocation="+Integer.toHexString(word(e,0xe67a)&255));println("FLOW_DPP "+Integer.toHexString(word(e,0xfe00))+","+Integer.toHexString(word(e,0xfe02))+","+Integer.toHexString(word(e,0xfe04))+","+Integer.toHexString(word(e,0xfe06)));
   println("FLOW_STOP_REG r4="+e.readRegister("r4")+" r5="+e.readRegister("r5")+" r6="+e.readRegister("r6")+" r7="+e.readRegister("r7")+" F0472="+word(e,0xf0472));
   println("FLOW_DONE status="+status+" dispatched="+dispatched+" unique="+visited.size()+" callees="+targets);
  }finally{e.dispose();}
 }
 public void run() throws Exception {
  if(getScriptArgs().length>0&&getScriptArgs()[0].equals("timer")){timerProof();return;}
  if(getScriptArgs().length>0&&getScriptArgs()[0].equals("controls")){priorControls();return;}
  if(getScriptArgs().length>0&&getScriptArgs()[0].equals("flow")){flow();return;}
  for(String arg:getScriptArgs()) {
   long root=Long.decode(arg); TreeSet<Long> seen=new TreeSet<>(); ArrayDeque<Address> todo=new ArrayDeque<>();todo.add(toAddr(root));
   println("ROOT "+Long.toHexString(root));
   while(!todo.isEmpty()) {
    Address a=todo.remove();if(!seen.add(a.getOffset()))continue;if(seen.size()>15000)throw new Exception("CFG bound");
    Instruction i=getInstructionAt(a);if(i==null){disassemble(a);i=getInstructionAt(a);}if(i==null)throw new Exception("decode "+a);
    String hex="";for(byte b:i.getBytes())hex+=String.format("%02x",b&255);println("INS "+a+" "+hex+" "+i);
    if(i.getFlowType().isCall())println("CALL "+a+" "+Arrays.toString(i.getFlows()));
    else if(i.getFlowType().isComputed())println("COMPUTED "+a+" "+i);
    else for(Address target:i.getFlows())todo.add(target);
    if(i.getFallThrough()!=null)todo.add(i.getFallThrough());
   }
   println("END "+Long.toHexString(root)+" "+seen.size());
  }
 }
}
