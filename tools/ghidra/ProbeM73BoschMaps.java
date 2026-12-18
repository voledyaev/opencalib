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
public class ProbeM73BoschMaps extends GhidraScript {
 private int left; private long segment; private EmulatorHelper active; private ArrayDeque<Long> operandStack;
 private void word(EmulatorHelper e,long a,int v){e.writeMemory(toAddr(a),new byte[]{(byte)v,(byte)(v>>8)});}
 private int word(EmulatorHelper e,long a){byte[] b=e.readMemory(toAddr(a),2);return (b[0]&255)|((b[1]&255)<<8);}
 private class Translate extends BreakCallBack {
  final int a,b; Translate(int a,int b){this.a=a;this.b=b;}
  public boolean pcodeCallback(PcodeOpRaw op){MemoryState s=emulate.getMemoryState();long off=(s.getValue(op.getInput(a))+(b<0?0:s.getValue(op.getInput(b))))&65535;
   long physical=off;if(left>0)physical=(segment<<16)|off;else if(off<0xfe00){int p=word(active,0xfe00+2*(int)(off>>14))&1023;physical=((long)p<<14)|(off&0x3fff);}s.setValue(op.getOutput(),physical);return true;}
 }
 private class SwitchLoad extends BreakCallBack {
  public boolean pcodeCallback(PcodeOpRaw op){
   long pc=active.getExecutionAddress().getOffset();if(pc!=0x678e&&pc!=0x2ddd8&&pc!=0x6056&&pc!=0x2d83a)throw new IllegalStateException("unreviewed special load "+Long.toHexString(pc));
   if(left<=0)throw new IllegalStateException("special load without EXTS");
   MemoryState s=emulate.getMemoryState();long physical=(segment<<16)|(s.getValue(op.getInput(1))&65535);
   s.setValue(op.getOutput(),word(active,physical));return true;
  }
 }
 private EmulatorHelper fresh(){
  EmulatorHelper e=new EmulatorHelper(currentProgram);active=e;left=0;segment=0;operandStack=new ArrayDeque<>();
  e.registerCallOtherCallback("push",new BreakCallBack(){public boolean pcodeCallback(PcodeOpRaw op){long pc=active.getExecutionAddress().getOffset();if(pc!=0x600a&&pc!=0x2d7ee)throw new IllegalStateException("unreviewed PUSH");operandStack.push(emulate.getMemoryState().getValue(op.getInput(1))&65535);return true;}});
  e.registerCallOtherCallback("pop",new BreakCallBack(){public boolean pcodeCallback(PcodeOpRaw op){long pc=active.getExecutionAddress().getOffset();if((pc!=0x6088&&pc!=0x2d86c)||operandStack.isEmpty())throw new IllegalStateException("unreviewed POP");emulate.getMemoryState().setValue(op.getInput(1),operandStack.pop());return true;}});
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
   boolean ext=m.equals("exts");if(ext){if((b[0]&255)==0xdc)segment=e.readRegister("r"+(b[1]&15)).longValue()&255;else if((b[0]&255)==0xd7)segment=(b[2]&255)|((b[3]&255)<<8);else throw new Exception("EXTS form");left=((b[1]>>4)&3)+1;}
   if(!e.step(monitor))throw new Exception(e.getLastError()+" at "+i);if(!ext&&left>0)left--;
  }throw new Exception("step bound");
 }
 private int lerp(int a,int b,int f){return (a+(((short)(b-a)*f)>>8))&65535;}
 private int packed(int[] xs,int input){int k=0;while(k<xs.length-1&&input>=xs[k+1])k++;int f=input<=xs[0]||k==xs.length-1?0:((input-xs[k])<<8)/(xs[k+1]-xs[k]);return (k<<8)|f;}
 private void expectedCache(byte[] ram,long pointer,int packed,int input){int at=(int)(pointer-0xf0000);ram[at]=(byte)packed;ram[at+1]=(byte)(packed>>8);ram[at+2]=(byte)input;ram[at+3]=(byte)(input>>8);}
 private void nativeProbe(boolean late)throws Exception {
  long init=late?0x19382:0x1935e,base=late?0x59038:0x62548,global=late?0xe676:0xe674;
  long lookup=late?0x5a3a:0x2d3ea,dispatch=late?0x6bc0:0x2e1da,one=late?0x669a:0x2dd08,two=late?0x6736:0x2dd8c;
  Set<Long> allowed=new HashSet<>(Arrays.asList(lookup,dispatch,one,two));int cases=0;
  for(int kind=1;kind<=2;kind++){
   long caller=kind==1?(late?0x2164c:0x69fa):(late?0x2001a:0x201e6);
   long desc=kind==1?(late?0x603d2:0x6be7e):(late?0x684f2:0x7341c);
   long values=kind==1?(late?0x73d3a:0x851e2):(late?0x7b978:0x8bb28);
   long xp=kind==1?(late?0xf0034:0xf0050):(late?0xf0064:0xf0068),yp=late?0xf0068:0xf006c;
   if(kind==1)xp=((getShort(toAddr(desc+24))&65535L)<<16)|(getShort(toAddr(desc+22))&65535L);
   int nx=kind==1?(late?16:17):8,ny=kind==1?1:8;
   for(int x:new int[]{0,nx/2,nx-2})for(int y:kind==1?new int[]{0}:new int[]{0,3,6})for(int fx:new int[]{0,1,128,255})for(int fy:kind==1?new int[]{0}:new int[]{0,128,255}){
    EmulatorHelper e=fresh();try {
     execute(e,init,-1,Collections.emptySet());if(word(e,global)!=(base&65535)||word(e,global+2)!=(base>>16))throw new Exception("initializer table base");
     word(e,xp,(x<<8)|fx);if(kind==2)word(e,yp,(y<<8)|fy);
     byte[] before=e.readMemory(toAddr(0),0x90000);
     execute(e,caller,caller+8,allowed);
     int a=word(e,values+2*(y*nx+x)),b=word(e,values+2*(y*nx+x+1));int expected=lerp(a,b,fx);
     if(kind==2){int c=word(e,values+2*((y+1)*nx+x)),d=word(e,values+2*((y+1)*nx+x+1));expected=lerp(expected,lerp(c,d,fx),fy);}
     if((e.readRegister("r4").intValue()&65535)!=expected)throw new Exception("interpolation kind="+kind+" x="+x+" y="+y+" fx="+fx+" fy="+fy+" expected="+expected+" got="+e.readRegister("r4"));
     byte[] after=e.readMemory(toAddr(0),before.length);for(int k=0;k<before.length;k++)if((k<0xfe00||k>=0x10000)&&before[k]!=after[k])throw new Exception("unexpected memory write "+Integer.toHexString(k));cases++;
    }finally{e.dispose();}
   }
   println("NATIVE_MAP kind="+kind+" caller="+Long.toHexString(caller)+" descriptor="+Long.toHexString(desc)+" PASS");
  }
  println("NATIVE_DONE cases="+cases+" explicit_CALLS_RETS_bridge injected_axis_packed_RAM no_hardware");
  long axisHelper=late?0x6002:0x2d7e6,axisCall=late?0x44276:0x69f2,mapCall=late?0x2164c:0x69fa;
  long axisData=late?0x7160a:0x81a18,values=late?0x73d3a:0x851e2;int n=late?16:17;
  allowed.add(axisHelper);int[] xs=new int[n];for(int k=0;k<n;k++)xs[k]=(short)(getShort(toAddr(axisData+2*k))&65535);
  TreeSet<Integer> inputs=new TreeSet<>();for(int x:xs){inputs.add(x-1);inputs.add(x);inputs.add(x+1);}int axisCases=0;
  for(int input:inputs){EmulatorHelper e=fresh();try {
   execute(e,init,-1,Collections.emptySet());byte[] high=new byte[0x10000];Arrays.fill(high,(byte)0xa5);e.writeMemory(toAddr(0xf0000),high);e.writeRegister("r9",input&65535);
   if(late){execute(e,axisCall,axisCall+6,allowed);execute(e,mapCall,mapCall+8,allowed);}
   else execute(e,axisCall,mapCall+8,allowed);
   if(!operandStack.isEmpty())throw new Exception("operand stack imbalance");
   int k=0;while(k<n-1&&input>=xs[k+1])k++;int frac=input<=xs[0]||k==n-1?0:((input-xs[k])<<8)/(xs[k+1]-xs[k]);
   int expected=word(e,values+2*k);if(frac!=0)expected=lerp(expected,word(e,values+2*(k+1)),frac);
   long cache=late?0xf0008:0xf0050;int packed=(k<<8)|frac;high[(int)(cache-0xf0000)]=(byte)packed;high[(int)(cache-0xf0000)+1]=(byte)(packed>>8);high[(int)(cache-0xf0000)+2]=(byte)input;high[(int)(cache-0xf0000)+3]=(byte)(input>>8);
   if(!Arrays.equals(high,e.readMemory(toAddr(0xf0000),high.length)))throw new Exception("axis RAM scope");
   if((e.readRegister("r4").intValue()&65535)!=expected)throw new Exception("axis compose input="+input+" expected="+expected+" got="+e.readRegister("r4"));axisCases++;
  }finally{e.dispose();}}
  println("NATIVE_AXIS_MAP_SCOPE_V2 cases="+axisCases+" signed_word_input actual_axis_call="+Long.toHexString(axisCall)+" "+(late?"explicit_PC_gap_to_map":"continuous_axis_and_map")+" PASS");
  long xcall=late?0x2798c:0x27f8e,ycall=late?0x2b766:0x2a766,tcall=late?0x2001a:0x201e6;
  long xaxis=late?0x71b3a:0x81adc,yaxis=late?0x71b4a:0x81aec,table=late?0x7b978:0x8bb28;
  long xcache=late?0xf0064:0xf0068,ycache=late?0xf0068:0xf006c;
  int[] xx=new int[8],yy=new int[8];for(int k=0;k<8;k++){xx[k]=(short)getShort(toAddr(xaxis+2*k));yy[k]=(short)getShort(toAddr(yaxis+2*k));}
  TreeSet<Integer> xi=new TreeSet<>(),yi=new TreeSet<>();for(int k:new int[]{0,4,7})for(int delta:new int[]{-1,0,1}){xi.add(xx[k]+delta);yi.add(yy[k]+delta);}int composed=0;
  for(int x:xi)for(int y:yi){EmulatorHelper e=fresh();try {
   execute(e,init,-1,Collections.emptySet());byte[] high=new byte[0x10000];Arrays.fill(high,(byte)0xa5);e.writeMemory(toAddr(0xf0000),high);byte[] rom=e.readMemory(toAddr(0),0x90000);
   e.writeRegister("r9",x&65535);execute(e,xcall,xcall+8,allowed);
   e.writeRegister("r9",y&65535);execute(e,ycall,ycall+8,allowed);
   execute(e,tcall,tcall+8,allowed);if(!operandStack.isEmpty())throw new Exception("2D operand stack");
   int px=packed(xx,x),py=packed(yy,y),ix=px>>8,iy=py>>8,fx=px&255,fy=py&255;
   int a=word(e,table+2*(iy*8+ix));int top=fx==0?a:lerp(a,word(e,table+2*(iy*8+ix+1)),fx),expected=top;
   if(fy!=0){int bottom=word(e,table+2*((iy+1)*8+ix));if(fx!=0)bottom=lerp(bottom,word(e,table+2*((iy+1)*8+ix+1)),fx);expected=lerp(top,bottom,fy);}
   if((e.readRegister("r4").intValue()&65535)!=expected)throw new Exception("2D composed result x="+x+" y="+y);
   expectedCache(high,xcache,px,x);expectedCache(high,ycache,py,y);
   if(!Arrays.equals(high,e.readMemory(toAddr(0xf0000),high.length)))throw new Exception("2D RAM scope");
   byte[] after=e.readMemory(toAddr(0),rom.length);for(int k=0;k<rom.length;k++)if((k<0xfe00||k>=0x10000)&&rom[k]!=after[k])throw new Exception("2D ROM scope");composed++;
  }finally{e.dispose();}}
  println("NATIVE_2D_AXIS_MAP cases="+composed+" real_signed_axis_calls="+Long.toHexString(xcall)+","+Long.toHexString(ycall)+" map="+Long.toHexString(tcall)+" explicit_PC_gaps exact_8byte_RAM_scope PASS");
 }
 public void run() throws Exception {
  if(getScriptArgs().length>0&&getScriptArgs()[0].startsWith("native")){nativeProbe(getScriptArgs()[0].equals("native-late"));return;}
  for(String arg:getScriptArgs()) {
   long root=Long.decode(arg); TreeSet<Long> seen=new TreeSet<>(); ArrayDeque<Address> todo=new ArrayDeque<>();todo.add(toAddr(root));
   println("ROOT "+Long.toHexString(root));
   while(!todo.isEmpty()) {
    Address a=todo.remove();if(!seen.add(a.getOffset()))continue;if(seen.size()>2500)throw new Exception("CFG bound");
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
