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
public class ProbeM73BoschMapGroups extends GhidraScript {
 private int left; private long segment; private EmulatorHelper active; protected ArrayDeque<Long> operandStack;
 protected void word(EmulatorHelper e,long a,int v){e.writeMemory(toAddr(a),new byte[]{(byte)v,(byte)(v>>8)});}
 protected int word(EmulatorHelper e,long a){byte[] b=e.readMemory(toAddr(a),2);return (b[0]&255)|((b[1]&255)<<8);}
 private class Translate extends BreakCallBack {
  final int a,b; Translate(int a,int b){this.a=a;this.b=b;}
  public boolean pcodeCallback(PcodeOpRaw op){MemoryState s=emulate.getMemoryState();long off=(s.getValue(op.getInput(a))+(b<0?0:s.getValue(op.getInput(b))))&65535;
   long physical=off;if(left>0)physical=(segment<<16)|off;else if(off<0xfe00){int p=word(active,0xfe00+2*(int)(off>>14))&1023;physical=((long)p<<14)|(off&0x3fff);}s.setValue(op.getOutput(),physical);return true;}
 }
 private class SwitchLoad extends BreakCallBack {
  public boolean pcodeCallback(PcodeOpRaw op){
   long pc=active.getExecutionAddress().getOffset();if(pc!=mapSpecial&&pc!=axisSpecial)throw new IllegalStateException("unreviewed special load "+Long.toHexString(pc));
   if(left<=0)throw new IllegalStateException("special load without EXTS");
   MemoryState s=emulate.getMemoryState();long physical=(segment<<16)|(s.getValue(op.getInput(1))&65535);
   s.setValue(op.getOutput(),word(active,physical));return true;
  }
 }
 protected EmulatorHelper fresh(){
  EmulatorHelper e=new EmulatorHelper(currentProgram);active=e;left=0;segment=0;operandStack=new ArrayDeque<>();
  e.registerCallOtherCallback("push",new BreakCallBack(){public boolean pcodeCallback(PcodeOpRaw op){long pc=active.getExecutionAddress().getOffset();if(pc!=pushAt)throw new IllegalStateException("unreviewed PUSH");operandStack.push(emulate.getMemoryState().getValue(op.getInput(1))&65535);return true;}});
  e.registerCallOtherCallback("pop",new BreakCallBack(){public boolean pcodeCallback(PcodeOpRaw op){long pc=active.getExecutionAddress().getOffset();if(pc!=popAt||operandStack.isEmpty())throw new IllegalStateException("unreviewed POP");emulate.getMemoryState().setValue(op.getInput(1),operandStack.pop());return true;}});
  e.registerCallOtherCallback("c166_switch_load",new SwitchLoad());
  e.registerCallOtherCallback("__nop",new BreakCallBack(){public boolean pcodeCallback(PcodeOpRaw op){return true;}});
  e.registerCallOtherCallback("GetPagedOffset",new Translate(1,-1));e.registerCallOtherCallback("segment",new Translate(2,-1));e.registerCallOtherCallback("c166_reg_offset_addr",new Translate(1,2));
  for(int k=0;k<16;k++)e.writeRegister("r"+k,0);e.writeRegister("PSW",0);word(e,0xff1c,0);word(e,0xff1e,65535);word(e,0xfe12,0x9f00);for(int k=0;k<4;k++)word(e,0xfe00+2*k,k);return e;
 }
 protected void execute(EmulatorHelper e,long start,long end,Set<Long> allowed)throws Exception {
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
 protected int lerp(int a,int b,int f){return (a+(((short)(b-a)*f)>>8))&65535;}
 protected int packed(int[] xs,int input){int k=0;while(k<xs.length-1&&input>=xs[k+1])k++;int f=input<=xs[0]||k==xs.length-1?0:((input-xs[k])<<8)/(xs[k+1]-xs[k]);return (k<<8)|f;}
 protected void expectedCache(byte[] ram,long pointer,int packed,int input){int at=(int)(pointer-0xf0000);ram[at]=(byte)packed;ram[at+1]=(byte)(packed>>8);ram[at+2]=(byte)input;ram[at+3]=(byte)(input>>8);}
 protected long axisSpecial,mapSpecial,pushAt,popAt;
 private long number(String[] args,int i){return Long.decode(args[i]);}
 private void nativeProbe(String[] args)throws Exception {
  long init=number(args,1),base=number(args,2),global=number(args,3),lookup=number(args,4),dispatch=number(args,5),axis=number(args,6),one=number(args,7),two=number(args,8);
  boolean late=number(args,9)!=0;axisSpecial=axis+0x54;mapSpecial=two+(late?0x58:0x4c);pushAt=axis+8;popAt=axis+0x86;
  Set<Long> allowed=new HashSet<>(Arrays.asList(lookup,dispatch,axis,one,two));int total=0;
  if(args[0].equals("source-control")){
   long at=number(args,13),mirror=number(args,29),axisCall=number(args,11),axisSize=number(args,12),cache=number(args,15);
   int first=(short)getShort(toAddr(at)),second=(short)getShort(toAddr(at+2)),input=first+(second-first)/2,delta=(second-first)/4;
   if(at==mirror||delta<=0)throw new Exception("source control requires distinct ROM copies");
   int stock=((input-first)<<8)/(second-first);
   for(int variant=0;variant<2;variant++){EmulatorHelper e=fresh();try{
    execute(e,init,-1,Collections.emptySet());word(e,variant==0?mirror:at,first+delta);e.writeRegister("r9",input&65535);
    execute(e,axisCall,axisCall+axisSize,allowed);int expected=variant==0?stock:((input-first-delta)<<8)/(second-first-delta);
    if(word(e,cache)!=expected||(variant==1&&expected==stock)||!operandStack.isEmpty())throw new Exception("inline/mirror source control");
   }finally{e.dispose();}}
   println("GROUP_AXIS_SOURCE_CONTROL cases=2 mirror_change_no_effect inline_change_changes_packed PASS");return;
  }

  for(int kind=1;kind<=2;kind++){
   long mapCall=number(args,kind==1?10:17),xcall=number(args,kind==1?11:18),xsize=number(args,kind==1?12:19),ycall=kind==1?0:number(args,20),ysize=kind==1?0:number(args,21);
   long xdata=number(args,kind==1?13:22),ydata=kind==1?0:number(args,23),xp=number(args,kind==1?15:24),yp=kind==1?0:number(args,25),values=number(args,kind==1?16:26);
   int nx=(int)number(args,kind==1?14:27),ny=kind==1?1:(int)number(args,28);
   int[] xs=new int[nx],ys=new int[ny];for(int k=0;k<nx;k++)xs[k]=(short)getShort(toAddr(xdata+2*k));if(kind==2)for(int k=0;k<ny;k++)ys[k]=(short)getShort(toAddr(ydata+2*k));
   TreeSet<Integer> xi=new TreeSet<>(),yi=new TreeSet<>();for(int k:new int[]{0,nx/2,nx-1})for(int delta:new int[]{-1,0,1})xi.add(xs[k]+delta);
   if(kind==1)yi.add(0);else for(int k:new int[]{0,ny/2,ny-1})for(int delta:new int[]{-1,0,1})yi.add(ys[k]+delta);
   int cases=0;
   for(int x:xi)for(int y:yi){EmulatorHelper e=fresh();try {
    execute(e,init,-1,Collections.emptySet());if(word(e,global)!=(base&65535)||word(e,global+2)!=(base>>16))throw new Exception("own initializer base mismatch");
    byte[] high=new byte[0x10000];Arrays.fill(high,(byte)0xa5);e.writeMemory(toAddr(0xf0000),high);byte[] rom=e.readMemory(toAddr(0),0x90000);
    e.writeRegister("r9",x&65535);execute(e,xcall,xcall+xsize,allowed);
    if(kind==2){e.writeRegister("r9",y&65535);execute(e,ycall,ycall+ysize,allowed);}
    execute(e,mapCall,mapCall+8,allowed);if(!operandStack.isEmpty())throw new Exception("operand stack imbalance");
    int px=packed(xs,x),py=kind==1?0:packed(ys,y),ix=px>>8,iy=py>>8,fx=px&255,fy=py&255;
    int a=word(e,values+2*(iy*nx+ix));int top=fx==0?a:lerp(a,word(e,values+2*(iy*nx+ix+1)),fx),expected=top;
    if(fy!=0){int bottom=word(e,values+2*((iy+1)*nx+ix));if(fx!=0)bottom=lerp(bottom,word(e,values+2*((iy+1)*nx+ix+1)),fx);expected=lerp(top,bottom,fy);}
    if((e.readRegister("r4").intValue()&65535)!=expected)throw new Exception("native axis map kind="+kind+" x="+x+" y="+y+" expected="+expected+" got="+e.readRegister("r4"));
    expectedCache(high,xp,px,x);if(kind==2)expectedCache(high,yp,py,y);
    if(!Arrays.equals(high,e.readMemory(toAddr(0xf0000),high.length)))throw new Exception("RAM write scope");
    byte[] after=e.readMemory(toAddr(0),rom.length);for(int k=0;k<rom.length;k++)if((k<0xfe00||k>=0x10000)&&rom[k]!=after[k])throw new Exception("ROM scope");cases++;
   }finally{e.dispose();}}
   println("GROUP_NATIVE kind="+kind+" cases="+cases+" own_axis_call="+Long.toHexString(xcall)+" own_map_call="+Long.toHexString(mapCall)+" explicit_PC_gaps RAM_ROM_scope PASS");total+=cases;
  }
  println("GROUP_NATIVE_DONE cases="+total+" exact_initializer_axis_lookup_helpers no_hardware PASS");
 }
 public void run() throws Exception {
  if(getScriptArgs().length>0&&(getScriptArgs()[0].equals("native")||getScriptArgs()[0].equals("source-control"))){nativeProbe(getScriptArgs());return;}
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
