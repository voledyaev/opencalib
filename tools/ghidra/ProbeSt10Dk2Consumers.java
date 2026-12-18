/* Native option-to-output path and explicit signal-to-buffer composition.
 * Synthetic caller inputs; CALLS/RETS PC bridges, not hardware stack/IRQ.
 * @category opencalib
 */
import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.memstate.MemoryState;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import ghidra.program.model.listing.Instruction;
import java.util.*;
import java.nio.file.*;

public class ProbeSt10Dk2Consumers extends GhidraScript {
    private int left,calls;private long page,helper,entry,stop,cal,counter,flag,stored,signal,pack,mask;private int bit;
    private int[][] patches;
    private void word(EmulatorHelper e,long a,int v){e.writeMemory(toAddr(a),new byte[]{(byte)v,(byte)(v>>8)});}
    private int word(EmulatorHelper e,long a){byte[] b=e.readMemory(toAddr(a),2);return (b[0]&255)|((b[1]&255)<<8);}
    private void dword(EmulatorHelper e,long a,long v){word(e,a,(int)v);word(e,a+2,(int)(v>>16));}
    private int romWord(long a)throws Exception{return (getByte(toAddr(a))&255)|((getByte(toAddr(a+1))&255)<<8);}
    private void put(byte[] b,int at,int v){b[at]=(byte)v;b[at+1]=(byte)(v>>8);}
    private EmulatorHelper fresh(int variant,long pc)throws Exception{
        left=0;page=0;calls=0;EmulatorHelper e=new EmulatorHelper(currentProgram);
        e.registerCallOtherCallback("GetPagedOffset",new Translate(1,-1));e.registerCallOtherCallback("segment",new Translate(2,-1));e.registerCallOtherCallback("c166_reg_offset_addr",new Translate(1,2));
        for(int r=0;r<16;r++)e.writeRegister("r"+r,0);e.writeRegister("PSW",0);e.writeRegister("r0",0xa000);e.writeRegister(e.getPCRegister(),pc);
        byte[] ram=new byte[0x8000];Arrays.fill(ram,(byte)0x5a);e.writeMemory(toAddr(0xf0000),ram);
        byte[] local=new byte[0x400];Arrays.fill(local,(byte)0xa5);e.writeMemory(toAddr(0xa000),local);
        for(int a=0xfd00;a<0xfe00;a+=2)word(e,a,0xa55a);
        for(int[] p:patches)if(variant==1||(variant==2&&p[0]>=mask&&p[0]<mask+62))e.writeMemory(toAddr(p[0]),new byte[]{(byte)p[2]});return e;
    }
    private void runTo(EmulatorHelper e,long end)throws Exception{
        Long ret=null;
        for(int n=0;n<500;n++){
            long pc=e.getExecutionAddress().getOffset();if(pc==end){if(ret!=null)throw new Exception("unfinished call");return;}
            Instruction ins=getInstructionAt(toAddr(pc));if(ins==null){disassemble(toAddr(pc));ins=getInstructionAt(toAddr(pc));}if(ins==null)throw new Exception("decode");
            byte[] b=ins.getBytes();String m=ins.getMnemonicString().toLowerCase();
            if(m.equals("calls")){long target=((b[1]&255)<<16)|(b[2]&255)|((b[3]&255)<<8);
                if(target!=helper||ret!=null||(pc!=entry+108&&pc!=entry+138))throw new Exception("unexpected CALLS");
                if(left!=0)throw new Exception("active EXTP at CALLS");ret=pc+4;calls++;e.writeRegister(e.getPCRegister(),target);continue;}
            if(m.equals("rets")){if(ret==null||pc!=helper+22)throw new Exception("unexpected RETS");e.writeRegister(e.getPCRegister(),ret);ret=null;continue;}
            if(ins.getFlowType().isCall()||ins.getFlowType().isComputed())throw new Exception("unknown flow");
            boolean extp=m.equals("extp");if(extp){if(b.length!=4||(b[0]&255)!=0xd7)throw new Exception("unknown EXTP");page=(b[2]&255)|((b[3]&255)<<8);left=((b[1]>>4)&3)+1;if(page!=0x18&&page!=0x1d&&page!=0x3d)throw new Exception("unknown page");}
            if(!e.step(monitor))throw new Exception(e.getLastError()+" at "+ins);if(!extp&&left>0)left--;
        }throw new Exception("step limit");
    }
    private void scope(EmulatorHelper e,byte[] ram,byte[] local,byte[] flags)throws Exception{
        if(!Arrays.equals(ram,e.readMemory(toAddr(0xf0000),0x8000)))throw new Exception("XRAM scope");
        if(!Arrays.equals(local,e.readMemory(toAddr(0xa000),0x400)))throw new Exception("local scope");
        if(!Arrays.equals(flags,e.readMemory(toAddr(0xfd00),0x100)))throw new Exception("flag scope");
    }
    @Override public void run()throws Exception{
        String[] a=getScriptArgs();entry=Long.decode(a[0]);stop=Long.decode(a[1]);cal=Long.decode(a[2]);counter=Long.decode(a[3]);flag=Long.decode(a[4]);bit=Integer.parseInt(a[5]);stored=Long.decode(a[6]);helper=Long.decode(a[7]);signal=Long.decode(a[8]);pack=Long.decode(a[9]);mask=Long.decode(a[10]);
        List<int[]> edits=new ArrayList<>();for(String line:Files.readAllLines(Paths.get(a[11]))){String[] p=line.split(" ");edits.add(new int[]{Integer.parseInt(p[0],16),Integer.parseInt(p[1],16),Integer.parseInt(p[2],16)});}patches=edits.toArray(new int[0][]);
        int cases=0;int coefficient=romWord(cal+0x4fc),threshold=romWord(cal+0x510);
        for(int variant=0;variant<3;variant++)for(int profile=0;profile<3;profile++)for(int raw:new int[]{0x8000,0xffff,0,1,0x7fff})for(long remembered:new long[]{0,0x100,0x12345678L,0xffffffffL}){
            EmulatorHelper e=fresh(variant,entry);try{
                int rpm=profile==2?3501:3500;int count=profile==1?threshold-1:threshold;
                word(e,0xf4062,rpm);word(e,0xf412c,romWord(cal+0x502));word(e,counter,count);dword(e,stored,remembered);e.writeRegister("r2",raw);
                int prior=(0xa55a&~(1<<bit))|(profile==0?0:1<<bit);word(e,flag,prior);word(e,0xf4648,0xbeef);
                byte[] ram=e.readMemory(toAddr(0xf0000),0x8000),local=e.readMemory(toAddr(0xa000),0x400),flags=e.readMemory(toAddr(0xfd00),0x100);
                boolean ready=variant!=1&&profile==0;
                int next=variant==1||profile==2?0:profile==1?count+1:count;
                long value;
                if(!ready)value=remembered;
                else{
                    long x=(Math.abs((int)(short)raw)*256L*coefficient)&0xffffffffL;
                    long y=(((65536-coefficient)&65535L)*remembered)&0xffffffffL;
                    long sum=x+y;if(sum>0xffffffffL)sum=0xffffffffL;
                    long rounded=sum>0xffff8000L?0xffffffffL:(sum+0x7fff)&0xffffffffL;
                    value=rounded>>>16;
                }
                int expected=(int)((value>>>8)&65535);
                runTo(e,stop);
                if(word(e,0xf4648)!=expected||(e.readRegister("r2").intValue()&65535)!=expected)throw new Exception("option output mismatch variant="+variant+" profile="+profile+" raw="+raw+" stored="+Long.toHexString(remembered)+" expected="+expected+" actual="+word(e,0xf4648));
                if(calls!=(ready?2:0))throw new Exception("multiply call count");
                put(ram,0x4648,expected);put(local,(int)(counter-0xa000),next);put(flags,(int)(flag-0xfd00),(prior&~(1<<bit))|(ready?1<<bit:0));scope(e,ram,local,flags);
                if(profile==0&&raw==1&&remembered==0x12345678L)println("OUTPUT variant="+variant+" F4648="+Integer.toHexString(expected)+" remembered=12345678 calls="+calls+" PASS");
                cases++;
            }finally{e.dispose();}
        }
        println("OPTION_TO_OUTPUT cases="+cases+" coefficient="+coefficient+" PASS");
        int packed=0;
        for(int variant=0;variant<3;variant++)for(int input:new int[]{0,31,32,8191,65535})for(int prior:new int[]{0,65535}){
            EmulatorHelper e=fresh(variant,signal);try{
                e.writeRegister("r13",input);word(e,0xf428a,prior);
                byte[] ram=e.readMemory(toAddr(0xf0000),0x8000),local=e.readMemory(toAddr(0xa000),0x400),flags=e.readMemory(toAddr(0xfd00),0x100);
                runTo(e,signal+32);int source=variant==1?0:input;
                if(word(e,0xf428a)!=source)throw new Exception("signal source");
                // Explicit gap: preserve native F428A; separately enter its
                // real buffer consumer. No scheduler/outer caller is claimed.
                left=0;e.writeRegister(e.getPCRegister(),pack);runTo(e,pack+14);
                put(ram,0x428a,source);local[0]=(byte)(source>>>5);scope(e,ram,local,flags);packed++;
            }finally{e.dispose();}
        }
        println("SIGNAL_TO_BUFFER cases="+packed+" explicit_gap=true RAM_A000=(F428A>>5)&FF PASS");
        println("RESULT cases="+(cases+packed)+" PASS");
    }
    private class Translate extends BreakCallBack{
        private int a,b;Translate(int a,int b){this.a=a;this.b=b;}
        @Override public boolean pcodeCallback(PcodeOpRaw op){MemoryState s=emulate.getMemoryState();long off=(s.getValue(op.getInput(a))+(b<0?0:s.getValue(op.getInput(b))))&65535;long physical=off;if(left>0)physical=(page<<14)|(off&0x3fff);else if(!((off>=0xa000&&off<0xa400)||off>=0xfd00))throw new IllegalStateException("unknown direct memory "+Long.toHexString(off));s.setValue(op.getOutput(),physical);return true;}
    }
}
