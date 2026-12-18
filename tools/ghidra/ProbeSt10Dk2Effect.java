/* Bounded native scalar consumers. No interrupts, scheduler, hardware or save.
 * @category opencalib
 */
import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.memstate.MemoryState;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import ghidra.program.model.listing.Instruction;
import java.nio.file.*;
import java.util.*;

public class ProbeSt10Dk2Effect extends GhidraScript {
    private int left;private long page;private int[][] patches;
    private long mask,cal;private int cases;
    private void word(EmulatorHelper e,long a,int v){e.writeMemory(toAddr(a),new byte[]{(byte)v,(byte)(v>>8)});}
    private int word(EmulatorHelper e,long a){byte[] b=e.readMemory(toAddr(a),2);return (b[0]&255)|((b[1]&255)<<8);}
    private int romWord(long a)throws Exception{return (getByte(toAddr(a))&255)|((getByte(toAddr(a+1))&255)<<8);}
    private EmulatorHelper fresh(int variant,long pc)throws Exception{
        left=0;page=0;EmulatorHelper e=new EmulatorHelper(currentProgram);
        e.registerCallOtherCallback("GetPagedOffset",new Translate(1,-1));
        e.registerCallOtherCallback("segment",new Translate(2,-1));
        e.registerCallOtherCallback("c166_reg_offset_addr",new Translate(1,2));
        for(int r=0;r<16;r++)e.writeRegister("r"+r,0);
        e.writeRegister("PSW",0);e.writeRegister("r0",0xa000);e.writeRegister(e.getPCRegister(),pc);
        byte[] ram=new byte[0x8000];Arrays.fill(ram,(byte)0x5a);e.writeMemory(toAddr(0xf0000),ram);
        byte[] local=new byte[0x400];Arrays.fill(local,(byte)0xa5);e.writeMemory(toAddr(0xa000),local);
        for(int a=0xfd00;a<0xfe00;a+=2)word(e,a,0xa55a);
        for(int[] p:patches){boolean monitor=p[0]>=mask&&p[0]<mask+62;
            if(variant==1||(variant==2&&monitor)||(variant==3&&!monitor))e.writeMemory(toAddr(p[0]),new byte[]{(byte)p[2]});}
        return e;
    }
    private void step(EmulatorHelper e)throws Exception{
        long pc=e.getExecutionAddress().getOffset();Instruction ins=getInstructionAt(toAddr(pc));
        if(ins==null){disassemble(toAddr(pc));ins=getInstructionAt(toAddr(pc));}
        if(ins==null)throw new Exception("decode "+Long.toHexString(pc));
        if(ins.getFlowType().isCall()||ins.getFlowType().isComputed()||ins.getMnemonicString().equalsIgnoreCase("rets"))throw new Exception("unexpected flow "+ins);
        boolean extp=ins.getMnemonicString().equalsIgnoreCase("extp");
        if(extp){byte[] b=ins.getBytes();if((b[0]&255)!=0xd7||b.length!=4)throw new Exception("unexpected EXTP");
            page=(b[2]&255)|((b[3]&255)<<8);left=((b[1]>>4)&3)+1;
            if(page!=0x18&&page!=0x1d&&page!=0x3d&&page!=0x3c)throw new Exception("unknown page");}
        if(!e.step(monitor))throw new Exception(e.getLastError()+" at "+ins);
        if(!extp&&left>0)left--;
    }
    private void runTo(EmulatorHelper e,long stop)throws Exception{
        for(int n=0;n<120;n++){if(e.getExecutionAddress().getOffset()==stop)return;step(e);}throw new Exception("step limit");
    }
    private void scope(EmulatorHelper e,byte[] ram,byte[] local,byte[] flags)throws Exception{
        if(!Arrays.equals(ram,e.readMemory(toAddr(0xf0000),0x8000)))throw new Exception("XRAM write scope");
        if(!Arrays.equals(local,e.readMemory(toAddr(0xa000),0x400)))throw new Exception("local RAM write scope");
        if(!Arrays.equals(flags,e.readMemory(toAddr(0xfd00),0x100)))throw new Exception("flag write scope");
    }
    private void put(byte[] b,int at,int v){b[at]=(byte)v;b[at+1]=(byte)(v>>8);}
    @Override public void run()throws Exception{
        String[] a=getScriptArgs();cal=Long.decode(a[0]);mask=Long.decode(a[1]);
        List<int[]> p=new ArrayList<>();for(String line:Files.readAllLines(Paths.get(a[2]))){String[] v=line.split(" ");p.add(new int[]{Integer.parseInt(v[0],16),Integer.parseInt(v[1],16),Integer.parseInt(v[2],16)});}patches=p.toArray(new int[0][]);
        List<String> locations=Files.readAllLines(Paths.get(a[3]));
        int[] totals=new int[5];
        for(String line:locations){String[] v=line.split(" ");String kind=v[0];long entry=Long.decode(v[1]);
            if(kind.equals("threshold")){
                int output=Integer.parseInt(v[2]);int threshold=romWord(cal+0x236);
                for(int variant=0;variant<4;variant++)for(int input:new int[]{0,threshold-1,threshold,threshold+1,65534,65535})for(int gates=0;gates<4;gates++){
                    EmulatorHelper e=fresh(variant,entry-8);try{
                        word(e,0xf40b4,input);
                        int r8=(0x2555&~(1<<output))|((gates&1)<<15);e.writeRegister("r8",r8);e.writeRegister("r12",0xbeef);
                        int old=(0xa55a&~0x44)|((gates>>1)<<2)|((gates&1)<<6);word(e,0xfd22,old);
                        byte[] ram=e.readMemory(toAddr(0xf0000),0x8000),local=e.readMemory(toAddr(0xa000),0x400),flags=e.readMemory(toAddr(0xfd00),0x100);
                        int expected=input>=(variant==1||variant==3?65535:threshold)&&(gates&1)!=0&&(gates&2)==0?1:0;
                        runTo(e,entry+32);int expectedR8=(r8&~(1<<output))|(expected<<output);
                        if((e.readRegister("r8").intValue()&65535)!=expectedR8)throw new Exception("threshold r8");
                        put(flags,0x22,(old&~0x40)|(expected<<6));scope(e,ram,local,flags);totals[0]++;cases++;
                    }finally{e.dispose();}
                }
                println("THRESHOLD entry="+Long.toHexString(entry)+" threshold="+threshold+" source=F40B4 recipe_FFFF_allows_equality_with_other_gates PASS");
            }else if(kind.equals("window")){
                int reg=Integer.parseInt(v[2]);long pass=entry+28,fail=entry+112;
                int lo=romWord(cal+0x238),hi=romWord(cal+0x23e);
                for(int variant=0;variant<4;variant++)for(int input:new int[]{0,lo-1,lo,(lo+hi)/2,hi,hi+1,65535}){
                    EmulatorHelper e=fresh(variant,entry-8);try{
                        e.writeRegister("r"+reg,0xbeef);word(e,0xf4062,input);e.writeRegister("r8",0xa55a);
                        byte[] ram=e.readMemory(toAddr(0xf0000),0x8000),local=e.readMemory(toAddr(0xa000),0x400),flags=e.readMemory(toAddr(0xfd00),0x100);
                        boolean reached=false,stopped=false;
                        for(int n=0;n<80;n++){long pc=e.getExecutionAddress().getOffset();if(pc==pass){reached=true;stopped=true;break;}if(pc==fail){stopped=true;break;}step(e);}
                        if(!stopped||reached!=((variant==0||variant==2)&&input>=lo&&input<=hi))throw new Exception("window boundary");
                        if(!reached&&(e.readRegister("r8").intValue()&0x4000)!=0)throw new Exception("window false bit");
                        scope(e,ram,local,flags);totals[1]++;cases++;
                    }finally{e.dispose();}
                }
                println("WINDOW entry="+Long.toHexString(entry)+" low="+lo+" high="+hi+" source=F4062 recipe_empty PASS");
            }else if(kind.equals("option")){
                long counter=Long.decode(v[2]),flag=Long.decode(v[3]);int bit=Integer.parseInt(v[4]);
                int t1=romWord(cal+0x502),t2=romWord(cal+0x510);
                for(int variant=0;variant<4;variant++)for(int rpm:new int[]{3500,3501})for(int input:new int[]{t1-1,t1})for(int count:new int[]{t2-1,t2})for(int prior=0;prior<2;prior++){
                    EmulatorHelper e=fresh(variant,entry);try{
                        word(e,0xf4062,rpm);word(e,0xf412c,input);word(e,counter,count);
                        int old=(0xa55a&~(1<<bit))|(prior<<bit);word(e,flag,old);
                        byte[] ram=e.readMemory(toAddr(0xf0000),0x8000),local=e.readMemory(toAddr(0xa000),0x400),flags=e.readMemory(toAddr(0xfd00),0x100);
                        boolean eligible=(variant==0||variant==2)&&rpm<=3500&&input>=t1;
                        boolean ready=eligible&&count>=t2;int next=!eligible?0:ready?count:count+1;
                        runTo(e,entry+76);put(local,(int)(counter-0xa000),next);put(flags,(int)(flag-0xfd00),(old&~(1<<bit))|(ready?1<<bit:0));scope(e,ram,local,flags);totals[2]++;cases++;
                    }finally{e.dispose();}
                }
                println("OPTION entry="+Long.toHexString(entry)+" counter="+Long.toHexString(counter)+" flag="+Long.toHexString(flag)+"."+bit+" thresholds="+t1+","+t2+" recipe_resets_both PASS");
            }else if(kind.equals("switch")){
                int bit=Integer.parseInt(v[2]);long enabled=entry+24;
                int disabled=romWord(entry+22);long target=(entry&0xff0000)|disabled;
                for(int variant=0;variant<4;variant++)for(int prior=0;prior<2;prior++){
                    EmulatorHelper e=fresh(variant,entry);try{
                        e.writeRegister("r8",prior==0?0:65535);int old=prior==0?0xa55a&~0x8000:0xa55a|0x8000;word(e,0xfd22,old);
                        byte[] ram=e.readMemory(toAddr(0xf0000),0x8000),local=e.readMemory(toAddr(0xa000),0x400),flags=e.readMemory(toAddr(0xfd00),0x100);
                        boolean on=variant==0||variant==2;runTo(e,on?enabled:target);
                        put(flags,0x22,(old&~0x8000)|(on?0x8000:0));scope(e,ram,local,flags);totals[3]++;cases++;
                    }finally{e.dispose();}
                }
                println("SWITCH entry="+Long.toHexString(entry)+" disabled_target="+Long.toHexString(target)+" monitor_only_keeps_enabled PASS");
            }else if(kind.equals("signal")){
                for(int variant=0;variant<4;variant++)for(int input:new int[]{0,0x1234,65535})for(int prior:new int[]{0,65535}){
                    EmulatorHelper e=fresh(variant,entry);try{
                        e.writeRegister("r13",input);word(e,0xf428a,prior);
                        byte[] ram=e.readMemory(toAddr(0xf0000),0x8000),local=e.readMemory(toAddr(0xa000),0x400),flags=e.readMemory(toAddr(0xfd00),0x100);
                        runTo(e,entry+32);put(ram,0x428a,(variant==0||variant==2)?input:0);scope(e,ram,local,flags);totals[4]++;cases++;
                    }finally{e.dispose();}
                }
                println("SIGNAL entry="+Long.toHexString(entry)+" recipe_zero_F428A monitor_only_preserves_input PASS");
            }else throw new Exception("unknown probe "+kind);
        }
        println("RESULT cases="+cases+" groups="+Arrays.toString(totals)+" PASS");
    }
    private class Translate extends BreakCallBack{
        private int a,b;Translate(int a,int b){this.a=a;this.b=b;}
        @Override public boolean pcodeCallback(PcodeOpRaw op){MemoryState s=emulate.getMemoryState();long off=(s.getValue(op.getInput(a))+(b<0?0:s.getValue(op.getInput(b))))&65535;long physical=off;
            if(left>0)physical=(page<<14)|(off&0x3fff);else if(!((off>=0xa000&&off<0xa400)||off>=0xfd00))throw new IllegalStateException("unknown direct access "+Long.toHexString(off));s.setValue(op.getOutput(),physical);return true;}
    }
}
