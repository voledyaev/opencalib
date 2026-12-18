/* Native M73 permission slices and composed curve-to-output path.
 * Explicit PC transfers between slices; no hardware stack or full controller.
 * @category opencalib
 */
import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.memstate.MemoryState;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import ghidra.program.model.listing.Instruction;

public class ProbeM73Permission extends GhidraScript {
    private long page; private int left; private int cases;
    private void word(EmulatorHelper e,long at,int value){e.writeMemory(toAddr(at),new byte[]{(byte)value,(byte)(value>>8)});}
    private int word(EmulatorHelper e,long at){byte[] b=e.readMemory(toAddr(at),2);return (b[0]&255)|((b[1]&255)<<8);}
    private long ref(long pc)throws Exception{byte[] b=getBytes(toAddr(pc),4);return ((0xfd00+2*(b[1]&255))*16L)+((b[3]&255)>>4);}
    private void bit(EmulatorHelper e,long ref,boolean value){long at=ref/16;int mask=1<<(ref%16);word(e,at,(word(e,at)&~mask)|(value?mask:0));}
    private boolean b(int mask,int i){return (mask&(1<<i))!=0;}
    private int set(int word,int bit,boolean val){return (word&~(1<<bit))|(val?(1<<bit):0);}
    private void runTo(EmulatorHelper e,long start,long stop)throws Exception{
        left=0;page=0;e.writeRegister(e.getPCRegister(),start);int steps=0;
        while(stop<0 || e.getExecutionAddress().getOffset()!=stop){
            var pc=e.getExecutionAddress();Instruction ins=getInstructionAt(pc);
            if(ins==null){disassemble(pc);ins=getInstructionAt(pc);}if(ins==null||++steps>4000)throw new Exception("decode/steps "+pc);
            String mnemonic=ins.getMnemonicString().toLowerCase();
            if(mnemonic.equals("calls"))throw new Exception("unexpected CALLS "+pc);
            if(mnemonic.equals("rets")){if(stop<0)return;throw new Exception("unexpected RETS");}
            byte[] op=ins.getBytes();boolean extp=mnemonic.equals("extp");
            if(extp){
                if((op[0]&255)==0xdc)page=e.readRegister("r"+(op[1]&15)).longValue()&0x3ff;
                else if((op[0]&255)==0xd7&&op.length==4)page=(op[2]&255)|((op[3]&255)<<8);
                else throw new Exception("EXTP unsupported");
                if(page!=0x18&&page!=0x19&&page!=0x3d&&page!=0x11)throw new Exception("page unexpected");left=((op[1]>>4)&3)+1;
            }
            if(!e.step(monitor))throw new Exception(e.getLastError());if(!extp&&left>0)left--;
        }
    }
    private EmulatorHelper fresh(int seed){
        EmulatorHelper e=new EmulatorHelper(currentProgram);e.registerCallOtherCallback("GetPagedOffset",new Translate(1,-1));e.registerCallOtherCallback("segment",new Translate(2,-1));e.registerCallOtherCallback("c166_reg_offset_addr",new Translate(1,2));
        byte[] flags=new byte[256];java.util.Arrays.fill(flags,(byte)seed);e.writeMemory(toAddr(0xfd00),flags);e.writeRegister("r8",0xa55a);return e;
    }
    private void check(EmulatorHelper e,byte[] before,int r8,int[][] edits)throws Exception{
        byte[] expected=before.clone();for(int[] ed:edits){int off=ed[0]-0xfd00;int w=(expected[off]&255)|((expected[off+1]&255)<<8);w=set(w,ed[1],ed[2]!=0);expected[off]=(byte)w;expected[off+1]=(byte)(w>>8);}
        if(!java.util.Arrays.equals(expected,e.readMemory(toAddr(0xfd00),256))||e.readRegister("r8").intValue()!=r8)throw new Exception("RAM/flag guard failure pc="+e.getExecutionAddress()+" r8="+e.readRegister("r8")+" expectedr8="+r8+" firstdiff="+java.util.Arrays.mismatch(expected,e.readMemory(toAddr(0xfd00),256)));cases++;
    }
    private long far(byte[] d,int i){return (((d[i+2]&255)|((d[i+3]&255)<<8))*0x4000L)|(((d[i]&255)|((d[i+1]&255)<<8))&0x3fff);}
    @Override public void run()throws Exception{
        String[] args=getScriptArgs();long timer=Long.decode(args[0]),first=Long.decode(args[1]),second=timer-24,helper=Long.decode(args[2]);long[] desc={Long.decode(args[3]),Long.decode(args[4])};long counter=Long.decode(args[5]),timerFlags=Long.decode(args[6]);int timerBit=Integer.parseInt(args[7]);
        long smooth=timer+130,misc=timer+212,fin=timer+248;long down1=Long.decode(args[9]),down2=Long.decode(args[10]);
        long[] tg={ref(timer),ref(timer+10),ref(timer+20),ref(timer+30),ref(timer+36),ref(timer+4)};
        long eg=ref(smooth),g=ref(fin+34);long[] mg=new long[5];for(int i=0;i<5;i++)mg[i]=ref(misc+4*i);
        long[] fg={ref(fin+20),ref(fin+40),ref(fin+44),ref(fin+54)};
        for(int seed:new int[]{0,255,0xa5}){
            for(int m=0;m<64;m++){EmulatorHelper e=fresh(seed);try{for(int i=0;i<6;i++)bit(e,tg[i],b(m,i));byte[] before=e.readMemory(toAddr(0xfd00),256);
                boolean path=(!b(m,5)&&b(m,0))||(b(m,1)&&b(m,5));boolean result=((path&&!b(m,2))||(b(m,2)&&b(m,3)))&&b(m,4);
                runTo(e,timer,timer+54);check(e,before,set(0xa55a,12,result),new int[][]{{0xfd0c,6,result?1:0}});
            }finally{e.dispose();}}
            for(int m=0;m<8;m++){EmulatorHelper e=fresh(seed);try{bit(e,eg,b(m,0));e.writeRegister("r8",set(set(0xa55a,13,b(m,1)),12,b(m,2)));byte[] before=e.readMemory(toAddr(0xfd00),256);boolean result=m==7;
                runTo(e,smooth,smooth+28);int expected=set(set(0xa55a,13,result),12,b(m,2));check(e,before,expected,new int[][]{{0xfd0c,3,result?1:0}});
            }finally{e.dispose();}}
            for(int m=0;m<32;m++){EmulatorHelper e=fresh(seed);try{for(int i=0;i<5;i++)bit(e,mg[i],b(m,i));byte[] before=e.readMemory(toAddr(0xfd00),256);boolean result=m==0;
                runTo(e,misc,misc+36);check(e,before,set(0xa55a,12,result),new int[][]{{0xfd6a,7,result?1:0}});
            }finally{e.dispose();}}
            for(int m=0;m<1024;m++){EmulatorHelper e=fresh(seed);try{int r8=0xa55a;r8=set(r8,13,b(m,1));r8=set(r8,15,b(m,3));r8=set(r8,14,b(m,4));r8=set(r8,12,b(m,8));e.writeRegister("r8",r8);
                for(int i=0;i<4;i++)bit(e,fg[i],b(m,new int[]{2,6,7,9}[i]));bit(e,g,b(m,5));e.writeMemory(toAddr(0xf400a),new byte[]{(byte)(b(m,0)?128:127)});byte[] before=e.readMemory(toAddr(0xfd00),256);
                boolean result=b(m,0)&&b(m,1)&&b(m,2)&&!b(m,3)&&!b(m,4)&&b(m,5)&&!b(m,6)&&!b(m,7)&&b(m,8)&&!b(m,9);
                runTo(e,fin,fin+78);check(e,before,set(r8,15,result),new int[][]{{0xfd04,1,result?1:0},{0xfd1a,2,result?1:0}});
            }finally{e.dispose();}}
        }
        for(int seed:new int[]{0,255,0xa5}){
            for(int m=0;m<4;m++){EmulatorHelper e=fresh(seed);try{bit(e,0xfd04*16L+1,b(m,0));bit(e,0xfd04*16L,b(m,1));byte[] before=e.readMemory(toAddr(0xfd00),256);boolean result=b(m,0)&&!b(m,1);runTo(e,down1,down1+26);check(e,before,set(0xa55a,8,result),new int[][]{{0xfd6e,11,result?1:0}});}finally{e.dispose();}}
            for(int m=0;m<8;m++){EmulatorHelper e=fresh(seed);try{bit(e,0xfd04*16L+1,b(m,0));bit(e,0xfd16*16L+9,b(m,1));bit(e,0xfd16*16L+10,b(m,2));byte[] before=e.readMemory(toAddr(0xfd00),256);boolean result=b(m,0)&&!b(m,1)&&!b(m,2);runTo(e,down2,down2+26);check(e,before,set(0xa55a,9,result),new int[][]{{0xfd2e,13,result?1:0}});}finally{e.dispose();}}
        }
        println("PERMISSION_SLICES 3420 passed; flag window and r8 guarded");
        int composed=0,enabledStock=0,enabledRecipe=0;
        for(int variant=0;variant<2;variant++)for(int x:new int[]{0,125,140})for(int y:new int[]{0,20,100})for(int sample:new int[]{0,1,175,176,177,2559,2560,2561,2700,2701})for(int count:new int[]{0,175,176,177,1199,1200,1201}){
            EmulatorHelper e=fresh(0xa5);try{
                if(variant==1)for(String patch:args[8].split(",")){String[] kv=patch.split(":");e.writeMemory(toAddr(Long.parseLong(kv[0],16)),new byte[]{(byte)Integer.parseInt(kv[1],16)});}
                int[] thresholds=new int[2];for(int which=0;which<2;which++){
                    e.writeRegister("r12",desc[which]&0x3fff);e.writeRegister("r13",desc[which]>>14);e.writeRegister("r14",which==0?x:y);runTo(e,helper,-1);thresholds[which]=e.readRegister("r4").intValue()&65535;
                    word(e,which==0?0xf4068:counter,which==0?sample:count);runTo(e,which==0?first:second,(which==0?first:second)+24);
                }
                int expectedFirst=variant==0?2700:(x==125?2560:0);int expectedSecond=y==0?(variant==0?1200:176):(y==20?900:50);
                if(thresholds[0]!=expectedFirst||thresholds[1]!=expectedSecond)throw new Exception("independent threshold model mismatch");
                // Select a locally permissive profile; its real runtime reachability is not asserted.
                for(int i=0;i<6;i++)bit(e,tg[i],i==0||i==4);
                // Restore the timer result produced by the real second consumer.
                bit(e,tg[4],count>=thresholds[1]);runTo(e,timer,timer+54);
                bit(e,eg,true);e.writeRegister("r8",set(e.readRegister("r8").intValue(),13,true));runTo(e,smooth,smooth+28);
                for(long ref:mg)bit(e,ref,false);runTo(e,misc,misc+36);
                for(int i=0;i<4;i++)bit(e,fg[i],i==0);bit(e,g,true);e.writeRegister("r8",set(e.readRegister("r8").intValue(),15,false));e.writeMemory(toAddr(0xf400a),new byte[]{(byte)128});
                runTo(e,fin,fin+78);boolean enabled=count>=thresholds[1]&&sample<=thresholds[0];boolean actual=(word(e,0xfd04)&2)!=0;
                if(actual!=enabled||((word(e,0xfd1a)&4)!=0)!=enabled)throw new Exception("composed mismatch");
                bit(e,0xfd04*16L,false);bit(e,0xfd16*16L+9,false);bit(e,0xfd16*16L+10,false);runTo(e,down1,down1+26);runTo(e,down2,down2+26);
                if(((word(e,0xfd6e)&0x800)!=0)!=enabled||((word(e,0xfd2e)&0x2000)!=0)!=enabled)throw new Exception("downstream composition mismatch");if(actual){if(variant==0)enabledStock++;else enabledRecipe++;}composed++;
                if((x==125&&y==0&&sample==2560&&count==176)||(x==125&&y==0&&sample==2561&&count==1200))println("COMPOSED variant="+variant+" input1="+x+" input2="+y+" sample="+sample+" count="+count+" threshold1="+thresholds[0]+" threshold2="+thresholds[1]+" FD04.1="+(actual?1:0));
            }finally{e.dispose();}
        }
        long rev=Long.decode(args[11]),fan=Long.decode(args[12]);int scalarCases=0;
        for(int seed:new int[]{0,255,0xa5})for(int[] limits:new int[][]{{6500,6490},{7000,6800},{100,200}}){
            java.util.Set<Integer> inputs=new java.util.TreeSet<>();for(int t:limits)for(int delta=-1;delta<=1;delta++)inputs.add(Math.max(0,Math.min(65535,t+delta)));inputs.add(0);inputs.add(65535);
            for(int input:inputs)for(int prior=0;prior<2;prior++){EmulatorHelper e=fresh(seed);try{word(e,0x604ca,limits[0]);word(e,0x604cc,limits[1]);word(e,0xf4062,input);bit(e,0xfd6e*16L+1,prior!=0);byte[] before=e.readMemory(toAddr(0xfd00),256);
                boolean result=prior!=0;if(input>limits[0])result=true;if(input<limits[1])result=false;
                runTo(e,rev,rev+40);check(e,before,0xa55a,new int[][]{{0xfd6e,1,result?1:0}});if(word(e,0xf4062)!=input)throw new Exception("rev input mutated");scalarCases++;
            }finally{e.dispose();}}
        }
        long fanBlock=fan+160,fanGate=ref(fanBlock),fanState=ref(fanBlock+30);long fanOut=0xfd70;
        for(int seed:new int[]{0,255,0xa5})for(int[] raw:new int[][]{{138,141},{130,135},{0,0}})for(int correction:new int[]{0,1,2,138,139,141,142,255}){
            int low=Math.max(0,raw[0]-correction),high=Math.max(0,raw[1]-correction);java.util.Set<Integer> inputs=new java.util.TreeSet<>();for(int t:new int[]{low,high})for(int delta=-1;delta<=1;delta++)inputs.add(Math.max(0,Math.min(255,t+delta)));inputs.add(0);inputs.add(255);
            for(int input:inputs)for(int gate=0;gate<2;gate++)for(int prior=0;prior<2;prior++){EmulatorHelper e=fresh(seed);try{
                e.writeMemory(toAddr(0x60072),new byte[]{(byte)raw[0],(byte)raw[1]});e.writeMemory(toAddr(0xf402a),new byte[]{(byte)input});e.writeRegister("r2",0xa500|correction);
                if(correction==0||correction==2){bit(e,ref(fan-16),correction==2);runTo(e,fan-16,fan);if((e.readRegister("r2").intValue()&255)!=correction)throw new Exception("native correction source mismatch");}
                bit(e,fanGate,gate!=0);bit(e,fanState,prior!=0);byte[] before=e.readMemory(toAddr(0xfd00),256);
                runTo(e,fan,fan+44);int actualLow=e.readRegister("r3").intValue()&255;int actualHigh=e.readRegister("r1").intValue()&255;
                if(actualLow!=low||actualHigh!=high)throw new Exception("fan adjusted threshold mismatch");
                boolean result=prior!=0;if(gate!=0)result=false;else if(input>=high)result=true;else if(input<=low)result=false;
                runTo(e,fanBlock,fanBlock+34);check(e,before,0xa55a,new int[][]{{(int)(fanState/16),(int)(fanState%16),result?1:0},{(int)fanOut,7,result?1:0}});scalarCases++;
            }finally{e.dispose();}}
        }
        println("SCALAR_CASES "+scalarCases+" passed; two ROM threshold pairs and conditional RAM flag paths only");
        println("RESULT "+(cases-scalarCases)+" slices + "+composed+" composed M73 permission cases passed; enabled stock="+enabledStock+" recipe="+enabledRecipe);
    }
    private class Translate extends BreakCallBack{
        private int a,b;Translate(int a,int b){this.a=a;this.b=b;}
        @Override public boolean pcodeCallback(PcodeOpRaw op){MemoryState st=emulate.getMemoryState();long off=(st.getValue(op.getInput(a))+(b>=0?st.getValue(op.getInput(b)):0))&0xffff;
            if(left<=0&&off<0xfe00&&off!=0xa3a8&&off!=0xa3b2)throw new IllegalStateException("unpaged "+Long.toHexString(off));st.setValue(op.getOutput(),left>0?(page<<14)|(off&0x3fff):off);return true;}
    }
}
