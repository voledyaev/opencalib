/* Isolated arithmetic/monitor consumers. Args: arithmetic entry, multiply
 * helper, monitor predicate, monitor tail. CALLS/RETS are bridged explicitly
 * only for the verified leaf multiply helper, without a hardware stack model.
 * @category opencalib
 */
import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.memstate.MemoryState;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import ghidra.program.model.listing.Instruction;

public class ProbeAdaptationConsumers extends GhidraScript {
    private long page,helper;private int left;
    private void word(EmulatorHelper e,long a,int v){e.writeMemory(toAddr(a),new byte[]{(byte)v,(byte)(v>>8)});}
    private int word(EmulatorHelper e,long a){byte[] b=e.readMemory(toAddr(a),2);return (b[0]&255)|((b[1]&255)<<8);}
    private EmulatorHelper fresh(long pc){
        left=0;page=0;EmulatorHelper e=new EmulatorHelper(currentProgram);
        e.registerCallOtherCallback("GetPagedOffset",new Translate(1,-1));
        e.registerCallOtherCallback("segment",new Translate(2,-1));
        e.registerCallOtherCallback("c166_reg_offset_addr",new Translate(1,2));
        e.writeRegister(e.getPCRegister(),pc);e.writeRegister("r0",0xa000);return e;
    }
    private void runTo(EmulatorHelper e,long stop)throws Exception{
        int steps=0;Long returnPC=null;
        while(e.getExecutionAddress().getOffset()!=stop && steps++<500){
            long pc=e.getExecutionAddress().getOffset();
            if(getInstructionAt(e.getExecutionAddress())==null)disassemble(e.getExecutionAddress());
            Instruction ins=getInstructionAt(e.getExecutionAddress());
            if(ins==null)throw new Exception("cannot decode");
            byte[] b=ins.getBytes();String mnemonic=ins.getMnemonicString().toLowerCase();
            if(mnemonic.equals("calls")){
                long target=((b[1]&255)<<16)|(b[2]&255)|((b[3]&255)<<8);
                if(target!=helper || returnPC!=null)throw new Exception("unmodelled call");
                returnPC=pc+4;e.writeRegister(e.getPCRegister(),target);continue;
            }
            if(mnemonic.equals("rets")){
                if(pc!=helper+22 || returnPC==null)throw new Exception("unexpected return");
                e.writeRegister(e.getPCRegister(),returnPC);returnPC=null;continue;
            }
            boolean extp=mnemonic.equals("extp");
            if(extp){
                if(b.length!=4 || (b[0]&255)!=0xd7)throw new Exception("unexpected EXTP");
                page=(b[2]&255)|((b[3]&255)<<8);left=((b[1]>>4)&3)+1;
                if(page!=0x3c)throw new Exception("unexpected page");
            }
            if(!e.step(monitor))throw new Exception(e.getLastError());
            if(!extp && left>0)left--;
        }
        if(e.getExecutionAddress().getOffset()!=stop || returnPC!=null)throw new Exception("incomplete execution");
    }
    @Override public void run()throws Exception{
        String[] a=getScriptArgs();long arithmetic=Long.decode(a[0]);helper=Long.decode(a[1]);
        long predicate=Long.decode(a[2]),tail=Long.decode(a[3]);int cases=0;
        long[] operands={0,1,0x7fffffffL,0x80000000L,0xffff0000L,0xffffffffL};
        for(long x:operands)for(long y:operands){
            EmulatorHelper e=fresh(helper);
            try{
                e.writeRegister("r4",x&0xffff);e.writeRegister("r5",x>>16);
                e.writeRegister("r10",y&0xffff);e.writeRegister("r11",y>>16);
                runTo(e,helper+22);
                long actual=(e.readRegister("r4").longValue()&0xffff)|((e.readRegister("r5").longValue()&0xffff)<<16);
                if(actual!=((x*y)&0xffffffffL))throw new Exception("multiply mismatch");cases++;
            }finally{e.dispose();}
        }
        println("MULTIPLY32 36/36 passed; product modulo 2^32");
        for(int raw:new int[]{0,1,0x4000,0x7fff,0x8000,0x8001,0xc000,0xfffe,0xffff})
            for(int weight:new int[]{0,1,0x7fff,0x8000,0x8001,42850,0xffff}){
                EmulatorHelper e=fresh(arithmetic);
                try{
                    e.writeRegister("r12",raw);word(e,0xa014,weight);word(e,0xf002a,0xbeef);
                    runTo(e,arithmetic+56);
                    int expected=(int)((0x8000+(((long)raw-0x8000)*weight>>15))&0xffff);
                    if(word(e,0xf002a)!=expected || word(e,0xa000)!=expected)throw new Exception("weighted correction mismatch");
                    println(String.format("WEIGHT raw=%04X weight=%04X output=%04X PASS",raw,weight,expected));cases++;
                }finally{e.dispose();}
            }
        println("WEIGHTED 63/63 passed; raw=8000 or weight=0 produces 8000; weight=8000 preserves raw");
        for(int mask=0;mask<16;mask++)for(int prior:new int[]{0,1,0x203,0xffff}){
            EmulatorHelper e=fresh(predicate);
            try{
                int r8=((mask&1)<<12)|(((mask>>1)&1)<<15)|(((mask>>2)&1)<<13);
                e.writeRegister("r8",r8);word(e,0xfd9e,((mask>>3)&1)<<6);word(e,0xfd20,0xa55a);
                word(e,0xf0436,prior);runTo(e,predicate+32);
                boolean clear=(mask&8)==0 || ((mask&1)==0 && (mask&2)==0 && (mask&4)!=0);
                if(word(e,0xfd20)!=((0xa55a&~0x1000)|((clear?1:0)<<12)))throw new Exception("monitor predicate mismatch");
                left=0;e.writeRegister(e.getPCRegister(),tail);runTo(e,tail+74);
                int expected=clear?((prior&~0x301)|2):prior;
                if(word(e,0xf0436)!=expected)throw new Exception("monitor tail mismatch");cases++;
            }finally{e.dispose();}
        }
        println("MONITOR 64/64 passed; FD9E.6=0 forces tail clearing bits 0,8,9 and setting bit1 in F0436");
        for(int which=0;which<2;which++)for(long seed:new long[]{0,0x12340000L,0xffffffffL})for(int unrelated=0;unrelated<2;unrelated++){
            long entry=Long.decode(a[4+which]);EmulatorHelper e=fresh(entry);
            try{
                // First loop's byte counter is injected after its observed MOVB #0.
                e.writeRegister("r6",unrelated==0?0:0xa500);e.writeRegister("r1",unrelated==0?0:0x5aff);
                word(e,0xf008e,0x1234);word(e,0xf00d0,0xabcd);
                for(int i=0;i<16;i++){long value=(seed+i)&0xffffffffL;word(e,0xf0090+i*4,(int)value);word(e,0xf0092+i*4,(int)(value>>16));}
                runTo(e,entry+(which==0?30:32));
                for(int i=0;i<16;i++)if(word(e,0xf0090+i*4)!=0 || word(e,0xf0092+i*4)!=0x8000)throw new Exception("additional reset mismatch");
                if(word(e,0xf008e)!=0x1234 || word(e,0xf00d0)!=0xabcd)throw new Exception("additional reset guard mismatch");
                if((e.readRegister(which==0?"r6":"r1").intValue()&255)!=16)throw new Exception("additional reset counter mismatch");
                cases++;
            }finally{e.dispose();}
        }
        println("ADDITIONAL_RESETS 12/12 passed; both loops write 16 RAM cells to 80000000 without reading nonvolatile data");
        println("RESULT "+cases+"/175 consumer cases passed");
    }
    private class Translate extends BreakCallBack{
        private final int a,b;Translate(int a,int b){this.a=a;this.b=b;}
        @Override public boolean pcodeCallback(PcodeOpRaw op){
            MemoryState s=emulate.getMemoryState();long off=(s.getValue(op.getInput(a))+(b<0?0:s.getValue(op.getInput(b))))&0xffff;
            if(left>0)s.setValue(op.getOutput(),(page<<14)|(off&0x3fff));
            else{
                if(!((off>=0xa000 && off<=0xa03f)||off>=0xfe00))throw new IllegalStateException("unmodelled DPP access");
                s.setValue(op.getOutput(),off);
            }
            return true;
        }
    }
}
