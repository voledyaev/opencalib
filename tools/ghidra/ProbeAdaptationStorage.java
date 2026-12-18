/* Isolated RAM storage and scalar consumers; no EEPROM or engine model.
 * Args: RAM write/reset loop, load writer, load selector, bit enable,
 *       two byte threshold predicates. All entries come from exact signatures.
 * @category opencalib
 */
import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.memstate.MemoryState;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import ghidra.program.model.listing.Instruction;

public class ProbeAdaptationStorage extends GhidraScript {
    private int left;private long page;
    private void word(EmulatorHelper e,long a,int v){e.writeMemory(toAddr(a),new byte[]{(byte)v,(byte)(v>>8)});}
    private long read(EmulatorHelper e,long a,int size){
        byte[] b=e.readMemory(toAddr(a),size);long v=0;
        for(int i=0;i<size;i++)v|=(long)(b[i]&255)<<(8*i);return v;
    }
    private void dword(EmulatorHelper e,long a,long v){word(e,a,(int)v);word(e,a+2,(int)(v>>16));}
    private EmulatorHelper fresh(long pc){
        left=0;page=0;EmulatorHelper e=new EmulatorHelper(currentProgram);
        e.registerCallOtherCallback("GetPagedOffset",new Translate(1,-1));
        e.registerCallOtherCallback("segment",new Translate(2,-1));
        e.registerCallOtherCallback("c166_reg_offset_addr",new Translate(1,2));
        e.writeRegister(e.getPCRegister(),pc);e.writeRegister("r0",0xa000);return e;
    }
    private void runTo(EmulatorHelper e,long stop)throws Exception{
        int steps=0;
        while(e.getExecutionAddress().getOffset()!=stop && steps++<1200){
            if(getInstructionAt(e.getExecutionAddress())==null)disassemble(e.getExecutionAddress());
            Instruction ins=getInstructionAt(e.getExecutionAddress());
            if(ins==null)throw new Exception("cannot decode");
            boolean extp=ins.getMnemonicString().equalsIgnoreCase("extp");
            if(extp){
                byte[] b=ins.getBytes();
                if(b.length!=4 || (b[0]&255)!=0xd7)throw new Exception("unexpected EXTP");
                page=(b[2]&255)|((b[3]&255)<<8);left=((b[1]>>4)&3)+1;
                if(page!=0x1d && page!=0x3c && page!=0x3d)throw new Exception("unexpected page");
            }
            if(!e.step(monitor))throw new Exception(e.getLastError());
            if(!extp && left>0)left--;
        }
        if(e.getExecutionAddress().getOffset()!=stop)throw new Exception("step limit");
    }
    @Override public void run()throws Exception{
        String[] args=getScriptArgs();long[] a=new long[args.length];
        for(int i=0;i<a.length;i++)a[i]=Long.decode(args[i]);int cases=0;
        for(int index=0;index<16;index++)for(int reset=0;reset<2;reset++)
            for(int unrelated=0;unrelated<2;unrelated++)for(long value:new long[]{0,0x80000000L,0xffffffffL})
                for(int priorCounter:new int[]{0,255}){
                    EmulatorHelper e=fresh(a[0]);
                    try{
                        e.writeRegister("r8",(unrelated==0?0:0xefff)|(reset<<12));
                        e.writeRegister("r9",(int)value&0xffff);e.writeRegister("r6",(int)(value>>16)&0xffff);
                        word(e,0xa03e,index*4);word(e,0xa388,0x5a00|priorCounter);
                        word(e,0xf008e,0x1234);word(e,0xf00d0,0xabcd);
                        for(int i=0;i<16;i++)dword(e,0xf0090+4*i,0x12340000L+i);
                        runTo(e,a[0]+82);
                        for(int i=0;i<16;i++){
                            long expected=reset==1?0x80000000L:i==index?value:0x12340000L+i;
                            if(read(e,0xf0090+4*i,4)!=expected)throw new Exception("storage mismatch index="+index+" reset="+reset+" cell="+i);
                        }
                        if(read(e,0xf008e,2)!=0x1234 || read(e,0xf00d0,2)!=0xabcd
                            || read(e,0xa388,2)!=(0x5a00|(reset==1?16:priorCounter)))throw new Exception("storage boundary/counter mismatch");
                        cases++;
                    }finally{e.dispose();}
                }
        println("STORAGE 384/384 passed; selected cell only or all 16 cells reset to 80000000; guards preserved");
        for(int option=0;option<256;option++)for(int flag=0;flag<2;flag++){
            EmulatorHelper e=fresh(a[1]);
            try{
                word(e,0x773fa,option);word(e,0xfd00,flag<<6);
                word(e,0xf406c,0x3333);e.writeRegister("r6",0x1111);e.writeRegister("r12",0x2222);
                runTo(e,a[1]+40);
                int expected=option==0?0x1111:flag==1?0x3333:0x2222;
                if(read(e,0xf4068,2)!=expected)throw new Exception("load writer mismatch");cases++;
            }finally{e.dispose();}
        }
        println("LOAD_WRITER 512/512 passed; 773FA=0 selects r6 for F4068");
        for(int option=0;option<256;option++){
            EmulatorHelper e=fresh(a[2]);
            try{
                word(e,0x773fa,option);word(e,0xf424a,0x4444);word(e,0xf4068,0x5555);
                runTo(e,a[2]+30);
                if((e.readRegister("r12").intValue()&0xffff)!=(option==0?0x5555:0x4444))throw new Exception("load selector mismatch");cases++;
            }finally{e.dispose();}
        }
        println("LOAD_SELECTOR 256/256 passed; 773FA=0 selects F4068 instead of F424A");
        for(int option=0;option<256;option++)for(int prior=0;prior<2;prior++){
            EmulatorHelper e=fresh(a[3]);
            try{
                word(e,0x77530,option);word(e,0xfd9e,(0xa55a&~0x40)|(prior<<6));
                e.writeRegister("r8",(0x5aa5&~0x800)|(prior<<11));runTo(e,a[3]+30);
                if(read(e,0xfd9e,2)!=((0xa55a&~0x40)|((option&1)<<6))
                    || (e.readRegister("r8").intValue()&0xffff)!=((0x5aa5&~0x800)|((option&1)<<11)))throw new Exception("enable mismatch");cases++;
            }finally{e.dispose();}
        }
        println("ENABLE 512/512 passed; 77530 bit0 copied to FD9E.6 and r8.11");
        for(int which=0;which<2;which++)for(int threshold:new int[]{which==0?90:125,255})for(int input=0;input<256;input++){
            EmulatorHelper e=fresh(a[4+which]);
            try{
                word(e,which==0?0x776f0:0x7716e,threshold);
                e.writeRegister("r6",input);e.writeRegister("r12",0x1234);runTo(e,a[4+which]+20);
                int expected=0x1234|(input>=threshold?0x8000:0);
                if((e.readRegister("r12").intValue()&0xffff)!=expected)throw new Exception("threshold mismatch");cases++;
            }finally{e.dispose();}
        }
        println("THRESHOLDS 1024/1024 passed; FF still permits input FF");
        for(int upper:new int[]{125,255})for(int input=0;input<256;input++){
            EmulatorHelper e=fresh(a[6]);
            try{
                word(e,0x7716e,upper);word(e,0x7718e,60);word(e,0x77198,40);
                word(e,0xf402a,input);runTo(e,a[6]+30);
                if((e.readRegister("r6").intValue()&255)!=(upper-60))throw new Exception("blend denominator mismatch");
                left=0;e.writeRegister(e.getPCRegister(),a[7]);runTo(e,a[7]+116);
                int bounded=Math.min(upper,Math.max(input,40));
                int expected=((upper-bounded)<<15)/(upper-60);
                if(read(e,0xf41b4,2)!=expected || read(e,0xa014,2)!=expected)throw new Exception("blend mismatch input="+input);
                cases++;
            }finally{e.dispose();}
        }
        println("BLEND 512/512 passed; 7716E also changes denominator and arithmetic output F41B4");
        println("RESULT "+cases+"/3200 storage/scalar cases passed");
    }
    private class Translate extends BreakCallBack{
        private final int a,b;Translate(int a,int b){this.a=a;this.b=b;}
        @Override public boolean pcodeCallback(PcodeOpRaw op){
            MemoryState s=emulate.getMemoryState();
            long off=(s.getValue(op.getInput(a))+(b<0?0:s.getValue(op.getInput(b))))&0xffff;
            long physical=off;
            if(left>0)physical=(page<<14)|(off&0x3fff);
            else if(!((off>=0xa000 && off<=0xa03f)||off==0xa388||off>=0xfe00))throw new IllegalStateException("unmodelled DPP access "+Long.toHexString(off));
            s.setValue(op.getOutput(),physical);return true;
        }
    }
}
