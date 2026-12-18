/* Exhaustive isolated permission predicate and disabled-controller store.
 * Args: predicate entry, BMOVN entry, neutral gate entry, neutral store entry, multiply entry.
 * No scheduler, sensors, preceding conditions or engine are modelled.
 * @category opencalib
 */
import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.memstate.MemoryState;
import ghidra.pcode.pcoderaw.PcodeOpRaw;

public class ProbeLambdaPermission extends GhidraScript {
    private void word(EmulatorHelper e, long a, int v) {
        e.writeMemory(toAddr(a), new byte[] {(byte)v, (byte)(v >> 8)});
    }
    private int word(EmulatorHelper e, long a) {
        byte[] b=e.readMemory(toAddr(a),2);
        return (b[0]&255)|((b[1]&255)<<8);
    }
    private void step(EmulatorHelper e) throws Exception {
        if (getInstructionAt(e.getExecutionAddress()) == null) disassemble(e.getExecutionAddress());
        if (!e.step(monitor)) throw new Exception(e.getLastError());
    }
    @Override public void run() throws Exception {
        String[] a=getScriptArgs();
        long entry=Long.decode(a[0]), invert=Long.decode(a[1]);
        long gate=Long.decode(a[2]), store=Long.decode(a[3]);
        int cases=0;
        for (int mask=0;mask<1024;mask++) {
            EmulatorHelper e=new EmulatorHelper(currentProgram);
            try {
                e.writeRegister(e.getPCRegister(),entry);
                e.writeRegister("r12",(mask&1)!=0?0x80:0x81);
                int r8=((mask>>1&1)<<13)|((mask>>3&1)<<15)|((mask>>4&1)<<14)|((mask>>8&1)<<12);
                e.writeRegister("r8",r8);
                e.writeRegister("PSW",mask%2==0?0:0xffff);
                word(e,0xfd06,(mask>>2&1)<<15);
                word(e,0xfdb6,(mask>>5&1)<<6);
                word(e,0xfd48,mask>>6&1);
                word(e,0xfd00,(mask>>7&1)<<15);
                word(e,0xfd0e,(mask>>9&1)<<5);
                word(e,0xfd04,0xa5a5); word(e,0xfd1a,0x5a5a);
                int steps=0;
                while(e.getExecutionAddress().getOffset()!=entry+70 && steps++<40) step(e);
                if(e.getExecutionAddress().getOffset()!=entry+70) throw new Exception("predicate step limit");
                boolean expected=mask==0x127; // bits 0,1,2,5,8 true; all others false
                int p=expected?1:0;
                if(word(e,0xfd04)!=((0xa5a5&~2)|(p<<1)) || word(e,0xfd1a)!=((0x5a5a&~4)|(p<<2)))
                    throw new Exception("predicate mismatch mask="+mask);
                cases++;
            } finally {e.dispose();}
        }
        println("PREDICATE 1024/1024 passed; sole permissive mask=127");
        for(int enabled=0;enabled<2;enabled++) {
            EmulatorHelper e=new EmulatorHelper(currentProgram);
            try {
                e.writeRegister(e.getPCRegister(),invert); e.writeRegister("r8",0xa55a);
                word(e,0xfd04,enabled<<1); step(e);
                int actual=e.readRegister("r8").intValue();
                if(actual!=((0xa55a&~0x4000)|((1-enabled)<<14))) throw new Exception("BMOVN mismatch");
                cases++;
            } finally {e.dispose();}
        }
        for(int prior:new int[]{0,1,0x7fff,0x8000,0xffff}) {
            EmulatorHelper e=new EmulatorHelper(currentProgram);
            try {
                e.registerCallOtherCallback("GetPagedOffset",new BreakCallBack(){
                    @Override public boolean pcodeCallback(PcodeOpRaw op) {
                        MemoryState s=emulate.getMemoryState();
                        if(e.getExecutionAddress().getOffset()!=store+4 || (s.getValue(op.getInput(1))&0x3fff)!=0xc4)
                            throw new IllegalStateException("unexpected paged access outside isolated store");
                        s.setValue(op.getOutput(),0xf4000|(s.getValue(op.getInput(1))&0x3fff));
                        return true;
                    }
                });
                e.writeRegister(e.getPCRegister(),gate);e.writeRegister("r8",0x4000);
                e.writeRegister("r9",prior);word(e,0xf40c4,0xbeef);
                int steps=0;
                while(e.getExecutionAddress().getOffset()!=store+8 && steps++<8) step(e);
                if(e.getExecutionAddress().getOffset()!=store+8 || word(e,0xf40c4)!=0x8000)
                    throw new Exception("neutral store mismatch");
                println(String.format("DISABLED prior=%04X F40C4=%04X PASS",prior,word(e,0xf40c4)));
                cases++;
            } finally {e.dispose();}
        }
        long multiply=Long.decode(a[4]);
        for(int coefficient:new int[]{0,0x4000,0x8000,0xc000,0xffff}) {
            for(int input:new int[]{0,1,2,0x7fff,0x8000,0xfffe,0xffff}) {
                EmulatorHelper e=new EmulatorHelper(currentProgram);
                try {
                    e.registerCallOtherCallback("GetPagedOffset",new ArithmeticAddress(e,multiply,1,-1));
                    e.registerCallOtherCallback("segment",new ArithmeticAddress(e,multiply,2,-1));
                    e.registerCallOtherCallback("c166_reg_offset_addr",new ArithmeticAddress(e,multiply,1,2));
                    e.writeRegister(e.getPCRegister(),multiply);e.writeRegister("r12",input);
                    word(e,0xf40c4,coefficient);
                    int steps=0;
                    while(e.getExecutionAddress().getOffset()!=multiply+62 && steps++<40) step(e);
                    long expected=Math.min(0xffffL,((long)input*coefficient+0x4000)>>15);
                    int actual=e.readRegister("r12").intValue()&0xffff;
                    if(e.getExecutionAddress().getOffset()!=multiply+62 || actual!=expected)
                        throw new Exception("coefficient arithmetic mismatch");
                    println(String.format("MULTIPLY coefficient=%04X input=%04X result=%04X PASS",coefficient,input,actual));
                    cases++;
                } finally {e.dispose();}
            }
        }
        println("RESULT "+cases+"/1066 permission cases passed");
    }
    private class ArithmeticAddress extends BreakCallBack {
        private final EmulatorHelper e; private final long entry; private final int a,b;
        ArithmeticAddress(EmulatorHelper e,long entry,int a,int b){this.e=e;this.entry=entry;this.a=a;this.b=b;}
        @Override public boolean pcodeCallback(PcodeOpRaw op){
            MemoryState s=emulate.getMemoryState();
            long off=(s.getValue(op.getInput(a))+(b<0?0:s.getValue(op.getInput(b))))&0xffff;
            if(e.getExecutionAddress().getOffset()==entry+4 && off==0xc4) off=0xf40c4;
            else if(off<0xfe00) throw new IllegalStateException("unexpected arithmetic memory access");
            s.setValue(op.getOutput(),off);return true;
        }
    }
}
