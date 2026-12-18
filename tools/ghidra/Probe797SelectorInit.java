// Execute isolated reset-time RAM operations, never scheduler, I/O or alternate payloads.
// @category opencalib
import ghidra.app.emulator.EmulatorHelper;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.memstate.MemoryState;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import java.util.Arrays;

public class Probe797SelectorInit extends Probe797Maps2d {
    private int extension = -1;
    private boolean segmentMode;
    private class Offset extends BreakCallBack {
        private final int a,b;
        Offset(int a,int b){this.a=a;this.b=b;}
        public boolean pcodeCallback(PcodeOpRaw op) {
            MemoryState s=emulate.getMemoryState();
            long off=(s.getValue(op.getInput(a))+(b<0?0:s.getValue(op.getInput(b))))&0xffff;
            long addr=off;
            if(extension>=0) addr=segmentMode?((long)extension<<16)|off:((long)extension<<14)|(off&0x3fff);
            else if(off<0xfe00) addr=((long)(word(active,0xfe00+2*(int)(off>>14))&1023)<<14)|(off&0x3fff);
            s.setValue(op.getOutput(),addr);
            return true;
        }
    }
    private void execute(EmulatorHelper e,int start,int stop) throws Exception {
        extension=-1;
        e.writeRegister(e.getPCRegister(),start);
        for(int steps=0;steps<400000;steps++){
            long pc=e.getExecutionAddress().getOffset();
            if(pc==stop)return;
            var at=toAddr(pc);
            var ins=getInstructionAt(at);
            if(ins==null){disassemble(at);ins=getInstructionAt(at);}
            require(ins!=null,"instruction at "+Long.toHexString(pc));
            String mn=ins.getMnemonicString();
            boolean ext=mn.equalsIgnoreCase("exts")||mn.equalsIgnoreCase("extp");
            if(ext){
                byte[] op=ins.getBytes();
                require(((op[1]>>4)&3)==0,"unexpected multi-instruction prefix");
                segmentMode=mn.equalsIgnoreCase("exts");
                extension=(op[0]&255)==0xdc?e.readRegister("r"+(op[1]&15)).intValue():u16(op,2);
            }
            if (mn.equalsIgnoreCase("nop") && Arrays.equals(ins.getBytes(), new byte[]{(byte)0xcc,0}))
                e.writeRegister(e.getPCRegister(),pc+2);
            else require(e.step(monitor),"step at "+Long.toHexString(pc));
            if(!ext)extension=-1;
        }
        throw new Exception("step budget at "+e.getExecutionAddress());
    }

    private void fill(EmulatorHelper e,int address,int length,int value){
        byte[] b=new byte[length];Arrays.fill(b,(byte)value);e.writeMemory(toAddr(address),b);
    }
    private void check(EmulatorHelper e,int address,int length,int value)throws Exception{
        byte[] b=e.readMemory(toAddr(address),length);
        for(int i=0;i<b.length;i++)require((b[i]&255)==value,"unexpected value at "+Long.toHexString(address+i));
    }
    public void run() throws Exception {
        int[] a=Arrays.stream(getScriptArgs()[0].split(",")).mapToInt(Integer::parseInt).toArray();
        int selector=a[0], source=a[1], branch=a[2], preCopy=a[3], postCopy=a[4], copyEnd=a[5];
        int transfers=0;
        int modeCheck=a[7], alt=a[8];
        for(int mode=0;mode<2;mode++){
            EmulatorHelper e=new EmulatorHelper(currentProgram);
            active=e;
            try{
                e.registerCallOtherCallback("GetPagedOffset",new Offset(1,-1));
                e.registerCallOtherCallback("segment",new Offset(2,-1));
                e.registerCallOtherCallback("c166_reg_offset_addr",new Offset(1,2));
                execute(e,0x258,0x268);
                fill(e,0xf5fe,0x404,0xa5);
                fill(e,0xf0000,0x8000,0x7d);
                execute(e,0x2f2,0x2fa);
                execute(e,0x528,0x598);
                require(e.readRegister("r4").intValue()==0,"March error count");
                check(e,0xf600,0x400,0);check(e,0xf5fe,2,0xa5);check(e,0xfa00,2,0xa5);
                require(by(e,selector)==0 && by(e,source)==0x7d,"initial selector and source");

                word(e,0xfd00,mode<<3);
                if (mode==0) {
                    execute(e,modeCheck+0x20,modeCheck+0x72);
                    check(e,0xf2800,0x1800,0x7d);
                } else {
                    execute(e,modeCheck+0x20,modeCheck+0x52);
                    execute(e,0x528,0x598);
                    require(e.readRegister("r4").intValue()==0,"preserved bank RAM test error");
                    execute(e,modeCheck+0x56,modeCheck+0x72);
                    check(e,0xf2800,0x1800,0);
                    check(e,0xf27fe,2,0x7d);check(e,0xf4000,2,0x7d);
                }
                execute(e,branch,preCopy);
                check(e,0xf0000,0x2800,0);
                check(e,0xf2800,0x1800,mode==0?0x7d:0);
                check(e,0xf4000,0x3fe0,0);
                check(e,0xf7fe0,0x20,0x7d);

                // Enter the observed CALLS target as a separate straight-line invocation.
                // Stop immediately before RETS and continue at its native return site.
                int book = a[6];
                execute(e,book,book+0x80);
                execute(e,postCopy,copyEnd);
                for(int i=9;i<a.length;i+=3){
                    int dest=a[i],src=a[i+1],n=a[i+2];
                    require(Arrays.equals(e.readMemory(toAddr(dest),n),getBytes(toAddr(src),n)),
                            "factory copy at "+Long.toHexString(dest));
                    transfers++;
                }
                require(by(e,selector)==0 && by(e,source)==(mode==0?0x7d:0),"targets after copy");
                // Isolated word of the alternate range copy. No transfer to the copied program.
                e.writeRegister("r6",source & 0xffff);
                e.writeRegister("r7",source >> 16);
                e.writeRegister("r8",0x4a24);
                e.writeRegister("r9",mode==0 ? 0 : 9);
                execute(e,alt+0xa4,alt+0xac);
                int origin=mode==0 ? 0x4a24 : 0x94a24;
                require(word(e,source)==(getShort(toAddr(origin))&0xffff),"alternate source word");
            } finally {e.dispose();}
        }
        println("SELECTOR_INIT 2 "+transfers+" ALT_WORD 2 PASS");
    }
}
