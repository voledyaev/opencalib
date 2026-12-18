/* Isolated stock-code probes; args: gate, controller tail, selector, delta.
 * Inputs are injected, not measurements of a running ECU.
 * Optional args 5/6: the two learning timer gates.
 * @category opencalib
 */
import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.memstate.MemoryState;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import ghidra.program.model.listing.Instruction;

public class ProbeAdaptation extends GhidraScript {
    private int left; private long page;
    private void word(EmulatorHelper e,long a,int v){e.writeMemory(toAddr(a),new byte[]{(byte)v,(byte)(v>>8)});}
    private int word(EmulatorHelper e,long a){byte[] b=e.readMemory(toAddr(a),2);return (b[0]&255)|((b[1]&255)<<8);}
    private EmulatorHelper fresh(long pc){
        left=0;page=0;
        EmulatorHelper e=new EmulatorHelper(currentProgram);
        e.registerCallOtherCallback("GetPagedOffset",new Translate(1,-1));
        e.registerCallOtherCallback("segment",new Translate(2,-1));
        e.registerCallOtherCallback("c166_reg_offset_addr",new Translate(1,2));
        e.writeRegister(e.getPCRegister(),pc);e.writeRegister("r0",0xa000);
        return e;
    }
    private void runTo(EmulatorHelper e,long stop) throws Exception {
        int steps=0;
        while(e.getExecutionAddress().getOffset()!=stop && steps++<80){
            if(getInstructionAt(e.getExecutionAddress())==null) disassemble(e.getExecutionAddress());
            Instruction ins=getInstructionAt(e.getExecutionAddress());
            if(ins==null) throw new Exception("cannot decode");
            byte[] b=ins.getBytes();boolean extp=ins.getMnemonicString().equalsIgnoreCase("extp");
            if(extp){
                if(b.length!=4 || (b[0]&255)!=0xd7) throw new Exception("unexpected EXTP");
                page=(b[2]&255)|((b[3]&255)<<8);left=((b[1]>>4)&3)+1;
                if(page!=0x3d && page!=0x1d && page!=0x3c) throw new Exception("unexpected page");
            }
            if(!e.step(monitor)) throw new Exception(e.getLastError());
            if(!extp && left>0) left--;
        }
        if(e.getExecutionAddress().getOffset()!=stop) throw new Exception("step limit");
    }
    @Override public void run() throws Exception {
        String[] a=getScriptArgs();long gate=Long.decode(a[0]),tail=Long.decode(a[1]);
        long selector=Long.decode(a[2]),delta=Long.decode(a[3]);int cases=0;
        for(int[] values:new int[][]{{0,0},{0,1},{129,128},{129,129},{129,130}}){
            int passes=0;
            for(int mask=0;mask<64;mask++){
                EmulatorHelper e=fresh(gate);
                try{
                    e.writeRegister("r4",values[0]);word(e,0xf4132,values[1]);
                    e.writeRegister("r8",(mask&1)<<15);word(e,0xfd16,((mask>>1)&1)<<13);
                    word(e,0xfd18,((mask>>2)&1)<<1|((mask>>3)&1));
                    word(e,0xfd04,((mask>>4)&1)<<1|((mask>>5)&1));
                    word(e,0xfd6e,0xa55a);runTo(e,gate+52);
                    boolean expected=values[0]>=values[1] && (mask&1)==0
                        && ((mask&2)==0 || (mask&4)==0) && (mask&8)==0
                        && (mask&16)!=0 && (mask&32)==0;
                    int bit=expected?1:0;
                    if(word(e,0xfd6e)!=((0xa55a&~0x800)|(bit<<11))
                        || ((e.readRegister("r8").intValue()>>8)&1)!=bit) throw new Exception("gate mismatch "+mask);
                    if(expected)passes++;cases++;
                }finally{e.dispose();}
            }
            println(String.format("GATE curve=%d RAM_F4132=%d permissive=%d/64 PASS",values[0],values[1],passes));
        }
        // Each row: base r9, step [r0+E], signed r6, [r0], remembered A3FA.
        int[][] vectors={{0,1,0x8000,0,0x8000},{1,1,0xffff,1,0x7000},
            {0x7fff,2,0,0x8000,0x9000},{0x8000,1,1,0xffff,0x8000},
            {0xffff,1,0x7fff,0x8000,0xffff}};
        for(int mask=0;mask<16;mask++)for(int[] v:vectors){
            EmulatorHelper e=fresh(tail);
            try{
                word(e,0xfd0c,(mask&1)<<15);e.writeRegister("r8",((mask>>1)&1)<<9);
                word(e,0xfd0e,((mask>>2)&1)<<2|((mask>>3)&1)<<1);
                e.writeRegister("r9",v[0]);e.writeRegister("r6",v[2]);
                word(e,0xa00e,v[1]);word(e,0xa000,v[3]);word(e,0xa3fa,v[4]);word(e,0xf40c6,0xbeef);
                runTo(e,tail+80);
                int expected=(mask&1)==0?v[4]:(mask&2)!=0?Math.max(0,v[0]-v[1]):(v[0]+v[1])&0xffff;
                if((mask&4)!=0) expected=(mask&8)==0?v[0]:(v[3]-(((short)v[2])>>1))&0xffff;
                if(word(e,0xf40c6)!=expected)throw new Exception("tail mismatch mask="+mask+" base="+v[0]+" step="+v[1]+" expected="+expected+" actual="+word(e,0xf40c6));
                cases++;
            }finally{e.dispose();}
        }
        println("TAIL 80/80 passed; includes retained A3FA and alternate FD0E modes");
        for(int value:new int[]{0,1,0x7fff,0x8000,0xffff})for(int flag=0;flag<2;flag++){
            EmulatorHelper e=fresh(selector);
            try{
                e.writeRegister("r8",flag<<12);word(e,0xf40c6,value);runTo(e,selector+26);
                if(word(e,0xa006)!=(flag==0?0x8000:value))throw new Exception("selector mismatch");
                cases++;
            }finally{e.dispose();}
            e=fresh(delta);
            try{
                word(e,0xf40c6,value);word(e,0xfd18,flag<<14);runTo(e,delta+36);
                int difference=(value-0x8000)&0xffff;
                if(word(e,0xa004)!=difference || word(e,0xf41a2)!=(flag==0?0:difference))throw new Exception("delta mismatch");
                cases++;
            }finally{e.dispose();}
        }
        println("SELECTOR_DELTA 20/20 passed");
        for(int mode=0;mode<2;mode++){
            long timer=Long.decode(a[4+mode]);int bit=9+mode;long counter=0xa384+2*mode;
            for(int mask=0;mask<8;mask++)for(int threshold:new int[]{0,1,255})
                for(int count:new int[]{0,1,254,255,65535})for(int prior=0;prior<2;prior++){
                    EmulatorHelper e=fresh(timer);
                    try{
                        word(e,0xfd5e,(mask&1)<<8);
                        e.writeRegister("r8",((mask>>1)&1)<<12|((mask>>2)&1)<<8);
                        e.writeMemory(toAddr(0x7716d),new byte[]{(byte)threshold});
                        word(e,counter,count);word(e,0xfdbc,(0xa55a&~(1<<bit))|(prior<<bit));
                        runTo(e,timer+44);
                        boolean eligible=(mask&1)==(mode==0?1:0) && (mask&6)==6;
                        boolean ready=eligible && count>=threshold;
                        int expectedCounter=!eligible?0:ready?count:(count+1)&0xffff;
                        int expectedFlags=(0xa55a&~(1<<bit))|((ready?1:0)<<bit);
                        if(word(e,counter)!=expectedCounter || word(e,0xfdbc)!=expectedFlags)
                            throw new Exception("timer mismatch mode="+mode+" mask="+mask+" threshold="+threshold+" count="+count);
                        cases++;
                    }finally{e.dispose();}
                }
        }
        println("TIMERS 480/480 passed; zero input gate resets both timers");
        long first=Long.decode(a[6]),second=Long.decode(a[7]),permission=Long.decode(a[8]);
        int[] loads={0,1,419,420,421,2559,2560,2561,2699,2700,2701,65535};
        int enabledCount=0;
        for(int upper:new int[]{2700,2560,0})for(int lower:new int[]{420,0})
            for(int load:loads)for(int count:new int[]{0,255})for(int delay:new int[]{0,255}){
                EmulatorHelper e=fresh(first);
                try{
                    e.writeRegister("r8",(1<<12)|(1<<13));e.writeRegister("r4",upper);
                    word(e,0xf4068,load);runTo(e,first+24);
                    int upperBit=(e.readRegister("r8").intValue()>>14)&1;
                    if(upperBit!=(load>upper?1:0))throw new Exception("upper threshold mismatch");
                    left=0;e.writeRegister(e.getPCRegister(),second);e.writeRegister("r4",lower);
                    e.writeMemory(toAddr(0xa34e),new byte[]{(byte)count});
                    e.writeMemory(toAddr(0x770ed),new byte[]{(byte)delay});
                    runTo(e,second+84);
                    boolean ready=load>lower && count>=delay;
                    if(((e.readRegister("r8").intValue()>>13)&1)!=(ready?1:0))throw new Exception("lower threshold mismatch");
                    // Inject all remaining final-predicate conditions as permissive;
                    // retain the two bits actually produced above.
                    e.writeRegister("r12",0x80);word(e,0xfd06,0x8000);word(e,0xfdb6,0x40);
                    word(e,0xfd48,0);word(e,0xfd00,0);word(e,0xfd0e,0);
                    left=0;e.writeRegister(e.getPCRegister(),permission);runTo(e,permission+70);
                    boolean expected=ready && load<=upper;
                    if(((word(e,0xfd04)>>1)&1)!=(expected?1:0))throw new Exception("combined threshold mismatch");
                    if(expected)enabledCount++;cases++;
                }finally{e.dispose();}
            }
        println("CURVE_GATES 288/288 passed; permissive="+enabledCount+"; both-zero thresholds cannot satisfy load>0 AND load<=0");
        long purge=Long.decode(a[9]);
        for(int flag=0;flag<2;flag++)for(int source=0;source<256;source++)for(int normal:new int[]{0,0x1234}){
            EmulatorHelper e=fresh(purge);
            try{
                word(e,0xfd3c,flag<<6);e.writeRegister("r6",normal);
                e.writeMemory(toAddr(0xf0f19),new byte[]{(byte)source});word(e,0xf4122,0xbeef);
                runTo(e,purge+50);
                int expected=flag==0?normal:(source*0x28f)>>8;
                if(word(e,0xf4122)!=expected)throw new Exception("purge override mismatch");
                cases++;
            }finally{e.dispose();}
        }
        println("PURGE_OUTPUT 1024/1024 passed; alternate source overrides normal zero; source=255 produces 652");
        long command=Long.decode(a[10]),clamp=Long.decode(a[11]);
        for(int mode:new int[]{0,7})for(int input=0;input<256;input++)for(int prior=0;prior<2;prior++){
            EmulatorHelper e=fresh(command);
            try{
                e.writeMemory(toAddr(0xa2f4),new byte[]{0x43});
                e.writeMemory(toAddr(0xa2f8),new byte[]{(byte)mode,(byte)input});
                e.writeMemory(toAddr(0xf0f19),new byte[]{0x55,(byte)0xaa});
                word(e,0xfd3c,(0xa55a&~0x40)|(prior<<6));
                runTo(e,command+84); // stop BEFORE the call that also controls peripherals
                int flag=mode==7?1:0;
                if(word(e,0xfd3c)!=((0xa55a&~0x40)|(flag<<6)))throw new Exception("command flag mismatch");
                if((word(e,0xf0f19)&255)!=(mode==7?input:0)
                    || (word(e,0xf0f19)>>8)!=(mode==7?0x55:0))throw new Exception("command source mismatch");
                if(mode==7){
                    left=0;e.writeRegister(e.getPCRegister(),clamp);runTo(e,clamp+30);
                    if((word(e,0xf0f19)&255)!=Math.min(input,100))throw new Exception("command clamp mismatch");
                }
                left=0;e.writeRegister(e.getPCRegister(),purge);e.writeRegister("r6",0);
                runTo(e,purge+50);
                int expected=mode==7?(Math.min(input,100)*655)>>8:0;
                if(word(e,0xf4122)!=expected)throw new Exception("command/output chain mismatch");
                cases++;
            }finally{e.dispose();}
        }
        println("PURGE_COMMAND 1024/1024 passed; command=43 mode=7 sets override, mode=0 clears; clamp<=100; maximum output=255");
        println("RESULT "+cases+"/3236 adaptation cases passed");
    }
    private class Translate extends BreakCallBack{
        private final int a,b;Translate(int a,int b){this.a=a;this.b=b;}
        @Override public boolean pcodeCallback(PcodeOpRaw op){
            MemoryState s=emulate.getMemoryState();
            long off=(s.getValue(op.getInput(a))+(b<0?0:s.getValue(op.getInput(b))))&0xffff;
            long physical=off;
            if(left>0)physical=(page<<14)|(off&0x3fff);
            else if(!((off>=0xa000 && off<=0xa03f)||off==0xa3fa||off==0xa384||off==0xa386||off==0xa34e
                ||off==0xa2f4||off==0xa2f8||off==0xa2f9||off>=0xfe00))
                throw new IllegalStateException("unmodelled DPP access "+Long.toHexString(off));
            s.setValue(op.getOutput(),physical);return true;
        }
    }
}
