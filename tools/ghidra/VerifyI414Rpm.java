// Verify the prototype's speed input, two limits, four output branches and grid coordinates.
// @category opencalib
import ghidra.app.emulator.EmulatorHelper;
import ghidra.program.model.listing.Instruction;
import java.util.HashSet;

public class VerifyI414Rpm extends Probe797Maps2d {
    private static final int RPM=0xbbdc;
    private int thresholds, arguments, periods, variants, writers;

    protected void reset() {
        for (int i=0;i<15;i++) active.writeRegister("r"+i,0);
        active.writeRegister("r15",0xe800);
        active.writeRegister("PSW",0);
        active.writeRegister("MDC",0);
        active.writeRegister("MDL",0);
        active.writeRegister("MDH",0);
        active.writeMemory(toAddr(0xfd00),new byte[256]);
    }

    protected void slice(int start,int stop) throws Exception {
        left=0;
        active.writeRegister(active.getPCRegister(),start);
        for (int n=0;n<140;n++) {
            long pc=active.getExecutionAddress().getOffset();
            if (pc==stop && left==0) return;
            require(pc>=start && pc<stop,"left slice "+Long.toHexString(pc));
            if (getInstructionAt(toAddr(pc))==null) disassemble(toAddr(pc));
            Instruction ins=getInstructionAt(toAddr(pc));
            require(ins!=null,"decode "+Long.toHexString(pc));
            boolean ext=ins.getMnemonicString().equals("extp");
            if (ext) {
                byte[] op=ins.getBytes();
                page=u16(op,2);
                require((op[0]&255)==0xd7 && (page==2 || page==0x380),"unexpected EXTP");
                left=((op[1]>>4)&3)+1;
            }
            require(active.step(monitor),Long.toHexString(pc)+" "+ins+" "+active.getLastError());
            if (!ext && left>0) left--;
        }
        throw new Exception("step bound");
    }

    private void period(int ticks) throws Exception {
        reset();
        word(active,0xba6a,ticks);
        word(active,0xba6c,0);
        slice(0xc19f66,0xc19f98);
        require(word(active,0xc19f98)==0xc4da && word(active,0xc19f9a)==0xed6e,"division call");
        runTo(active,0xc4ed6e,0xc4ed8e);
        int speed=37497600/ticks;
        require(active.readRegister("r2").intValue()==speed,"quotient "+ticks+" got "+active.readRegister("r2"));
        slice(0xc19f9c,0xc1a06a);
        require(word(active,RPM)==speed,"speed store "+ticks+" got "+word(active,RPM));
        periods++;
    }

    private void limits(int speed,int upper) throws Exception {
        reset();
        word(active,RPM,speed);
        active.writeRegister("r13",upper);
        slice(0xc4d932,0xc4d984);
        int target=Math.min(upper,6000), gate=Math.min(65535,upper+200);
        boolean off=speed>Math.min(gate,6500);
        require(word(active,0xe009e0)==target && word(active,0xe009e4)==gate,"targets");
        require(((word(active,0xfdce)&0x800)!=0)==off,"flag "+speed+"/"+upper+" got "+word(active,0xfdce));
        slice(0xc409aa,0xc409c8);
        require(word(active,0xe00ab0)==((target-speed)&65535),"regulator difference");
        // Only test which instruction is reached. No peripheral operation is executed.
        word(active,0xbc0c,20);
        for (int p:new int[]{0xc3d3d4,0xc3d60c,0xc3ded6,0xc3e54e}) {
            slice(p,p+(off ? 22 : 44));
            require((by(active,p+22)&15)==14 && by(active,p+44)==0x3a
                    && by(active,p+23)==by(active,p+45),"BCLR and BMOVN output");
        }
        thresholds++;
    }

    // The same signal is stored as a raw word and as a compact byte.
    // The latter must not be confused with the word supplied to the curve.
    private void writer(int input,int path) throws Exception {
        reset();
        word(active,0xe00732,0xaaaa);
        active.writeMemory(toAddr(0xe00c18),new byte[]{(byte)0xaa});
        active.writeRegister("r8",input);
        int raw=input;
        if (path==0) {
            slice(0xc1d0bc,0xc1d10e);
        } else {
            int delta=path==1 ? 0 : 0xbc2;
            slice(0xc48d08+delta,0xc48d12+delta);
            slice(0xc48d50+delta,0xc48d7e+delta);
            raw=Math.min(50000,input);
        }
        int compact=(int)Math.min(255L,(raw*42799L)>>>23);
        require(word(active,0xe00732)==raw && by(active,0xe00c18)==compact,
                "writer "+path+" input "+input+" got "+word(active,0xe00732)+"/"+by(active,0xe00c18));
        writers++;
    }

    private void curve(int input,int value,int mode,int above) throws Exception {
        reset();
        word(active,0xe00732,input);
        bit(active,0xfda6,7,(mode&1)!=0);
        bit(active,0xfdc2,2,(mode&2)!=0);
        int upper=(mode&1)!=0 ? Math.min(1700,value) : mode==2 ? value : 65535;
        int gate=Math.min(65535,upper+200);
        int speed=Math.min(6500,gate)+above;
        word(active,RPM,speed);
        slice(0xc4d8ec,0xc4d8f8);
        require(word(active,0xc4d8f8)==0xc4da && word(active,0xc4d8fa)==0xf93e,"curve call");
        calls.put(0xc4f9a8L,0xc4ed6eL);
        runTo(active,0xc4f93e,0xc4f9b0);
        require(active.readRegister("r2").intValue()==value,"curve input "+input);
        slice(0xc4d8fc,0xc4d984);
        require(word(active,0xe009e0)==Math.min(6000,upper)
                && word(active,0xe009e4)==gate,"curve limits "+mode+"/"+input);
        require(((word(active,0xfdce)&0x800)!=0)==(above==1),"curve decision");
        variants++;
    }

    private void grids(int speed) throws Exception {
        byte[] code=active.readMemory(toAddr(0xc00000),0x60000);
        HashSet<Integer> seen=new HashSet<>();
        for (int p=0;p<=code.length-4;p+=2) {
            if (u16(code,p)!=0xc4da || u16(code,p+2)!=0x74c8) continue;
            int op=p-4;
            while (op>=p-28 && u16(code,op)!=0xf2e6) op-=2;
            require(op>=p-28,"missing descriptor");
            int start=switch (p) {
                case 0xd19e -> 0xd174;
                case 0x2383e -> 0x237b2;
                case 0x31286 -> 0x31272;
                default -> op;
            };
            if (u16(code,op-8)==0x033d && u16(code,op-6)==0xf2e6) start=op-6;
            for (int load=start;;load=op) {
                reset();
                word(active,RPM,speed);
                word(active,0xbc02,1356);
                word(active,0xbebe,723);
                active.writeRegister("r8",1356);
                slice(0xc00000+load,0xc00000+p);
                int ptr=active.readRegister("r2").intValue();
                require(ptr==u16(code,(load==op-6 ? load : op)+2),"R2 "+Integer.toHexString(p));
                boolean row=p==0x31286 || p==0x315d8 || p==0x2383e;
                int x=active.readRegister("r3").intValue(),y=active.readRegister("r4").intValue();
                require((row ? x : y)==speed && (row ? y : x)!=speed,
                        "coordinates "+Integer.toHexString(p)+" "+x+"/"+y);
                seen.add(ptr);
                arguments++;
                if (load!=op-6) break;
            }
        }
        require(seen.size()==28,"incomplete descriptors");
    }

    @Override public void run() throws Exception {
        require("dcbe56fe371c777fb6523274244d5a3bb5badddaf471cde6fab28d13dbfe90ce"
                .equalsIgnoreCase(currentProgram.getExecutableSHA256()),"wrong image");
        active=new EmulatorHelper(currentProgram);
        try {
            active.registerCallOtherCallback("GetPagedOffset",new Translate(1,-1));
            active.registerCallOtherCallback("segment",new Translate(2,-1));
            active.registerCallOtherCallback("c166_reg_offset_addr",new Translate(1,2));
            reset();
            word(active,0xfe06,3);
            runTo(active,0xc515b0,0xc515bc);
            active.writeMemory(toAddr(0x8000),new byte[0x4000]);
            active.writeMemory(toAddr(0xe00000),new byte[0x4000]);
            for (int ticks:new int[]{62500,31250,12500,6250,5768,5000}) period(ticks);
            for (int upper:new int[]{4200,6200,65535})
                for (int speed:new int[]{4399,4400,4401,5999,6000,6001,6400,6401,6499,6500,6501}) limits(speed,upper);
            for (int speed:new int[]{840,3000,6501}) grids(speed);
            int[] inputs={0,5000,10000,15000,20000,25000,30000,40000,50000,65535};
            int[] values={1216,1708,2200,2700,3200,3450,3700,3700,3700,3700};
            for(int i=0;i<inputs.length;i++)
                for(int mode=0;mode<4;mode++)
                    for(int above=0;above<2;above++) curve(inputs[i],values[i],mode,above);
            for (int input:new int[]{0,1,196,197,10000,20000,30000,40000,49999,50000,50001,65535})
                for (int path=0;path<3;path++) writer(input,path);
            println("I414_RPM periods="+periods+" limits="+thresholds+" grid_inputs="+arguments+" curve="+variants+" writers="+writers);
        } finally { active.dispose(); }
    }
}
