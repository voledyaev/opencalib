// Two independent I414DA01 targets, replayed on the exact stock code in emulator memory.
// @category opencalib
import ghidra.app.emulator.EmulatorHelper;
import java.util.*;

public class VerifyI414Singles extends VerifyI414Fan {
    int grid, sub, add, last, cases;
    static final Map<Long,Long> CALLS=Map.of(
        0xc1880cL,0xc4fbe8L, 0xc18826L,0xc474c8L, 0xc18876L,0xc46f4eL,
        0xc1889cL,0xc46f4eL, 0xc2d33cL,0xc474c8L, 0xc5264cL,0xc4fbe8L);
    int rl2() { return active.readRegister("RL2").intValue(); }

    @Override void execute(long start,long end) throws Exception {
        active.writeRegister(active.getPCRegister(),start);
        left=0;
        var stack=new ArrayDeque<Long>();
        for(int steps=0;steps<2500;steps++) {
            long pc=active.getExecutionAddress().getOffset();
            if(pc==end && stack.isEmpty()) return;
            if(pc==0xc18810L) sub=rl2();
            if(pc==0xc1882aL || pc==0xc2d340L) grid=rl2();
            if(pc==0xc1887aL) add=rl2();
            if(pc==0xc188a0L) last=rl2();
            var at=toAddr(pc);
            if(getInstructionAt(at)==null) disassemble(at);
            var ins=getInstructionAt(at);
            require(ins!=null,"decode "+at);
            String op=ins.getMnemonicString().toLowerCase(Locale.ROOT);
            if(op.equals("calls")) {
                long dest=ins.getFlows()[0].getOffset();
                require(CALLS.getOrDefault(pc,-1L)==dest,"call "+at);
                stack.push(pc+4);
                active.writeRegister(active.getPCRegister(),dest);
                continue;
            }
            if(op.equals("rets")) {
                active.writeRegister(active.getPCRegister(),stack.pop());
                continue;
            }
            boolean ext=op.equals("extp");
            if(ext) {
                byte[] b=ins.getBytes();
                require((b[0]&255)==0xd7,"page at "+at);
                page=(b[2]&255)|((b[3]&255)<<8);
                left=((b[1]>>4)&3)+1;
            }
            require(active.step(monitor),at+" "+active.getLastError());
            if (!ext && left>0) left--;
        }
        throw new Exception("step bound");
    }

    void component(int value,int byteExtra,int signedExtra,boolean bypass) throws Exception {
        var e=active;
        e.writeRegister("r15",0xe800);
        by(e,0xe804,40);
        word(e,0xbc02,300); word(e,0xbbdc,800);
        word(e,0xbc36,100); by(e,0xe00beb,51);
        e.writeRegister("r0",byteExtra<<8); // Curve 0x83084 at input zero produces four.
        e.writeRegister("r6",0);
        e.writeRegister("r7",signedExtra&255);
        bit(e,0xfdfe,4,bypass);
        grid=-1; sub=-1; add=-1; last=-1;
        execute(0xc18802,0xc188d8);
        int subtotal=44;
        if(!bypass) {
            require(grid==value && sub==4 && add==23 && last==8,"component terms "+grid+"/"+sub+"/"+add+"/"+last);
            subtotal=Math.max(0,Math.min(255,Math.max(0,grid-sub)+byteExtra+add)-last);
        } else require(grid==-1,"bypass called grid");
        int expected=Math.min(255,Math.max(0,subtotal+signedExtra));
        require(by(e,0xe00c20)==expected,"component expected "+expected+" actual "+by(e,0xe00c20));
        cases++;
    }

    void deviation(int value,int weight,boolean enabled) throws Exception {
        var e=active;
        word(e,0xbc02,600); word(e,0xbbdc,1100);
        e.writeRegister("r0",weight);
        bit(e,0xfd56,1,enabled);
        grid=-1;
        execute(0xc2d324,0xc2d36a);
        int expected=128+(enabled?Math.floorDiv((value-128)*weight,256):0);
        require(grid==(enabled?value:-1) && by(e,0xe00cf5)==weight && by(e,0xe00cfc)==expected,
                "deviation "+value+"/"+weight);
        bit(e,0xfdc4,5,true);
        by(e,0xe00bec,expected^255);
        execute(0xc52632,0xc5266e);
        require(by(e,0xe00bec)==expected,"consumer of E00CFC");
        cases++;
    }

    @Override public void run() throws Exception {
        require("dcbe56fe371c777fb6523274244d5a3bb5badddaf471cde6fab28d13dbfe90ce"
            .equalsIgnoreCase(currentProgram.getExecutableSHA256()),"factory SHA");
        var e=new EmulatorHelper(currentProgram);
        try {
            active=e;
            e.registerCallOtherCallback("GetPagedOffset",new Translate(1,-1));
            e.registerCallOtherCallback("segment",new Translate(2,-1));
            e.registerCallOtherCallback("c166_reg_offset_addr",new Translate(1,2));
            for(int i=0;i<16;i++) e.writeRegister("r"+i,0);
            e.writeRegister("PSW",0); e.writeRegister("MDC",0); e.writeRegister("MDL",0);
            for(int flags:new int[]{0xfdfe,0xfd56,0xfdc4}) word(e,flags,0);
            word(e,0xfe06,3);
            execute(0xc515b0,0xc515bc);
            component(96,0,0,false);
            component(96,220,127,false);
            component(96,0,-128,false);
            component(96,0,0,true);
            by(e,0xc86c04,2);
            component(2,0,0,false);
            by(e,0xc86c04,220);
            component(220,0,0,false);
            for(int w:new int[]{0,1,127,128,255}) deviation(141,w,true);
            deviation(141,255,false);
            for(int value:new int[]{0,127,128,255}) {
                by(e,0xc86d04+10,value);
                for(int w:new int[]{0,1,127,128,255}) deviation(value,w,true);
            }
            println("I414_SINGLES_OK cases="+cases);
        } finally { e.dispose(); }
    }
}
