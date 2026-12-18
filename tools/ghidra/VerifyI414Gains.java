// Exercise two I414DA01 callers, the transition between map results, and the shared output.
// @category opencalib
import ghidra.app.emulator.EmulatorHelper;
import java.util.*;

public class VerifyI414Gains extends VerifyI414Fan {
    private final Set<Long> gridSites=Set.of(0xc44b88L,0xc44ba2L,0xc44c40L,0xc527c8L);
    private final Set<Long> visited=new HashSet<>();
    private int first,second,upper,width,goal;

    int reg(String name) { return active.readRegister(name).intValue() & 65535; }

    @Override void execute(long start,long end) throws Exception {
        active.writeRegister(active.getPCRegister(),start);
        left=0;
        var stack=new ArrayDeque<Long>();
        for (int steps=0;steps<2500;steps++) {
            long pc=active.getExecutionAddress().getOffset();
            if (pc==end && stack.isEmpty()) return;
            if (pc==0xc44b8cL) first=reg("RL2");
            if (pc==0xc44ba6L) second=reg("RL2");
            if (pc==0xc44b74L) { upper=reg("RL6"); width=reg("RH7"); }
            if (pc==0xc527e0L) goal=reg("RL2");
            var at=toAddr(pc);
            if (getInstructionAt(at)==null) disassemble(at);
            var ins=getInstructionAt(at);
            require(ins!=null,"decode "+at);
            String op=ins.getMnemonicString().toLowerCase(Locale.ROOT);
            if (op.equals("calls")) {
                long dest=ins.getFlows()[0].getOffset();
                long allowed=gridSites.contains(pc)?0xc474c8L:
                    pc==0xc44b5aL?0xc4f3b6L:pc==0xc44b6cL?0xc5081eL:
                    (pc==0xc527ceL || pc==0xc44c60L)?0xc527e0L:-1;
                require(dest==allowed,"unexpected call "+at);
                visited.add(pc);
                stack.push(pc+4);
                active.writeRegister(active.getPCRegister(),dest);
                continue;
            }
            if (op.equals("rets")) { active.writeRegister(active.getPCRegister(),stack.pop()); continue; }
            boolean ext=op.equals("extp");
            if (ext) {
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

    void runCase(long start,long end,int expected,int state) throws Exception {
        var e=active;
        visited.clear(); goal=-1;
        e.writeRegister("r15",0xe800);
        word(e,0xbc12,state);
        execute(start,end);
        require(reg("r15")==0xe800,"caller stack");
        require(goal==expected,"goal got "+goal+" expected "+expected+" A="+first+" B="+second+
                " upper="+upper+" width="+width);
        int previous=state>>8;
        int next=(previous==goal ? goal<<8 : state+(previous<goal?250:-250)) & 65535;
        require(word(e,0xbc12)==next && by(e,0xe00bec)==next>>8,"shared ramp");
        execute(0xc2f482,0xc2f498);
        require(word(e,0xe008b0)==2048+16*(next>>8),"downstream representation");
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
            // The C166 module reads the axes directly through R0 in CMP.
            e.writeMemory(toAddr(0x340a),e.readMemory(toAddr(0xc8740a),48));
            for(int flags:new int[]{0xfd70,0xfdf8,0xfd86,0xfd8a,0xfdc4,0xfd6e}) word(e,flags,0);
            word(e,0xfe06,3);
            execute(0xc515b0,0xc515bc);
            word(e,0xbc02,2400); word(e,0xbbdc,6000); word(e,0xbd54,65535);
            by(e,0xe00cfd,255); by(e,0xe00d56,255);
            long normal=0xc44b1e, finish=0xc44c76;
            runCase(normal,finish,128,0x7fff);
            require(first==128 && second==103 && width==13 && upper==64,"stock intermediate values");
            bit(e,0xfdf8,13,true);
            by(e,0xe00c45,65); runCase(normal,finish,103,0x6800);
            by(e,0xe00c45,64); runCase(normal,finish,103,0x67aa);
            by(e,0xe00c45,58); runCase(normal,finish,114,0x7180);
            by(e,0xe00c45,51); runCase(normal,finish,128,0x8001);
            by(e,0xe00c45,40); runCase(normal,finish,149,0x9480);
            by(e,0xe00c45,65); by(e,0xe00cfd,98); runCase(normal,finish,98,0x6400);
            by(e,0xe00d56,90); runCase(normal,finish,90,0x6000);
            for(int flag:new int[]{0xfd86,0xfd8a}) {
                bit(e,flag,9,true); runCase(normal,finish,91,0x5c00);
                require(visited.contains(0xc44c40L),"override call");
                bit(e,flag,9,false);
            }
            runCase(0xc527a4,0xc527de,128,0x807f);
            require(visited.contains(0xc527c8L),"second grid alias");
            // Memory-only controls separate the constant factory grid from immediate 128.
            by(e,0xc86b04+63,115);
            runCase(0xc527a4,0xc527de,115,0x7300);
            bit(e,0xfd70,1,true); bit(e,0xfd6e,6,true);
            runCase(0xc527a4,0xc527de,128,0x7f00);
            require(!visited.contains(0xc527c8L),"immediate 128 bypass");
            bit(e,0xfd70,1,false); bit(e,0xfd6e,6,false); bit(e,0xfdf8,13,false);
            by(e,0xe00cfd,255); by(e,0xe00d56,255); runCase(normal,finish,115,0x7399);
            bit(e,0xfdf8,13,true);
            by(e,0xc86b44+63,106); runCase(normal,finish,106,0x69ff);
            bit(e,0xfd86,9,true);
            by(e,0xc86c44+63,94); runCase(normal,finish,94,0x5e99);
            println("I414_GAINS_OK cases=16 stock=11 differential=5");
        } finally { e.dispose(); }
    }
}
