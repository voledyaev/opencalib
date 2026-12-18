// Exercise the stock 70-node curve and its immediate arithmetic and RAM consumer.
// @category opencalib
import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.util.PseudoDisassembler;
import ghidra.program.model.listing.Instruction;
import java.util.*;

public class ProbeI444Curve70 extends Probe797Maps2d {
    private int interpolationCases, productionCases;
    private final int[] x = new int[70], y = new int[70];

    private void execute(EmulatorHelper e, long start, long stop) throws Exception {
        e.writeRegister(e.getPCRegister(), start);
        returns.clear();
        left = 0;
        for (int n=0; n<2500; n++) {
            long pc = e.getExecutionAddress().getOffset();
            if (pc == stop && returns.isEmpty()) return;
            if (pc == 0xc16b04 && start == 0xc16a80) {
                require(e.readRegister("r13").intValue() == word(e,0xe01508), "R13 producer");
            }
            Instruction ins = getInstructionAt(toAddr(pc));
            if (ins == null) {
                disassemble(toAddr(pc));
                ins = getInstructionAt(toAddr(pc));
            }
            require(ins != null, "instruction at " + Long.toHexString(pc));
            byte[] bytes = ins.getBytes();
            String mnemonic = ins.getMnemonicString();
            if (mnemonic.equals("calls")) {
                long target = ((long)(bytes[1]&255)<<16) | u16(bytes,2);
                require(calls.getOrDefault(pc,0L) == target && left == 0, "unexpected CALLS");
                returns.push(pc+4);
                e.writeRegister(e.getPCRegister(),target);
                continue;
            }
            if (mnemonic.equals("rets")) {
                require(!returns.isEmpty(), "unexpected RETS");
                e.writeRegister(e.getPCRegister(),returns.pop());
                continue;
            }
            boolean ext = mnemonic.equals("extp");
            if (ext) {
                require((bytes[0]&255) == 0xd7 && u16(bytes,2) == 0x380, "unexpected page");
                page = 0x380;
                left = ((bytes[1]>>4)&3)+1;
            }
            require(e.step(monitor), String.format("native %06X %s: %s",pc,ins,e.getLastError()));
            if (!ext && left>0) left--;
        }
        throw new IllegalStateException("step bound");
    }

    private int interpolate(int input) {
        if (input <= x[0]) return y[0];
        if (input >= x[69]) return y[69];
        int i=1;
        while (x[i]<input) i++;
        return (y[i-1]*(x[i]-input)+y[i]*(input-x[i-1]))/(x[i]-x[i-1]);
    }

    private void lookup(EmulatorHelper e, int input) throws Exception {
        e.writeRegister("r12",0x5df8);
        e.writeRegister("r13",input);
        execute(e,0xc16b04,0xc16b10);
        require(word(e,0xe0114c)==interpolate(input), "interpolation X="+input);
        interpolationCases++;
    }

    private void producer(EmulatorHelper e, int source, int period, int rpmMarker) throws Exception {
        word(e,0xe022aa,source);
        word(e,0xe0214c,period & 65535);
        word(e,0xe0214e,period >>> 16);
        word(e,0xe01c34,rpmMarker); // Marker in the real RPM variable, independent of X.
        e.writeRegister("r0",0xa000);
        execute(e,0xc16a80,0xc16b10);
        long numerator = ((long)source*40*31250) & 0xffffffffL;
        int input = (int)Math.min(65535, numerator/period);
        require(word(e,0xe01508)==input && word(e,0xe0114c)==interpolate(input),
                String.format("composition S=%d P=%d expected X=%d/Y=%d got %d/%d",
                    source,period,input,interpolate(input),word(e,0xe01508),word(e,0xe0114c)));
        require(e.readRegister("r0").intValue()==0xa000 && word(e,0xe01c34)==rpmMarker,"guards");
        productionCases++;
    }

    private void auditDirectReferences() throws Exception {
        var decoder = new PseudoDisassembler(currentProgram);
        var references = Map.of(0x114c,0x16b0e, 0x1508,0x16ac6, 0x22aa,0x16a86,
                                0x514c,0x5e89e, 0x62aa,0x28dc4, 0xa2aa,0x18ebc);
        byte[] rom = getBytes(toAddr(0xc00000),0xd0000);
        for (int off=0;off<0x80000;off+=2) {
            int value=u16(rom,off), low=value&0x3fff;
            if (low==0x114c || low==0x1508 || low==0x22aa) {
                require(references.getOrDefault(value,-1)==off,"additional offset operand");
            }
        }
        for (var expected : references.entrySet()) {
            require(u16(rom,expected.getValue())==expected.getKey(),"expected offset");
        }
        for (int off=0;off+4<=rom.length;off++) {
            int a=u16(rom,off), b=u16(rom,off+2);
            boolean address = a==0x114c || a==0x1508 || a==0x22aa;
            boolean reversed = b==0x114c || b==0x1508 || b==0x22aa;
            require(!(address && (b==0xe0 || b==0x380) || reversed && a==0x380),
                    "explicit FAR reference");
        }
        var sites=Map.of(0xc16a84,"mov r4,0x22aa", 0xc16ac4,"mov 0x1508,r13",
                         0xc16b0c,"mov 0x114c,r4", 0xc5e89e,"shl r5,r1",
                         0xc28dc2,"mov r12,#0x62aa", 0xc18eba,"movb RL1,[r13+#0xa2aa]");
        for (var e:sites.entrySet()) {
            require(decoder.disassemble(toAddr(e.getKey())).toString().equals(e.getValue()),
                    "direct reference instruction");
        }
        // Follow both straight-line segments after the write. At their join the next CALLS
        // enters the known u16 interpolator, which returns a new R4 on every return path.
        for (int pc=0xc16b10;pc<0xc16b62;) {
            var ins=decoder.disassemble(toAddr(pc));
            String assembly=ins.toString();
            require(!assembly.matches(".*\\b(r4|RL4|RH4)\\b.*"),"additional R4 use: "+assembly);
            if (!ins.getFlowType().isFallthrough()) {
                require(assembly.equals("jnb 0xfd10.0xb,0xc16b1a") ||
                        assembly.equals("jmpr cc_UC,0xc16b1e"),"unreviewed flow");
            }
            pc+=ins.getLength();
        }
        require(decoder.disassemble(toAddr(0xc16b62)).toString().equals("calls 0xc16552"),
                "next R4 producer");
    }

    @Override public void run() throws Exception {
        require(currentProgram.getExecutableSHA256().equalsIgnoreCase(
            "166bbdd475930e5fc2f15035435505fc999e07d8a2d915595246f45fe0bff59b"),"stock SHA");
        auditDirectReferences();
        calls.put(0xc16a9cL,0xc4ffa2L);
        calls.put(0xc16aacL,0xc5ea16L);
        calls.put(0xc16b04L,0xc16552L);
        EmulatorHelper e = new EmulatorHelper(currentProgram);
        active = e;
        try {
            e.registerCallOtherCallback("GetPagedOffset",new Translate(1,-1));
            e.registerCallOtherCallback("segment",new Translate(2,-1));
            e.registerCallOtherCallback("c166_reg_offset_addr",new Translate(1,2));
            int[] pages = {0x321,0x320,0x322,3};
            for (int i=0;i<4;i++) word(e,0xfe00+2*i,pages[i]);
            e.writeRegister("r0",0xa000);
            e.writeRegister("PSW",0);
            e.writeRegister("MDC",0);
            require(by(e,0xc81df8)==70 && word(e,0xc81dfa)==0x994e &&
                    word(e,0xc81dfc)==0x99da,"descriptor");
            for (int i=0;i<x.length;i++) {
                x[i]=word(e,0xc8994e+2*i);
                y[i]=word(e,0xc899da+2*i);
                require(x[i]==1650+150*i && (i==0 || y[i]>y[i-1]),"axes");
            }
            require(y[0]==28 && y[69]==7258,"endpoints");
            for (int i=0;i<x.length;i++) {
                lookup(e,x[i]);
                if (i<69) lookup(e,x[i]+75);
            }
            for (int q:new int[]{0,1649,12001,65535}) lookup(e,q);
            for (int[] pair:new int[][] {{0,1},{1,625},{2,625},{3,625},{6,625},{10,625},
                                         {60,12500},{60,25000},{65535,1},{4000,64000}}) {
                producer(e,pair[0],pair[1],0x5555);
            }
            producer(e,1,625,0);  // Same S and P as above; change only the separate RPM input.
            int first=word(e,0xe0114c);
            producer(e,1,625,65535);
            require(first==word(e,0xe0114c) && first!=y[0] && first!=y[69],"RPM negative control");
            // Change one node in the emulator overlay, with fixed neighboring stock nodes.
            word(e,0xc899da+20,1001);
            e.writeRegister("r12",0x5df8);
            e.writeRegister("r13",x[10]);
            execute(e,0xc16b04,0xc16b10);
            require(word(e,0xe0114c)==1001 && y[10]!=1001,"cell positive control");
            lookup(e,x[9]);
            require((getShort(toAddr(0xc899da+20))&65535)==y[10],"factory image intact");
            println("CURVE70_OK lookup="+interpolationCases+" stock_composition="+productionCases);
        } finally {
            e.dispose();
        }
    }
}
