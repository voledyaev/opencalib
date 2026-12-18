// Verify stock row-major nodes after the immediate descriptor loads in the factory caller.
// @category opencalib
import ghidra.app.emulator.EmulatorHelper;
import java.util.Arrays;

public class Probe797LiteralGridNodes extends Probe797Maps2d {
    private void prepare(EmulatorHelper e, long start, long stop) throws Exception {
        e.writeRegister(e.getPCRegister(), start);
        left = 0;
        while (e.getExecutionAddress().getOffset() < stop) {
            long pc = e.getExecutionAddress().getOffset();
            boolean ext = by(e, pc) == 0xd7;
            if (ext) {
                page = word(e, pc+2);
                require(by(e,pc+1)==0x40 && (page==0x3c || page==0x3d), "coordinate page");
                left = 1;
            }
            require(e.step(monitor), "argument instruction");
            if (!ext && left>0) left--;
            require(e.getExecutionAddress().getOffset() > pc, "straight-line setup");
        }
        require(e.getExecutionAddress().getOffset()==stop && left==0, "end of setup");
    }

    @Override public void run() throws Exception {
        for (String arg : getScriptArgs()) {
            long[] t = Arrays.stream(arg.split(",")).mapToLong(Long::parseLong).toArray();
            long setup=t[0], call=t[1], target=t[2], desc=t[3];
            boolean first=t[4]!=0;
            calls.clear();
            calls.put(call,target);
            EmulatorHelper e=fresh(0);
            try {
                prepare(e,setup,call);
                int off=e.readRegister("r12").intValue() & 65535;
                int page=e.readRegister("r13").intValue() & 65535;
                require(((page<<14)+off)==desc, "factory pointer");
                int nr=by(e,desc), nc=by(e,desc+1);
                long rows=desc+2, cols=rows+nr, cells=cols+nc;
                // Startup RAM is zero-initialized for this slice. Read the actual
                // caller's inputs before replacing them for the node experiment.
                int x=e.readRegister("r14").intValue() & 255;
                int y=e.readRegister("r15").intValue() & 255;
                runTo(e,call,call+4);
                int value=e.readRegister("r4").intValue() & 65535;
                require(e.readRegister("r0").intValue()==0xa000,"caller stack");
                if(first) {
                    for(int i=0;i<nr;i++) for(int j=0;j<nc;j++) {
                        e.writeRegister("r12",off); e.writeRegister("r13",page);
                        e.writeRegister("r14",by(e,rows+i)); e.writeRegister("r15",by(e,cols+j));
                        runTo(e,call,call+4);
                        require((e.readRegister("r4").intValue() & 65535)==by(e,cells+i*nc+j),"node");
                        require(e.readRegister("r0").intValue()==0xa000,"node stack");
                    }
                }
                println("LITERAL_GRID "+call+" "+desc+" "+x+" "+y+" "+value+" "+(first?nr*nc:0));
            } finally { e.dispose(); }
        }
    }
}
