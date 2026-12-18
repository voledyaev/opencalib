// Observe only the stock data read and its first equality-based branch chain.
// @category opencalib
import ghidra.app.emulator.EmulatorHelper;
import java.util.Arrays;

public class Probe797RecordHeader extends Probe797Maps2d {
    @Override public void run() throws Exception {
        for (String arg : getScriptArgs()) {
            long[] v=Arrays.stream(arg.split(",")).mapToLong(Long::parseLong).toArray();
            long start=v[0], cmp=start+20, rowWord=v[1], baseWord=v[2], logicalBase=v[3];
            int tests=(int)v[4];
            EmulatorHelper e=fresh(0);
            try {
                for (int row=0;row<5;row++) {
                    word(e,physical(rowWord),row);
                    word(e,physical(baseWord),(int)logicalBase);
                    runTo(e,start,cmp);
                    int tag=e.readRegister("r5").intValue()&65535;
                    require(tag==word(e,physical(logicalBase)+18*row), "factory header");
                    require((e.readRegister("r2").intValue()&65535)==logicalBase+18*row,"record address");
                    for(int i=0;i<tests;i++) {
                        require(e.getExecutionAddress().getOffset()==cmp+4*i,"compare boundary");
                        require(e.step(monitor) && e.step(monitor),"compare and branch");
                        if(e.getExecutionAddress().getOffset()!=cmp+4*i+4) break;
                    }
                    println("HEADER "+start+" "+logicalBase+" "+row+" "+tag+" "+e.getExecutionAddress().getOffset());
                }
            } finally {e.dispose();}
        }
    }
}
