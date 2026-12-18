// Invoke signed-word row, byte column and word-value lookup from the measured caller.
// @category opencalib
import ghidra.app.emulator.EmulatorHelper;
import java.util.Arrays;

public class Probe797SignedWordGrid extends Probe797Maps2d {
    @Override public void run() throws Exception {
        for (String arg : getScriptArgs()) {
            long[] t = Arrays.stream(arg.split(",")).mapToLong(Long::parseLong).toArray();
            long outer=t[0], entry=t[1], desc=t[5], rows=t[8], cols=t[10], cells=t[12];
            int nr=(int)t[6], nc=(int)t[7];
            calls.clear();
            calls.put(outer,entry);
            calls.put(entry+14,t[2]);
            calls.put(entry+34,t[3]);
            calls.put(entry+56,t[4]);
            EmulatorHelper e=fresh(0);
            int count=0;
            try {
                long rowInput=physical(word(e,outer-6)), colInput=physical(word(e,outer-2));
                for (int variant=0;variant<2;variant++) {
                    if (variant==1) {
                        for(int i=0;i<nr*nc;i++) word(e,cells+2*i,0x8319+771*i);
                    }
                    for(int i=-1;i<=nr;i++) {
                        int ri=Math.max(0,Math.min(i,nr-1));
                        int x=i<0 ? -32768 : (i==nr ? 32767 : (short)word(e,rows+2*i));
                        for(int j=0;j<nc;j++) {
                            word(e,rowInput,x);
                            by(e,colInput,by(e,cols+j));
                            runTo(e,outer-16,outer+4);
                            int expected=word(e,cells+2*(ri*nc+j));
                            require((e.readRegister("r4").intValue()&65535)==expected,
                                    "signed-word node "+Long.toHexString(desc)+" "+i+" "+j);
                            require(e.readRegister("r0").intValue()==0xa000,"stack");
                            count++;
                        }
                    }
                }
            } finally {e.dispose();}
            println("WORDGRID "+outer+" "+desc+" "+count);
        }
    }
}
