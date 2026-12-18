// Replay every caller fed by one of the measured per-profile producer groups.
// @category opencalib
import ghidra.app.emulator.EmulatorHelper;
import java.security.MessageDigest;
import java.util.*;

public class Probe797AllHighByte extends Probe797HighByteIndex {
    private long[] numbers(String s) {
        return Arrays.stream(s.split(",")).mapToLong(Long::parseLong).toArray();
    }
    @Override public void run() throws Exception {
        String[] args=getScriptArgs();
        String sha=HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
            .digest(getBytes(toAddr(0),0xd0000)));
        require(sha.equals(args[0]),"factory SHA");
        long lookup=Long.parseLong(args[1]);
        for (int k=2;k<args.length;k++) {
            String[] group=args[k].split("/");
            long[] meta=numbers(group[0]), writers=numbers(group[1]), consumers=numbers(group[2]);
            long axisAt=meta[0],ram=meta[1],rawAt=meta[2],axisTarget=meta[3];
            int n=(int)meta[4];
            boolean cached=meta[5]!=0;
            byte[] xs=getBytes(toAddr(axisAt+1),n);
            calls.clear();
            for (long writer : writers) calls.put(writer+(cached?20:12),axisTarget);
            for (int j=0;j<consumers.length;j+=2) calls.put(consumers[j]+16,lookup);
            int cases=0;
            for(long writer : writers) {
                EmulatorHelper e=fresh(0);
                try {
                    e.getEmulator().addMemoryAccessFilter(new DataReads());
                    for(int previous=0;previous<(cached?n:1);previous++) {
                        int seed=cached ? (previous<<8)|0xa5 : 0xffff;
                        for(int raw=0;raw<256;raw++) {
                            by(e,physical(rawAt),raw);
                            word(e,ram,seed);
                            runTo(e,writer,writer+(cached?32:24));
                            int q=axis(xs,raw);
                            require(word(e,ram)==q,"stock axis Q8");
                            for(int j=0;j<consumers.length;j+=2) {
                                long setup=consumers[j], values=consumers[j+1];
                                reads.clear(); trace=true;
                                runTo(e,setup,setup+20);
                                trace=false;
                                long at=values+(q>>>8);
                                require(reads.equals(List.of(at)),"calibration read address or width");
                                require((e.readRegister("r4").intValue()&255)==by(e,at),"byte result");
                                cases++;
                            }
                        }
                    }
                } finally { e.dispose(); }
            }
            println("ALL_HIGH_BYTE "+axisAt+" "+ram+" "+cases);
        }
    }
}
