// Execute the Q8 producer and four stock scalar word-lookup call slices.
// @category opencalib
import ghidra.app.emulator.EmulatorHelper;
import java.util.*;
import ghidra.app.emulator.MemoryAccessFilter;
import ghidra.program.model.address.AddressSpace;
import java.security.MessageDigest;

public class Probe797WordOverlap extends Probe797Maps2d {
    boolean trace;
    List<Long> reads = new ArrayList<>();

    class Reads extends MemoryAccessFilter {
        protected void processRead(AddressSpace space, long at, int size, byte[] bytes) {
            if (trace && space.equals(currentProgram.getAddressFactory().getDefaultAddressSpace())
                    && at >= 0xb0000 && at < 0xc0000) {
                reads.add(size == 2 ? at : -at);
            }
        }
        protected void processWrite(AddressSpace space, long at, int size, byte[] bytes) {}
    }

    long pointer(long at) throws Exception {
        return u16(getBytes(toAddr(at + 2), 2), 0)
             + ((long)u16(getBytes(toAddr(at + 6), 2), 0) << 14);
    }

    long target(long call) throws Exception {
        byte[] op = getBytes(toAddr(call), 4);
        require((op[0] & 255) == 0xda, "far call");
        return ((op[1] & 255L) << 16) | u16(op, 2);
    }

    int testBytes(EmulatorHelper e, long setup, long values, long shape, long output)
            throws Exception {
        int tested = 0;
        for (long at = Math.max(values, shape); at < Math.min(values + 14, shape + 13); at++) {
            long cell = at & ~1L;
            int index = (int)((cell - values) / 2);
            int original = word(e, cell);
            int difference = (at & 1) == 0 ? 1 : 256;
            word(e, output, index * 256);
            word(e, cell, original ^ difference);
            runTo(e, setup, setup + 20);
            require((e.readRegister("r4").intValue() & 65535) == (original ^ difference),
                    "single-byte influence at " + Long.toHexString(at));
            word(e, cell, original);
            tested++;
        }
        return tested;
    }

    @Override public void run() throws Exception {
        String[] args = getScriptArgs();
        String sha = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                        .digest(getBytes(toAddr(0), 0xd0000)));
        require(sha.equals(args[0]), "image");
        long producer=Long.parseLong(args[1]), first=Long.parseLong(args[2]);
        long axis=pointer(producer);
        long input=u16(getBytes(toAddr(producer+10), 2),0);
        long output=0xf4000L+u16(getBytes(toAddr(producer+18), 2),0);
        calls.put(producer+20,target(producer+20));
        int count=0, singleBytes=0;
        Set<Long> tested = new HashSet<>();
        for(int n=3;n<args.length;n++) {
            long setup=Long.parseLong(args[n]), values=pointer(setup);
            int table=(int)((values-first)/14);
            calls.put(setup+16,target(setup+16));
            EmulatorHelper e=fresh(0);
            try {
                e.getEmulator().addMemoryAccessFilter(new Reads());
                require(word(e,axis)==7 && table>=0 && table<3, "seven-point grid");
                int[] xs=new int[7];
                for(int i=0;i<7;i++) xs[i]=word(e,axis+2+2L*i);
                List<Integer> inputs=new ArrayList<>(List.of(0,65535));
                for(int i=0;i<7;i++){
                    inputs.add(xs[i]);
                    if(i<6) inputs.add((xs[i]+xs[i+1])/2);
                }
                if (tested.add(values)) singleBytes += testBytes(e, setup, values, first+20, output);
                for(int variant=0;variant<2;variant++){
                    if(variant==1) for(int t=0;t<3;t++) for(int i=0;i<7;i++)
                        word(e,first+14L*t+2L*i,0x1234+0x2800*t+0x302*i);
                    for(int raw:inputs) for(int hint : new int[]{0, 0x500}){
                        word(e,physical(input),raw);
                        word(e,output,hint);
                        runTo(e,producer,producer+32);
                        int q=0;
                        if(raw>=xs[6]) q=6*256;
                        else if(raw>xs[0]){
                            int i=0;
                            while(raw>=xs[i+1]) i++;
                            q=i*256+(raw-xs[i])*256/(xs[i+1]-xs[i]);
                        }
                        require(word(e,output)==q, "Q8 raw="+raw+" got="+word(e,output)+" exp="+q);
                        int index=q>>>8, frac=q&255;
                        int lo=word(e,values+2L*index);
                        int expected=lo;
                        if(frac!=0) expected+=Math.floorDiv(
                                (word(e,values+2L*index+2)-lo)*frac,256);
                        reads.clear();
                        trace = true;
                        runTo(e,setup,setup+20);
                        trace = false;
                        long cell = values + 2L * index;
                        List<Long> expectedReads = frac == 0 ? List.of(cell) : List.of(cell, cell+2);
                        require(reads.equals(expectedReads), "actual word reads "+reads+" expected "+expectedReads);
                        require((e.readRegister("r4").intValue() & 65535)==expected,"word result");
                        count++;
                    }
                }
            } finally {e.dispose();}
        }
        require(singleBytes == 13, "candidate coverage");
        println("WORD_OVERLAP "+sha+" cases="+count+" byte_controls="+singleBytes);
    }
}
