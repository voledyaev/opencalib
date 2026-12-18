// Compare the pre-offset map coordinate with the normalized and compact pedal signals.
// @category opencalib
import ghidra.app.emulator.EmulatorHelper;

public class VerifyI414Pedal extends VerifyI414Tables {
    private int starts, normalizations, coordinates, estimates;
    private int w(int a) { return word(active,a); }
    private int b(int a) { return by(active,a); }
    private void r(int n,int v) {active.writeRegister("r"+n,v);}

    private int coordinate(int a,int bChannel) throws Exception {
        reset();
        word(active,0xe00b72,a);
        word(active,0xe00b70,bChannel);
        by(active,0xe00dc6,77);
        by(active,0xe00dc5,0);
        by(active,0xe00dc7,0);
        by(active,0xe00dca,0);
        by(active,0xe00d2e,0);
        by(active,0xe00deb,0);
        word(active,0xe00b78,1500);
        slice(0xc383b8,0xc383c8);
        slice(0xc383cc,0xc38406);
        require(b(0xe00dc9)==77,"previous accepted byte");
        slice(0xc38406,0xc3849a);
        slice(0xc3849a,0xc3855c);
        slice(0xc3855c,0xc38662);
        slice(0xc38680,0xc38688);
        slice(0xc383b8,0xc383c8);
        slice(0xc383cc,0xc38406);
        int expected=Math.min(a>>>2,(bChannel>>>1)&255);
        require(b(0xe00dc9)==expected,"next accepted byte");
        coordinates++;
        return expected;
    }

    private int startup(int raw,int start) throws Exception {
        reset();
        word(active,0xe0070e,raw);
        int delta=start-0xc48cd4;
        slice(start,0xc48d12+delta);
        int expected=Math.min(50000,Math.max(0,raw-225)*50000/786);
        require(reg(8)==expected,"startup normalization");
        // Independent coolant lookup in the middle of initialization is outside this slice.
        slice(0xc48d46+delta,0xc48d7e+delta);
        require(w(0xe00732)==expected && b(0xe00c18)==compact(expected),"startup compact form");
        starts++;
        return expected;
    }

    private int compact(int value) { return (int)Math.min(255,(value*42799L)>>>23); }

    private int estimate(int current,int previous) throws Exception {
        reset();
        word(active,0xe00802,previous);
        r(0,current);
        r(6,2);
        r(7,4);
        slice(0xc1ccc0,0xc1cd34);
        int distance=Math.abs(current-previous);
        int expected=distance<=2?previous:distance<=4?previous+Integer.signum(current-previous)*2:current;
        require(w(0xe00800)==current && reg(9)==expected,"estimate steps");
        estimates++;
        return expected;
    }

    private int normalized(int raw,int lower,boolean learned,boolean inhibit) throws Exception {
        reset();
        r(9,raw);
        r(8,learned?0:8);
        bit(active,0xfdaa,13,true);
        word(active,0xe00a9e,lower);
        slice(0xc1cdaa,0xc1ce7c);
        int lo=learned?lower:225;
        int expected=50000*(Math.max(lo,Math.min(707,raw))-lo)/(707-lo);
        require(w(0xe00802)==raw && reg(11)==lo,"reference selected");
        slice(0xc1ce7c,0xc1ce9a);
        lookup(0xc1ce9a,0xc4ed6e);
        slice(0xc1ce9e,0xc1ceb4);
        require(reg(9)==expected,"normalized word");
        // Exercise the ordinary and inhibited choices separately from the other rate-limit states.
        r(8,0);
        bit(active,0xfd66,0,inhibit);
        slice(0xc1d06a,0xc1d0b6);
        require(reg(8)==(inhibit?0:expected),"output gate");
        slice(0xc1d0bc,0xc1d10e);
        int output=inhibit?0:expected;
        require(w(0xe00732)==output && b(0xe00c18)==compact(output),"main writer");
        slice(0xc2f358,0xc2f380);
        require(w(0xe00afe)==(long)output*20000/15259,"packed word projection");
        normalizations++;
        return output;
    }

    @Override public void run() throws Exception {
        require("dcbe56fe371c777fb6523274244d5a3bb5badddaf471cde6fab28d13dbfe90ce"
                .equalsIgnoreCase(currentProgram.getExecutableSHA256()),"factory SHA");
        active=new EmulatorHelper(currentProgram);
        try {
            active.registerCallOtherCallback("GetPagedOffset",new Translate(1,-1));
            active.registerCallOtherCallback("segment",new Translate(2,-1));
            active.registerCallOtherCallback("c166_reg_offset_addr",new Translate(1,2));
            reset();
            word(active,0xfe06,3);
            runTo(active,0xc515b0,0xc515bc);
            word(active,0xff1c,0);
            word(active,0xbd60,0);
            require(w(0xc8014c)==225 && w(0xc80146)==707 && w(0xc802dc)==786
                    && w(0xc802e2)==50000 && b(0xc80288)==0 && w(0xc8014e)==2,"factory anchors");
            for(int a:new int[]{220,224,225,226,464,465,466,467,705,706,707,708,979}) {
                coordinate(a,a>>>1);
                for(int start:new int[]{0xc48cd4,0xc49896}) startup(a,start);
                normalized(estimate(a,a),225,false,false);
            }
            for(int a:new int[]{1010,1011,1012,1023}) {
                for(int start:new int[]{0xc48cd4,0xc49896}) startup(a,start);
            }
            for(int a:new int[]{461,462,463,464,465,466,467,468,469,470,471})
                estimate(a,466);
            require(coordinate(464,232)==coordinate(467,233),"equal map coordinates");
            int low=normalized(464,225,false,false);
            int high=normalized(467,225,false,false);
            require(low==24792 && high==25103 && compact(low)==126 && compact(high)==128,"counterexample");
            require(normalized(466,225,false,false)==25000 && normalized(466,210,true,false)==25754
                    && normalized(466,225,false,true)==0,"alternative lower anchor and gating");
            println("I414_PEDAL_OK startup="+starts+" normalization="+normalizations
                    +" accepted="+coordinates+" estimates="+estimates+" equal_coordinate=116");
        } finally {active.dispose();}
    }
}
