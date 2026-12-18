// Two bindings of the channel 5 conversion and the X input of the signed correction.
// @category opencalib
import ghidra.app.emulator.EmulatorHelper;

public class VerifyI414Channel extends VerifyI414Tables {
    private int nodes, inputs, cells;

    private void correction(int x) throws Exception {
        for (int y=0; y<8; y++) {
            by(active,0xe00c1b,by(active,0xc8b934+y));
            slice(0xc4069c,0xc406b0);
            require((reg(3)&255)==by(active,0xc8b944+x),"channel to RL3");
            lookup(0xc406b0,0xc45bda);
            require((byte)reg(2)==(byte)by(active,0xc89d70+8*x+y),"signed correction");
            cells++;
        }
    }

    // The peripheral and its wait loop are outside the probe. Execute the dispatch,
    // extract a controlled conversion word, then execute the real caller store.
    private void source(int adc) throws Exception {
        int[] sites={0xc3785e,0xc41a6c,0xc41ab2,0xc41af8,0xc41b3e};
        int pc=sites[adc%sites.length];
        require(word(active,pc)==0xc3da && word(active,pc+2)==0x74fa,"reader call");
        slice(pc-2,pc);
        require((reg(2)&255)==5,"channel argument");
        slice(0xc374fa,0xc3750c);
        require(reg(11)==0x750e,"dispatch");
        word(active,0xe04a,0xf003|(adc<<2));
        slice(0xc37538,0xc37542);
        require(reg(2)==adc,"10-bit extraction");
        slice(pc+4,pc+12);
        require(word(active,0xbc64)==adc,"conversion store");
    }

    private void channel(int adc, int expected, boolean update) throws Exception {
        reset();
        source(adc);
        by(active,0xe00c40,0);
        by(active,0xe00e06,222);
        bit(active,0xfd90,0,update);
        boolean invalid=adc<20 || adc>1000;
        slice(0xc35c04,0xc35c10);
        require(reg(3)==adc && reg(2)==0x720a,"first binding");
        lookup(0xc35c10,0xc4f3b6);
        int raw=reg(2)&255;
        if(expected>=0) {
            require(raw==expected,"table node "+adc);
            nodes++;
        }
        slice(0xc35c14,0xc35c70);
        int result=invalid ? 73 : raw;
        require(by(active,0xe00c59)==raw && (reg(2)&255)==result,"before substitution "+adc);
        require(((word(active,0xfdee)>>3)&1)==(invalid ? 1 : 0),"range bit");
        // Direct path with filtering bypassed. Skip the optional page-register access.
        bit(active,0xfd90,8,true);
        slice(0xc35c70,0xc35d08);
        require(by(active,0xe00c1c)==result,"first output "+adc);
        by(active,0xe00c1c,222);
        if(invalid) slice(0xc50f98,0xc50fd2);
        else {
            slice(0xc50f98,0xc50fce);
            require(reg(3)==adc && reg(2)==0x7210,"second binding");
            lookup(0xc50fce,0xc4f3b6);
        }
        slice(0xc50fd2,0xc50fee);
        int flags=(word(active,0xfd8a)>>10)&3;
        require(flags==(adc<20 ? 1 : adc>1000 ? 2 : 0),"range flags");
        require(by(active,0xe00c1c)==result && by(active,0xe00e06)==(update ? result : 222),
                "second output "+adc);
        inputs++;
        if (update && expected>=0 && !invalid)
            for(int i=0;i<8;i++) if(result==by(active,0xc8b944+i)) correction(i);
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
            // CMP via R0 in this C166 module reads the unpaged first knot.
            word(active,0x2a40,word(active,0xc86a40));
            for(int i=0;i<33;i++) channel(word(active,0xc86a40+2*i),by(active,0xc86fb1+i),true);
            for(int i=0;i<1024;i++) channel(i,-1,false);
            require(nodes==33 && cells==64 && inputs==1057,"coverage "+cells);
            println("I414_CHANNEL_OK knots="+nodes+" inputs="+inputs+" cells="+cells);
        } finally { active.dispose(); }
    }
}
