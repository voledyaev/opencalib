// I414DA01: RPM boundary, initialization and the two stored-temperature multipliers.
// @category opencalib
import ghidra.app.emulator.EmulatorHelper;

public class VerifyI414Warm extends VerifyI414Tables {
    private int gates, sums, stored, scaled;
    private int b(int address) { return by(active,address); }
    private int w(int address) { return word(active,address); }

    private void limit(int i,int delta,boolean enabled) throws Exception {
        reset();
        int t=b(0xc8788e+i), threshold=w(0xc87092+2*i);
        by(active,0xe00c1b,t);
        by(active,0xe00c12,3);
        word(active,0xbbdc,threshold+delta);
        bit(active,0xfd74,9,enabled);
        bit(active,0xfd82,8,true);
        bit(active,0xfdfe,11,true);
        slice(0xc4a4aa,0xc4a4b6);
        lookup(0xc4a4b6,0xc500d4);
        require(reg(2)==threshold,"threshold node "+i);
        boolean below=enabled && delta<0;
        slice(0xc4a4ba,below?0xc4a4f8:0xc4a586);
        require(((w(0xfd74)&512)!=0)==below,"threshold state");
        if(enabled && !below)
            require((w(0xfd82)&256)==0 && (w(0xfdfe)&2048)==0,"threshold clears");
        gates++;
    }

    private void sum(int i,int j) throws Exception {
        reset();
        int t=b(0xc8b8b4+i), rpm=w(0xc87272+2*j);
        int a=(byte)b(0xc8b854+i), r=(byte)b(0xc87abe+j);
        by(active,0xe00c1b,t);
        by(active,0xe00c12,0);
        word(active,0xbbdc,rpm);
        bit(active,0xfd74,9,true);
        slice(0xc4a4aa,0xc4a4b6);
        lookup(0xc4a4b6,0xc500d4);
        int threshold=reg(2);
        slice(0xc4a4ba,0xc4a504);
        lookup(0xc4a504,0xc50882);
        require((byte)reg(2)==a,"temperature adjustment "+i);
        slice(0xc4a508,0xc4a516);
        require(reg(3)==rpm,"speed source");
        lookup(0xc4a516,0xc4ecee);
        require((byte)reg(2)==r,"speed adjustment "+j);
        slice(0xc4a51a,0xc4a572);
        int value=Math.min(127,Math.max(-128,a+r));
        require((byte)b(0xe00bea)==value && (short)w(0xbc84)==256*value,"signed result");
        require(w(0xbc9c)==threshold && ((w(0xfd82)&256)!=0)==(rpm<400),"secondary comparison");
        // C54D50 is outside this probe. Check the following caller and callee separately.
        slice(0xc4a576,0xc4a57a);
        require(reg(2)==0x7366 && w(0xc4a57a)==0xc5da && w(0xc4a57c)==0x2a68,"initializer");
        slice(0xc52a68,0xc52a70);
        lookup(0xc52a70,0xc4fbe8);
        int initial=reg(2)&255;
        slice(0xc52a74,0xc52a9e);
        require(b(0xe00bec)==initial && w(0xbc12)==256*initial,"stored initial value");
        sums++;
    }

    private void base(int i,int j,int k,boolean bypass) throws Exception {
        reset();
        int t=b(0xc87c5a+i), x=w(0xc87ba6+2*k);
        int cell=b(0xc86681+12*i+j), gain=b(0xc86e9a+8*k), factor=b(0xc87c06+i);
        by(active,0xe00c24,t);
        word(active,0xbca2,w(0xc8743a+2*j));
        word(active,0xbc02,x);
        bit(active,0xfd74,9,bypass);
        slice(0xc46540,0xc46554);
        lookup(0xc46554,0xc46f4e);
        slice(0xc46558,0xc46562);
        require(b(0xe00c3d)==cell,"first grid "+i+"/"+j);
        if(bypass) slice(0xc465d4,0xc46632);
        else {
            slice(0xc465d4,0xc465f2);
            lookup(0xc465f2,0xc490d2);
            require((reg(2)&255)==gain,"second grid "+k);
            slice(0xc465f6,0xc46604);
            lookup(0xc46604,0xc4fbe8);
            require((reg(2)&255)==factor,"stored temperature factor");
            slice(0xc46608,0xc46632);
        }
        int expected=bypass ? 8192 : Math.min(65535,8192+((cell*gain*factor>>8)&65535));
        require(reg(4)==expected,"base "+i+" "+j+" got "+reg(4)+" want "+expected);
        active.writeRegister("r7",128);
        slice(0xc46632,0xc46652);
        require(w(0xbca4)==expected && w(0xbca6)==expected/2,"base scaling");
        stored++;
    }

    private void scale(int i,boolean bypass) throws Exception {
        reset();
        by(active,0xe00c24,b(0xc8b76e+i));
        bit(active,0xfd74,9,true);
        bit(active,0xfd90,8,bypass);
        if(bypass) slice(0xc4b050,0xc4b06e);
        else {
            slice(0xc4b050,0xc4b06a);
            lookup(0xc4b06a,0xc4fbe8);
        }
        int value=bypass ? 64 : b(0xc8b792+i);
        slice(0xc4b06e,0xc4b0e8);
        int adjusted=Math.min(255,64+Math.max(0,value-64)*186/128);
        require(b(0xe00cd9)==value && b(0xe00cda)==adjusted && w(0xc3ce)==value*256,"scale");
        scaled++;
    }

    private void markers() throws Exception {
        // Constant factory arrays cannot establish the stride. Use unique markers
        // in the emulator after the last test that depends on their stock contents.
        for(int i=0;i<48;i++) by(active,0xc86e9a+i,32+i);
        for(int i=0;i<12;i++) by(active,0xc87c06+i,80+i);
        for(int i=0;i<48;i++) {
            reset();
            word(active,0xbc02,w(0xc87ba6+2*(i/8)));
            by(active,0xe00c24,b(0xc87d6e+i%8));
            slice(0xc465de,0xc465f2);
            lookup(0xc465f2,0xc490d2);
            require((reg(2)&255)==32+i,"grid marker "+i);
        }
        for(int i=0;i<12;i++) {
            reset();
            by(active,0xe00c24,b(0xc87c5a+i));
            slice(0xc465f8,0xc46604);
            lookup(0xc46604,0xc4fbe8);
            require((reg(2)&255)==80+i,"curve marker "+i);
        }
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
            word(active,0xff1c,0); word(active,0xff1e,65535);
            // The C166 module's CMP through a register accesses the unpaged mirror.
            active.writeMemory(toAddr(0x3000),active.readMemory(toAddr(0xc87000),0x1000));
            active.writeMemory(toAddr(0xb000),active.readMemory(toAddr(0xc8b000),0xc00));
            for(long pc:new long[]{0xc50136,0xc4ed46,0xc4ed5e}) calls.put(pc,0xc4ed6eL);
            for(int i=0;i<16;i++) for(int delta=-1;delta<=1;delta++)
                for(boolean enabled:new boolean[]{false,true}) limit(i,delta,enabled);
            for(int i=0;i<8;i++) for(int j=0;j<16;j++) sum(i,j);
            for(int i=0;i<16;i++) {
                reset();
                by(active,0xe00c1b,b(0xc8789e+i));
                slice(0xc4a576,0xc4a57a);
                slice(0xc52a68,0xc52a70);
                lookup(0xc52a70,0xc4fbe8);
                require((reg(2)&255)==b(0xc87a8e+i),"initializer node");
            }
            for(int i=0;i<12;i++) for(int j=0;j<12;j++) base(i,j,j%6,false);
            base(0,0,0,true);
            for(int i=0;i<9;i++) for(boolean bypass:new boolean[]{false,true}) scale(i,bypass);
            markers();
            println("I414_WARM markers=60 gates="+gates+" sums="+sums+" initial=16 stored="+stored+" scaled="+scaled);
        } finally { active.dispose(); }
    }
}
