// Compare DC9's two ADC channels against the prototype's independent DTC source path.
// @category opencalib
import ghidra.app.emulator.EmulatorHelper;

public class VerifyI414AdcFaults extends VerifyI414Tables {
    private int channelCases, comparisons, codeCases, correlationCases, negativeCases;
    private final int[] indices={1,2,13,14,45};
    private final int[][] codes={
        {0x0123,0x0122,0xffff,0x2135},{0x0223,0x0222,0xffff,0xffff},
        {0x2123,0x2122,0xffff,0x2138},{0x2128,0x2127,0xffff,0xffff},
        {0xffff,0xffff,0xffff,0x1388}};

    private void channel(int three,int four) throws Exception {
        reset();
        require(by(active,0xc8049c)==1,"factory channel order");
        slice(0xc3780c,0xc37828);
        require(reg(2)==4 && word(active,0xc37828)==0xc3da && word(active,0xc3782a)==0x74fa,"ADC 4 call");
        active.writeRegister("r2",four);
        slice(0xc3782c,0xc37838);
        require((reg(2)&255)==3 && word(active,0xc37838)==0xc3da && word(active,0xc3783a)==0x74fa,"ADC 3 call");
        active.writeRegister("r2",three);
        slice(0xc3783c,0xc37846);
        require(word(active,0xe00710)==three && word(active,0xe0070e)==four,"ADC raw words");
        slice(0xc1c89a,0xc1c8e2);
        int expected=(three>489?16:0)|(three<33?64:0)|(four>979?512:0)|(four<92?2048:0);
        require((word(active,0xfdf2)&0xa50)==expected,"raw limit comparators");

        // Preserve R4 and R5 from the comparator, but model already mature persistence counters.
        for(int address:new int[]{0xe008e0,0xe008e2,0xe008e6,0xe008e8})
            word(active,address,65535);
        slice(0xc1c988,0xc1c9c6);
        slice(0xc1ca44,0xc1ca82);
        slice(0xc1ca82,0xc1caba);
        slice(0xc1caea,0xc1cb20);
        int latched=(three>489?0x800:0)|(three<33?0x1000:0)|(four>979?0x2000:0)|(four<92?0x4000:0);
        require((word(active,0xfd80)&0x7800)==latched,"persisted independent channel limits");
        // Execute the producer of each status type in isolation from independent recovery conditions.
        word(active,0xe0301c,0);
        word(active,0xe0301a,0);
        slice(0xc1cc2c,0xc1cc3c);
        slice(0xc1cc50,0xc1cc60);
        slice(0xc1ceea,0xc1cefa);
        slice(0xc1cf12,0xc1cf22);
        require(word(active,0xe0301c)==((three>489?256:0)|(three<33?512:0)),"index 14");
        require(word(active,0xe0301a)==((four>979?256:0)|(four<92?512:0)),"index 13");
        channelCases++;
    }

    private void correlation(int three,int four,int limit,boolean fault) throws Exception {
        reset();
        word(active,0xe00710,three);
        word(active,0xe0070e,four);
        active.writeRegister("r11",three);
        active.writeRegister("r8",four);
        slice(0xc1c854,0xc1c886);
        require(reg(3)==Math.min(three,four/2) && physical(reg(2))==0xc834ec,"tolerance argument");
        lookup(0xc1c886,0xc50b94);
        require(reg(2)==limit,"tolerance "+three+"/"+four+" got "+reg(2));
        slice(0xc1c88a,0xc1c908);
        require(((word(active,0xfdf2)>>>14)&1)==(fault?1:0),"gated disagreement");
        word(active,0xe008e4,65535);
        slice(0xc1ca02,0xc1ca44);
        word(active,0xe0301a,0);
        slice(0xc1cf56,0xc1cf66);
        require(word(active,0xe0301a)==(fault?0x800:0),"correlation monitor status");
        correlationCases++;
    }

    private void comparison(int three,int four,int dc9,int independent) throws Exception {
        reset();
        by(active,0xe00dc2,(three>>>1)&255);
        by(active,0xe00dc3,four>>>2);
        by(active,0xe00dc9,dc9);
        word(active,0xe00710,three);
        word(active,0xe0070e,four);
        word(active,0xe00800,independent);
        slice(0xc3d7ee,0xc3d896);
        require(word(active,0xe00b66)==Math.abs(2*((three>>>1)&255)-three),"ADC 3 residual");
        require(word(active,0xe00b64)==Math.abs(4*(four>>>2)-four),"ADC 4 residual");
        require(word(active,0xe00b50)==Math.abs(4*dc9-independent),"DC9 residual");
        comparisons++;
    }

    private void independentPair(int ten,int eleven) throws Exception {
        reset();
        require(by(active,0xc80274)==1,"second pair channel order");
        slice(0xc3448e,0xc34496);
        require((reg(2)&255)==10 && word(active,0xc34498)==0x74fa,"ADC 10");
        active.writeRegister("r2",ten);
        slice(0xc3449a,0xc344ba);
        require((reg(2)&255)==11 && word(active,0xc344bc)==0x74fa,"ADC 11");
        active.writeRegister("r2",eleven);
        slice(0xc344be,0xc344c8);
        require(word(active,0xe00738)==ten && word(active,0xe00736)==eleven,"second pair stores");
        word(active,0xe0095c,65535);
        word(active,0xe00960,65535);
        word(active,0xe03002,0);
        word(active,0xe03004,0);
        word(active,0xe0301a,0x8060);
        word(active,0xe0301c,0x8090);
        slice(0xc25246,0xc2528c);
        slice(0xc256b2,0xc256c2);
        slice(0xc25402,0xc25448);
        slice(0xc255fa,0xc2560a);
        require(word(active,0xe03002)==(ten<51?512:0) && word(active,0xe03004)==(eleven<51?512:0),
                "other monitors for ADC 10 and 11");
        require(word(active,0xe0301a)==0x8060 && word(active,0xe0301c)==0x8090,"other pair overlap");
        negativeCases++;
    }

    private void translate(int slot,int selector) throws Exception {
        reset();
        int index=indices[slot];
        by(active,0xaea4+index,1<<selector);
        active.writeRegister("r2",index);
        int[] stops={0xc52a44,0xc52a52,0xc52a60,0xc52a66};
        slice(0xc52a2e,stops[selector]);
        require(reg(2)==codes[slot][selector],"DTC translation "+index+"/"+selector);
        codeCases++;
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
            active.writeMemory(toAddr(0xb6f6),active.readMemory(toAddr(0xc8b6f6),10));
            calls.put(0xc50beaL,0xc4ed6eL);
            for(int a:new int[]{32,33,34,488,489,490})
                for(int b:new int[]{91,92,93,978,979,980}) channel(a,b);
            // Verify all knots, both plateaux, clamping and the two one-code jumps.
            for(int x:new int[]{116,150,175,176,240,295,296,320}) {
                int limit=x<=175?37:x<=295?67:154;
                for(int delta=-1;delta<=1;delta++) {
                    int y=x+limit+delta;
                    correlation(x,2*y,limit,delta>0);
                    correlation(y,2*x,limit,delta>0);
                    correlation(x,2*y+1,limit,delta>0);
                }
            }
            for(int d=-1;d<=1;d++) {
                correlation(50,2*(104+37+d),37,d>0);
                correlation(104+37+d,100,37,d>0);
            }
            correlation(491,232,37,false); // Range violation suppresses correlation.
            for(int a:new int[]{50,511,512,1000})
                for(int b:new int[]{150,257}) for(int dc9:new int[]{30,180})
                    comparison(a,b,dc9,257);
            for(int ten:new int[]{50,51,52}) for(int eleven:new int[]{50,51,52})
                independentPair(ten,eleven);
            for(int i=0;i<indices.length;i++) for(int s=0;s<4;s++) translate(i,s);
            println("I414_ADC_FAULTS_OK channels="+channelCases+" residuals="+comparisons+" selectors="+codeCases+" correlation="+correlationCases+" negative_pair="+negativeCases);
        } finally {active.dispose();}
    }
}
