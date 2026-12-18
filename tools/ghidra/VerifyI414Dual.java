// Trace the two ADC inputs and both signed limits through the same call to C47A34.
// @category opencalib
import ghidra.app.emulator.EmulatorHelper;

public class VerifyI414Dual extends VerifyI414Tables {
    private int inputs, steps;
    private int w(int p) {return word(active,p);}
    private void r(int n,int v) {active.writeRegister("r"+n,v);}

    // Run channel selection and extraction with a supplied result, skipping conversion and polling.
    private void sample(int pc,int channel,int value) throws Exception {
        require(w(pc)==0xc3da && w(pc+2)==0x74fa && (reg(2)&255)==channel,"channel");
        slice(0xc374fa,0xc3750c);
        int routine=channel==10?0x76e2:0x7718;
        require(reg(11)==routine,"dispatch");
        word(active,channel==10?0xe040:0xe148,0xf003|(value<<2));
        slice(0xc30000+routine+42,0xc30000+routine+52);
        require(reg(2)==value,"ten bits");
    }

    private int scale(int difference,int gain) {
        return Math.min(50000,((Math.max(0,difference)*gain)>>>8)&65535);
    }

    private void input(int a,int b,int gain,int flags) throws Exception {
        reset();
        slice(0xc3448e,0xc34496);
        sample(0xc34496,10,a);
        slice(0xc3449a,0xc344ba);
        sample(0xc344ba,11,b);
        slice(0xc344be,0xc344c8);
        require(w(0xe00738)==a && w(0xe00736)==b,"pair");
        word(active,0xe00830,900); word(active,0xe00832,100);
        word(active,0xe00824,850); word(active,0xe00822,150);
        word(active,0xe00828,gain);
        word(active,0xfdde,flags&7);
        bit(active,0xfddc,15,(flags&8)!=0);
        bit(active,0xfdda,9,(flags&16)!=0);
        word(active,0xe0082e,0);
        r(3,1234);
        slice(0xc2aa76,0xc2ab84);
        int u=scale(((flags&16)==0?900:850)-b,gain);
        int v=scale(a-((flags&16)==0?100:150),gain);
        int mean=(((flags&8)==0?u:v)+((flags&2)==0?v:u))/2;
        int x=switch(flags&5){case 5 -> 1234; case 4 -> u; case 1 -> v; default -> mean;};
        require(w(0xe00744)==u && w(0xe00742)==v && w(0xe00812)==x,"input "+flags+" "+x+"/"+w(0xe00812));
        inputs++;
    }

    private void test(boolean down,int k,int old,int target,int previous,int extra,int floor,int ceiling)
            throws Exception {
        reset();
        int x=w((down?0xc8ae60:0xc8af80)+2*(k/8));
        int rpm=w((down?0xc8aef0:0xc8ae20)+2*(k%8));
        int step=(short)w((down?0xc893f2:0xc89272)+2*k);
        // For the first row, carry the input computed by the ADC branch into the lookup.
        if(k==0) {
            if(down) input(150,850,12800,0);
            else input(125,875,15360,0);
            require(w(0xe00812)==x,"first row");
            reset(); // New routine, preserve RAM.
        } else word(active,0xe00812,x);
        word(active,0xbbdc,rpm);
        word(active,0xc320,old); word(active,0xc322,previous);
        word(active,0xe00956,floor); word(active,0xe00b04,ceiling);
        r(10,target); r(8,extra);
        slice(0xc2dca2,0xc2dcd4);
        require(reg(2)==(down?0x6c24:0x6c1a) && reg(3)==x && reg(4)==rpm,"arguments");
        lookup(0xc2dcd4,0xc47a34);
        require((short)reg(2)==step,"node "+k+" expected "+step+" got "+(short)reg(2));
        slice(0xc2dcd8,0xc2dd92);
        boolean hold=target>=old && target<previous;
        int limited=Math.abs(step)<Math.abs(target-old)?old+step:target;
        int value=hold?old:Math.max(0,Math.min(65535,limited));
        int sum=Math.min(65535,value+extra);
        int result=Math.min(ceiling,target>floor?Math.max(sum,floor):sum);
        require(w(0xe00782)==target && w(0xe0097a)==value && w(0xe009f8)==result
                && ((w(0xfda4)&64)!=0)==hold,"step "+old+"/"+target+" expected "+value+" got "+w(0xe0097a));
        by(active,0xe0303c,0); word(active,0xc31e,0); by(active,0xe00c1e,0);
        slice(0xc2dd92,0xc2df22);
        require(w(0xc320)==value && w(0xc322)==target,"feedback");
        steps++;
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
            // Indirect CMP in this C166 module uses the unpaged mirror.
            active.writeMemory(toAddr(0xa000),active.readMemory(toAddr(0xc8a000),0x1c00));
            for(int flags=0;flags<32;flags++) for(int gain:new int[]{256,15360,65535})
                for(int a:new int[]{0,735,1023}) input(a,1023-a,gain,flags);
            for(boolean down:new boolean[]{false,true}) for(int k=0;k<64;k++) {
                int step=(short)w((down?0xc893f2:0xc89272)+2*k);
                require(down?step<0:step>0,"factory sign");
                for(int d=-1;d<=1;d++) {
                    int target=30000+step+d;
                    test(down,k,30000,target,0,0,0,65535);
                    test(down,k,30000,target,target+1,100,0,65535);
                }
            }
            test(false,0,10000,12000,12000,0,0,65535);
            test(false,0,10000,12000,13000,0,0,65535);
            test(true,0,10000,8000,12000,0,0,65535);
            test(true,0,10000,9800,12000,0,0,65535);
            test(false,0,20000,20000,20000,0,0,65535);
            test(false,0,0,65535,65535,0,2000,1500);
            test(false,0,0,65535,65535,65535,0,65535);
            test(true,0,65535,0,65535,0,0,65535);
            // Temporary markers distinguish repeated rows and force both saturation branches.
            for(int k=0;k<64;k++) word(active,0xc893f2+2*k,-100-k);
            for(int k=0;k<64;k++) test(true,k,30000,10000,0,0,0,65535);
            word(active,0xc893f2,100);
            test(true,0,65530,50000,0,0,0,65535);
            word(active,0xc89272,-100);
            test(false,0,5,200,0,0,0,65535);
            println("I414_DUAL inputs="+inputs+" steps="+steps);
        } finally {active.dispose();}
    }
}
