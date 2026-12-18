// I414DA01. Run factory descriptors, both coordinate orders and the consuming arithmetic.
// @category opencalib
import ghidra.app.emulator.EmulatorHelper;

public class VerifyI414Road extends VerifyI414Tables {
    private int intervals, sums, scaled, indices, gains;
    private int b(long p) {return by(active,p);}
    private int w(long p) {return word(active,p);}
    private void r(int i,int value) {active.writeRegister("r"+i,value);}

    private void inputs(int rpm,int throttle) {
        reset();
        word(active,0xbbdc,rpm);
        by(active,0xe00c45,throttle);
    }

    private void interval(int n,int first,int second) throws Exception {
        inputs(w(0xc876be+2*(n/8)),b(0xc87d86+n%8));
        r(8,first);
        r(9,second);
        slice(0xc2cdee,0xc2ce10);
        lookup(0xc2ce10,0xc484ae);
        slice(0xc2ce14,0xc2ce32);
        lookup(0xc2ce32,0xc484ae);
        slice(0xc2ce36,0xc2ce5a);
        int lo=w(0xc867a2+2*n), hi=w(0xc86822+2*n);
        require(w(0xe00a26)==lo && w(0xe00a24)==hi,"bounds "+n);
        boolean hit=Math.min(first,second)<=hi && Math.max(first,second)>=lo;
        require((b(0xfdcc)&1)==(hit?1:0),"intersection "+n+" "+first+" "+second);
        intervals++;
    }

    private void sum(int n,boolean first,boolean bypass) throws Exception {
        int pc=first?0xc054fc:0xc0a10c;
        inputs(w(0xc8b3ce+2*(n/6)),0);
        by(active,0xe00c1c,b(0xc8bae2+n%6));
        bit(active,0xfdf6,5,bypass);
        slice(pc-20,pc);
        lookup(pc,0xc484ae);
        int base=w(0xc89d28+2*n), add=w(0xc8b4d6+2*(n/6));
        require(reg(2)==base,"intake grid "+n);
        slice(pc+4,pc+20);
        lookup(pc+20,0xc4f93e);
        require(reg(2)==add,"addition "+n);
        slice(pc+24,first?0xc0553a:0xc0a14a);
        require(w(reg(15)+(first?16:10))==(bypass?base:Math.min(65535,base+add)),"sum "+n);
        sums++;
    }

    private void scale(int n,boolean first,int input) throws Exception {
        int rpm=w(0xc871b2+2*(n%16)), pc=first?0xc0c2d0:0xc1f2ba;
        inputs(rpm,b(0xc879ee+n/16));
        if(first) {
            word(active,0xc1a0,0); word(active,0xc1a2,0); word(active,0xc3be,0);
            slice(0xc0c236,0xc0c274);
            lookup(0xc0c274,0xc54472);
            slice(0xc0c278,pc);
        } else slice(pc-20,pc);
        require(reg(4)==rpm,"RPM "+n);
        r(first?6:8,input);
        lookup(pc,0xc476f6);
        int v=b(0xc8554c+n);
        require((reg(2)&255)==v,"scale cell "+n);
        slice(pc+4,first?0xc0c2fa:0xc1f2de);
        require(w(first?0xbc38:0xbc36)==((input*v>>7)&65535),"scale "+n);
        scaled++;
    }

    private void index(int n,int flag) throws Exception {
        inputs(w(0xc87212+2*(n%16)),b(0xc8782e+n/16));
        if(flag!=0) bit(active,flag,9,true);
        by(active,0xe00c09,0);
        by(active,0xe00c0b,73);
        word(active,0xbc2e,0);
        word(active,0xbbfc,0);
        slice(0xc4f24e,0xc4f262);
        lookup(0xc4f262,0xc4fe78);
        int v=b(0xc84d4c+n);
        require((reg(2)&255)==v,"index cell "+n);
        if(v==0 || flag!=0) {
            slice(0xc4f266,0xc4f2b0);
            require(b(0xe00c0b)==0 && w(0xbc2e)==5 && w(0xbbfc)==65535,"index reset "+n);
        } else {
            slice(0xc4f266,0xc4f2c2);
            for(int temp:new int[]{160,161}) {
                by(active,0xe00c1b,temp);
                by(active,0xe00c0a,0);
                slice(0xc4fb7a,0xc4fbe4);
                require(b(0xc614)==v && b(0xe00c0a)==(temp==160?v:0),"index copy "+n);
            }
        }
        indices++;
    }

    private void gain(int n,int input,int weight) throws Exception {
        int rpm=w(0xc871f2+2*(n%16));
        inputs(rpm,b(0xc8780e+n/16));
        slice(0xc1b2f0,0xc1b30e);
        lookup(0xc1b30e,0xc4fe78);
        slice(0xc1b312,0xc1b31c);
        slice(0xc28c7c,0xc28c9e);
        int code=b(0xc8504c+n);
        require(b(0xe00c5d)==code && b(0xe00cbe)==code && b(0xe00cbf)==(code&15),"code "+n);
        slice(0xc1b31c,0xc1b35a);
        int q=Math.min(7650,rpm)*4369>>18;
        int raw=w(0xc84a4c+2*q);
        require(b(0xe00cbd)==q && reg(8)==raw,"speed bin "+n);
        lookup(0xc1b35a,0xc46f4e);
        word(active,0xbd16,1);
        slice(0xc1b35e,0xc1b396);
        require(w(0xbe68)==Math.min(65535,raw*b(0xc8514c+n)>>7),"gain "+n);
        slice(0xc1b8f4,0xc1b900);
        by(active,reg(15)+10,weight);
        r(8,input);
        slice(0xc1ba9a,0xc1baaa);
        lookup(0xc1baaa,0xc46f4e);
        slice(0xc1baae,0xc1bae4);
        int tmp=(input*b(0xc88aa2+n)>>4)&65535;
        require(w(0xbd1a)==((tmp*weight>>7)&65535),"second gain "+n);
        gains++;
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
            // The emulator uses the unpaged alias for the first CMP in C4F93E.
            word(active,0xb3ce,w(0xc8b3ce));
            calls.put(0xc4f9a8L,0xc4ed6eL);
            calls.put(0xc47836L,0xc4ed6eL);
            for(int n=0;n<256;n++) {
                if(n<64) {
                    int lo=w(0xc867a2+2*n), hi=w(0xc86822+2*n);
                    for(int point:new int[]{lo-1,lo,hi,hi+1}) interval(n,point,point);
                    interval(n,lo-1,hi+1);
                    interval(n,hi+1,lo-1);
                }
                for(boolean first:new boolean[]{true,false}) {
                    if(n<36) {
                        sum(n,first,false);
                        sum(n,first,true);
                    }
                    scale(n,first,n%2==0?65535:1024);
                }
                index(n,0);
                if(b(0xc84d4c+n)!=0) {
                    index(n,0xfd86);
                    index(n,0xfd8a);
                }
                gain(n,n%2==0?65535:128,n%3==0?255:128);
            }
            println("I414_ROAD intervals="+intervals+" sums="+sums+" scaled="+scaled+
                    " indices="+indices+" gains="+gains);
        } finally {active.dispose();}
    }
}
