// Factory I414DA01 interrupt gate, two BE34 curves and the BC36 curve before C2D2.
// @category opencalib
import ghidra.app.emulator.EmulatorHelper;

public class VerifyI414Timing extends VerifyI414Tables {
    private int gates, counterCases, nodes, consumerCases;
    private int w(long address) { return word(active,address); }

    private void link(int pc,int target,boolean jump) throws Exception {
        int instruction=((target>>>16)<<8)|(jump?0xfa:0xda);
        require(w(pc)==instruction && w(pc+2)==(target&65535),"far link");
        byte[] image=getBytes(toAddr(0xc00000),0xd0000);
        int count=0;
        for(int i=0;i+3<image.length;i+=2)
            if(u16(image,i)==instruction && u16(image,i+2)==(target&65535)) count++;
        require(count==1,"direct link count "+Integer.toHexString(target));
    }

    private void interruptGate() throws Exception {
        link(0xc00174,0xc02174,true);
        link(0xc02174,0xc51c6e,true);
        link(0xc51c84,0xc4bc12,false);
        link(0xc4bc6a,0xc1863c,false);
        require(w(0xc51c7a)==0x80d1 && w(0xc51c88)==0x80d1,"EXTR windows");
        for(int flags=0;flags<4;flags++) {
            reset();
            boolean pending=(flags&1)!=0, enabled=(flags&2)!=0;
            // The module displays the short bit operand against FF0C even with EXTR.
            // Set both bank aliases in emulator memory; the native branch still selects the bit.
            word(active,0xff0c,pending?32:0);
            word(active,0xf10c,pending?32:0);
            bit(active,0xfdd0,7,enabled);
            int stop=!pending?0xc51c8c:enabled?0xc51c84:0xc51c88;
            slice(0xc51c7a,stop);
            gates++;
        }
    }

    private void counter() throws Exception {
        for(int previous:new int[]{0,100,65534,65535})
            for(boolean tick:new boolean[]{false,true})
                for(boolean forced:new boolean[]{false,true}) {
                    reset();
                    word(active,0xc2e4,previous);
                    bit(active,0xfd70,5,tick);
                    bit(active,0xfdf6,11,forced);
                    slice(0xc42888,0xc428d2);
                    int next=tick?Math.min(previous+1,65535):previous;
                    require(reg(9)==next,"counter update");
                    word(active,0xc2e2,501);
                    slice(0xc428d2,0xc42932);
                    require(w(0xbe30)==501,"previous lower bound");
                    slice(0xc42932,0xc42958);
                    require(w(0xc2e4)==next && w(0xbe34)==(forced?next:Math.max(next,501)),"BE34");
                    counterCases++;
                }
        for(boolean init:new boolean[]{false,true}) {
            reset();
            active.writeRegister("r9",542);
            bit(active,0xfd90,0,init);
            slice(0xc428c8,0xc428d2);
            require(reg(9)==(init?65535:0),"counter reset");
            counterCases++;
        }
    }

    private void capCurve(boolean second,int knot) throws Exception {
        int pc=second?0xc18b70:0xc18b00;
        int descriptor=second?0xc830b4:0xc830ae;
        int cells=second?0xc8ba9a:0xc8ba58;
        int x=w(0xc8b3fe+2*knot);
        int weight=by(active,cells+knot);
        require(w(descriptor)==6 && physical(w(descriptor+2))==0xc8b3fe
                && physical(w(descriptor+4))==cells,"BE34 descriptor");
        for(int signal:new int[]{700,1000,50000}) {
            reset();
            active.writeRegister("r9",1000);
            active.writeRegister("r8",20000);
            word(active,0xe80e,20000);
            by(active,0xe801,0);
            word(active,second?0xe00bb8:0xe00bb6,signal);
            word(active,0xbe34,x);
            slice(second?0xc18b50:0xc18ae0,pc);
            require(physical(reg(2))==descriptor && reg(3)==x,"BE34 binding");
            lookup(pc,0xc4f3b6);
            require((reg(2)&255)==weight,"BE34 node");
            int candidate=1000+(Math.max(0,signal-1000)*weight>>>8);
            if(second) {
                slice(pc+4,0xc18ba8);
                require(w(0xbe42)==candidate && w(0xe808)==Math.max(candidate,20000),"BE42 and local floor");
            } else {
                slice(pc+4,0xc18b4c);
                require(w(0xbe40)==Math.min(candidate,20000),"BE40 cap");
            }
            consumerCases++;
        }
        nodes++;
    }

    private void difference(int knot) throws Exception {
        int x=w(0xc87b30+2*knot), value=w(0xc8b1da+2*knot), weight=w(0xc87ace+2*knot);
        require(w(0xc830cc)==7 && physical(w(0xc830ce))==0xc87b30
                && physical(w(0xc830d0))==0xc8b1da,"BC36 descriptor");
        for(int candidate:new int[]{0,value,60000}) {
            reset();
            word(active,0xbc36,x);
            word(active,0xc2d2,15000);
            word(active,0xe812,weight);
            active.writeRegister("r8",candidate);
            slice(0xc18f72,0xc18f7e);
            require(physical(reg(2))==0xc830cc && reg(3)==x,"BC36 binding");
            lookup(0xc18f7e,0xc4f93e);
            require(reg(2)==value,"BC36 node");
            slice(0xc18f82,0xc18fe4);
            int positive=Math.max(candidate-value,0);
            long mix=(15000*(65536L-weight)+positive*(long)weight+32767)>>>16;
            require(reg(8)==positive && reg(4)==mix,"difference and weighted output");
            consumerCases++;
        }
        nodes++;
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
            word(active,0x3b30,w(0xc87b30));
            word(active,0xb3fe,w(0xc8b3fe));
            calls.put(0xc4f9a8L,0xc4ed6eL);
            interruptGate();
            counter();
            for(int i=0;i<6;i++) {
                capCurve(false,i);
                capCurve(true,i);
            }
            for(int i=0;i<7;i++) difference(i);
            println("I414_TIMING_OK interrupt_gates="+gates+" counter_cases="+counterCases
                    +" nodes="+nodes+" consumers="+consumerCases);
        } finally { active.dispose(); }
    }
}
