// I414DA01: event relay, arming latch and the samples consumed by the E00C1F average.
// @category opencalib
import ghidra.app.emulator.EmulatorHelper;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.pcoderaw.PcodeOpRaw;

public class VerifyI414Clock extends VerifyI414Tables {
    private int masks, samples, controls, pidCases, otherSites, weights;
    private int b(int addr) { return by(active,addr); }
    private int w(int addr) { return word(active,addr); }

    private void event() throws Exception {
        require(w(0xc001b8)==0xc0fa && w(0xc001ba)==0x21b8
                && w(0xc021b8)==0xc5fa && w(0xc021ba)==0x1f08,"source vector");
        require(w(0xc515d2)==0xc4da && w(0xc515d4)==0x1a24,"main initialization");
        for(int pc:new int[]{0xc41a24,0xc3f210,0xc41be2}) {
            word(active,0xfdd0,pc==0xc41be2?0x1212:0x1292);
            slice(pc,pc+2);
            require(w(0xfdd0)==(pc==0xc41be2?0x1292:0x1212),"arming latch");
        }
        for(int flags=0;flags<8;flags++) {
            int input=((flags&1)<<5)|((flags&2)<<6)|((flags&4)<<7);
            word(active,0xff0c,input);
            word(active,0xf10c,input);
            word(active,0xff3a,0);
            word(active,0xf13a,0);
            slice(0xc51f32,0xc51f48);
            require((w(0xff3a)|w(0xf13a))==(flags==0?0:128),"relay request");
            require(w(0xff0c)==input && w(0xf10c)==input,"relay consumed source");
            masks++;
        }
    }

    private int sample(boolean second,int left,int right,int total,int count) throws Exception {
        reset();
        int pc=second?0xc33e22:0xc2609a;
        int descriptor=second?0xc830fc:0xc83138;
        by(active,0xe00c4c,right);
        active.writeRegister("r1",left);
        word(active,0xbc90,total);
        by(active,0xe00c34,count);
        slice(second?0xc33df2:0xc2606a,pc);
        int x=Math.max(0,Math.min(64,(byte)(left-right)));
        require(physical(reg(2))==descriptor && (reg(3)&255)==x && b(0xe00c37)==x,"bounded difference");
        lookup(pc,0xc51fde);
        int value=b(0xc86ac3+x);
        require((reg(2)&255)==value,"step result");
        slice(pc+4,second?0xc33e46:0xc260be);
        require(b(0xe00c35)==value && w(0xbc90)==((total+value)&65535)
                && b(0xe00c34)==((count+1)&255),"average accumulators");
        samples++;
        return value;
    }

    private void otherStep(int pc,int descriptor,int distance,int destination,int x) throws Exception {
        reset();
        int expected=b(0xc86ac3+x);
        active.writeRegister(pc==0xc263dc?"r0":"r3",x);
        slice(pc-distance,pc);
        require(physical(reg(2))==descriptor && (reg(3)&255)==x,"additional binding");
        lookup(pc,0xc51fde);
        int stop=pc==0xc33da0?0xc33dae:pc+12;
        slice(pc+4,stop);
        require(b(destination)==expected,"additional destination");
        otherSites++;
    }

    private void weight(int x,int expected) throws Exception {
        reset();
        word(active,0xe00a36,x);
        slice(0xc26058,0xc26064);
        require(physical(reg(2))==0xc83132 && (short)reg(3)==x,"signed axis argument");
        lookup(0xc26064,0xc4f4a6);
        slice(0xc26068,0xc2606a);
        require((reg(7)&255)==expected,"unsigned weight at "+x);
        // The inputs below are controlled at entry to the mixing branch.
        active.writeRegister("r4",20000);
        active.writeRegister("r5",0);
        word(active,0xc0f8,40000);
        word(active,0xc0fa,0);
        slice(0xc26326,0xc2634c);
        lookup(0xc2634c,0xc54472);
        slice(0xc26350,0xc2639e);
        int mix=(20000*expected+40000*((-expected)&255)+128)>>>8;
        require(w(0xe80a)==mix && w(0xe00b4a)==(mix>>>8),"mixed weight");
        weights++;
    }

    private void average(int total,int count) throws Exception {
        word(active,0xbc90,total);
        by(active,0xe00c34,count);
        slice(0xc18726,0xc1877e);
        int result=count==0?255:Math.min(255,total/count);
        require(b(0xe00c1f)==result && b(0xe804)==result && w(0xbc90)==0 && b(0xe00c34)==0,"average/reset");
        controls++;
    }

    private void timingPid() throws Exception {
        require(w(0xc14c6c)==0xf947 && w(0xc14c6e)==14,"timing parameter selector");
        for(int raw=0;raw<256;raw++) {
            reset();
            by(active,0xe00c4c,raw);
            slice(0xc2f4f2,0xc2f516);
            int encoded=(128+Math.floorDiv(3*(byte)raw,2))&255;
            require(b(0xe00e28)==encoded,"timing encoding");
            slice(0xc14c8e,0xc14c96);
            require((reg(4)>>>8)==encoded,"formatter source");
            pidCases++;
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
            active.registerCallOtherCallback("c166_switch_load",new BreakCallBack(){
                @Override public boolean pcodeCallback(PcodeOpRaw op) {
                    var state=emulate.getMemoryState();
                    long address=physical(state.getValue(op.getInput(1))&65535);
                    if(active.getExecutionAddress().getOffset()!=0xc4f4ee
                            || address<0xc8b37a || address>0xc8b384 || (address&1)!=0)
                        throw new IllegalStateException("unexpected indirect MOV");
                    state.setValue(op.getOutput(),word(active,address));
                    return true;
                }
            });
            event();
            timingPid();
            for(int d:new int[]{0xc830f0,0xc830fc,0xc83138,0xc8314a,0xc8317a})
                require(w(d)==65 && physical(w(d+2))==0xc86a82 && physical(w(d+4))==0xc86ac3,"descriptor");
            for(int x=0;x<65;x++) {
                require(b(0xc86a82+x)==x,"consecutive knots");
                sample(false,x,0,100,3);
                sample(true,x+49,49,0,0);
                otherStep(0xc23d72,0xc8317a,4,0xe00c5e,x);
                otherStep(0xc263dc,0xc8314a,6,0xb966,x);
                otherStep(0xc33da0,0xc830f0,4,0xe00c4a,x);
            }
            for(int[] pair:new int[][]{{0,1},{64,255},{127,255},{128,0},{255,128}}) {
                sample(false,pair[0],pair[1],65530,255);
                sample(true,pair[0],pair[1],65530,255);
            }
            int first=sample(false,0,0,0,0);
            int next=sample(true,64,0,w(0xbc90),b(0xe00c34));
            require(first==200 && next==27 && w(0xbc90)==227 && b(0xe00c34)==2,"two mixed samples");
            average(w(0xbc90),b(0xe00c34));
            require(b(0xe00c1f)==113,"mixed sample mean");
            average(0,0);
            average(900,1);
            // Introduce a gap in the private emulator axis to distinguish floor selection from interpolation.
            by(active,0xc86a82+1,2);
            by(active,0xc86ac3+1,100);
            active.writeRegister("r3",1);
            active.writeRegister("r2",0x7138);
            lookup(0xc2609a,0xc51fde);
            require((reg(2)&255)==200,"gap uses lower knot");
            require(w(0xc83132)==6 && physical(w(0xc83134))==0xc8b37a
                    && physical(w(0xc83136))==0xc8bb12,"weight descriptor");
            for(int i=0;i<6;i++) weight((short)w(0xc8b37a+2*i),128);
            // Nonconstant synthetic weights distinguish signed intervals and unsigned data.
            for(int i=0;i<6;i++) by(active,0xc8bb12+i,30+i*40);
            weight(-32768,30);
            weight(-2130,50);
            weight(100,130);
            weight(32767,230);
            println("I414_CLOCK_OK relay_masks="+masks+" latch_writes=3 pid_values="+pidCases
                    +" sample_paths="+samples+" average_controls="+controls+" step_gap=1 other_step_nodes="+otherSites
                    +" blend_cases="+weights);
        } finally { active.dispose(); }
    }
}
