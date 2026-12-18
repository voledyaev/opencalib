// Exercise both RPM-mean producers, the ratio index, and both call sites of each 6x7 grid.
// @category opencalib
import ghidra.app.emulator.EmulatorHelper;
import java.util.Set;
import java.util.TreeSet;

public class VerifyI414Ratio extends VerifyI414Tables {
    private int means, ratios, knots, grids, saturated;
    private final Set<Integer> indices = new TreeSet<>();

    // Conditional check for the 32-bit-divisor branch. Keep the generated NEG result
    // intact except while the three SHR instructions consume the shift count.
    private void widePeriod(int call,int period) throws Exception {
        require(wideCall(call),"unexpected division call");
        int stack=reg(15);
        slice(0xc4ed6e,0xc4eda6);
        int negative=reg(10), left=Integer.numberOfLeadingZeros(period);
        require(negative==((-left)&65535) && left>0 && left<16,"normalization "+period+" "+negative);
        active.writeRegister("r10",negative&15);
        slice(0xc4eda6,0xc4edb0);
        active.writeRegister("r10",negative);
        slice(0xc4edb0,0xc4edec);
        require(reg(15)==stack && reg(3)==0,"wide divisor stack or result");
    }

    private boolean wideCall(int call) {
        return word(active,call)==0xc4da && word(active,call+2)==0xed6e;
    }

    private void mean(boolean second, boolean zero, int period, int[] previous) throws Exception {
        reset();
        int start=second ? 0xc44e00 : 0xc2bfd8, call=second ? 0xc44e28 : 0xc2c004;
        int storeEnd=second ? 0xc44e5a : 0xc2c034;
        int history=second ? 0xc3aa : 0xc3c8;
        for(int i=0;i<3;i++) word(active,history+2*i,previous[i]);
        bit(active,0xfdfe,5,zero);
        active.writeRegister(second ? "r4" : "r11",period & 65535);
        active.writeRegister(second ? "r5" : "r12",period >>> 16);
        if(zero) slice(start,storeEnd);
        else {
            slice(start,call);
            require(((long)reg(3)<<16 | reg(2)) == 37497600
                    && ((long)reg(5)<<16 | reg(4)) == period,"dividend/period");
            if(period>65535) widePeriod(call,period);
            else lookup(call,0xc4ed6e);
            require(reg(2)==37497600/period,"division "+period+" got="+reg(2)+" high="+reg(3));
            slice(call+4,storeEnd);
        }
        int sample=zero ? 0 : 37497600 / period;
        int expected=(previous[0]+previous[1]+previous[2]+sample) / 4;
        require(word(active,0xe00880)==expected,"mean "+second+" "+period+" "+expected+" got "+word(active,0xe00880));
        means++;
    }

    private void ratio(int rpm,int speed,int expectedCell) throws Exception {
        reset();
        word(active,0xe00880,rpm);
        by(active,0xe00c1e,speed);
        by(active,0xe00c3f,0x71);
        by(active,0xe00bed,0xde);
        int x=speed==0 ? 255 : Math.min(255,rpm/speed);
        int expected=0;
        if(x<=15) slice(0xc4ae60,0xc4aed4);
        else {
            slice(0xc4ae60,0xc4aeb4);
            require(reg(2)==0x7204 && (reg(3)&255)==x,"curve arguments");
            lookup(0xc4aeb4,0xc4fbe8);
            int cell=reg(2)&255;
            require(cell==expectedCell,"curve at "+x+" got "+cell);
            expected=((cell+5)&255)*51 >> 9;
            slice(0xc4aeb8,0xc4aed4);
        }
        require(by(active,0xe00c3f)==x && by(active,0xe00bed)==expected,"ratio/index "+x);
        indices.add(expected);
        ratios++;
    }

    private void grid(int family,boolean second,int row,int col,int factor) throws Exception {
        int[][] sites={{0xc07086,0xc2d636},{0xc07194,0xc2d758},{0xc0725a,0xc2d7f2}};
        int[][] ends={{0xc070aa,0xc2d66e},{0xc071b0,0xc2d774},{0xc0727e,0xc2d818}};
        int[] values={0xc8a31a,0xc8a2c6,0xc8a398};
        int[] xAxes={0xc8b9e6,0xc8b9ce,0xc8b9bc}, yAxes={0xc8b204,0xc8b1f6,0xc8b1e8};
        int call=sites[family][second ? 1 : 0], end=ends[family][second ? 1 : 0];
        reset();
        int rpm=word(active,yAxes[family]+col*2);
        word(active,0xbbdc,rpm);
        by(active,0xe00bed,row);
        active.writeRegister(!second ? "r9" : family==2 ? "r6" : "r10",factor);
        active.writeRegister("r8",24000);
        slice(call-20,call);
        long d=physical(reg(2));
        require(word(active,d)==6 && word(active,d+4)==7 && physical(word(active,d+2))==xAxes[family]
                && physical(word(active,d+6))==yAxes[family] && physical(word(active,d+8))==values[family]
                && by(active,xAxes[family]+row)==row && (reg(3)&255)==row && reg(4)==rpm,"descriptor");
        lookup(call,0xc476f6);
        int cell=by(active,values[family]+row*7+col);
        require((reg(2)&255)==cell,"grid node");
        int expected=Math.min(255,((cell*factor)&65535)>>7);
        require(expected!=0 || !second || family!=0,"zero divisor on synthetic path");
        slice(call+4,end);
        int got=family==1 ? reg(6) : by(active,family==0 ? 0xe00d5b : 0xe00d5c);
        require(got==expected,"scaled node "+Integer.toHexString(call)+" got="+got+" expected="+expected);
        if(second && family==0) require(word(active,0xe00984)==24000/expected,"reciprocal");
        if(expected==255) saturated++;
        grids++;
    }

    @Override public void run() throws Exception {
        require("dcbe56fe371c777fb6523274244d5a3bb5badddaf471cde6fab28d13dbfe90ce"
                .equalsIgnoreCase(currentProgram.getExecutableSHA256()),"stock SHA");
        active=new EmulatorHelper(currentProgram);
        try {
            active.registerCallOtherCallback("GetPagedOffset",new Translate(1,-1));
            active.registerCallOtherCallback("segment",new Translate(2,-1));
            active.registerCallOtherCallback("c166_reg_offset_addr",new Translate(1,2));
            reset(); word(active,0xfe06,3); runTo(active,0xc515b0,0xc515bc);
            active.writeMemory(toAddr(0x8000),new byte[0x4000]);
            // With an unmasked SHR at C4EDA6 the module gives 0 for 66000 (expected 568).
            for(boolean second:new boolean[]{false,true}) for(boolean zero:new boolean[]{false,true})
                for(int period:new int[]{6000,15000,65535,65536,66000,75000,131071,131072,37497600,37497601}) for(int[] samples:new int[][]{{600,601,602},{65535,60000,2}})
                    mean(second,zero,period,samples);
            // C166 module CMPB [Rn] uses the unpaged alias at both curve endpoints.
            active.writeMemory(toAddr(0x3dd4),active.readMemory(toAddr(0xc87dd4),7));
            long d=physical(0x7204);
            require(word(active,d)==7 && physical(word(active,d+2))==0xc87dd4
                    && physical(word(active,d+4))==0xc87de9,"index curve descriptor");
            for(int i=0;i<7;i++) {
                int x=by(active,0xc87dd4+i), cell=by(active,0xc87de9+i);
                reset(); active.writeRegister("r2",0x7204); active.writeRegister("r3",x);
                lookup(0xc4aeb4,0xc4fbe8);
                require((reg(2)&255)==cell,"curve node "+i);
                knots++;
                ratio(x*31+15,31,cell);
            }
            ratio(1500,100,0); ratio(1600,100,50);
            ratio(6000,0,0); ratio(65535,1,0);
            // Exact rational interpolation between the stock nodes, floored once.
            for(int x=0;x<256;x++) {
                int hi=1;
                while(x>by(active,0xc87dd4+hi)) hi++;
                int x0=by(active,0xc87dd4+hi-1), x1=by(active,0xc87dd4+hi);
                int y0=by(active,0xc87de9+hi-1), y1=by(active,0xc87de9+hi);
                int cell=((x1-x)*y0+(x-x0)*y1)/(x1-x0);
                ratio(x*100+9,100,cell);
            }
            require(indices.equals(Set.of(0,1,2,3,4,5)),"reachable stock indices "+indices);
            for(int f=0;f<3;f++) for(boolean s:new boolean[]{false,true})
                for(int i=0;i<6;i++) for(int j=0;j<7;j++)
                    for(int factor:new int[]{128,200}) grid(f,s,i,j,factor);
            for(int f=0;f<3;f++) for(boolean s:new boolean[]{false,true}) grid(f,s,0,0,1800);
            println("I414_RATIO_OK means="+means+" knots="+knots+" ratios="+ratios+" indices="+indices
                    +" grid_outputs="+grids+" saturated="+saturated);
        } finally { active.dispose(); }
    }
}
