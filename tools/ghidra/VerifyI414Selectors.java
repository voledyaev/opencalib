// Independent probes of signed map selection and rate limits on the exact prototype.
// @category opencalib
import ghidra.app.emulator.EmulatorHelper;

public class VerifyI414Selectors extends VerifyI414Tables {
    private int switches, blends, ramps, clamps, curves;
    private int signed(int v) {return Math.max(-128,Math.min(127,v));}

    // The address of each table is observed at its call, even for the equal factory grids.
    private void select(int flags,int position,int row,int col) throws Exception {
        reset();
        int k=row*16+col;
        int speed=word(active,0xc87152+2*col);
        word(active,0xbbdc,speed);
        word(active,0xbc02,word(active,0xc87332+2*row));
        bit(active,0xfd70,1,(flags&1)!=0);
        bit(active,0xfd6e,6,(flags&2)!=0);
        slice(0xc405e8,0xc40606);
        lookup(0xc40606,0xc4f3b6);
        slice(0xc4060a,0xc40618);
        lookup(0xc40618,0xc5081e);
        int start=reg(2)&255;
        require((reg(0)&255)==13 && start==51 && speed==6000,"transition width or start");
        slice(0xc4061c,0xc40636);
        lookup(0xc40636,0xc4459a);
        slice(0xc4063a,0xc40650);
        lookup(0xc40650,0xc4459a);
        slice(0xc40654,0xc4066a);
        lookup(0xc4066a,0xc4459a);
        slice(0xc4066e,0xc40670);
        int a=(byte)by(active,0xc8574c+k), b=(byte)by(active,0xc8594c+k), c=(byte)by(active,0xc8584c+k);
        require((byte)(reg(7)>>8)==a && (byte)reg(7)==b && (byte)reg(6)==c,"three loads");
        by(active,0xe00c45,start+position);
        // The intervening correction uses R9 as its accumulator. Probe the other
        // branch of C406DC with a controlled sum and both alternate flags clear.
        active.writeRegister("r9",3);
        slice(0xc406dc,0xc407ac);
        int first=flags==3 ? b : a;
        int mixed=position<0 ? first : position>13 ? c : c+(first-c)*(13-position)/13;
        require((short)reg(2)==Math.min(80,Math.max(-51,(byte)(mixed+3))),
                "mix "+flags+" pos "+position+" got "+(short)reg(2)+" expected "+(mixed+3));
        slice(0xc19e88,0xc19eac);
        lookup(0xc19eac,0xc5081e);
        slice(0xc19eb0,0xc19ec2);
        require(((word(active,0xfdf8)&0x2000)!=0)==(position>=0),"FDF8.13");
        for(boolean held:new boolean[]{false,true}) {
            by(active,0xe00bea,-17);
            bit(active,0xfda2,1,held);
            if (held) slice(0xc5281c,0xc52842);
            else {
                slice(0xc5281c,0xc5283e);
                lookup(0xc5283e,0xc4459a);
            }
            slice(0xc52842,0xc52856);
            int initial=held ? -17 : a;
            require((byte)by(active,0xe00bea)==initial && (short)word(active,0xbc84)==initial*256,"initial");
        }
        switches++;
    }

    private void blend(int row,int col,int weight,int code,int diff,boolean inhibit) throws Exception {
        reset();
        int k=row*16+col;
        word(active,0xbc02,word(active,0xc87482+2*row));
        int speed=word(active,0xc87132+2*col);
        word(active,0xbbdc,speed);
        active.writeRegister("r14",speed);
        int a=(byte)by(active,0xc863e5+k), b=(byte)by(active,0xc861a5+k), c=(byte)by(active,0xc860e5+k);
        by(active,0xe00c4c,c+diff);
        by(active,0xe00c1b,code);
        bit(active,0xfdfe,4,inhibit);
        slice(0xc23960,0xc2396e);
        lookup(0xc2396e,0xc4459a);
        slice(0xc23972,0xc23980);
        lookup(0xc23980,0xc4dab8);
        slice(0xc23984,0xc2399a);
        lookup(0xc2399a,0xc4459a);
        slice(0xc2399e,0xc239c2);
        require((byte)(reg(6)>>8)==a && (byte)by(active,0xe00c60)==c,"pair");
        require(((reg(10)&1)!=0)==(!inhibit && diff<=0),"comparison");
        // Inject the weight at the consumer, not at an unproven mode selector.
        word(active,0xe806,weight);
        if(weight!=0) {
            slice(0xc23a5a,0xc23a6e);
            lookup(0xc23a6e,0xc4459a);
            require((byte)reg(2)==b,"second endpoint");
            slice(0xc23a72,0xc23ab2);
        } else slice(0xc23a56,0xc23ab2);
        slice(0xc23ab2,0xc23ae6);
        int mixed=signed(a+((signed(b-a)*weight)>>16));
        require((short)reg(1)==mixed,"blend "+k+" weight "+weight+" got "+(short)reg(1)+" expected "+mixed);
        lookup(0xc23ae6,0xc4f9b2);
        int adjusted=signed(mixed+(code<=39 ? 7 : 0));
        slice(0xc23aea,0xc23b38);
        require((byte)by(active,0xe00c5f)==adjusted && (short)reg(5)==signed(adjusted-c),"adjusted diff k="+k+" code="+code+" weight="+weight+" got "+(byte)by(active,0xe00c5f)+"/"+(short)reg(5)+" expected "+adjusted+"/"+signed(adjusted-c)+" correction="+(byte)reg(2));
        blends++;
    }

    private void ramp(int i,int previous) throws Exception {
        reset();
        int target=by(active,0xc86b84+i)*128;
        word(active,0xbc02,word(active,0xc8adf0+2*(i/8)));
        word(active,0xbbdc,word(active,0xc8ada0+2*(i%8)));
        word(active,0xc2a6,previous);
        bit(active,0xfdf4,14,true);
        slice(0xc3f69e,0xc3f6ba);
        lookup(0xc3f6ba,0xc474c8);
        slice(0xc3f6be,0xc3f720);
        int next=Math.min(previous+20,Math.max(previous-263,target));
        require(reg(9)==next && reg(14)==next/128,"ramp "+i+" "+previous);
        slice(0xc3f720,0xc3f7d4);
        require(word(active,0xe007ea)==next/128,"ramp mirror");
        slice(0xc3f894,0xc3f898);
        require(word(active,0xc2a6)==next,"ramp store");
        ramps++;
    }

    private void clamp(int k,int input,int cap,int floor,boolean enabled) throws Exception {
        reset();
        active.writeRegister("r8",word(active,0xc8771e+2*(k/8)));
        active.writeRegister("r6",input);
        word(active,0xbbdc,word(active,0xc8768e+2*(k%8)));
        bit(active,0xfdc2,5,enabled);
        by(active,0xe00c5e,floor);
        slice(0xc3f92c,0xc3f93a);
        lookup(0xc3f93a,0xc474c8);
        slice(0xc3f93e,0xc3f958);
        int product=Math.min(255,by(active,0xc86c84+k)*input/128);
        require(reg(6)==product,"factor");
        if(enabled) {
            slice(0xc3f958,0xc3f96a);
            lookup(0xc3f96a,0xc474c8);
            slice(0xc3f96e,0xc3f974);
        } else slice(0xc3f958,0xc3f974);
        require((reg(2)&255)==200,"factory ceiling");
        slice(0xc3f974,0xc3f982);
        require(by(active,0xe00cf2)==((200-product)&255),"byte difference");
        active.writeRegister("r5",cap<<8);
        slice(0xc3f9e2,0xc3fa08);
        require(by(active,0xe00bf9)==Math.max(floor,Math.min(200,cap)),"ceiling and floor");
        clamps++;
    }

    private void curve(int pc,int i,boolean width) throws Exception {
        reset();
        int speed=word(active,(width ? 0xc87422 : 0xc8740a)+2*i);
        word(active,0xbbdc,speed);
        slice(pc==0xc19eac ? 0xc19e88 : pc-12,pc);
        require(reg(3)==speed,"curve input");
        lookup(pc,width ? 0xc4f3b6 : 0xc5081e);
        require((reg(2)&255)==by(active,(width ? 0xc87c7e : 0xc87c1e)+i),"curve value");
        curves++;
    }

    private int words;
    private void base(int pc,int row,int col,int factor) throws Exception {
        reset();
        word(active,0xbc02,word(active,0xc874c8+2*row));
        word(active,0xbbdc,word(active,0xc87132+2*col));
        active.writeRegister("r6",factor);
        slice(pc-20,pc);
        lookup(pc,0xc47e72);
        int cell=word(active,0xc847ec+2*(row*16+col));
        require(reg(2)==cell,"base cell");
        slice(pc+4,pc==0xc260dc ? 0xc260fc : 0xc33e84);
        require(word(active,0xbc92)==cell*factor/200,"factor to BC92");
        words++;
    }

    private void mirror(int pc) throws Exception {
        reset();
        word(active,0xbbdc,680);
        // MDL and MDH controlled at zero for the computed first coordinate.
        slice(pc==0xc058c8 ? pc-28 : pc-26,pc);
        require(reg(3)==0 && reg(4)==680,"computed coordinate");
        lookup(pc,0xc47e72);
        slice(pc+4,pc==0xc058c8 ? 0xc058d4 : 0xc0a452);
        require(word(active,0xbcb8)==word(active,0xc847ec),"BCB8 copy");
        words++;
    }

    private void addition(boolean first,int row,int col,int extra) throws Exception {
        reset();
        word(active,0xbc02,word(active,0xc87482+2*row));
        word(active,0xbbdc,word(active,0xc874f4+2*col));
        active.writeRegister(first ? "r0" : "r1",extra);
        word(active,first ? 0xe848 : 0xe82e,31);
        int pc=first ? 0xc05b0e : 0xc0a5b0;
        slice(pc-20,pc);
        lookup(pc,0xc47e72);
        slice(pc+4,first ? 0xc05b26 : 0xc0a5da);
        int expected=(word(active,0xc85e4c+2*(row*10+col))+extra+31)&65535;
        require(word(active,0xbcbc)==expected && word(active,first ? 0xe866 : 0xe862)==expected,"BCBC sum");
        words++;
    }

    private int thermal, scale;
    private void temperature(int i,int j,int factorIndex,boolean bypass) throws Exception {
        reset();
        bit(active,0xfd74,9,bypass);
        word(active,0xbc02,word(active,0xc87482+2*(factorIndex/12)));
        word(active,0xbbdc,word(active,0xc87452+2*(factorIndex%12)));
        by(active,0xe00c24,by(active,0xc87c5a+i));
        by(active,0xe00c1b,by(active,0xc87c66+j));
        int value=by(active,0xc865f1+12*i+j), gain=by(active,0xc86711+factorIndex);
        if(bypass) slice(0xc46562,0xc465b8);
        else {
            slice(0xc46562,0xc46580);
            lookup(0xc46580,0xc474c8);
            slice(0xc46584,0xc4659a);
            lookup(0xc4659a,0xc48ed6);
            require(reg(8)==gain && (reg(2)&255)==value,"thermal lookup");
            slice(0xc4659e,0xc465b8);
        }
        int result=bypass ? 128 : Math.min(255,128+(value*gain+128)/256);
        slice(0xc465b8,0xc465d4);
        require(by(active,0xe00c3e)==result,"thermal coefficient");
        if(bypass) slice(0xc465d4,0xc46632);
        else active.writeRegister("r4",10000);
        slice(0xc46632,0xc46652);
        int base=bypass ? 8192 : 10000;
        require(word(active,0xbca4)==base && word(active,0xbca6)==base*result/256,"BCA6");
        thermal++;
    }

    private void factor(int k,int source,int mode) throws Exception {
        reset();
        active.writeRegister("r10",mode==0 ? 0 : 2);
        bit(active,0xfd50,2,mode==2);
        word(active,0xbfd2,333);
        word(active,0xbc7e,mode==1 ? source : 13);
        active.writeRegister("r13",mode==2 ? source : 21);
        word(active,0xbc02,word(active,0xc8b212+2*(k/8)));
        word(active,0xbbdc,word(active,0xc8aee0+2*(k%8)));
        if(mode==0) slice(0xc33644,0xc33696);
        else {
            slice(0xc33644,0xc3366e);
            lookup(0xc3366e,0xc474c8);
            slice(0xc33672,0xc33696);
        }
        int expected=mode==0 ? 333 : ((source*by(active,0xc8a0d4+k)/128)&65535);
        require(word(active,0xbfd2)==expected,"BFD2");
        scale++;
    }

    @Override public void run() throws Exception {
        require("dcbe56fe371c777fb6523274244d5a3bb5badddaf471cde6fab28d13dbfe90ce"
                .equalsIgnoreCase(currentProgram.getExecutableSHA256()),"wrong image");
        active=new EmulatorHelper(currentProgram);
        try {
            active.registerCallOtherCallback("GetPagedOffset",new Translate(1,-1));
            active.registerCallOtherCallback("segment",new Translate(2,-1));
            active.registerCallOtherCallback("c166_reg_offset_addr",new Translate(1,2));
            reset();
            word(active,0xfe06,3);
            runTo(active,0xc515b0,0xc515bc);
            active.writeMemory(toAddr(0x8000),new byte[0x4000]);
            active.writeMemory(toAddr(0xe00000),new byte[0x4000]);
            // Direct CMP R3,[R0] aliases in this C166 module.
            active.writeMemory(toAddr(0x340a),active.readMemory(toAddr(0xc8740a),48));
            for(long pc:new long[]{0xc44648,0xc44666,0xc4468e,0xc446aa,0xc446d6,0xc446ee})
                calls.put(pc,0xc4ed6eL);
            calls.put(0xc4f9a8L,0xc4ed6eL);
            for(int i=0;i<12;i++) {
                for(int pc:new int[]{0xc40606,0xc44b5a}) curve(pc,i,true);
                for(int pc:new int[]{0xc19eac,0xc40618,0xc44b6c}) curve(pc,i,false);
            }
            for(int i=0;i<26;i++) {
                int input=word(active,0xc8a140+2*i);
                for(int pc:new int[]{0xc39fa6,0xc3c470}) {
                    reset();
                    active.writeRegister("r2",input);
                    word(active,0xe0091c,input);
                    slice(pc==0xc39fa6 ? 0xc39f98 : 0xc3c464,pc);
                    require(reg(3)==input,"conversion input");
                    lookup(pc,0xc4f93e);
                    require(reg(2)==word(active,0xc8a1a8+2*i),"conversion output");
                    curves++;
                }
            }
            for(int pc:new int[]{0xc058c8,0xc0a442}) mirror(pc);
            for(int pc:new int[]{0xc260dc,0xc33e64}) for(int row:new int[]{0,5,10})
                for(int col:new int[]{0,8,15}) for(int factor:new int[]{0,120,200}) base(pc,row,col,factor);
            for(boolean first:new boolean[]{false,true}) for(int row:new int[]{0,6,11})
                for(int col:new int[]{0,5,9}) for(int extra:new int[]{0,777,65535}) addition(first,row,col,extra);
            for(int flags=0;flags<4;flags++) for(int pos:new int[]{-1,0,1,6,12,13,14})
                select(flags,pos,15,15);
            by(active,0xc8574c+255,-20);
            by(active,0xc8594c+255,35);
            by(active,0xc8584c+255,6);
            for(int flags=0;flags<4;flags++) for(int pos=-1;pos<=14;pos++) select(flags,pos,15,15);
            for(int row:new int[]{0,5,11}) for(int col:new int[]{0,8,15})
                for(int weight:new int[]{0,1,32768,65535}) for(int code:new int[]{9,25,39,60,91,120})
                    for(int diff:new int[]{-1,0,1}) blend(row,col,weight,code,diff,false);
            blend(0,0,65535,25,0,true);
            for(int k=0;k<64;k++) {
                for(int old:new int[]{0,12000,32640}) ramp(k,old);
                for(int input:new int[]{0,128,255}) for(boolean enabled:new boolean[]{false,true})
                    for(int limit:new int[]{100,200,240}) clamp(k,input,limit,input==0 ? 220 : 45,enabled);
            }
            for(int k=0;k<144;k++) {
                temperature(k/12,k%12,143-k,false);
                temperature(0,0,k,false);
            }
            temperature(0,0,0,true);
            for(int k=0;k<56;k++) for(int src:new int[]{128,12345,65535})
                for(int mode=0;mode<3;mode++) factor(k,src,mode);
            require(thermal==289 && scale==504,"thermal and scale");
            require(switches==92 && blends==649 && ramps==192 && clamps==1152 && curves==112 && words==110,"coverage");
            println("I414_SELECT switches="+switches+" blends="+blends+" ramps="+ramps+" clamps="+clamps+" curves="+curves+" words="+words+" thermal="+thermal+" scale="+scale);
        } finally { active.dispose(); }
    }
}
