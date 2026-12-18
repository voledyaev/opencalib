// Verify the two accumulator thresholds, the BBC2 floor and the curves feeding BC8A and E00CF3.
// @category opencalib
import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.util.PseudoDisassembler;

public class VerifyI414Thresholds extends VerifyI414Tables {
    private int gates, floors, additions, factors, accumulators, decisions;
    private int b(long p) {return by(active,p);}
    private int w(long p) {return word(active,p);}
    private void r(int i,int value) {active.writeRegister("r"+i,value);}

    private void accumulate(int flow,int input,int previous,int flags) throws Exception {
        reset();
        bit(active,0xfda2,14,(flags&1)!=0);
        bit(active,0xfd74,9,(flags&2)!=0);
        word(active,0xbc36,flow);
        word(active,0xba8e,previous);
        word(active,0xba90,previous>>>16);
        r(6,input);
        slice(0xc188d0,0xc1897e);
        long amount=4L*flow*Math.max(0,input-34);
        long state=Integer.toUnsignedLong(previous)+((flags&1)!=0?amount:0);
        if((flags&2)!=0) state=0;
        state=Math.min(0x74820000L,state);
        require(w(0xba8e)==(state&65535) && w(0xba90)==state>>>16 && w(0xbc8c)==w(0xba90)
                && w(0xe802)==w(0xba90),"accumulator "+flags+" "+input);
        accumulators++;
    }

    // As in VerifyI414Tables, bridge only the hardware PUSH/POP of R7.
    private void secondFlag() throws Exception {
        int saved=-1;
        active.writeRegister(active.getPCRegister(),0xc18e6c);
        for(int n=0;n<32;n++) {
            int pc=(int)active.getExecutionAddress().getOffset();
            if(pc==0xc18eba && saved==-1) return;
            require(pc>=0xc18e6c && pc<0xc18eba,"flag control flow");
            if(pc==0xc18e70 || pc==0xc18e86 || pc==0xc18e98) {
                require(saved==-1 && w(pc)==0xf7ec,"PUSH R7");
                saved=reg(7);
            } else if(pc==0xc18e78 || pc==0xc18e8e || pc==0xc18ea0) {
                require(saved>=0 && w(pc)==0xf7fc,"POP R7");
                r(7,saved);
                saved=-1;
            } else {
                if(getInstructionAt(toAddr(pc))==null) disassemble(toAddr(pc));
                require(active.step(monitor),"flag instruction "+toAddr(pc));
                continue;
            }
            active.writeRegister(active.getPCRegister(),pc+2);
        }
        throw new Exception("flag step bound");
    }

    private void threshold(boolean second,int row,int col,int count,boolean reduce) throws Exception {
        reset();
        int x=b(0xc87eac+row), y=b(0xc87de2+col);
        int cell=w((second?0xc86972:0xc869b8)+2*(row*7+col));
        by(active,0xe00c24,x);
        int call=second?0xc18e32:0xc18c34;
        if(second) {
            r(9,y*256+179); r(6,count);
            slice(0xc18e20,call);
        } else {
            bit(active,0xfd9c,5,reduce);
            slice(0xc18792,0xc187a6);
            r(8,y*256+179); r(7,count);
            slice(0xc18c14,call);
        }
        require(reg(3)==x+256*y && reg(2)==(second?0x6b0c:0x6b02),"packed axes");
        lookup(call,0xc48192);
        require(reg(2)==cell,"grid "+toAddr(call)+" "+row+"/"+col);
        int base=second?cell:cell*(reduce?78:255)/256;
        int limit=base*(256+(second?32:26)*count)/256;
        require(limit<0x7482,"factory cap");
        slice(call+4,second?0xc18e60:0xc18c78);
        require(reg(5)==limit && (second || w(0xe0077c)==limit),"threshold "+limit+" got "+reg(5));
        for(int input:new int[]{Math.max(0,limit-1),limit,limit+1}) {
            word(active,0xe802,input);
            if(second) slice(0xc18e60,0xc18e6c);
            else slice(0xc18c78,0xc18c84);
            require((reg(4)>>>8)==(input>=limit?1:0),"comparison");
            for(int old=0;old<=1;old++) for(int block=0;block<=1;block++) {
                by(active,0xe800,block);
                boolean expected=block==0 && (old!=0 || input>=limit);
                if(second) {
                    bit(active,0xfd68,12,old!=0);
                    bit(active,0xfd74,10,count==1);
                    secondFlag();
                    require(((w(0xfd68)>>12)&1)==(expected?1:0),"FD68");
                    require((reg(0)&1)==(expected && count!=1?1:0),"filter enable");
                } else {
                    bit(active,0xfd64,8,old!=0);
                    slice(0xc18c84,0xc18cae);
                    require(((w(0xfd64)>>8)&1)==(expected?1:0),"FD64");
                }
                decisions++;
            }
        }
        gates++;
    }

    private void alternateAddition(int input,boolean bypass) throws Exception {
        reset();
        bit(active,0xfdfe,4,bypass);
        r(7,input);
        if(input<24576 || bypass) {
            slice(0xc18d60,0xc18de0);
            require(w(0xbc8a)==8192 && reg(8)==Math.min(65535,input+8192),"constant alternative");
        } else {
            slice(0xc18d60,0xc18d7e);
            require(w(0xbc6e)==input,"lookup arm");
        }
    }

    private void addition(int i,int j,int k) throws Exception {
        reset();
        by(active,0xe00beb,b(0xc87e7b+i));
        by(active,0xe804,b(0xc87e5d+j));
        word(active,0xbc36,w(0xc87b30+2*k));
        int a=b(0xc87e15+i), v=b(0xc87e69+j), c=b(0xc87dcd+k);
        int base=(k%2==0)?30000:65530;
        r(7,base);
        slice(0xc18d68,0xc18d8a);
        lookup(0xc18d8a,0xc4fbe8);
        require((reg(2)&255)==a,"first contribution");
        slice(0xc18d8e,0xc18d98);
        lookup(0xc18d98,0xc4fbe8);
        require((reg(2)&255)==v,"second contribution");
        slice(0xc18d9c,0xc18dae);
        lookup(0xc18dae,0xc4f3b6);
        require((reg(2)&255)==c,"third contribution");
        slice(0xc18db2,0xc18de0);
        int delta=2*Math.min(a,v)*c;
        require(w(0xbc8a)==delta && reg(8)==Math.min(65535,base+delta),"addition");
        additions++;
    }

    private void factor(int i,int j,int code,int weight) throws Exception {
        reset();
        by(active,0xe00c1b,b(0xc87d96+i));
        by(active,0xe00dfd,b(0xc87ea2+j));
        word(active,0xbc02,code);
        by(active,0xe00c4d,weight);
        word(active,0xbbdc,1000);
        slice(0xc3f8ae,0xc3f8ba);
        lookup(0xc3f8ba,0xc4fbe8);
        int a=b(0xc87d76+i),v=b(0xc87eca+j);
        require((reg(2)&255)==a,"temperature term");
        slice(0xc3f8be,0xc3f8cc);
        lookup(0xc3f8cc,0xc4fbe8);
        require((reg(2)&255)==v,"second term");
        slice(0xc3f8d0,0xc3f910);
        lookup(0xc3f910,0xc4ed6e);
        slice(0xc3f914,0xc3f93a);
        int x=Math.min(65535,code*weight/200), gain=Math.min(255,a*v/128);
        require(reg(3)==x && w(0xbd5a)==x && b(0xe00cf3)==gain,"first coordinate");
        lookup(0xc3f93a,0xc474c8);
        int cell=reg(2)&255;
        bit(active,0xfdc2,5,true);
        slice(0xc3f93e,0xc3f96a);
        require(reg(3)==x && reg(4)==1000,"second coordinate");
        lookup(0xc3f96a,0xc474c8);
        slice(0xc3f96e,0xc3f982);
        require(b(0xe00cf2)==((200-Math.min(255,cell*gain/128))&255),"factor consumer");
        factors++;
    }

    private void floor(int i,int j,int value,boolean bypass) throws Exception {
        reset();
        by(active,0xe00bfb,b(0xc87e9d+i));
        by(active,0xe00c1b,b(0xc87ec0+j));
        word(active,0xbbae,234);
        slice(0xc1a85c,0xc1a870);
        lookup(0xc1a870,0xc48192);
        int min=w(0xc86e38+2*(i*5+j));
        slice(0xc1a874,0xc1a89a);
        require(reg(9)==min,"floor lookup");
        r(8,bypass?2:0);
        r(13,value);
        slice(0xc1acf6,0xc1ad5c);
        int expected=bypass?32768:Math.max(min,Math.min(value,40960));
        require(w(0xbbc2)==expected && ((w(0xfdce)>>5)&1)==(expected==min?1:0)
                && ((w(0xfdce)>>6)&1)==(expected==40960?1:0),"floor and ceiling");
        floors++;
    }

    private void preserved() throws Exception {
        var decoder=new PseudoDisassembler(currentProgram);
        var r9=currentProgram.getRegister("r9").getAddress();
        int count=0;
        for(long[] range:new long[][]{{0xc1a89a,0xc1acf6},{0xc54472,0xc5448a},{0xc4fbe8,0xc4fc56},
                {0xc54090,0xc540c4},{0xc523c0,0xc52400},{0xc51e2a,0xc51e74},{0xc5396c,0xc53992}}) {
            for(long pc=range[0];pc<range[1];) {
                var ins=decoder.disassemble(toAddr(pc));
                require(ins!=null,"decode "+toAddr(pc));
                for(var op:ins.getPcode()) {
                    var v=op.getOutput();
                    require(v==null || !v.getAddress().getAddressSpace().equals(r9.getAddressSpace())
                            || v.getOffset()>=r9.getOffset()+2 || v.getOffset()+v.getSize()<=r9.getOffset(),
                            "R9 overwritten "+toAddr(pc));
                }
                if(ins.getFlowType().isCall()) {
                    var targets=ins.getFlows();
                    require(targets.length==1,"call");
                    int target=(int)targets[0].getOffset();
                    require(target==0xc474c8 || target==0xc47e72 || target==0xc54472 || target==0xc4fbe8
                            || target==0xc54090 || target==0xc540aa || target==0xc523c0 || target==0xc51e2a
                            || target==0xc5396c,"unexpected callee");
                    count++;
                }
                pc+=ins.getLength();
            }
        }
        require(count==14,"R9 calls "+count);
        for(int pc:new int[]{0xc1aa72,0xc1aac0}) {
            reset();
            word(active,0xbbdc,1400); word(active,0xbc02,1000);
            r(9,0xa529);
            slice(pc-20,pc);
            lookup(pc,pc==0xc1aa72?0xc474c8:0xc47e72);
            require(reg(9)==0xa529 && reg(15)==0xe800,"restored R9");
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
            word(active,0x3b30,w(0xc87b30));
            preserved();
            for(int input:new int[]{0,24575,24576,65535})
                for(boolean bypass:new boolean[]{false,true}) alternateAddition(input,bypass);
            for(int f=0;f<4;f++) for(int n:new int[]{0,34,35,128,255})
                for(int old:new int[]{0,0x7481ffff,-1}) accumulate(2400,n,old,f);
            for(int i=0;i<5;i++) for(int j=0;j<7;j++) for(int k:new int[]{0,1,6}) {
                threshold(true,i,j,k,false);
                threshold(false,i,j,k,false);
                threshold(false,i,j,k,true);
            }
            for(int i=0;i<6;i++) for(int j=0;j<6;j++) for(int k=0;k<7;k++) addition(i,j,k);
            for(boolean markers:new boolean[]{false,true}) {
                if(markers) {
                    for(int i=0;i<8;i++) by(active,0xc87d76+i,31*i+25);
                    for(int j=0;j<5;j++) by(active,0xc87eca+j,48*j+41);
                    for(int k=0;k<25;k++) word(active,0xc86e38+2*k,21000+113*k);
                }
                for(int i=0;i<8;i++) for(int j=0;j<5;j++)
                    factor(i,j,i==7?65535:1300,j==4?255:j*55);
                for(int i=0;i<5;i++) for(int j=0;j<5;j++)
                    for(int n:new int[]{0,24576,31000,40960,50000}) floor(i,j,n,n==31000);
            }
            println("I414_THRESHOLDS accumulator="+accumulators+" thresholds="+gates+
                    " decisions="+decisions+" floors="+floors+" additions="+additions+" factors="+factors);
        } finally {active.dispose();}
    }
}
