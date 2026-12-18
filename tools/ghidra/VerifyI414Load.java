// Mixed byte/word inputs, two different ways to read one grid and two temperature sources.
// @category opencalib
import ghidra.app.emulator.EmulatorHelper;

public class VerifyI414Load extends VerifyI414Tables {
    int direct, products, ratios, gains;
    private int b(int a) {return by(active,a);}
    private int w(int a) {return word(active,a);}
    private void throttle(int i,int j) throws Exception {
        reset();
        by(active,0xe00c45,b(0xc8787e+i));
        word(active,0xbbdc,w(0xc876de+2*j));
        slice(0xc0a216,0xc0a22a);
        lookup(0xc0a22a,0xc46f4e);
        slice(0xc0a22e,0xc0a23e);
        int value=b(0xc868a2+i*8+j);
        require(b(0xe87a)==value && w(0xbcb6)==value*128,"scaled throttle");
        direct++;
    }

    private void multiplier(int i,int j,int input,boolean copy) throws Exception {
        reset();
        by(active,0xe00c1b,b(0xc8b110+i));
        word(active,0xbbdc,w(0xc8b220+2*j));
        int pc=copy ? 0xc3c5c2 : 0xc3a122;
        slice(pc-20,pc);
        lookup(pc,0xc46f4e);
        int value=b(0xc89768+i*7+j);
        require((reg(2)&255)==value,"coolant weight");
        active.writeRegister("r13",input&65535);
        slice(copy?0xc3c63c:0xc3a19c,copy?0xc3c682:0xc3a1e6);
        int result=Math.max(-32768,Math.min(32767,(value*input)>>3));
        require((short)w(0xe007a2)==input && (short)w(0xe0079c)==result,"signed product "+input);
        gains++;
    }

    private void pair(int i,int j,int t) throws Exception {
        reset();
        int rpm=w(0xc871f2+2*j), x=b(0xc8780e+i), cell=b(0xc85b4c+16*i+j);
        int code=b(0xc878ee+t), gain=b(0xc8798e+t);
        word(active,0xbbdc,rpm);
        by(active,0xe00c45,x);
        by(active,0xe00c1b,code);
        by(active,0xe00c1c,0);
        by(active,0xe00dfd,173);
        active.writeRegister("r11",0xc400);
        by(active,0xc400,0);
        slice(0xc437c2,0xc437e2);
        lookup(0xc437e2,0xc4fe78);
        require((reg(2)&255)==cell,"step lookup");
        slice(0xc437e6,0xc437f4);
        lookup(0xc437f4,0xc4fbe8);
        require((reg(2)&255)==gain,"coolant input");
        slice(0xc437f8,0xc4381a);
        require(reg(12)==((cell*gain*173)>>10),"product");
        products++;
        by(active,0xe00c1b,0);
        by(active,0xe00c1c,code);
        word(active,0xbc02,2700);
        by(active,0xe00c07,40); by(active,0xe00c08,90);
        slice(0xc4cd7a,0xc4cd8e);
        lookup(0xc4cd8e,0xc46f4e);
        require((reg(2)&255)==cell,"interpolated node");
        slice(0xc4cd92,0xc4cda0);
        lookup(0xc4cda0,0xc4fbe8);
        require((reg(2)&255)==gain,"air input");
        slice(0xc4cda4,0xc4ce18);
        int ratio=cell==0?255:Math.min(255,(2700<<10)/(cell*gain));
        require(b(0xe00d1d)==ratio && b(0xe00c07)==Math.min(40,ratio)
                && b(0xe00c08)==Math.max(90,ratio),"ratio "+i+" "+j+" "+ratio+" got "+b(0xe00d1d));
        ratios++;
    }

    private void betweenNodes() throws Exception {
        reset();
        word(active,0xbbdc,600);
        by(active,0xe00c45,2);
        active.writeRegister("r11",0xc400);
        by(active,0xc400,0);
        slice(0xc437c2,0xc437e2);
        lookup(0xc437e2,0xc4fe78);
        require((reg(2)&255)==23,"step between nodes");
        slice(0xc4cd7a,0xc4cd8e);
        lookup(0xc4cd8e,0xc46f4e);
        int mid=reg(2)&255;
        require(mid>23 && mid<39,"interpolated value "+mid);
        println("I414_BETWEEN step=23 interpolated="+mid);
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
            active.writeMemory(toAddr(0x38ee),active.readMemory(toAddr(0xc878ee),16));
            for(int i=0;i<16;i++) {
                for(int j=0;j<8;j++) throttle(i,j);
                for(int j=0;j<16;j++) pair(i,j,(i+j)%16);
                for(int j=0;j<7;j++) for(int input:new int[]{-12000,-7,7,12000})
                    for(boolean copy:new boolean[]{false,true}) multiplier(i,j,input,copy);
            }
            betweenNodes();
            by(active,0xc85b4c,0);
            pair(0,0,0);
            println("I414_LOAD throttle="+direct+" products="+products+" ratios="+ratios+" gains="+gains);
        } finally {active.dispose();}
    }
}
