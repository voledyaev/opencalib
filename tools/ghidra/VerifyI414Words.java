// Check three unsigned-word grid consumers on the I414DA01 factory image.
// @category opencalib
import ghidra.app.emulator.EmulatorHelper;

public class VerifyI414Words extends VerifyI414Rpm {
    private int cases;
    private int w(int addr) { return word(active,addr); }
    private void put(int addr,int value) { word(active,addr,value); }
    private void r(int n,int value) { active.writeRegister("r"+n,value&65535); }
    private int r(int n) { return active.readRegister("r"+n).intValue()&65535; }
    private int ptr(int a) { return (int)physical(w(a)); }
    private void lookup(int pc,int target) throws Exception {
        calls.put((long)pc,(long)target); runTo(active,pc,pc+4);
    }
    private void convert(int k) throws Exception {
        reset();
        int desc=0xc82e5e;
        put(0xe006e4,w(ptr(desc+2)+2*(k/16)));
        put(0xbbdc,w(ptr(desc+6)+2*(k%16)));
        slice(0xc39f7c,0xc39f94); lookup(0xc39f94,0xc47e72);
        slice(0xc39f98,0xc39fa6); lookup(0xc39fa6,0xc4f93e);
        slice(0xc39faa,0xc39fb4);
        int cell=w(0xc88402+2*k);
        int i=cell/180, y0=w(0xc8a1a8+2*i), y1=w(0xc8a1aa+2*i);
        int expected=y0+(y1-y0)*(cell%180)/180;
        require(w(0xe007a4)==cell && w(0xbc9e)==expected,"curve "+k+" "+expected+"/"+w(0xbc9e));
        for(int delta:new int[]{152,153}) {
            r(8,expected);r(11,800);r(9,0);r(10,delta);r(12,delta);
            slice(0xc3a038,0xc3a076);
            require((short)w(0xe0079e)==(delta==152?0:expected-800),"residual");cases++;
        }
    }
    private void lower(int k) throws Exception {
        reset();
        int desc=0xc82de6, cell=w(0xc88602+2*k);
        int x=w(ptr(desc+2)+2*(k/16));
        active.writeRegister("MDL",x);
        slice(0xc0b8f8,0xc0b952);
        require(r(3)==x && w(0xbf38)==x,"factory source and branch");
        put(0xbbdc,w(ptr(desc+6)+2*(k%16)));
        slice(0xc0b952,0xc0b95e); lookup(0xc0b95e,0xc47e72);
        require(r(2)==cell,"lower lookup");
        for(int prior:new int[]{0,cell+1}) {
            r(2,cell); put(r(15)+0x64,prior);put(r(15)+0x6c,9000);put(0xbdaa,14);
            slice(0xc0b962,0xc0b9a0);
            int maximum=Math.max(cell,prior);
            require(w(0xe007f2)==cell && w(0xbf36)==maximum &&
                r(2)==Math.max(0,9000*maximum/8533-14),"lower "+k);
            cases++;
        }
    }
    private void factor(int k) throws Exception {
        reset();
        int desc=0xc82a76, cell=w(0xc87112+2*k);
        for(int input:new int[]{-100,100}) {
            r(3,w(ptr(desc+2)+2*(k/4)));r(11,w(ptr(desc+6)+2*(k%4)));r(9,input);
            slice(0xc17216,0xc17220);lookup(0xc17220,0xc47e72);
            slice(0xc17224,0xc1723c); lookup(0xc1723c,0xc54472);slice(0xc17240,0xc17246);
            int product=input*(255*cell/256);
            require((w(r(15))|(w(r(15)+2)<<16))==product,"product");
            for(int flags:new int[]{0,1,2,3,7,11,15}) {
                bit(active,0xfdc0,5,(flags&1)!=0);r(8,((flags&2)!=0?64:0)|((flags&8)!=0?128:0));
                bit(active,0xfd74,9,(flags&4)!=0);
                put(0xc0e4,10000);put(0xc0e6,1);slice(0xc174c8,0xc174f0);
                boolean enabled=(flags&3)==3 && (flags&12)==0;
                require((r(12)|(r(11)<<16))==75536+(enabled?product:0),"conditional term");
                cases++;
            }
            bit(active,0xfdc0,5,true);bit(active,0xfd74,9,false);r(8,64);
            slice(0xc174c8,0xc174f0);
            require((r(12)|(r(11)<<16))==75536+product,"active term");
            cases++;
        }
    }
    @Override public void run() throws Exception {
        require("dcbe56fe371c777fb6523274244d5a3bb5badddaf471cde6fab28d13dbfe90ce".equals(currentProgram.getExecutableSHA256()),"image");
        active=new EmulatorHelper(currentProgram);
        try {
            active.registerCallOtherCallback("GetPagedOffset",new Translate(1,-1));
            active.registerCallOtherCallback("segment",new Translate(2,-1));
            active.registerCallOtherCallback("c166_reg_offset_addr",new Translate(1,2));
            active.writeRegister("PSW",0);
            put(0xfe06,3); runTo(active,0xc515b0,0xc515bc);
            // Mirror the 26 conversion knots for the module's unpaged CMP through R0.
            active.writeMemory(toAddr(0xa140),active.readMemory(toAddr(0xc8a140),52));
            calls.put(0xc4f9a8L,0xc4ed6eL);
            for(int k=0;k<256;k++)convert(k);
            for(int k=0;k<192;k++)lower(k);
            for(int k=0;k<16;k++)factor(k);
            put(0xc88402,1800);convert(0);
            put(0xc88602,3100);lower(0);
            put(0xc87112,321);factor(0);
            println("I414_WORDS_OK "+cases+" PASS");
        } finally {active.dispose();}
    }
}
