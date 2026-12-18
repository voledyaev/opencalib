// Exercise five I414DA01 grids at their lookup sites and downstream consumers.
// @category opencalib
import ghidra.app.emulator.EmulatorHelper;

public class VerifyI414Rect extends VerifyI414Rpm {
    private int cases;
    private int reg(int n) { return active.readRegister("r"+n).intValue() & 65535; }
    private void set(int n, int v) { active.writeRegister("r"+n, v & 65535); }
    private int read(int a) { return word(active,a); }
    private void put(int a,int v) { word(active,a,v); }
    private void lookup(int pc, int target) throws Exception {
        calls.put((long)pc,(long)target);
        runTo(active,pc,pc+4);
    }
    private void step(int coarse, int fine, int mode, boolean up, boolean neutral) throws Exception {
        set(0,coarse<<8); set(6,fine); set(8,neutral?2:0); set(9,1000);
        put(0xbbc2,3000);
        bit(active,0xfdce,2,mode==2);
        bit(active,0xfdc4,9,mode!=0);
        bit(active,0xfda6,0,up);
        slice(0xc1acb4,0xc1ad3a);
        int amount=mode==2 ? coarse*16 : mode==1 ? fine : 0;
        require(read(0xbbc2)==(neutral?32768:3000+(up?amount:-amount)),"step");
        cases++;
    }
    private void node(int k, boolean controls) throws Exception {
        reset();
        put(0xbc02,read(0xc87b8e+2*(k/7)));
        put(0xbbdc,read(0xc87b3e+2*(k%7)));
        slice(0xc1a818,0xc1a82c); lookup(0xc1a82c,0xc4459a);
        slice(0xc1a830,0xc1a84e); lookup(0xc1a84e,0xc474c8);
        slice(0xc1a852,0xc1a85c);
        int signed=(byte)by(active,0xc86eca+k), coarse=by(active,0xc86ef4+k);
        require((byte)by(active,0xe00c2d)==signed && by(active,0xe00c26)==coarse,"copies");
        by(active,0xe00c2b,controls?-110:10); by(active,0xe00c27,controls?0:3);
        slice(0xc1a8b2,0xc1a8fe);
        int threshold=Math.max(-128,Math.min(127,signed+(controls?-110:13)));
        require((byte)by(active,0xe00c2c)==threshold,"signed sum");
        cases++;
        by(active,0xc5fc,12);
        slice(0xc1ab80,12<threshold?0xc1aba4:0xc1ab92);
        cases++;
        set(6,129<<8); set(2,173);
        slice(0xc1aa4e,0xc1aa72); lookup(0xc1aa72,0xc474c8); slice(0xc1aa76,0xc1aa9c);
        int fine=(((129*173+128)/256)*by(active,0xc86f1e+k)+64)/128;
        require(by(active,0xe00c25)==fine && (reg(6)&255)==fine,"fine product");
        cases++;
        // Native stock branch through both byte curves and the rectangular grid.
        bit(active,0xfdf0,1,false);
        by(active,0xe00c24,100); by(active,0xe00c1b,80);
        slice(0xc1a9d2,0xc1a9e2); lookup(0xc1a9e2,0xc4fbe8);
        slice(0xc1a9e6,0xc1aa4a); lookup(0xc1aa4a,0xc4fbe8);
        slice(0xc1aa4e,0xc1aa72); lookup(0xc1aa72,0xc474c8);
        slice(0xc1aa76,0xc1aa9c);
        int factoryFine=(9*by(active,0xc86f1e+k)+64)/128;
        require(by(active,0xe00c25)==factoryFine,"factory fine");
        cases++;
        for(int mode=0;mode<3;mode++) for(boolean up:new boolean[]{false,true})
            step(coarse,factoryFine,mode,up,false);
        step(coarse,factoryFine,2,true,true);
        for(int idx:new int[]{4,5}) for(int corr:new int[]{-70,0,170}) {
            set(4,idx<<8); set(11,idx*2);
            put(0xb954+2*idx,corr);
            slice(0xc1aa9c,0xc1aac0); lookup(0xc1aac0,0xc47e72);
            int value=read(0xc89b02+2*k);
            int limit=Math.max(98,Math.min(149,value+(idx<5?corr:0)));
            for(int comp:new int[]{limit,limit+1}) {
                set(2,value); set(7,comp);
                slice(0xc1aac4,0xc1ab28);
                require(read(0xe007ba)==limit && ((read(0xfda6)&2)!=0)==(comp<=limit),"threshold idx="+idx+" corr="+corr+" k="+k+" expected="+limit+" got="+read(0xe007ba)+" flag="+read(0xfda6));
                cases++;
            }
        }
        int target=read(0xc89b56+2*k);
        for(int previous:new int[]{0,target,target+20,959}) {
            slice(0xc365f8,0xc3660c); lookup(0xc3660c,0xc47e72);
            require(reg(2)==target,"phase lookup");
            put(0xe00884,previous); by(active,0xe00dbd,7); put(0xc510,0); bit(active,0xfdfc,14,false);
            slice(0xc36610,0xc366f2);
            int phase=previous+Math.max(-7,Math.min(255,target-previous));
            require(read(0xe007ae)==phase && read(0xe00884)==phase,"phase slew");
            int[] addrs={0xbbbe,0xbbbc,0xbbba,0xbbc0}, refs={24,744,264,504};
            for(int j=0;j<4;j++)require(read(addrs[j])==Math.floorMod(refs[j]-phase,960),"phase offsets");
            cases++;
        }
        // A rejected update must preserve the existing R8 selection.
        set(8,333); set(13,700); put(0xc510,0); bit(active,0xfdfc,14,true);
        slice(0xc3667c,0xc3669a);
        require(read(0xe00884)==333 && read(0xe007ae)==333,"phase selection bypass");
        cases++;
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
            by(active,0xe00d2a,0);
            put(0xbd66,0);
            for(long pc:new long[]{0xc44648,0xc44666,0xc4468e,0xc446aa,0xc446d6,0xc446ee})
                calls.put(pc,0xc4ed6eL);
            for(int k=0;k<42;k++) node(k,false);
            by(active,0xc86eca,-100); by(active,0xc86ef4,2); by(active,0xc86f1e,99);
            word(active,0xc89b02,3); word(active,0xc89b56,700);
            node(0,true);
            println("I414_RECT_OK "+cases+" PASS");
        } finally { active.dispose(); }
    }
}
