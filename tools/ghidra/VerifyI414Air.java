// Replay two air-input grids and four curves of the factory I414DA01.
// @category opencalib
import ghidra.app.emulator.EmulatorHelper;

public class VerifyI414Air extends VerifyI414Tables {
    private int grids, curves, controls, wordNodes, wordConsumers;
    private int b(long p) { return by(active,p); }
    private int w(long p) { return word(active,p); }

    private void grid(boolean subtract,int row,int col) throws Exception {
        int desc=subtract?0xc82af8:0xc82aee;
        int pc=subtract?0xc1889c:0xc18876;
        int cells=subtract?0xc86f6c:0xc86f48;
        reset();
        int x=b(physical(w(desc+2))+row);
        int y=w(physical(w(desc+6))+2*col);
        require(w(desc)==6 && w(desc+4)==6 && physical(w(desc+8))==cells,"grid geometry");
        by(active,subtract?0xe00beb:0xe804,x);
        word(active,0xbc36,y);
        slice(pc-(subtract?20:16),pc);
        require(physical(reg(2))==desc && (reg(3)&255)==x && reg(4)==y,"grid arguments");
        lookup(pc,0xc46f4e);
        int value=b(cells+6*row+col);
        require((reg(2)&255)==value,"grid node "+row+"/"+col);
        for(int base:new int[]{0,40,255}) {
            active.writeRegister("r6",subtract?base:base<<8);
            if(subtract) slice(0xc188a0,0xc188b2);
            else slice(0xc1887a,0xc18888);
            int expected=subtract?Math.max(0,base-value):Math.min(255,base+value);
            require((reg(6)&255)==expected,"grid consumer");
        }
        grids++;
    }

    private void curve(int pc,int helper,int distance,int desc,int cells,int index,
            boolean wordAxis,boolean wordData) throws Exception {
        reset();
        long axis=physical(w(desc+2));
        int x=wordAxis?w(axis+2*index):b(axis+index);
        require(physical(w(desc+4))==cells,"curve data");
        if(pc==0xc1880c) active.writeRegister("r0",x);
        else if(pc==0xc189aa) by(active,0xe00c1b,x);
        else word(active,0xbc36,x);
        slice(pc-distance,pc);
        require(physical(reg(2))==desc && (wordAxis?reg(3):reg(3)&255)==x,"curve arguments");
        lookup(pc,helper);
        int value=wordData?w(cells+2*index):b(cells+index);
        require((wordData?reg(2):reg(2)&255)==value,"curve at "+Integer.toHexString(pc)+" knot "+index);
        if(pc==0xc1880c) {
            slice(pc+4,pc+6);
            require(reg(8)==value,"subtrahend");
        } else if(pc==0xc189aa) {
            slice(pc+4,pc+6);
            for(int candidate:new int[]{0,30000,65535}) {
                active.writeRegister("r4",candidate);
                active.writeRegister("r8",value);
                slice(0xc18b2c,0xc18b32);
                require(reg(8)==Math.min(candidate,value),"cap");
            }
        } else if(pc==0xc189c6) {
            slice(pc+4,pc+8);
            require(b(0xe806)==value,"stored byte weight");
            bit(active,0xfd5a,7,true);
            active.writeRegister("r10",0x3456);
            word(active,0xe810,0x789a);
            slice(0xc18d14,0xc18d60);
            int blend=(0x3456*((-value)&255)>>>8)+(0x789a*value>>>8);
            require(reg(7)==blend,"two rounded-down byte-weight terms");
        } else {
            slice(pc+4,pc+6);
            require(reg(10)==value,"word weight");
            active.writeRegister("r6",200);
            word(active,0xc2da,0x1234);
            bit(active,0xfda2,14,true);
            slice(0xc18a1a,0xc18a78);
            long mix=200L*256*value + 0x1234L*(65536-value);
            require(reg(10)==((mix+32767)>>>16),"weighted word");
        }
        curves++;
    }

    private int blended(int previous,int input,int weight) {
        return (int)((previous*(65536L-weight)+input*(long)weight+32767)>>>16);
    }

    private void threeStates(int weight,boolean enabled) throws Exception {
        active.writeRegister("r0",enabled?1:0);
        active.writeRegister("r8",0xe123);
        word(active,0xc2d6,0x2011);
        slice(0xc18eba,0xc18f0a);
        int first=enabled?blended(0x2011,0xe123,weight):0x2011;
        require(reg(9)==first,"first state");
        word(active,0xc2d4,0x8123);
        // No intervening override of R9 is selected in this composition.
        slice(0xc18f1e,0xc18f6e);
        int second=enabled?blended(0x8123,first,weight):0x8123;
        require(reg(6)==second,"second state");
        word(active,0xc2d8,0x5123);
        slice(0xc190d4,0xc19128);
        require(reg(5)==(enabled?blended(0x5123,second,weight):0x5123),"third state");
        wordConsumers+=3;
    }

    private void wordCurve(int pc,int descriptor,int data,int index) throws Exception {
        reset();
        int x=w(0xc87b30+2*index);
        int weight=w(data+2*index);
        require(w(descriptor)==7 && physical(w(descriptor+2))==0xc87b30
                && physical(w(descriptor+4))==data,"word curve descriptor");
        word(active,0xbc36,x);
        slice(pc-12,pc);
        require(physical(reg(2))==descriptor && reg(3)==x,"word curve arguments");
        lookup(pc,0xc4f93e);
        require(reg(2)==weight,"word curve result");
        if(pc==0xc189ec) {
            slice(pc+4,pc+8);
            require(w(0xe80c)==weight,"saved common weight");
            threeStates(weight,true);
            threeStates(weight,false);
        } else if(pc==0xc18a00) {
            slice(pc+4,pc+8);
            require(w(0xe812)==weight,"saved difference weight");
            for(int signal:new int[]{200,300,0xe123}) {
                active.writeRegister("r8",signal);
                active.writeRegister("r2",300);
                word(active,0xc2d2,0x7123);
                slice(0xc18f82,0xc18fe4);
                require(reg(4)==blended(0x7123,Math.max(0,signal-300),weight),"difference filter");
                wordConsumers++;
            }
            slice(0xc18fe0,0xc18fe4);
            require(reg(4)==0x7123,"difference bypass");
            wordConsumers++;
        } else {
            slice(pc+4,pc+6);
            require(reg(0)==weight,"weight in R0");
            for(int flags=0;flags<4;flags++) {
                active.writeRegister("r0",weight);
                active.writeRegister("r6",123);
                word(active,0xc2dc,0x4321);
                bit(active,0xfd64,8,(flags&1)!=0);
                bit(active,0xfd74,10,(flags&2)!=0);
                slice(0xc18cae,0xc18d08);
                require(reg(10)==(flags==1?blended(0x4321,123*256,weight):0x4321),"C2DC filter");
                wordConsumers++;
            }
        }
        wordNodes++;
    }

    private void stateStores() throws Exception {
        reset();
        for(int n:new int[]{4,5,6,9,10,11}) active.writeRegister("r"+n,0x2000+0x101*n);
        word(active,0xe800,0x3456);
        word(active,0xe802,0x789a);
        slice(0xc19160,0xc1917c);
        int[][] stores={{0xc2dc,10},{0xc2da,11},{0xc2d6,9},{0xc2d2,4},{0xc2d4,6},{0xc2d8,5}};
        for(int[] store:stores)
            require(w(store[0])==0x2000+0x101*store[1],"state write "+Integer.toHexString(store[0]));
    }

    private void inputPaths() throws Exception {
        for(boolean gated:new boolean[]{false,true}) {
            for(int raw:new int[]{10,40,100,180}) {
                reset();
                by(active,0xe00c1c,raw);
                by(active,0xe00e06,60);
                bit(active,0xfd86,12,gated);
                slice(0xc186fe,0xc18726);
                int expected=gated?raw:Math.min(raw,60);
                require((reg(0)&255)==expected && b(0xe00e06)==expected,"intake coordinate");
            }
        }
        for(int[] test:new int[][]{{0,0},{500,1},{401,4},{4,9}}) {
            reset();
            word(active,0xbc90,test[0]);
            by(active,0xe00c34,test[1]);
            slice(0xc18726,0xc1876e);
            int expected=test[1]==0?255:Math.min(255,test[0]/test[1]);
            require(b(0xe804)==expected && b(0xe00c1f)==expected,"ratio or fallback");
            controls++;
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
            word(active,0x3b30,w(0xc87b30));
            calls.put(0xc4efdeL,0xc4ed6eL);
            calls.put(0xc4f9a8L,0xc4ed6eL);
            inputPaths();
            stateStores();
            for(boolean sub:new boolean[]{false,true})
                for(int r=0;r<6;r++) for(int c=0;c<6;c++) grid(sub,r,c);
            for(int i=0;i<3;i++) curve(0xc1880c,0xc4fbe8,6,0xc83084,0xc87efa,i,false,false);
            for(int i=0;i<5;i++) curve(0xc189aa,0xc4ef68,16,0xc8308a,0xc8b6e2,i,false,true);
            for(int i=0;i<7;i++) {
                curve(0xc189c6,0xc4f3b6,12,0xc83090,0xc87ddb,i,true,false);
                curve(0xc189da,0xc4f93e,12,0xc83096,0xc87aea,i,true,true);
                wordCurve(0xc189ec,0xc8309c,0xc87b22,i);
                wordCurve(0xc18a00,0xc830a2,0xc87ace,i);
                wordCurve(0xc18a14,0xc830a8,0xc87af8,i);
            }
            // The factory cap is flat; use asymmetric words in the private emulator memory.
            for(int i=0;i<5;i++) word(active,0xc8b6e2+2*i,0x167a+0x121*i);
            for(int i=0;i<5;i++) curve(0xc189aa,0xc4ef68,16,0xc8308a,0xc8b6e2,i,false,true);
            println("I414_AIR_MAPS_OK grids="+grids+" factory_curves="+(curves-5)
                    +" differential_curves=5 intake_controls=8 ratio_controls="+controls
                    +" word_nodes="+wordNodes+" word_consumers="+wordConsumers+" state_stores=6");
        } finally { active.dispose(); }
    }
}
