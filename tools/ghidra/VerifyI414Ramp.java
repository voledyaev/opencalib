// Check stock lookup nodes, the selected arithmetic branches, and the two downstream word clamps.
// @category opencalib
import ghidra.app.emulator.EmulatorHelper;

public class VerifyI414Ramp extends VerifyI414Tables {
    private int nodes, sums, chains, gridNodes, clamps, deltas, direct, blends;

    private int node(int call, int distance, int helper, long axis, long values,
                     boolean byteAxis, int count, int i, int source) throws Exception {
        int x=byteAxis ? by(active,axis+i) : word(active,axis+2*i);
        if(source==0) active.writeRegister("r10",x);
        else if(byteAxis) by(active,source,x);
        else word(active,source,x);
        if(call==0xc2db7a) slice(0xc2db08,call);
        else slice(call-distance,call);
        long d=physical(reg(2));
        require(word(active,d)==count && physical(word(active,d+2))==axis
                && physical(word(active,d+4))==values && (byteAxis?(reg(3)&255):reg(3))==x,"node setup");
        lookup(call,helper);
        int value=word(active,values+2*i);
        require(reg(2)==value,"node "+toAddr(call)+" i="+i+" got="+reg(2)+" expect="+value);
        nodes++;
        return value;
    }

    private void sum(int base,int limit,int term) throws Exception {
        active.writeRegister("r7",base);
        active.writeRegister("r9",limit);
        slice(0xc37d16,0xc37d5c);
        require(word(active,0xe00780)==term && word(active,0xe0077e)==Math.min(limit,Math.min(65535,base+term)),
                "sum and upper bound");
        sums++;
    }

    private void curves() throws Exception {
        for(int call:new int[]{0xc2dc5e,0xc37cf6,0xc48d3a,0xc498fc}) for(int i=0;i<16;i++) {
            reset();
            int v=node(call,12,0xc500d4,0xc8b0f0,0xc8a534,true,16,i,0xe00c1b);
            if(call==0xc37cf6) {
                slice(call+4,0xc37d16);
                sum(1000,5000,v);
            } else {
                slice(call+4,call==0xc2dc5e?0xc2dc78:call+12);
                require(word(active,0xe00780)==v,"coolant term");
            }
        }
        for(int i=0;i<20;i++) {
            reset();
            int v=node(0xc37d12,12,0xc4f93e,0xc8a43c,0xc8a414,false,20,i,0xbf30);
            sum(1000,60000,v);
            if(i==19) {
                active.writeRegister("r2",v);
                sum(64000,65535,v);
            }
        }
        for(int call:new int[]{0xc37b24,0xc20ece,0xc39eea}) for(int i=0;i<12;i++) {
            reset();
            int v=node(call,12,0xc50b94,0xc8740a,0xc8a8f8,false,12,i,0xbbdc);
            if(call==0xc37b24) {
                slice(call+4,call+6);
                require(reg(9)==v,"limit R9");
            }
        }
        for(int call:new int[]{0xc37bba,0xc2db7a}) for(int i=0;i<16;i++) {
            reset();
            int v=node(call,6,0xc50b94,0xc8a574,0xc8a594,false,16,i,call==0xc37bba?0:0xe00732);
            slice(call+4,call==0xc37bba?0xc37bdc:0xc2db80);
            require(reg(7)==v,"base R7");
        }
    }

    private void chain(boolean coolant,int source,int previous,int rpmIndex) throws Exception {
        reset();
        int limit=node(0xc37b24,12,0xc50b94,0xc8740a,0xc8a8f8,false,12,rpmIndex,0xbbdc);
        word(active,0xe00732,source);
        word(active,0xc30c,previous);
        active.writeRegister("r8",65535);
        slice(0xc37b28,0xc37bba);
        int ramp=Math.max(previous-25000,Math.min(previous+25000,source));
        require(reg(9)==limit && reg(3)==ramp && word(active,0xe007ac)==ramp,"rate-limited X");
        lookup(0xc37bba,0xc50b94);
        int base=Math.min(reg(2),50000);
        slice(0xc37bbe,0xc37cc0);
        require(reg(7)==base && reg(9)==limit && word(active,0xe00782)==base,"base and cap survive");
        // Isolate the two selector arms at the join after the independent flag calculations.
        bit(active,0xfd4c,1,coolant);
        by(active,0xe00c1b,by(active,0xc8b0f0));
        word(active,0xbf30,294);
        int call=coolant?0xc37cf6:0xc37d12;
        slice(0xc37cc0,call);
        lookup(call,coolant?0xc500d4:0xc4f93e);
        int term=coolant?5500:8000;
        require(reg(2)==term && reg(9)==limit && reg(7)==base,"selected terms");
        if(coolant) slice(call+4,0xc37d16);
        slice(0xc37d16,0xc37d5c);
        require(word(active,0xe00780)==term && word(active,0xe0077e)==Math.min(limit,base+term),"chain");
        chains++;
    }

    private void grid() throws Exception {
        for(int i=0;i<8;i++) for(int j=0;j<8;j++) {
            reset();
            word(active,0xbf30,word(active,0xc8aec0+2*i));
            word(active,0xbbdc,word(active,0xc8b010+2*j));
            slice(0xc2dac6,0xc2dada);
            long d=physical(reg(2));
            require(word(active,d)==8 && word(active,d+4)==8 && physical(word(active,d+8))==0xc89372
                    && physical(word(active,d+2))==0xc8aec0 && physical(word(active,d+6))==0xc8b010,
                    "grid descriptor");
            lookup(0xc2dada,0xc47d64);
            slice(0xc2dade,0xc2dae6);
            int cell=word(active,0xc89372+2*(i*8+j));
            require(word(active,0xe00956)==cell,"grid node "+i+"/"+j);
            gridNodes++;
            for(int other:new int[]{0,cell+1}) for(int intermediate:new int[]{50,cell+200})
                    for(int ceiling:new int[]{300,65535}) {
                active.writeRegister("r10",other);
                active.writeRegister("r11",intermediate);
                word(active,0xe00b04,ceiling);
                slice(0xc2dd5a,0xc2dd92);
                int expected=Math.min(ceiling,other>cell?Math.max(cell,intermediate):intermediate);
                require(word(active,0xe009f8)==expected,"conditional grid cap");
                clamps++;
            }
        }
    }

    private void delta(int target,int previous,int margin) throws Exception {
        reset(); word(active,0xe0077e,target); word(active,0xc382,previous);
        slice(0xc1db24,0xc1db76);
        int diff=Math.max(-32768,Math.min(32767,target-previous));
        require(reg(3)==Math.abs(diff) && reg(2)==0x72b8,"absolute delta");
        lookup(0xc1db76,0xc4f8ca);
        long d=physical(0x72b8);
        require(word(active,d)==5 && physical(word(active,d+2))==0xc8b728
                && physical(word(active,d+4))==0xc8b610,"delta descriptor");
        int idx=0;
        while(idx<4 && word(active,0xc8b728+2*idx)<Math.abs(diff)) idx++;
        int value=word(active,0xc8b610+2*idx);
        require(reg(2)==value,"selected delta node/clamp");
        slice(0xc1db7a,0xc1db90);
        require(word(active,0xe00850)==(diff&65535) && word(active,0xe00852)==Math.abs(diff)
                && reg(2)==value && word(active,0xfe0e)==(value*6899 & 65535)
                && word(active,0xfe0c)==(value*6899 >>> 16),"saved deltas and product");
        int threshold=value+margin, history=1000;
        word(active,0xc37e,history);
        word(active,0xc380,threshold);
        by(active,0xe0084c,0xa5);
        slice(0xc1db90,0xc1dbea);
        int blended=(int)(((long)value*6899+(long)history*(65536-6899)+32767)>>>16);
        require(value!=blended && word(active,0xe0084c)==(value>threshold ? value : blended),
                "curve output vs C380 "+value+"/"+threshold);
        if(value>threshold) direct++; else blends++;
        deltas++;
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
            active.writeMemory(toAddr(0xc300),new byte[64]);
            word(active,0xff1c,0);
            word(active,0xff1e,65535);
            for(int[] span:new int[][]{{0x8b0f0,16},{0x8a43c,40},{0x8740a,24},{0x8a574,32},{0x8b728,10}}) {
                int file=span[0], alias=file>=0x88000?0x8000+(file&16383):file&16383;
                active.writeMemory(toAddr(alias),active.readMemory(toAddr(0xc00000+file),span[1]));
            }
            for(long p:new long[]{0xc50136,0xc4f9a8,0xc50bea,0xc4f934}) calls.put(p,0xc4ed6eL);
            curves();
            for(boolean coolant:new boolean[]{false,true}) for(int previous:new int[]{0,30000,50000})
                for(int source:new int[]{0,3000,50000}) for(int rpm:new int[]{0,11})
                    chain(coolant,source,previous,rpm);
            grid();
            for(int[] pair:new int[][]{{1000,1000},{1150,1000},{1000,1500},{3500,1000},
                                      {10000,2500},{65535,0},{0,65535}})
                for(int margin:new int[]{-1,0,1}) delta(pair[0],pair[1],margin);
            println("I414_RAMP_OK nodes="+nodes+" sums="+sums+" chains="+chains+" grid="+gridNodes
                    +" clamps="+clamps+" deltas="+deltas+" direct="+direct+" blends="+blends);
        } finally {active.dispose();}
    }
}
