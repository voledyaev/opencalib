// Verify the shared upper bound and the two distinct speed coordinates on stock I414DA01.
// @category opencalib
import ghidra.app.emulator.EmulatorHelper;

public class VerifyI414Bounds extends VerifyI414Tables {
    private int routes, substitutions, limits, gates, pedals, floors;
    private int w(int a) {return word(active,a);}
    private int b(int a) {return by(active,a);}
    private void r(int n,int v) {active.writeRegister("r"+n,v);}
    private void div(int pc) throws Exception {lookup(pc,0xc4ed6e);}

    private void limit(int i,int j,int target,boolean inhibit) throws Exception {
        reset();
        int x=w(0xc8a634+2*i),rpm=w(0xc8a694+2*j);
        word(active,0xbbdc,rpm);
        word(active,0xe008cc,0);
        word(active,0xe00a40,0); word(active,0xbd4e,0);
        word(active,0xe0097e,x); word(active,0xe00ab2,65535); word(active,0xbcf2,0);
        word(active,0xe00990,0); word(active,0xe008ec,1536);
        word(active,0xe0098e,0); word(active,0xbd46,32768);
        word(active,0xe009f8,target); word(active,0xe00780,17);
        bit(active,0xfd9e,12,inhibit);
        slice(0xc39cde,0xc39cec);
        require(reg(2)==0x74e0 && reg(3)==rpm,"speed curve arguments");
        lookup(0xc39cec,0xc50b94);
        int bound=reg(2);
        slice(0xc39cf0,0xc39d2c); div(0xc39d2c);
        slice(0xc39d30,0xc39dda); div(0xc39dda);
        slice(0xc39dde,0xc39e28); div(0xc39e28);
        slice(0xc39e2c,0xc39e54); div(0xc39e54);
        slice(0xc39e58,0xc39eb0);
        require(reg(2)==0x6db4 && reg(3)==x && w(0xe00a3c)==x && reg(4)==rpm,
                "grid input "+x+"/"+reg(3)+" speed "+rpm+"/"+reg(4));
        lookup(0xc39eb0,0xc47d64);
        int cell=w(0xc88002+2*(16*i+j));
        require(reg(2)==cell,"grid "+i+"/"+j);
        slice(0xc39eb4,0xc39eea);
        lookup(0xc39eea,0xc50b94);
        int ceiling=reg(2);
        slice(0xc39eee,0xc39f36);
        if(reg(8)!=target) substitutions++;
        slice(0xc39f36,0xc39f4e);
        int smaller=Math.min(bound,cell);
        require(w(0xe00a44)==bound && w(0xe00a46)==cell && w(0xc3dc)==smaller &&
                w(0xe00a4e)==smaller && reg(8)==target && reg(10)==ceiling,"stock override");
        // Follow case 8 of the computed dispatch separately. The near jump uses the current segment.
        require(w(0xc39f4e)==0xc4da && w(0xc39f50)==0xa3c0 && (reg(2)&255)==8,"selector call");
        word(active,0xe00a52,127); by(active,0xe00d7a,0); by(active,0xe00d7b,0);
        slice(0xc4a3c0,0xc4a3ea);
        require(reg(12)==0xa47a && w(0xc4a4a4)==0xdb,"case 8");
        slice(0xc4a47a,0xc4a4a4);
        slice(0xc39f52,0xc39f68);
        require(w(0xe0077e)==(inhibit?0:Math.min(target,ceiling)),"final cap");
        limits++;
    }

    private void gate(int i,int delta,int request,boolean override) throws Exception {
        reset();
        int rpm=w(0xc8a880+2*i), limit=w(0xc8a8e0+2*i);
        word(active,0xbbdc,rpm); word(active,0xe009c4,limit+delta);
        r(10,request); r(0,override?1:0);
        slice(0xc211f2,0xc21204);
        require(reg(2)==0x71d4 && reg(3)==rpm,"gate arguments");
        lookup(0xc21204,0xc50b94);
        require(reg(2)==limit,"gate threshold");
        slice(0xc21208,0xc21226);
        require(((reg(1)&2)!=0)==((delta>=0 || override) && request>=30000),"threshold branch");
        slice(0xc39cde,0xc39cec);
        lookup(0xc39cec,0xc50b94);
        require(reg(2)==limit,"shared threshold");
        gates++;
    }

    private void pedal(int i,int j,int delta,boolean bypass) throws Exception {
        reset();
        int x=w(0xc8a868+2*i), old=w(0xc8b020+2*j), speed=old+delta;
        word(active,0xe00732,x); word(active,0xbbdc,speed);
        word(active,0xc11c,old<<8); word(active,0xc11e,old>>8);
        bit(active,0xfd90,9,bypass);
        slice(0xc20f18,0xc20ff4);
        int y=old+((delta*4+128)>>8);
        require(reg(2)==0x6bfc && reg(3)==x && reg(4)==y && w(0xe00ae4)==y,"filtered speed "+y+"/"+reg(4));
        lookup(0xc20ff4,0xc47d64);
        int cell=reg(2);
        if(y==old) require(cell==w(0xc8900a+2*(8*i+j)),"pedal node");
        int prev=i%2==0?45000:1000;
        word(active,0xc316,prev);
        word(active,0xc120,prev<<8); word(active,0xc122,prev>>8);
        slice(0xc20ff8,0xc21082);
        int weight=cell<prev?128:51;
        int filtered=prev+(((cell-prev)*weight+128)>>8);
        require(w(0xe00ae6)==cell && reg(7)==(bypass?cell:filtered),"output filter "+cell+"/"+reg(7));
        slice(0xc21606,0xc21622);
        require(w(0xc316)==reg(7) && (w(0xc11c)+(w(0xc11e)<<16))==(old<<8)+4*delta,"state");
        pedals++;
    }

    private void floor(int i,int j,int delta) throws Exception {
        reset();
        int x=b(0xc8bbd8+i), y=b(0xc8b0e0+j);
        int cell=w(0xc892f2+2*(16*i+j));
        by(active,0xe00dfd,x); by(active,0xe00c1b,y);
        r(10,cell+delta);
        slice(0xc211c6,0xc211e6);
        require(reg(2)==0x6c06 && reg(3)==(x|(y<<8)),"packed axes");
        lookup(0xc211e6,0xc4829c);
        require(reg(2)==cell,"packed cell");
        slice(0xc211ea,0xc211f2);
        require(reg(8)==Math.max(cell,cell+delta),"floor");
        // C213B6 reloads R10. Use a distinct value for this source in the later selector.
        for(int flags=0;flags<8;flags++) {
            boolean timed=(flags&1)!=0, request=(flags&2)!=0, previous=(flags&4)!=0;
            r(10,12345); r(1,request?1:0);
            slice(0xc20f68,0xc20f76);
            require((reg(1)&0x100)==0,"factory selector");
            bit(active,0xfd3a,14,timed);
            bit(active,0xfd2a,13,previous);
            slice(0xc213fe,0xc2144c);
            boolean chooseGrid=!timed && (request || !previous);
            int expected=chooseGrid ? Math.max(cell,cell+delta) : 12345;
            require(w(0xe00a8c)==expected,"floor route "+flags);
            routes++;
        }
        floors++;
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
            // Indirect CMP in this C166 module uses the unpaged mirror.
            active.writeMemory(toAddr(0xa000),active.readMemory(toAddr(0xc8a000),0x1c00));
            active.writeMemory(toAddr(0x340a),active.readMemory(toAddr(0xc8740a),24));
            calls.put(0xc50beaL,0xc4ed6eL);
            require(b(0xc80529)==0 && b(0xc80323)==0 && b(0xc80347)==4 && w(0xc803f6)==30000,"stock");
            for(int i=0;i<16;i++) for(int j=0;j<16;j++) {
                limit(i,j,100,false); limit(i,j,65535,false); limit(i,j,5000,true);
            }
            for(int i=0;i<12;i++) for(int d=-1;d<=1;d++) for(int request=29999;request<=30001;request++)
                for(boolean flag:new boolean[]{true,false}) gate(i,d,request,flag);
            for(int i=0;i<12;i++) for(int j=0;j<8;j++) for(int d:new int[]{-64,-32,0,31,32,64})
                for(boolean bypass:new boolean[]{true,false}) pedal(i,j,d,bypass);
            for(int i=0;i<4;i++) for(int j=0;j<16;j++) for(int d=-1;d<=1;d++) floor(i,j,d);
            require(substitutions==424,"stock substitution count");
            println("I414_BOUNDS limits="+limits+" gates="+gates+" pedals="+pedals+" floors="+floors+" routes="+routes+" substitutions="+substitutions);
        } finally {active.dispose();}
    }
}
