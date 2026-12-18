// Trace both uses of the RPM fallback, all three gain descriptors and direct BC02 loads.
// @category opencalib
import ghidra.app.emulator.EmulatorHelper;

public class VerifyI414Flow extends VerifyI414Tables {
    private int gains, sources, fallbacks;

    private void inputs() throws Exception {
        for(int pc:new int[]{0xc05b0e,0xc0a5b0,0xc0d19e,0xc18826,0xc1a82c,0xc1a84e,
                0xc1aa72,0xc1aac0,0xc2396e,0xc2399a,0xc23a6e,0xc25f2c,0xc25fa6,0xc28356,
                0xc283cc,0xc285e4,0xc2868a,0xc288aa,0xc2d33c,0xc304da,0xc3366e,0xc33cbc,
                0xc33d1c,0xc3660c,0xc3f6ba,0xc40636,0xc40650,0xc4066a,0xc406ca,0xc406f8,
                0xc44b88,0xc44ba2,0xc44c40,0xc46580,0xc465f2,0xc527c8,0xc5283e}) {
            int start=pc-8;
            while(start>=pc-20 && word(active,start+6)!=0x3c02) start-=2;
            require(start>=pc-20 && word(active,pc)==0xc4da,"missing load");
            for(int code:new int[]{180,2856}) {
                reset();
                word(active,0xbc02,code);
                word(active,0xbbdc,2500);
                by(active,0xe00c24,127);
                slice(start,pc);
                require(reg(3)==code,"R3 at "+toAddr(pc));
                sources++;
            }
        }
    }

    private void matrix(int path,int i,int j,int value) throws Exception {
        reset();
        int x=by(active,0xc8b750+i),y=word(active,0xc8ab78+2*j);
        int k=word(active,0xc88f42+2*(i*10+j));
        by(active,0xe00c45,x);
        word(active,0xbbdc,y);
        int pc=new int[]{0xc0c528,0xc0cb62,0xc1f3d4}[path];
        slice(path==0?0xc0c514:pc-20,pc);
        require((reg(3)&255)==x && reg(4)==y,"coordinates");
        lookup(pc,0xc47b46);
        require(reg(2)==k && reg(15)==0xe800,"gain "+i+"/"+j+" "+reg(2)+" expected "+k);
        int out=(value*k>>>15)&65535;
        int correction=Math.max(0,out-400)*50000>>>17;
        int offset=path==2?0xe802:0xe812;
        word(active,offset,400);
        word(active,offset+2,50000);
        if(path==0) {
            slice(0xc0c52c,0xc0c530);
            active.writeRegister("r2",value);
            slice(0xc0cc5e,0xc0ccaa);
            require(word(active,0xbea2)==out && word(active,0xe009b4)==correction,"saved gain");
        } else if(path==1) {
            word(active,0xe806,value);
            slice(0xc0cb66,0xc0cbaa);
            require(word(active,0xe009aa)==out && word(active,0xe009b0)==correction,"direct gain");
        } else {
            active.writeRegister("r10",value);
            word(active,0xe80a,0);
            slice(0xc1f3d8,0xc1f42e);
            require(word(active,0xbea2)==out && word(active,0xbc04)==correction,"feedback");
        }
        gains++;
    }

    private void fallback(int i,boolean first) throws Exception {
        reset();
        int speed=word(active,0xc87b76+2*i), v=word(active,0xc87be2+2*i);
        int ticks=37497600/speed;
        word(active,0xbbdc,speed);
        word(active,0xba6a,ticks);
        word(active,0xba6c,ticks>>>16);
        if(first) {
            bit(active,0xfdde,0,true);
            bit(active,0xfdde,2,true);
            slice(0xc0bf8e,0xc0bf96);
            slice(0xc0c9e0,0xc0c9fe);
            lookup(0xc0c9fe,0xc4f93e);
            slice(0xc0ca02,0xc0ca50);
            lookup(0xc0ca50,0xc4ed6e);
            slice(0xc0ca54,0xc0ca74);
            require(word(active,0xbc36)==v && word(active,0xbc08)==Math.min(6000,2*v*ticks/15000),
                    "before division "+speed+" got "+word(active,0xbc08));
        } else {
            bit(active,0xfd86,9,true);
            bit(active,0xfd8a,9,true);
            word(active,0xe800,782);
            slice(0xc1f2d4,0xc1f2f2);
            lookup(0xc1f2f2,0xc4f93e);
            slice(0xc1f2f6,0xc1f342);
            require(word(active,0xbc36)==782 && reg(8)==v,"after division "+speed);
        }
        fallbacks++;
    }

    // Starting before the second selector also checks that a single flag
    // cannot bypass the division. Continue to the output through the feedback path.
    private void feedback(int flags,int flow,int speed) throws Exception {
        reset();
        int ticks=37497600/speed;
        bit(active,0xfd86,9,(flags&1)!=0);
        bit(active,0xfd8a,9,(flags&2)!=0);
        word(active,0xe800,flow);
        word(active,0xbbdc,speed);
        word(active,0xba6a,ticks);
        word(active,0xba6c,ticks>>>16);
        slice(0xc1ed16,0xc1ed1e);
        if(flags==3) {
            slice(0xc1f2d4,0xc1f2f2);
            lookup(0xc1f2f2,0xc4f93e);
            slice(0xc1f2f6,0xc1f342);
        } else {
            slice(0xc1f2d4,0xc1f332);
            lookup(0xc1f332,0xc4ed6e);
            slice(0xc1f336,0xc1f342);
        }
        int target=flags==3?(speed==400?340:375):Math.min(6000,2*ticks*flow/15000);
        require(reg(8)==target && word(active,0xbc36)==flow,"target "+flags+"/"+speed);
        word(active,0xbc04,300);
        word(active,0xe80a,2456);
        word(active,0xba76,24560);
        word(active,0xba78,0);
        word(active,0xe810,0xffff);
        word(active,0xe812,0x7fff);
        slice(0xc1f342,0xc1f3a4);
        lookup(0xc1f3a4,0xc539de);
        slice(0xc1f3a8,0xc1f3c0);
        int state=Math.max(0,target-300+10);
        require(word(active,0xbc06)==state,"feedback state");
        by(active,0xe00c45,23);
        word(active,0xe802,0);
        word(active,0xe804,50000);
        slice(0xc1f3c0,0xc1f3d4);
        lookup(0xc1f3d4,0xc47b46);
        int result=((state*reg(2))>>>15)*50000>>>17;
        slice(0xc1f3d8,0xc1f42e);
        require(word(active,0xbc04)==result && word(active,0xbc08)==target,"feedback stores");
    }

    @Override public void run() throws Exception {
        require("dcbe56fe371c777fb6523274244d5a3bb5badddaf471cde6fab28d13dbfe90ce"
                .equalsIgnoreCase(currentProgram.getExecutableSHA256()),"factory SHA");
        active=new EmulatorHelper(currentProgram);
        try {
            active.registerCallOtherCallback("GetPagedOffset",new Translate(1,-1));
            active.registerCallOtherCallback("segment",new Translate(2,-1));
            active.registerCallOtherCallback("c166_reg_offset_addr",new Translate(1,2));
            calls.put(0xc4f9a8L,0xc4ed6eL);
            reset();
            word(active,0xfe06,3);
            runTo(active,0xc515b0,0xc515bc);
            word(active,0xff1c,0);
            word(active,0xff1e,65535);
            active.writeMemory(toAddr(0x3b76),active.readMemory(toAddr(0xc87b76),12));
            calls.put(0xc539f4L,0xc4ed6eL);
            inputs();
            for(int flags=0;flags<4;flags++) for(int flow:new int[]{30,580,1600})
                for(int speed:new int[]{400,2000}) feedback(flags,flow,speed);
            // The other arm obtains RL3 from a scaled word, without reading E00C45.
            for(int v:new int[]{0,1530,5050,65535}) {
                reset();
                word(active,0xe00906,v);
                word(active,0xbbdc,800);
                slice(0xc0c4ea,0xc0c528);
                int x=Math.min(255,(int)((v*0xa72fL)>>>23));
                require((reg(3)&255)==x && reg(4)==800,"alternate X");
                lookup(0xc0c528,0xc47b46);
            }
            for(int i=0;i<6;i++) for(boolean first:new boolean[]{true,false}) fallback(i,first);
            for(int p=0;p<3;p++) for(int i=0;i<10;i++) for(int j=0;j<10;j++)
                matrix(p,i,j,new int[]{128,1700,65535}[(i+j)%3]);
            println("I414_FLOW feedback=24 gains="+gains+" fallbacks="+fallbacks+" inputs="+sources);
        } finally {active.dispose();}
    }
}
