// Follow the three readers of the pedal factor through BBFA and BC30/BF16.
// @category opencalib
import ghidra.app.emulator.EmulatorHelper;

public class VerifyI414Blend extends VerifyI414Tables {
    private int products, additions, other;
    private int b(int p) {return by(active,p);}
    private int w(int p) {return word(active,p);}

    private int read(int pc,int helper,int arg,int table,int result) throws Exception {
        long d=physical(reg(2));
        require(physical(word(active,d+4))==table,"descriptor "+toAddr(pc));
        boolean byteX=helper==0xc4fbe8 || helper==0xc50d70 || helper==0xc4ef68;
        require((reg(3)&(byteX?255:65535))==arg,"argument "+toAddr(pc));
        lookup(pc,helper);
        int got=helper==0xc4ef68 || helper==0xc4f93e?reg(2):reg(2)&255;
        require(got==result,"result "+toAddr(pc)+" input="+arg+" got="+got+" expected="+result);
        return got;
    }

    private void product(int path,int x,int factor,int i,int j,boolean on) throws Exception {
        reset();
        boolean a=path==0;
        by(active,0xe00c18,x);
        int t=b(0xc878ce+i), y=w(0xc87032+2*j);
        by(active,0xe00c1b,t); word(active,0xbc9c,y);
        word(active,0xbbfa,7654);
        bit(active,0xfd74,9,on); bit(active,0xfdfa,3,path==2);
        int first=a?0xc2b432:0xc2b9ec, second=a?0xc2b444:0xc2ba08;
        int third=a?0xc2b464:0xc2ba3e, fourth=a?0xc2b482:0xc2ba5c;
        slice(first-(a?12:20),first);
        read(first,0xc4fbe8,x,0xc87a9e,factor);
        slice(first+4,second);
        int base=path==2?0xc828a2:0xc87072;
        int value=read(second,0xc4ef68,t,base,w(base+2*i));
        int stop=a?0xc2b4b0:0xc2ba92;
        int expected=7654;
        if(on) {
            slice(second+4,third);
            lookup(third,0xc4f3b6);
            int temp=reg(2)&255;
            require(temp==b(0xc877de),"stock codes 5..155 and constant marker");
            slice(third+4,fourth);
            int gain=read(fourth,0xc4f3b6,y,0xc879be,b(0xc879be+j));
            slice(fourth+4,stop);
            expected=(int)((((long)factor*value*gain>>>16)*temp>>>8)&65535);
        } else slice(second+4,stop);
        if(a) {
            word(active,0xe009b8,20); by(active,0xe00beb,0); word(active,0xbca6,1);
            slice(stop,0xc2b4d6);
            lookup(0xc2b4d6,0xc4ed6e);
            slice(0xc2b4da,0xc2b4e4);
        }
        require(w(0xbbfa)==expected,"BBFA "+path+" "+x+" got "+w(0xbbfa)+" expected "+expected);
        products++;
    }

    private void add(int x,int factor,int i,int j) throws Exception {
        reset();
        int t=b(0xc878ae+i), ticks=w(0xc8b356+2*j), y=w(0xc872b2+2*i);
        by(active,0xe00c18,x); by(active,0xe00c1b,t);
        word(active,0xbe34,ticks); word(active,0xbebe,y);
        slice(0xc492f4,0xc49300);
        read(0xc49300,0xc50d70,x,0xc87a9e,factor);
        slice(0xc49304,0xc49312);
        int weight=read(0xc49312,0xc5081e,ticks,0xc8bab2,b(0xc8bab2+j));
        slice(0xc49316,0xc49324);
        int temp=read(0xc49324,0xc4fbe8,t,0xc877ee,b(0xc877ee+i));
        slice(0xc49328,0xc4936a);
        int base=(factor*temp>>8)*weight;
        require(w(0xbc30)==base,"BC30");
        int term=read(0xc4936a,0xc4f93e,y,0xc87292,w(0xc87292+2*i));
        slice(0xc4936e,0xc4939c);
        int result=Math.min(w(0xc807c6),((base*b(0xc8076b)>>9)+(term>>2))&65535);
        require(w(0xbf16)==result && w(0xe00b36)==65535-result,"BF16");
        additions++;
    }

    private void extra(int i) throws Exception {
        for(int pc:new int[]{0xc2bb40,0xc2bd1c,0xc2b728}) {
            reset();
            boolean rpm=pc==0xc2bb40;
            int x=w((rpm?0xc87032:0xc872b2)+2*i);
            word(active,rpm?0xbbdc:0xbebe,x);
            slice(pc-12,pc);
            read(pc,rpm?0xc4f3b6:0xc4f93e,x,rpm?0xc879be:0xc87292,
                 rpm?b(0xc879be+i):w(0xc87292+2*i));
            other++;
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
            // Indirect CMP in this C166 module uses the unpaged mirror.
            active.writeMemory(toAddr(0xa000),active.readMemory(toAddr(0xc8a000),0x1c00));
            calls.put(0xc4efdeL,0xc4ed6eL);
            calls.put(0xc4f9a8L,0xc4ed6eL);
            active.writeMemory(toAddr(0x3000),active.readMemory(toAddr(0xc87000),0x1000));
            for(int i=0;i<16;i++) {
                int x=b(0xc87aae+i), factor=b(0xc87a9e+i);
                for(int path=0;path<3;path++) for(boolean enabled:new boolean[]{true,false})
                    product(path,x,factor,i,15-i,enabled);
                add(x,factor,i,i%6);
                extra(i);
            }
            // With the zero gains still present, both interpolators must agree at the two non-knot codes.
            for(int x:new int[]{75,76}) {
                product(0,x,(77-x)*85,1,3,true);
                add(x,(77-x)*85,1,3);
            }
            // The actual surface uses only a byte of the word axis. Exercise the reader
            // directly at every knot with distinct sentinels to verify its full stride.
            for(int i=0;i<16;i++) by(active,0xc877de+i,70+i);
            for(int i=0;i<16;i++) {
                reset();
                int x=w(0xc87032+2*i);
                by(active,0xe00c1b,0);
                slice(0xc2b458,0xc2b464);
                active.writeRegister("r3",x);
                read(0xc2b464,0xc4f3b6,x,0xc877de,70+i);
            }
            for(int i=0;i<16;i++) {
                by(active,0xc877de+i,191);
                by(active,0xc877ee+i,255-i);
            }
            for(int i=0;i<6;i++) by(active,0xc8bab2+i,249+i);
            for(int x=74;x<=77;x++) for(int i=0;i<16;i++) {
                for(int path=0;path<3;path++) product(path,x,(77-x)*85,i,i,true);
                add(x,(77-x)*85,i,i%6);
            }
            println("I414_BLEND products="+products+" additions="+additions+" other="+other);
        } finally {active.dispose();}
    }
}
