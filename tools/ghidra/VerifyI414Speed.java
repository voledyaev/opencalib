// Trace the selected speed, its hysteresis, the stored coolant coordinate and the two-byte filter.
// @category opencalib
import ghidra.app.emulator.EmulatorHelper;

public class VerifyI414Speed extends VerifyI414Tables {
    private int sources, gates, floors, filters, delays, holds, pairs;
    private int b(int p) {return by(active,p);}
    private int w(int p) {return word(active,p);}
    private void r(int n,int v) {active.writeRegister("r"+n,v);}

    // As in VerifyI414Channel, supply only the result register. Do not emulate the converter.
    private void adc(int call,int channel,int value) throws Exception {
        require(w(call)==0xc3da && w(call+2)==0x74fa && (reg(2)&255)==channel,"ADC channel");
        slice(0xc374fa,0xc3750c);
        int routine=channel==3?0x75dc:0x75a6;
        require(reg(11)==routine,"ADC dispatch");
        word(active,channel==3?0xe144:0xe140,0xf003|(value<<2));
        slice(0xc30000+routine+42,0xc30000+routine+52);
        require(reg(2)==value,"ADC extraction");
    }

    private void pair(int a,int b4,int old) throws Exception {
        reset();
        slice(0xc4c47a,0xc4c496);
        adc(0xc4c496,4,b4);
        slice(0xc4c49a,0xc4c4a6);
        adc(0xc4c4a6,3,a);
        slice(0xc4c4aa,0xc4c4b4);
        require(w(0xe00b70)==a && w(0xe00b72)==b4,"ADC words");
        by(active,0xe00dc6,old);
        by(active,0xe00dca,0); by(active,0xe00dc5,0); by(active,0xe00dc7,0);
        slice(0xc383b8,0xc383c8);
        // Skip the unrelated EXTP through R12 and load of the status word into R11.
        slice(0xc383cc,0xc38406);
        require(b(0xe00dc9)==old,"previous value");
        word(active,0xe00b78,1500);
        by(active,0xe00deb,0);
        by(active,0xe00d2e,0);
        slice(0xc38406,0xc3849a);
        int left=(a>>1)&255, right=b4>>2;
        require(b(0xe00dc2)==left && b(0xe00dc3)==right,"scaled ADC bytes");
        slice(0xc3849a,0xc3855c);
        slice(0xc3855c,0xc38662);
        slice(0xc38680,0xc38688);
        int limit=left>86 && right>86?79:35;
        int diff=Math.abs(Math.max(-128,Math.min(127,Math.max(60,right)-Math.max(60,left))));
        require(b(0xe00dec)==diff,"channel delta");
        int selected=diff>limit?old:Math.min(left,right);
        require(b(0xe00dc6)==selected && b(0xe00dc9)==old,"minimum and previous "+a+" "+b4+" got "+b(0xe00dc6)+" expected "+selected+" R14="+reg(14));
        slice(0xc383b8,0xc383c8);
        slice(0xc383cc,0xc38406);
        slice(0xc44036,0xc44042);
        require((reg(3)&255)==selected,"next grid coordinate");
        slice(0xc39230,0xc3923c);
        require((reg(3)&255)==selected,"next threshold coordinate");
        pairs++;
    }

    private void source(int rpm,int other,boolean compare) throws Exception {
        reset();
        word(active,0xbbdc,rpm);
        bit(active,0xfd68,6,compare);
        if(compare) {
            slice(0xc37de0,0xc37df0);
            require(reg(14)==rpm,"BBDC");
            // Start again after the independent timer reading/division.
            r(2,other);
            slice(0xc37e70,0xc37efe);
        } else slice(0xc37de0,0xc380b6);
        boolean select=compare && rpm>520 && other>rpm && other-rpm<=320;
        require(w(0xe00b78)==(select?other:rpm),"selected speed "+rpm+" "+other);
        sources++;
    }

    private void threshold(int i,int flags,int delta) throws Exception {
        reset();
        by(active,0xe00dc9,b(0xc8b86c+i));
        bit(active,0xfd94,15,(flags&1)!=0);
        bit(active,0xfd94,14,(flags&2)!=0);
        bit(active,0xfd90,13,(flags&4)!=0);
        int raw=w(0xc8af60+2*i), limit=flags==0?raw:Math.min(1960,raw);
        word(active,0xe00b78,limit+delta);
        slice(0xc39230,0xc3923c);
        lookup(0xc3923c,0xc500d4);
        require(reg(2)==raw,"threshold value");
        slice(0xc39240,0xc39268);
        require(reg(11)==limit && ((w(0xfd92)&0x4000)!=0)==(delta>0),"strict threshold");
        gates++;
    }

    private void temperature(int rpm,int previous,boolean enabled,int coolant) throws Exception {
        reset();
        word(active,0xe00b78,rpm);
        word(active,0xe00b82,previous);
        word(active,0xe00b84,65535-previous);
        bit(active,0xfd6a,11,enabled);
        bit(active,0xfdc4,5,true);
        by(active,0xe00c1b,coolant);
        slice(0xc4cb62,0xc4cc12);
        boolean on=rpm>=520 || (enabled && rpm>80);
        int counter=on?Math.min(65535,previous+1):0;
        int t=counter>=15000?Math.max(85,coolant):coolant;
        require(w(0xe00b82)==counter && w(0xe00b84)==65535-counter,"hysteresis "+rpm+" "+previous);
        require(b(0xe00dda)==t && ((w(0xfd92)&4)!=0)==(counter<3125),"adjusted coolant");
        floors++;
    }

    private void filter(int n,int previous,int fraction,boolean extra) throws Exception {
        reset();
        int t=n%8, temp=b(0xc8b89c+t);
        by(active,0xe00dda,temp);
        word(active,0xe00b78,w(0xc8a970+2*(n%12)));
        by(active,0xe00dc9,b(0xc8b506+n/12));
        by(active,0xe00dd9,previous);
        by(active,0xe00ddb,fraction);
        bit(active,0xfd92,2,extra);
        slice(0xc44002,0xc4400e);
        lookup(0xc4400e,0xc50d70);
        int add=b(0xc8b914+t);
        require((reg(2)&255)==add,"coolant addition "+t);
        slice(0xc44012,0xc44020);
        lookup(0xc44020,0xc5081e);
        slice(0xc44024,0xc4404a);
        require(reg(6)==add,"zero RPM addition");
        lookup(0xc4404a,0xc476f6);
        int target=b(0xc890ca+n);
        require((reg(2)&255)==target,"grid "+n);
        slice(0xc4404e,0xc44162);
        int change=(target-previous)*(target>=previous?255:28);
        int step=Math.max(-32768,Math.min(32767,change));
        int state=Math.max(0,Math.min(65535,256*previous+fraction+step));
        int out=Math.min(255,(state>>8)+add+(extra?5:0)+18);
        require(b(0xe00dd9)==state>>8 && b(0xe00ddb)==(state&255),"state "+n);
        require(b(0xe00dd7)==255-(state>>8) && b(0xe00dd6)==255-(state&255),"inverse state");
        require(b(0xe00dd8)==out && b(0xe00dd5)==255-out,"output "+n);
        filters++;
    }

    private void speedAddition(int i) throws Exception {
        reset();
        r(8,7);
        word(active,0xe00b78,w(0xc8aff0+2*i));
        slice(0xc44014,0xc44020);
        lookup(0xc44020,0xc5081e);
        slice(0xc44024,0xc44036);
        require(reg(6)==Math.min(255,7+b(0xc8b84c+i)),"speed addition");
    }

    private void delay(int path,int i,int delta,int previous) throws Exception {
        reset();
        int pc=new int[]{0xc20efe,0xc2dac0,0xc37b00}[path];
        int test=new int[]{0xc213c2,0xc2dba0,0xc37c56}[path];
        int call=new int[]{0xc213de,0xc2dbb8,0xc37c6e}[path];
        int stop=new int[]{0xc213fe,0xc2dbd8,0xc37c8e}[path];
        int counter=new int[]{0xc571,0xc574,0xc570}[path];
        int flag=new int[]{0xfd3a,0xfd42,0xfd5c}[path];
        int mask=new int[]{0x4000,0x100,0x1000}[path];
        int rpm=w(0xc8b326+2*i);
        by(active,0xe00c1b,b(0xc8ba88+i));
        by(active,counter,previous);
        word(active,0xbbdc,rpm+delta);
        word(active,flag,mask);
        slice(pc-(path==2?16:12),pc);
        lookup(pc,0xc4ef68);
        require(reg(2)==rpm,"speed threshold");
        slice(pc+4,pc+(path==0?8:6));
        // Preserve the saved threshold while entering the comparison block separately.
        if(delta<=0) slice(test,stop);
        else {
            slice(test,call);
            lookup(call,0xc4ef68);
            require(reg(2)==w(0xc8b28a+2*i),"delay node");
            slice(call+4,stop);
        }
        boolean ready=previous>=b(0xc8b28a+2*i);
        require(((w(flag)&mask)!=0)==(delta>0 && ready)
                && b(counter)==(delta<=0?0:ready?previous:previous+1),"delay "+path);
        delays++;
    }

    private void hold(int i,int index) throws Exception {
        reset();
        by(active,0xe00bed,index);
        word(active,0xbbdc,w(0xc8b2a2+2*i));
        word(active,0xc30a,0);
        r(6,2);
        slice(0xc37d5c,0xc37da0);
        lookup(0xc37da0,0xc4f3b6);
        slice(0xc37da4,0xc37dbe);
        require(w(0xc308)==w(0xc8b302+2*index)+b(0xc8ba40+i) && w(0xc306)==0,"hold");
        holds++;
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
            for(long pc:new long[]{0xc47836,0xc50136,0xc4efde}) calls.put(pc,0xc4ed6eL);
            for(int a:new int[]{0,102,358,511,512,1023}) for(int b4:new int[]{0,204,716,1023})
                pair(a,b4,67);
            for(int x:new int[]{86,87}) for(int i=-1;i<=1;i++) {
                int y=x+(x==86?35:79)+i;
                pair(2*x,4*y,67);
                pair(2*y,4*x,67);
            }
            for(int rpm:new int[]{520,521,2000}) for(int d:new int[]{-1,0,1,320,321,35000})
                for(boolean compare:new boolean[]{false,true}) source(rpm,rpm+d,compare);
            for(int i=0;i<8;i++) {
                speedAddition(i);
                for(int flags=0;flags<8;flags++) for(int d=-1;d<=1;d++) threshold(i,flags,d);
            }
            for(int rpm:new int[]{80,81,519,520}) for(int count:new int[]{0,3123,3124,14998,14999,65535})
                for(boolean on:new boolean[]{false,true}) for(int t:new int[]{10,85,120})
                    temperature(rpm,count,on,t);
            for(int n=0;n<144;n++) for(int old:new int[]{0,255,b(0xc890ca+n)})
                for(boolean extra:new boolean[]{false,true}) filter(n,old,n%2==0?255:0,extra);
            for(int i=0;i<6;i++) {
                for(int path=0;path<3;path++) for(int d=-1;d<=1;d++)
                    for(int previous:new int[]{0,254}) delay(path,i,d,previous);
                for(int index=0;index<6;index++) hold(i,index);
            }
            // Distinguish zero-valued factory tables from bypassed code with emulator-only markers.
            for(int i=0;i<8;i++) {
                by(active,0xc8b84c+i,32*i+30);
                speedAddition(i);
            }
            for(int i=0;i<6;i++) {
                word(active,0xc8b28a+2*i,0x100+i+1);
                for(int path=0;path<3;path++) for(int counter=i;counter<=i+2;counter++)
                    delay(path,i,1,counter);
            }
            println("I414_SPEED pairs="+pairs+" sources="+sources+" gates="+gates+" floors="+floors+
                    " filters="+filters+" delays="+delays+" holds="+holds);
        } finally {active.dispose();}
    }
}
