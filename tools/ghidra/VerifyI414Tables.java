// Exercise the prototype's signed-byte and word grids and the two branches selecting a limit.
// @category opencalib
import ghidra.app.emulator.EmulatorHelper;
import java.util.HashSet;

public class VerifyI414Tables extends VerifyI414Rpm {
    private int curveNodes, weighted, controls, nodes, bindings, choices, sums;
    private final HashSet<Long> arrays=new HashSet<>();

    @Override long physical(long logical) {
        if (logical>=0xfe00) return logical;
        return ((long)word(active,0xfe00+2*(int)(logical>>14))<<14)|(logical&0x3fff);
    }

    protected int reg(int n) { return active.readRegister("r"+n).intValue()&65535; }

    private void grids(boolean signed) throws Exception {
        byte[] code=active.readMemory(toAddr(0xc00000),0x60000);
        int target=signed ? 0x459a : 0x7e72;
        int sites=0;
        for(int pc=0;pc<code.length-3;pc+=2) {
            if(u16(code,pc)!=0xc4da || u16(code,pc+2)!=target) continue;
            int load=pc-4;
            while(load>=pc-28 && u16(code,load)!=0xf2e6) load-=2;
            require(load>=pc-28,"no descriptor");
            int ptr=u16(code,load+2);
            for(int speed:new int[]{810,3000,6400}) {
                reset();
                word(active,0xbbdc,speed);
                word(active,0xbc02,1337);
                if(pc==0x2396e) {
                    word(active,0xe00b4a,0);
                    slice(0xc2389e,0xc23960);
                }
                if(pc==0x17220) {
                    // Both arms load R11 from BBDC. Follow it through the long arithmetic path.
                    for(boolean bypass:new boolean[]{true,false}) {
                        reset();
                        bit(active,0xfdfe,4,bypass);
                        word(active,0xbca0,1173);
                        by(active,0xe00c1e,100);
                        if(bypass) slice(0xc16fd0,0xc17022);
                        else {
                            slice(0xc16fd0,0xc17000);
                            lookup(0xc17000,0xc4ed6e);
                            slice(0xc17004,0xc17022);
                        }
                        slice(0xc17022,0xc17120);
                        slice(0xc17120,0xc17216);
                        require(reg(11)==speed && reg(3)==1337,"R11 and R3 at C17216");
                    }
                }
                slice(0xc00000+load,0xc00000+pc);
                require(reg(2)==ptr,"descriptor "+pc);
                require(reg(4)==speed,"RPM "+Integer.toHexString(pc));
                bindings++;
            }
            sites++;
            long d=physical(ptr), x=physical(word(active,d+2)), y=physical(word(active,d+6));
            long z=physical(word(active,d+8));
            arrays.add(z);
            int nx=by(active,d),ny=by(active,d+4);
            for(int i=0;i<nx;i++) for(int j=0;j<ny;j++) {
                reset();
                active.writeRegister("r2",ptr);
                active.writeRegister("r3",word(active,x+2*i));
                active.writeRegister("r4",word(active,y+2*j));
                runTo(active,0xc40000+target,signed ? 0xc446fe : 0xc47f7c);
                int k=i*ny+j;
                int expected=signed ? (byte)by(active,z+k) : word(active,z+2*k);
                int got=signed ? (byte)reg(2) : reg(2);
                require(expected==got && reg(15)==0xe800,"grid "+Long.toHexString(z)+" "+k+" "+expected+"/"+got);
                nodes++;
            }
            // A zero-filled grid cannot distinguish the two strides. Use temporary sentinels.
            int count=nx*ny, width=signed ? 1 : 2;
            byte[] saved=active.readMemory(toAddr(z),count*width);
            try {
                for(int k=0;k<count;k++) {
                    if(signed) by(active,z+k,k-128);
                    else word(active,z+2*k,40000+k);
                }
                for(int i:new int[]{0,1,nx-1}) for(int j:new int[]{0,1,ny-1}) {
                    reset();
                    active.writeRegister("r2",ptr);
                    active.writeRegister("r3",word(active,x+2*i));
                    active.writeRegister("r4",word(active,y+2*j));
                    runTo(active,0xc40000+target,signed ? 0xc446fe : 0xc47f7c);
                    int k=i*ny+j;
                    require((signed ? (byte)reg(2) : reg(2))==(signed ? k-128 : 40000+k),"stride");
                    controls++;
                }
            } finally { active.writeMemory(toAddr(z),saved); }
        }
        require(sites==11,"site count");
    }

    protected void lookup(int call,int helper) throws Exception {
        calls.put((long)call,(long)helper);
        runTo(active,call,call+4);
    }

    // Each copy uses its own descriptors. Preserve the selected byte across both threshold lookups.
    private void limit(boolean first,int flags,int previous,int point) throws Exception {
        reset();
        boolean alternate=flags!=1;
        bit(active,0xfdc0,10,(flags&1)!=0);
        bit(active,0xfdc0,14,(flags&2)!=0);
        int x=word(active,0xc86fd2+2*point), speed=word(active,0xc870d2+2*point);
        word(active,0xbc02,x);
        word(active,0xbbdc,speed);
        int call=first ? 0xc25f2c : 0xc33cbc;
        slice(call-46,call);
        require(reg(2)==(first ? 0x6b70 : 0x6b34)+(alternate ? 10 : 0),"selector "+first+" flags="+flags+" got="+Integer.toHexString(reg(2))+" FDC0="+word(active,0xfdc0)+" r9="+reg(9));
        lookup(call,0xc474c8);
        int v=by(active,(alternate ? 0xc85a4c : 0xc84e4c)+17*point);
        require((reg(2)&255)==v,"selected cell");
        slice(call+4,call+6);
        by(active,first ? 0xc568 : 0xc567,previous);
        int low=first ? 0xc26182 : 0xc33f22, high=first ? 0xc261aa : 0xc33f4a;
        if(first) {
            slice(0xc2613a,0xc26156);
            saveR7(0xc26156);
            slice(0xc26162,low);
        } else slice(0xc33ef6,low);
        lookup(low,0xc4f3b6);
        int minus=reg(2)&255;
        slice(low+4,high);
        lookup(high,0xc4f3b6);
        int plus=reg(2)&255;
        if (first) {
            slice(high+4,0xc261c8);
            saveR7(0xc261c8);
            slice(0xc261d4,0xc2620a);
            if ((flags&1)!=0) {
                slice(0xc2620a,0xc2620e);
                saveR7(0xc2620e);
                slice(0xc2621a,0xc26242);
            } else slice(0xc2620a,0xc26242);
        } else slice(high+4,0xc33fbc);
        int constrained=(flags&1)==0 ? v : Math.max(previous-minus,Math.min(previous+plus,v));
        require(by(active,0xe00c4e)==constrained,"limit "+flags+"/"+previous+" got "+by(active,0xe00c4e)+" expected "+constrained);
        choices++;
    }

    // The local C166 module emits unimplemented PUSH/POP pcode. Preserve R7 explicitly.
    private void saveR7(int p) throws Exception {
        require(word(active,p)==0xf7ec && word(active,p+10)==0xf7fc,"PUSH/POP R7");
        int r7=reg(7);
        slice(p+2,p+10);
        active.writeRegister("r7",r7);
    }

    private int sat(int v) { return Math.min(127,Math.max(-128,v)); }

    private void sum(boolean first,int code,int second,int row,int col) throws Exception {
        reset();
        by(active,0xe00beb,second);
        by(active,0xe00c1b,code);
        word(active,0xbc02,word(active,0xc874c8+2*row));
        word(active,0xbbdc,word(active,0xc87132+2*col));
        int a=first ? 0xc25f3e : 0xc33cce, b=first ? 0xc25f8c : 0xc33d02, c=first ? 0xc25fa6 : 0xc33d1c;
        slice(a-12,a);
        lookup(a,0xc4f9b2);
        int term=(byte)reg(2);
        slice(a+4,a+14);
        slice(b-12,b);
        lookup(b,0xc4f9b2);
        int coolant=(byte)reg(2);
        require(coolant==(code==25 ? 4 : 0) && term==(second==51 ? -1 : 6),"curve result");
        slice(b+4,c);
        lookup(c,0xc4459a);
        int cell=(byte)by(active,0xc864a5+16*row+col);
        require((byte)reg(2)==cell,"signed cell");
        slice(c+4,first ? 0xc25ff8 : 0xc33d6e);
        require((byte)by(active,0xe00c39)==sat(sat(cell+coolant)+term),"signed sum");
        sums++;
    }

    // Force the branch selecting the signed base at C406F8. The other three terms
    // sum to 'bias'. Check both the signed byte addition and the slower output word.
    private void weighted(int i,int j,int row,int bias) throws Exception {
        reset();
        bit(active,0xfd86,9,true);
        by(active,0xe00be6,bias);
        by(active,0xe00be9,0);
        by(active,0xe00be8,0);
        by(active,0xe00c1c,by(active,0xc8b944+i));
        by(active,0xe00c1b,by(active,0xc8b934+j));
        word(active,0xbc02,word(active,0xc8adf0+2*row));
        word(active,0xbbdc,5370);
        word(active,0xbc84,0);
        slice(0xc40680,0xc406b0);
        lookup(0xc406b0,0xc45bda);
        int correction=(byte)by(active,0xc89d70+8*i+j);
        require((byte)reg(2)==correction,"temperature node "+i+" "+j);
        slice(0xc406b4,0xc406ca);
        lookup(0xc406ca,0xc474c8);
        int weight=by(active,0xc89df0+8*row+7);
        require((reg(2)&255)==weight,"weight");
        slice(0xc406ce,0xc406f8);
        int total=bias+((weight*correction)>>8);
        require((short)reg(9)==total,"weighted sum");
        lookup(0xc406f8,0xc4459a);
        int base=(byte)reg(2);
        slice(0xc406fc,0xc407ac);
        int target=Math.min(80,Math.max(-51,(byte)(total+base)));
        require((short)reg(2)==target,"signed target");
        slice(0xc50ee6,0xc50f3e);
        slice(0xc407b0,0xc407bc);
        int limited=Math.min(250,Math.max(-2560,target*256));
        require((short)word(active,0xbc84)==limited && (byte)by(active,0xe00bea)==(limited>>8),"output");
        weighted++;
    }

    private void curveNodes(int pc,int source,boolean signed) throws Exception {
        int ptr=word(active,pc-10);
        long desc=physical(ptr), axis=physical(word(active,desc+2)), data=physical(word(active,desc+4));
        for (int i=0;i<by(active,desc);i++) {
            reset();
            int input=signed ? by(active,axis+i) : word(active,axis+2*i);
            if(signed) by(active,source,input);
            else word(active,source,input);
            slice(pc-12,pc);
            require(reg(2)==ptr && reg(3)==input,"curve arguments");
            lookup(pc,signed ? 0xc4f9b2 : 0xc4f3b6);
            require((reg(2)&255)==by(active,data+i),"curve node");
            curveNodes++;
        }
    }

    @Override public void run() throws Exception {
        require("dcbe56fe371c777fb6523274244d5a3bb5badddaf471cde6fab28d13dbfe90ce"
                .equalsIgnoreCase(currentProgram.getExecutableSHA256()),"wrong image");
        active=new EmulatorHelper(currentProgram);
        try {
            active.registerCallOtherCallback("GetPagedOffset",new Translate(1,-1));
            active.registerCallOtherCallback("segment",new Translate(2,-1));
            active.registerCallOtherCallback("c166_reg_offset_addr",new Translate(1,2));
            reset();
            word(active,0xfe06,3);
            runTo(active,0xc515b0,0xc515bc);
            active.writeMemory(toAddr(0x8000),new byte[0x4000]);
            // CMP R3,[R0] at C4F3C2 reads the unpaged alias in this C166 module.
            word(active,0x3530,word(active,0xc87530));
            active.writeMemory(toAddr(0xe00000),new byte[0x4000]);
            for(int pc:new int[]{0xc25f8c,0xc33d02}) curveNodes(pc,0xe00c1b,true);
            for(int pc:new int[]{0xc25f3e,0xc33cce}) curveNodes(pc,0xe00beb,true);
            for(int pc:new int[]{0xc26182,0xc33f22,0xc261aa,0xc33f4a}) curveNodes(pc,0xbbdc,false);
            for(long pc:new long[]{0xc44648,0xc44666,0xc4468e,0xc446aa,0xc446d6,0xc446ee})
                calls.put(pc,0xc4ed6eL);
            for(boolean first:new boolean[]{true,false}) {
                for(int mode=0;mode<4;mode++) for(int prev:new int[]{0,100,170,199,200,250})
                    for(int point:new int[]{0,15}) limit(first,mode,prev,point);
                for(int code:new int[]{25,50,85,100,125}) for(int second:new int[]{51,166})
                    for(int row:new int[]{0,5,10}) for(int col:new int[]{0,7,15})
                        sum(first,code,second,row,col);
            }
            // Force both signed saturation branches in emulator memory only.
            int saved=by(active,0xc864a5);
            try {
                for(int value:new int[]{-128,127}) {
                    by(active,0xc864a5,value);
                    for(boolean first:new boolean[]{true,false}) sum(first,value<0 ? 85 : 25,value<0 ? 51 : 166,0,0);
                }
            } finally { by(active,0xc864a5,saved); }
            for(int i=0;i<8;i++) for(int j=0;j<8;j++)
                for(int row:new int[]{0,3,4,7}) for(int bias:new int[]{-90,0,90})
                    weighted(i,j,row,bias);
            grids(true);
            grids(false);
            require(arrays.size()==16 && nodes==3742 && bindings==66 && controls==198,"array count");
            require(choices==96 && sums==184 && weighted==768 && curveNodes==70,"consumer coverage");
            println("I414_TABLES arrays="+arrays.size()+" bindings="+bindings+" nodes="+nodes+" choices="+choices+" sums="+sums+" controls="+controls+" weighted="+weighted+" curves="+curveNodes);
        } finally { active.dispose(); }
    }
}
