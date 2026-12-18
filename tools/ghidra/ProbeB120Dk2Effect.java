/* B120 DK2 application paths: stock, diagnostic classes only, full22 ROM recipe.
 * Explicit helper bridges, startup DPP context, no physical-function assertion.
 * @category opencalib
 */
import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.memstate.MemoryState;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import ghidra.program.model.listing.Instruction;
import java.util.*;

public class ProbeB120Dk2Effect extends GhidraScript{
    EmulatorHelper active;long page;int left,cases;String classes,full;ArrayDeque<Long> returns=new ArrayDeque<>();Map<Long,Long> calls=new HashMap<>();
    int u16(byte[] b,int i){return (b[i]&255)|((b[i+1]&255)<<8);}
    int word(EmulatorHelper e,long a){return u16(e.readMemory(toAddr(a),2),0);}
    void word(EmulatorHelper e,long a,int v){e.writeMemory(toAddr(a),new byte[]{(byte)v,(byte)(v>>8)});}
    int by(EmulatorHelper e,long a){return e.readMemory(toAddr(a),1)[0]&255;}
    void by(EmulatorHelper e,long a,int v){e.writeMemory(toAddr(a),new byte[]{(byte)v});}
    void require(boolean v,String m)throws Exception{if(!v)throw new Exception(m);}
    long physical(long off){if(off>=0xfe00||(off>=0x9fc0&&off<=0xa020))return off;return ((long)(word(active,0xfe00+2*(int)(off>>14))&1023)<<14)|(off&0x3fff);}
    void runTo(EmulatorHelper e,long start,long stop)throws Exception{left=0;page=0;returns.clear();e.writeRegister(e.getPCRegister(),start);int steps=0;
        while(true){long pc=e.getExecutionAddress().getOffset();if(pc==stop&&returns.isEmpty())return;Instruction ins=getInstructionAt(toAddr(pc));if(ins==null){disassemble(toAddr(pc));ins=getInstructionAt(toAddr(pc));}require(ins!=null&&++steps<5000,"decode/steps");String mn=ins.getMnemonicString().toLowerCase();byte[] op=ins.getBytes();if(mn.equals("calls")){long target=((long)(op[1]&255)<<16)|u16(op,2);require(calls.containsKey(pc)&&calls.get(pc)==target,"unexpected call");returns.push(pc+4);e.writeRegister(e.getPCRegister(),target);continue;}if(mn.equals("rets")){require(!returns.isEmpty(),"unexpected RETS");e.writeRegister(e.getPCRegister(),returns.pop());continue;}boolean ext=mn.equals("extp");if(ext){if((op[0]&255)==0xdc)page=e.readRegister("r"+(op[1]&15)).longValue()&1023;else if((op[0]&255)==0xd7)page=(op[2]&255)|((op[3]&255)<<8);else throw new Exception("EXTP");require(page==0x2c||page==0x3d,"page");left=((op[1]>>4)&3)+1;}if(!e.step(monitor))throw new Exception(e.getLastError());if(!ext&&left>0)left--;}
    }
    EmulatorHelper fresh(int variant)throws Exception{EmulatorHelper e=new EmulatorHelper(currentProgram);active=e;e.registerCallOtherCallback("GetPagedOffset",new Translate(1,-1));e.registerCallOtherCallback("segment",new Translate(2,-1));e.registerCallOtherCallback("c166_reg_offset_addr",new Translate(1,2));runTo(e,0x258,0x268);int[] p={0x2e,0x2f,0x3c,3};for(int i=0;i<4;i++)require(word(e,0xfe00+2*i)==p[i],"DPP");e.writeMemory(toAddr(0xf0000),new byte[0x8000]);e.writeMemory(toAddr(0xf800),new byte[256]);e.writeMemory(toAddr(0xfd00),new byte[256]);e.writeRegister("r0",0xa000);if(variant>0)for(String s:(variant==1?classes:full).split(",")){String[] kv=s.split(":");by(e,Long.parseLong(kv[0],16),Integer.parseInt(kv[1],16));}return e;}
    void guard(EmulatorHelper e,byte[] before,int[][] changes)throws Exception{byte[] x=before.clone();for(int[] w:changes){int off=w[0]-0xf0000;x[off]=(byte)w[1];if(w[2]==2)x[off+1]=(byte)(w[1]>>8);}require(Arrays.equals(x,e.readMemory(toAddr(0xf0000),0x8000)),"RAM guard "+e.getExecutionAddress());}
    int axis(byte[] xs,int v){if(v<=(xs[0]&255))return 0;if(v>=(xs[7]&255))return 7<<8;int hi=1;while((xs[hi]&255)<=v)hi++;return ((hi-1)<<8)|((v-(xs[hi-1]&255))*256/((xs[hi]&255)-(xs[hi-1]&255)));}
    int curve(byte[] v,int idx){int i=idx>>8,f=idx&255;return (v[i]&255)+(f==0?0:Math.floorDiv(((v[i+1]&255)-(v[i]&255))*f,256));}
    int[] output(EmulatorHelper e,long start,int count,int priorFlag,int priorLatch,boolean active,int thermal,int rawState)throws Exception{
        by(e,0xf1043,count);word(e,0xfd52,(0xa55a&~3)|priorFlag);word(e,0xf40eb,0xa500|priorLatch);byte[] before=e.readMemory(toAddr(0xf0000),0x8000);runTo(e,start,0x3c978);int threshold=by(e,0xb1d3d),next=active?(count<threshold?count+1:count):0;boolean flag=active&&(priorFlag!=0||count>=threshold),flag1=active&&!flag;int expectedState=(rawState&~8)|(active?8:0);int expectedFlags=(0xa55a&~3)|(flag?1:0)|(flag1?2:0);require(word(e,0xfd52)==expectedFlags,"counter flags");require(by(e,0xf02d8)==expectedState,"selector output");runTo(e,0x4148c,0x414a6);int latch=priorLatch|(flag?1:2);guard(e,before,new int[][]{{0xf1043,next,1},{0xf02d8,expectedState,1},{0xf40eb,0xa500|latch,2}});cases++;return new int[]{next,flag?1:0,latch};
    }
    @Override public void run()throws Exception{
        classes=getScriptArgs()[0];full=getScriptArgs()[1];calls.put(0x27846L,0x21e06L);calls.put(0xa23caL,0x2291aL);calls.put(0xa23e0L,0x2291aL);byte[] xs=getBytes(toAddr(0xb83f0),8);require((getByte(toAddr(0xb83ef))&255)==8,"axis count");List<Integer> inputs=new ArrayList<>();for(byte v:xs)inputs.add(v&255);for(int i:new int[]{0,3,6})inputs.add(((xs[i]&255)+(xs[i+1]&255))/2);inputs.add(0);inputs.add(255);int windowCases=0;
        for(int variant=0;variant<3;variant++)for(int raw:inputs){byte[] low=variant<2?getBytes(toAddr(0xb0bd7),8):new byte[8],high=variant<2?getBytes(toAddr(0xb0bcf),8):new byte[]{-1,-1,-1,-1,-1,-1,-1,-1};int packed=axis(xs,raw),lo=curve(low,packed),hi=curve(high,packed);for(int sample:new int[]{0,255,Math.max(0,lo-1),(lo+hi)/2,Math.min(255,hi+1)})for(int prior=0;prior<2;prior++){EmulatorHelper e=fresh(variant);try{by(e,0xf8a0,raw);by(e,0xf85d,sample);by(e,0xf020b,0x45|(prior<<5));byte[] before=e.readMemory(toAddr(0xf0000),0x8000),flags=e.readMemory(toAddr(0xfd00),256);runTo(e,0x2783e,0x2784e);require(word(e,0xf09b2)==packed,"native normalized coordinate");runTo(e,0xa23be,0xa23fc);boolean inside=sample>=lo&&sample<=hi;guard(e,before,new int[][]{{0xf09b2,packed,2},{0xf020b,0x45|(inside?32:0),1}});require(Arrays.equals(flags,e.readMemory(toAddr(0xfd00),256)),"window flag guard");if(raw==20&&sample==0&&prior==0)println("WINDOW variant="+variant+" raw=20 sample=0 lower="+lo+" upper="+hi+" F020B.5="+(inside?1:0));windowCases++;cases++;}finally{e.dispose();}}}
        println("WINDOW_COMPOSITION "+windowCases+" passed; full recipe forces inclusive 0..255 window flag true on valid normalized inputs");
        int countCases=0;for(int variant=0;variant<3;variant++)for(int gates=0;gates<8;gates++)for(int count:new int[]{0,2,3})for(int prior=0;prior<2;prior++)for(int latch:new int[]{0,3}){EmulatorHelper e=fresh(variant);try{require((by(e,0xb1d38)&1)==0,"factory selector changed");int raw=0x45|((gates&1)<<7)|(((gates>>1)&1)<<5);by(e,0xf02d8,raw);word(e,0xf3078,(gates>>2)&1);by(e,0xf402b,255);output(e,0x3c8b2,count,prior,latch,gates!=0,255,raw);countCases++;}finally{e.dispose();}}
        println("FACTORY_COMPOSITION "+countCases+" passed; B1D38.0=0 bypasses changed thermal threshold, alternate gates reach counter and history RAM");
        int direct=0;for(int variant=0;variant<3;variant++)for(int thermal:new int[]{0,47,48,55,56,255}){EmulatorHelper e=fresh(variant);try{int raw=0x65;by(e,0xf02d8,raw);by(e,0xf402b,thermal);word(e,0xf3078,0);boolean active=thermal<by(e,0xb1d40);output(e,0x3c8be,0,0,0,active,thermal,raw);direct++;}finally{e.dispose();}}
        for(int variant=0;variant<3;variant++)for(int override=0;override<2;override++){EmulatorHelper e=fresh(variant);try{int raw=override==0?0xc5:0x45;by(e,0xf02d8,raw);by(e,0xf402b,255);word(e,0xf3078,override==1?1:0);output(e,0x3c8be,0,0,0,true,255,raw);direct++;}finally{e.dispose();}}
        println("DIRECT_THERMAL_CONTROL "+direct+" passed; direct branch entry only, not selected by unchanged factory mode0");
        for(int variant=0;variant<3;variant++){EmulatorHelper e=fresh(variant);try{int count=0,flag=0,latch=0;for(int visit=0;visit<4;visit++){int raw=0x65;by(e,0xf02d8,raw);word(e,0xf3078,0);by(e,0xf402b,0);int[] next=output(e,0x3c8b2,count,flag,latch,true,0,raw);count=next[0];flag=next[1];latch=next[2];println("SEQUENCE variant="+variant+" visit="+(visit+1)+" count="+count+" FD52.0="+flag+" F40EB="+latch);}}finally{e.dispose();}}
        println("RESULT "+cases+" B120 DK2 application cases passed");
    }
    class Translate extends BreakCallBack{int a,b;Translate(int a,int b){this.a=a;this.b=b;}@Override public boolean pcodeCallback(PcodeOpRaw op){MemoryState s=emulate.getMemoryState();long off=(s.getValue(op.getInput(a))+(b>=0?s.getValue(op.getInput(b)):0))&65535;s.setValue(op.getOutput(),left>0?(page<<14)|(off&0x3fff):physical(off));return true;}}
}
