/* Native slices for existing ST10 misfire/adsorber recipes. No ECU model.
 * @category opencalib
 */
import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.memstate.MemoryState;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import ghidra.program.model.listing.Instruction;
import java.util.*;

public class Probe327Misfire extends GhidraScript {
    long page;int left,cases;long[] a;String[] patches;
    int u16(byte[] b,int i){return (b[i]&255)|((b[i+1]&255)<<8);}
    int word(EmulatorHelper e,long at){return u16(e.readMemory(toAddr(at),2),0);}
    void word(EmulatorHelper e,long at,int v){e.writeMemory(toAddr(at),new byte[]{(byte)v,(byte)(v>>8)});}
    int set(int w,int b,boolean v){return (w&~(1<<b))|(v?(1<<b):0);}
    void bit(EmulatorHelper e,long at,int b,boolean v){word(e,at,set(word(e,at),b,v));}
    long far(byte[] b,int i){return ((long)u16(b,i+2)<<14)|(u16(b,i)&0x3fff);}
    void patch(EmulatorHelper e,int which){for(String p:patches[which].split(",")){String[] kv=p.split(":");e.writeMemory(toAddr(Long.parseLong(kv[0],16)),new byte[]{(byte)Integer.parseInt(kv[1],16)});}}
    EmulatorHelper fresh(){EmulatorHelper e=new EmulatorHelper(currentProgram);e.registerCallOtherCallback("GetPagedOffset",new Translate(1,-1));e.registerCallOtherCallback("segment",new Translate(2,-1));e.registerCallOtherCallback("c166_reg_offset_addr",new Translate(1,2));e.writeRegister("r0",0xa000);e.writeRegister("r6",0x1234);e.writeRegister("r7",0x5678);e.writeRegister("r8",0xa55a);e.writeRegister("r9",0x4321);e.writeRegister("r14",0);e.writeRegister("r15",65535);e.writeMemory(toAddr(0xfd00),new byte[256]);return e;}
    void runTo(EmulatorHelper e,long start,long stop)throws Exception{left=0;page=0;e.writeRegister(e.getPCRegister(),start);int steps=0;
        while(stop<0||e.getExecutionAddress().getOffset()!=stop){var pc=e.getExecutionAddress();Instruction ins=getInstructionAt(pc);if(ins==null){disassemble(pc);ins=getInstructionAt(pc);}if(ins==null||++steps>5000)throw new Exception("decode/steps "+pc);String mn=ins.getMnemonicString().toLowerCase();if(mn.equals("calls"))throw new Exception("unbridged CALL "+pc);if(mn.equals("rets")){if(stop<0)return;throw new Exception("unexpected RETS");}
            byte[] op=ins.getBytes();boolean ext=mn.equals("extp");if(ext){if((op[0]&255)==0xdc)page=e.readRegister("r"+(op[1]&15)).longValue()&1023;else if((op[0]&255)==0xd7)page=(op[2]&255)|((op[3]&255)<<8);else throw new Exception("EXTP");if(page>0x3d)throw new Exception("page");left=((op[1]>>4)&3)+1;}
            if(!e.step(monitor))throw new Exception(e.getLastError());if(!ext&&left>0)left--;
        }
    }
    void require(boolean v,String msg)throws Exception{if(!v)throw new Exception(msg);}
    void flags(EmulatorHelper e,byte[] before,int[][] edits)throws Exception{byte[] expected=before.clone();for(int[] ed:edits){int off=ed[0]-0xfd00;int w=set(u16(expected,off),ed[1],ed[2]!=0);expected[off]=(byte)w;expected[off+1]=(byte)(w>>8);}require(Arrays.equals(expected,e.readMemory(toAddr(0xfd00),256)),"flag guard "+e.getExecutionAddress());}
    @Override public void run()throws Exception{
        long window=0x2c41c, upperConsumer=0x5006a, arithmetic=0x51112;
        require(u16(getBytes(toAddr(0x601e4),2),0)==600&&u16(getBytes(toAddr(0x601e6),2),0)==5500&&u16(getBytes(toAddr(0x6066a),2),0)==1800,"factory limits");
        java.util.Set<Integer> inputs=new java.util.TreeSet<>(java.util.Arrays.asList(0,599,600,601,1799,1800,1801,5499,5500,5501,65535));
        for(int variant=0;variant<4;variant++)for(int input:inputs){
            int lo=(variant&1)!=0?65535:600, hi=(variant&2)!=0?0:5500;
            EmulatorHelper e=fresh();try{
                word(e,0x601e4,lo);word(e,0x601e6,hi);word(e,0xf4062,input);
                byte[] before=e.readMemory(toAddr(0xfd00),256);runTo(e,window,window+56);
                require(e.readRegister("r8").intValue()==set(set(0xa55a,14,input<hi),15,input>lo),"window");flags(e,before,new int[][]{});cases++;
                // Explicit bridge preserves measured window bits; other local gates are injected.
                int r8=e.readRegister("r8").intValue();r8=set(set(set(r8,10,false),11,true),13,false);
                e.writeRegister("r8",r8);e.writeRegister("r12",2);e.writeRegister("r14",0);e.writeRegister("r15",65535);
                bit(e,0xfd1c,11,true);bit(e,0xfd44,10,true);bit(e,0xfd04,7,false);
                e.writeMemory(toAddr(0xf4016),new byte[]{(byte)255});word(e,0xf0456,0);word(e,0xa14a,5);
                e.writeMemory(toAddr(0xf48e4),new byte[]{0x54});before=e.readMemory(toAddr(0xfd00),256);
                runTo(e,0x2c546,0x2c626);boolean inhibit=!(input<hi&&input>lo);
                flags(e,before,new int[][]{{0xfd8e,5,inhibit?1:0},{0xfd1c,12,inhibit?1:0}});
                require(word(e,0xa14a)==(inhibit?0:5),"joint counter");
                int meta=(0x54&~0x83)|(input>lo?0:1)|(input<hi?0:2)|(inhibit?0:128);
                require((e.readMemory(toAddr(0xf48e4),1)[0]&255)==meta,"joint reason");cases++;
            }finally{e.dispose();}
            e=fresh();try{
                word(e,0x601e6,hi);e.writeRegister("r9",input);byte[] before=e.readMemory(toAddr(0xfd00),256);runTo(e,upperConsumer,upperConsumer+20);
                require(e.readRegister("r8").intValue()==set(0xa55a,14,input<hi),"second upper");flags(e,before,new int[][]{});cases++;
            }finally{e.dispose();}
            for(int flag=0;flag<2;flag++){e=fresh();try{
                word(e,0x601e4,lo);word(e,0xf4062,input);bit(e,0xfd10,4,flag!=0);e.writeRegister("r13",123);
                byte[] before=e.readMemory(toAddr(0xfd00),256);runTo(e,arithmetic,arithmetic+36);
                require(e.readRegister("r13").intValue()==(input>lo&&input<1800&&flag==0?123:0),"alternate upper arithmetic");flags(e,before,new int[][]{});cases++;
            }finally{e.dispose();}}
        }
        println("RESULT "+cases+" I327RC07 misfire threshold controls passed; stock plus isolated threshold controls, no recipe");
    }
    class Translate extends BreakCallBack{int x,y;Translate(int x,int y){this.x=x;this.y=y;}@Override public boolean pcodeCallback(PcodeOpRaw op){MemoryState st=emulate.getMemoryState();long off=(st.getValue(op.getInput(x))+(y>=0?st.getValue(op.getInput(y)):0))&65535;if(left<=0&&off<0xfe00&&!(off>=0x9f00&&off<0xb000))throw new IllegalStateException("unpaged "+Long.toHexString(off));st.setValue(op.getOutput(),left>0?(page<<14)|(off&0x3fff):off);return true;}}
}
