/* Primary checksum helper in additional 797 images; isolated execution only.
 * @category opencalib
 */
import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.memstate.MemoryState;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import java.util.Arrays;
public class Probe797Additional extends GhidraScript {
    private long entry;private int accumulator,pointer,count;private byte[] rom;private int cases=0,stockMatched=0,stockMismatch=0;
    private int word(byte[] b,int p){return (b[p]&255)|((b[p+1]&255)<<8);}
    private long dword(byte[] b,int p){return (word(b,p)|((long)word(b,p+2)<<16))&0xffffffffL;}
    private void put(byte[] b,int p,int v){b[p]=(byte)v;b[p+1]=(byte)(v>>8);}
    private void put32(byte[] b,int p,long v){put(b,p,(int)v);put(b,p+2,(int)(v>>16));}
    private class Translate extends BreakCallBack{private final EmulatorHelper e;private final int a,b;Translate(EmulatorHelper e,int a,int b){this.e=e;this.a=a;this.b=b;}@Override public boolean pcodeCallback(PcodeOpRaw op){MemoryState s=emulate.getMemoryState();long off=(s.getValue(op.getInput(a))+(b<0?0:s.getValue(op.getInput(b))))&65535;long address=off;if(off<0xfe00){int page=word(e.readMemory(toAddr(0xfe00+2*(off>>14)),2),0)&0x3ff;address=((long)page<<14)|(off&0x3fff);}s.setValue(op.getOutput(),address);return true;}}
    private long probe(int start,int groups,long initial,int dpp0)throws Exception{
        if(start<0 || start+4L*groups>rom.length || groups<0 || groups>4096 || (start&1)!=0 || (start&0x3fff)+4L*groups>0x4000)throw new Exception("invalid probe bounds");
        long expectedSum=initial;for(int p=start;p<start+groups*4;p+=2)expectedSum=(expectedSum+word(rom,p))&0xffffffffL;
        EmulatorHelper e=new EmulatorHelper(currentProgram);try{e.registerCallOtherCallback("GetPagedOffset",new Translate(e,1,-1));e.registerCallOtherCallback("segment",new Translate(e,2,-1));e.registerCallOtherCallback("c166_reg_offset_addr",new Translate(e,1,2));e.writeMemory(toAddr(0),rom);
            byte[] ram=new byte[0x8000];for(int p=0;p<ram.length;p++)ram[p]=(byte)(p*73+19);byte[] expected=ram.clone();
            put32(ram,accumulator-0x8000,initial);put32(ram,pointer-0x8000,start);put(ram,count-0x8000,groups);
            put32(expected,accumulator-0x8000,expectedSum);int low=((start&65535)+groups*4)&65535;int high=(start>>>16)+(low==0?1:0);put32(expected,pointer-0x8000,((long)high<<16)|low);put(expected,count-0x8000,groups);e.writeMemory(toAddr(0xf0000),ram);
            int[] dp={dpp0,0x2f,0x3c,3};for(int i=0;i<4;i++)e.writeMemory(toAddr(0xfe00+2*i),new byte[]{(byte)dp[i],(byte)(dp[i]>>8)});
            int[] guards={0,6,7,8,9,13,14,15};for(int r:guards)e.writeRegister("r"+r,0x1234+r*73);e.writeRegister(e.getPCRegister(),entry);byte[] romBefore=e.readMemory(toAddr(0),rom.length);int steps=0;
            while(e.getExecutionAddress().getOffset()!=entry+0x58 && steps++<40000){if(getInstructionAt(e.getExecutionAddress())==null)disassemble(e.getExecutionAddress());if(!e.step(monitor))throw new Exception(e.getLastError());}
            if(e.getExecutionAddress().getOffset()!=entry+0x58 || !Arrays.equals(expected,e.readMemory(toAddr(0xf0000),ram.length)))throw new Exception("native RAM/sum/pointer mismatch start="+Integer.toHexString(start));
            byte[] after=e.readMemory(toAddr(0),rom.length);for(int p=0;p<after.length;p++)if((p<0xfe00 || p>=0x10000) && after[p]!=romBefore[p])throw new Exception("ROM guard");
            for(int i=0;i<4;i++)if(word(e.readMemory(toAddr(0xfe00+2*i),2),0)!=dp[i])throw new Exception("DPP guard");for(int r:guards)if(e.readRegister("r"+r).intValue()!=0x1234+r*73)throw new Exception("GPR guard");cases++;return expectedSum;
        }finally{e.dispose();}
    }
    @Override public void run()throws Exception{
        String[] args=getScriptArgs();entry=Long.decode(args[0]);accumulator=Integer.decode(args[1]);pointer=Integer.decode(args[2]);count=Integer.decode(args[3]);rom=getBytes(toAddr(0),0xd0000);
        for(int i=0;i<48;i++){int p=0xb7800+16*i,start=(int)dword(rom,p),end=(int)dword(rom,p+4);for(int dp:new int[]{0,0x3ff}){long value=probe(start,(end-start+1)/4,0,dp);if(value==dword(rom,p+8))stockMatched++;else stockMismatch++;}}
        probe(0xc0000,0,0xfffffff0L,0x2e);probe(0xc8000,1,0xfffffff0L,0x3d);probe(0xa3ffc,1,0xfffffff0L,0x3ff);probe(0xc8000,4096,0xfffffff0L,0);
        println("RESULT "+cases+"/100 native-primary cases passed; stock matches="+stockMatched+" mismatches="+stockMismatch);
    }
}
