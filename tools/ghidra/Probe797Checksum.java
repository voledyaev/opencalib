/* Isolated B120EQ16 checksum helper execution. No CALL/RETS/hardware model.
 * @category opencalib
 */
import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.memstate.MemoryState;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import ghidra.program.model.listing.Instruction;
import java.util.Arrays;

public class Probe797Checksum extends GhidraScript {
    private byte[] stock;
    private int cases=0;
    private int word(byte[] b,int p){return (b[p]&255)|((b[p+1]&255)<<8);}
    private long dword(byte[] b,int p){return (word(b,p)|((long)word(b,p+2)<<16))&0xffffffffL;}
    private void put(byte[] b,int p,int v){b[p]=(byte)v;b[p+1]=(byte)(v>>8);}
    private void put32(byte[] b,int p,long v){put(b,p,(int)v);put(b,p+2,(int)(v>>16));}
    private long sum(byte[] rom,int start,int bytes,long initial){long value=initial;for(int p=start;p<start+bytes;p+=2)value=(value+word(rom,p))&0xffffffffL;return value;}
    private class Translate extends BreakCallBack {
        private final int a,b;private final EmulatorHelper e;
        Translate(EmulatorHelper e,int a,int b){this.e=e;this.a=a;this.b=b;}
        @Override public boolean pcodeCallback(PcodeOpRaw op){
            MemoryState s=emulate.getMemoryState();long off=(s.getValue(op.getInput(a))+(b<0?0:s.getValue(op.getInput(b))))&0xffff;
            long physical=off;
            if(off<0xfe00){int page=word(e.readMemory(toAddr(0xfe00+2*(off>>14)),2),0)&0x3ff;physical=((long)page<<14)|(off&0x3fff);}
            s.setValue(op.getOutput(),physical);return true;
        }
    }
    private void probe(byte[] rom,int start,int groups,long initial,int dpp0,String label)throws Exception{
        if(start<0 || start+4L*groups>rom.length || groups<0 || groups>4096 || (start&1)!=0 || (start&0x3fff)+4L*groups>0x4000)throw new Exception("invalid harness range "+label);
        EmulatorHelper e=new EmulatorHelper(currentProgram);
        try{
            e.registerCallOtherCallback("GetPagedOffset",new Translate(e,1,-1));
            e.registerCallOtherCallback("segment",new Translate(e,2,-1));
            e.registerCallOtherCallback("c166_reg_offset_addr",new Translate(e,1,2));
            e.writeMemory(toAddr(0),rom);
            byte[] ram=new byte[0x8000];for(int j=0;j<ram.length;j++)ram[j]=(byte)(j*73+19);byte[] expected=ram.clone();
            put32(ram,0x7bc,initial);put32(ram,0x7c2,start);put(ram,0x7ca,groups);
            put32(expected,0x7bc,sum(rom,start,groups*4,initial));
            // Native helper reconstructs low16, incrementing high16 when it is zero.
            int low=((start&0xffff)+groups*4)&0xffff;
            int high=(start>>>16)+(low==0?1:0);
            put32(expected,0x7c2,((long)high<<16)|low);put(expected,0x7ca,groups);
            e.writeMemory(toAddr(0xf0000),ram);
            int[] dpps={dpp0,0x2f,0x3c,3};for(int k=0;k<4;k++)e.writeMemory(toAddr(0xfe00+2*k),new byte[]{(byte)dpps[k],(byte)(dpps[k]>>8)});
            int[] guards={0,6,7,8,9,13,14,15};for(int r:guards)e.writeRegister("r"+r,0x1234+r*0x111);
            e.writeRegister(e.getPCRegister(),0x958f0);byte[] romBefore=e.readMemory(toAddr(0),rom.length);int steps=0;
            while(e.getExecutionAddress().getOffset()!=0x95948 && steps++<40000){
                if(getInstructionAt(e.getExecutionAddress())==null)disassemble(e.getExecutionAddress());
                Instruction instruction=getInstructionAt(e.getExecutionAddress());if(instruction==null || instruction.getMnemonicString().toLowerCase().startsWith("call") || instruction.getMnemonicString().equalsIgnoreCase("rets"))throw new Exception("unexpected instruction "+label);
                if(!e.step(monitor))throw new Exception(label+" "+e.getLastError());
            }
            if(e.getExecutionAddress().getOffset()!=0x95948)throw new Exception("step bound "+label);
            byte[] got=e.readMemory(toAddr(0xf0000),ram.length);
            if(!Arrays.equals(got,expected)){
                for(int p=0;p<got.length;p++)if(got[p]!=expected[p])throw new Exception(label+" RAM mismatch at "+Integer.toHexString(0xf0000+p)+" got="+(got[p]&255)+" expected="+(expected[p]&255));
            }
            byte[] romAfter=e.readMemory(toAddr(0),rom.length);for(int p=0;p<rom.length;p++)if((p<0xfe00 || p>=0x10000) && romAfter[p]!=romBefore[p])throw new Exception("ROM changed "+label+" at "+Integer.toHexString(p));
            for(int k=0;k<4;k++)if(word(e.readMemory(toAddr(0xfe00+2*k),2),0)!=dpps[k])throw new Exception("DPP changed "+label);
            for(int r:guards)if(e.readRegister("r"+r).intValue()!=(0x1234+r*0x111))throw new Exception("register changed "+label);
            cases++;
        }finally{e.dispose();}
    }
    @Override public void run()throws Exception{
        stock=getBytes(toAddr(0),0xd0000);
        // Stock blocks: native result is compared with an independent Java word sum,
        // while Python separately checks all table fields against file bytes.
        for(int i=0;i<48;i++)for(int dpp0:new int[]{0,0x3ff}){
            int p=0xb7800+16*i,start=(int)dword(stock,p),end=(int)dword(stock,p+4);
            probe(stock,start,(end-start+1)/4,0,dpp0,"stock "+i);
        }
        int synthetic=0;
        for(int groups:new int[]{0,1,2,3,16,4096})for(int pattern=0;pattern<3;pattern++)for(long initial:new long[]{0,0xffffL,0xfffffff0L})for(int dpp0:new int[]{0x2e,0x3d}){
            byte[] rom=stock.clone();for(int j=0;j<0x4000;j++)rom[0xc8000+j]=(byte)(pattern==0?0:pattern==1?255:j*73+19);
            probe(rom,0xc8000,groups,initial,dpp0,"synthetic "+synthetic++);
        }
        for(int start:new int[]{0xa3ffc,0xa3ff8,0xa3ff4})probe(stock,start,(0xa4000-start)/4,0xfffffff0L,0x2e,"page-end");
        probe(stock,0xc0000,0,0,0x3ff,"zero-count low16=0");
        byte[] mutated=stock.clone();
        for(int i=0;i<48;i++){
            int p=0xb7800+16*i,start=(int)dword(stock,p),end=(int)dword(stock,p+4);
            // Last byte belongs to each covered region, outside checksum descriptors.
            mutated[end]^=1;
            probe(mutated,start,(end-start+1)/4,0,0x2e,"mutated block "+i);
        }
        int mismatches=0;
        for(int i=0;i<48;i++){
            int p=0xb7800+16*i,start=(int)dword(mutated,p),end=(int)dword(mutated,p+4);
            if(sum(mutated,start,end-start+1,0)!=dword(mutated,p+8))mismatches++;
        }
        if(mismatches!=48)throw new Exception("mutation detection count "+mismatches);
        for(int i=0;i<48;i++){
            int p=0xb7800+16*i,start=(int)dword(mutated,p),end=(int)dword(mutated,p+4);
            long value=sum(mutated,start,end-start+1,0);put32(mutated,p+8,value);put32(mutated,p+12,value^0xffffffffL);
        }
        for(int i=0;i<48;i++){
            int p=0xb7800+16*i,start=(int)dword(mutated,p),end=(int)dword(mutated,p+4);
            long value=sum(mutated,start,end-start+1,0);
            if(value!=dword(mutated,p+8) || dword(mutated,p+12)!=(value^0xffffffffL))throw new Exception("repair mismatch "+i);
            probe(mutated,start,(end-start+1)/4,0,0x3ff,"repaired block "+i);
        }
        // Invalid stored pairs must be normalized before computing the self-covered block.
        byte[] corrupt=mutated.clone();
        for(int i=0;i<48;i++){int p=0xb7800+16*i;put32(corrupt,p+8,0x12345678L+i);put32(corrupt,p+12,0xdeadbeefL-i);}
        for(int i=0;i<48;i++){int p=0xb7800+16*i;put32(corrupt,p+8,0);put32(corrupt,p+12,0xffffffffL);}
        for(int i=0;i<48;i++){
            int p=0xb7800+16*i,start=(int)dword(corrupt,p),end=(int)dword(corrupt,p+4);
            long value=sum(corrupt,start,end-start+1,0);put32(corrupt,p+8,value);put32(corrupt,p+12,value^0xffffffffL);
        }
        if(!Arrays.equals(corrupt,mutated))throw new Exception("normalized repair differs from canonical repair");
        for(int i=0;i<48;i++){
            int p=0xb7800+16*i,start=(int)dword(corrupt,p),end=(int)dword(corrupt,p+4);
            probe(corrupt,start,(end-start+1)/4,0,0,"normalized repair block "+i);
        }
        println("RESULT "+cases+"/352 797-checksum-native cases passed; 48 mutated blocks detected and repaired; invalid pairs normalized");
    }
}
