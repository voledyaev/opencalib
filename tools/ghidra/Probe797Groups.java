/* Primary checksum helper in additional 797 images; isolated execution only.
 * @category opencalib
 */
import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.memstate.MemoryState;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import java.util.Arrays;
import java.util.ArrayDeque;
import java.util.TreeMap;
import java.util.HashSet;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.address.Address;
public class Probe797Groups extends GhidraScript {
    private int extensionLeft=0;private long extensionPage=0;
    private long entry;private int accumulator,pointer,count;private byte[] rom;private int cases=0,stockMatched=0,stockMismatch=0;
    private int word(byte[] b,int p){return (b[p]&255)|((b[p+1]&255)<<8);}
    private long dword(byte[] b,int p){return (word(b,p)|((long)word(b,p+2)<<16))&0xffffffffL;}
    private void put(byte[] b,int p,int v){b[p]=(byte)v;b[p+1]=(byte)(v>>8);}
    private void put32(byte[] b,int p,long v){put(b,p,(int)v);put(b,p+2,(int)(v>>16));}
    private class Translate extends BreakCallBack{private final EmulatorHelper e;private final int a,b;Translate(EmulatorHelper e,int a,int b){this.e=e;this.a=a;this.b=b;}@Override public boolean pcodeCallback(PcodeOpRaw op){MemoryState s=emulate.getMemoryState();long off=(s.getValue(op.getInput(a))+(b<0?0:s.getValue(op.getInput(b))))&65535;long address=off;if(extensionLeft>0)address=(extensionPage<<14)|(off&0x3fff);else if(off<0xfe00){int page=word(e.readMemory(toAddr(0xfe00+2*(off>>14)),2),0)&0x3ff;address=((long)page<<14)|(off&0x3fff);}s.setValue(op.getOutput(),address);return true;}}
    private long probe(int start,int groups,long initial,int dpp0)throws Exception{
        if(start<0 || start+4L*groups>rom.length || groups<0 || groups>4096 || (start&1)!=0 || (start&0x3fff)+4L*groups>0x4000)throw new Exception("invalid probe bounds");
        long expectedSum=initial;for(int p=start;p<start+groups*4;p+=2)expectedSum=(expectedSum+word(rom,p))&0xffffffffL;
        extensionLeft=0;EmulatorHelper e=new EmulatorHelper(currentProgram);try{e.registerCallOtherCallback("GetPagedOffset",new Translate(e,1,-1));e.registerCallOtherCallback("segment",new Translate(e,2,-1));e.registerCallOtherCallback("c166_reg_offset_addr",new Translate(e,1,2));e.writeMemory(toAddr(0),rom);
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
    private void measure(String role,long start)throws Exception{
        ArrayDeque<Long> pending=new ArrayDeque<>();pending.add(start);TreeMap<Long,Instruction> seen=new TreeMap<>();long end=start;HashSet<Long> returns=new HashSet<>();
        while(!pending.isEmpty()){
            long pc=pending.remove();if(seen.containsKey(pc))continue;
            if(pc<start || pc>=start+0x1000)throw new Exception("function flow outside bound "+role+" "+Long.toHexString(pc));
            Address address=toAddr(pc);if(getInstructionAt(address)==null)disassemble(address);Instruction i=getInstructionAt(address);if(i==null)throw new Exception("function decode "+role);seen.put(pc,i);end=Math.max(end,pc+i.getLength());
            if(i.getMnemonicString().equalsIgnoreCase("rets")){returns.add(pc);continue;}
            Address[] flows=i.getFlows();if(i.getFlowType().isCall()){
                if(flows.length==0)throw new Exception("indirect call in measured caller");
                for(Address target:flows)println("FUNCTION_CALL "+role+" "+Long.toHexString(pc)+" "+Long.toHexString(target.getOffset()));
            }else{for(Address target:flows)pending.add(target.getOffset());if(i.getFlowType().isJump() && flows.length==0)throw new Exception("indirect jump in measured function");}
            Address fall=i.getFallThrough();if(fall!=null)pending.add(fall.getOffset());
        }
        if(returns.isEmpty())throw new Exception("no measured returns "+role);
        long expected=role.equals("helper")?entry+0x5a:role.equals("selector")?entry+0x148:entry-0x200;
        if(end!=expected)throw new Exception("measured boundary differs "+role+" end="+Long.toHexString(end)+" expected="+Long.toHexString(expected));
        for(Instruction i:seen.values()){StringBuilder bytes=new StringBuilder();for(byte value:i.getBytes())bytes.append(String.format("%02x",value&255));println("CODE "+role+" "+Long.toHexString(i.getAddress().getOffset())+" "+bytes+" "+i);}
        println("FUNCTION "+role+" "+Long.toHexString(start)+" "+Long.toHexString(end)+" "+seen.size()+" "+returns.size());
    }
    private int selectorCases()throws Exception{
        long selector=entry+0x5a;int indexVar=word(rom,(int)selector+6),outputVar=word(rom,(int)selector+0xe6);int cases=0;
        for(int index:new int[]{0,1,2,47})for(int flag:new int[]{0,1})for(int dp0:new int[]{0,0x3ff}){
            extensionLeft=0;EmulatorHelper e=new EmulatorHelper(currentProgram);try{
                e.registerCallOtherCallback("GetPagedOffset",new Translate(e,1,-1));e.registerCallOtherCallback("segment",new Translate(e,2,-1));e.registerCallOtherCallback("c166_reg_offset_addr",new Translate(e,1,2));e.writeMemory(toAddr(0),rom);
                byte[] ram=new byte[0x8000];for(int i=0;i<ram.length;i++)ram[i]=(byte)(i*73+19);put(ram,indexVar-0x8000,index);byte[] expected=ram.clone();put(expected,outputVar-0x8000,0x3800);put(expected,outputVar-0x8000+2,0x2d);e.writeMemory(toAddr(0xf0000),ram);
                int[] dp={dp0,0x2f,0x3c,3};for(int i=0;i<4;i++)e.writeMemory(toAddr(0xfe00+2*i),new byte[]{(byte)dp[i],(byte)(dp[i]>>8)});int sfr=(0xa55a&~0x400)|(flag<<10);e.writeMemory(toAddr(0xff12),new byte[]{(byte)sfr,(byte)(sfr>>8)});
                // The rejected-alternative and default branches end at different RETS; neither RETS is executed.
                e.writeRegister(e.getPCRegister(),selector);long expectedStop=flag==1 && index<2?selector+0xda:selector+0xec;int steps=0;
                while(e.getExecutionAddress().getOffset()!=expectedStop && steps++<100){if(getInstructionAt(e.getExecutionAddress())==null)disassemble(e.getExecutionAddress());Instruction i=getInstructionAt(e.getExecutionAddress());boolean prefix=i.getMnemonicString().equalsIgnoreCase("extp");if(prefix){byte[] raw=i.getBytes();if((raw[0]&255)==0xdc)extensionPage=e.readRegister("r"+(raw[1]&15)).longValue()&0x3ff;else if((raw[0]&255)==0xd7)extensionPage=word(raw,2);else throw new Exception("unknown selector EXTP");extensionLeft=((raw[1]>>4)&3)+1;}if(!e.step(monitor))throw new Exception(e.getLastError());if(!prefix && extensionLeft>0)extensionLeft--;}
                if(e.getExecutionAddress().getOffset()!=expectedStop || extensionLeft!=0 || !Arrays.equals(expected,e.readMemory(toAddr(0xf0000),ram.length)) || e.readRegister("r4").intValue()!=0x3800 || e.readRegister("r5").intValue()!=0x2d)throw new Exception("selector mismatch index="+index+" flag="+flag+" DPP0="+dp0);
                for(int i=0;i<4;i++)if(word(e.readMemory(toAddr(0xfe00+2*i),2),0)!=dp[i])throw new Exception("selector DPP guard");if(word(e.readMemory(toAddr(0xff12),2),0)!=sfr)throw new Exception("selector flag guard");cases++;
            }finally{e.dispose();}
        }
        return cases;
    }
    private long sumROM(byte[] bytes,int start,int length){long value=0;for(int p=start;p<start+length;p+=2)value=(value+word(bytes,p))&0xffffffffL;return value;}
    private int normalizedRepair()throws Exception{
        byte[] original=rom.clone();
        for(int index=0;index<48;index++){int offset=0xb7800+index*16;put32(rom,offset+8,0);put32(rom,offset+12,0xffffffffL);}
        long[] values=new long[48];
        for(int index=0;index<48;index++){int offset=0xb7800+index*16,start=(int)dword(rom,offset),end=(int)dword(rom,offset+4);values[index]=sumROM(rom,start,end-start+1);}
        for(int index=0;index<48;index++){int offset=0xb7800+index*16;put32(rom,offset+8,values[index]);put32(rom,offset+12,values[index]^0xffffffffL);}
        for(int p=0;p<rom.length;p++)if(rom[p]!=original[p] && !(p>=0xb7800 && p<0xb7b00 && (p-0xb7800)%16>=8))throw new Exception("repair changed non-checksum byte");
        int passed=0;
        for(int index=0;index<48;index++){
            int offset=0xb7800+index*16,start=(int)dword(rom,offset),end=(int)dword(rom,offset+4);
            long nativeValue=probe(start,(end-start+1)/4,0,0x3ff);
            if(nativeValue!=dword(rom,offset+8) || dword(rom,offset+12)!=(nativeValue^0xffffffffL))throw new Exception("native repaired checksum mismatch "+index);
            println("REPAIR_VALUE "+index+" "+Long.toHexString(dword(original,offset+8))+" "+Long.toHexString(nativeValue));passed++;
        }
        if(!Arrays.equals(original,getBytes(toAddr(0),0xd0000)))throw new Exception("repair changed source program");
        return passed;
    }
    @Override public void run()throws Exception{
        String[] args=getScriptArgs();entry=Long.decode(args[0]);accumulator=Integer.decode(args[1]);pointer=Integer.decode(args[2]);count=Integer.decode(args[3]);rom=getBytes(toAddr(0),0xd0000);measure("caller",entry-0x4a0);measure("helper",entry);measure("selector",entry+0x5a);if(args.length>4 && args[4].equals("measure-only")){println("RESULT measured 3 routine boundaries; no new native execution");return;}if(args.length>4 && args[4].equals("selector-only")){int n=selectorCases();println("RESULT "+n+"/16 native selectors passed; 3 routine boundaries measured");return;}
        for(int i=0;i<48;i++){int p=0xb7800+16*i,start=(int)dword(rom,p),end=(int)dword(rom,p+4);for(int dp:new int[]{0,0x3ff}){long value=probe(start,(end-start+1)/4,0,dp);if(value==dword(rom,p+8))stockMatched++;else stockMismatch++;}}
        probe(0xc0000,0,0xfffffff0L,0x2e);probe(0xc8000,1,0xfffffff0L,0x3d);probe(0xa3ffc,1,0xfffffff0L,0x3ff);probe(0xc8000,4096,0xfffffff0L,0);
        int selectors=selectorCases();int primaryCases=cases;int repaired=0;if(args.length>4 && args[4].equals("all-repair"))repaired=normalizedRepair();println("RESULT "+primaryCases+"/100 native-primary cases passed; stock matches="+stockMatched+" mismatches="+stockMismatch+"; "+selectors+"/16 native selectors passed"+(repaired>0?"; "+repaired+"/48 normalized repair native cases passed; source program unchanged":""));
    }
}
