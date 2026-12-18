// Measure paired lookup preparation, both RAM stores and the separate signed-window consumer.
// @category opencalib
import ghidra.app.emulator.EmulatorHelper;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.memstate.MemoryState;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import java.security.MessageDigest;
import java.util.*;

public class Probe797WordConsumers extends Probe797ExternalMixedGrid {
    private boolean external;
    @Override boolean allowedPage(long value) {
        return external ? super.allowedPage(value) : value>=0x2c && value<=0x2f;
    }
    @Override public void run() throws Exception {
        String[] args=getScriptArgs();
        long[] t=Arrays.stream(args[1].split(",")).mapToLong(Long::parseLong).toArray();
        long base=t[0], startup=t[1], first=t[2], second=t[3], entry=t[4];
        long row=t[8], col=t[9], lowCells=t[10], highCells=t[11];
        long x=t[12], y=t[13], low=t[14], high=t[15], check=t[16], dest=t[17];
        external=base!=0;
        byte[] bytes=getBytes(toAddr(base),external?0x80000:0xd0000);
        require(args[0].equals(HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes))),"ROM SHA");
        EmulatorHelper e=new EmulatorHelper(currentProgram);
        active=e;
        try {
            e.registerCallOtherCallback("GetPagedOffset",new Translate(1,-1));
            e.registerCallOtherCallback("segment",new Translate(2,-1));
            e.registerCallOtherCallback("c166_reg_offset_addr",new Translate(1,2));
            e.registerCallOtherCallback("c166_switch_load",new BreakCallBack(){
                @Override public boolean pcodeCallback(PcodeOpRaw op){
                    MemoryState state=emulate.getMemoryState();
                    long off=state.getValue(op.getInput(1))&65535;
                    long address=left>0 ? (page<<14)|(off&0x3fff) : physical(off);
                    state.setValue(op.getOutput(),word(e,address));
                    return true;
                }
            });
            runTo(e,startup,startup+16);
            long stack=external?0xe100:0xa000;
            e.writeRegister("r0",stack);
            calls.put(first,entry);
            calls.put(second,entry);
            int[] offsets=external?new int[]{18,42,70}:new int[]{14,34,56};
            for(int i=0;i<3;i++) calls.put(entry+offsets[i],t[5+i]);
            int gates=0, pairs=0;
            Map<Integer,Integer> lowRows=new TreeMap<>(), highRows=new TreeMap<>();
            for(int i=0;i<8;i++) {
                lowRows.put((int)(short)word(e,row+2*i),i);
                highRows.put((int)(short)word(e,t[18]+2*i),i);
            }
            Set<Integer> nodes=new TreeSet<>(lowRows.keySet());
            nodes.addAll(highRows.keySet());
            for(int input:nodes) for(int j=0;j<6;j++) {
                word(e,x,input);
                by(e,y,by(e,col+j));
                word(e,low,0xdef0);
                word(e,high,0xcafe);
                runTo(e,first-(external?60:16),second+(external?12:8));
                int lo=(short)word(e,low), hi=(short)word(e,high);
                require(lo<0 && 0<hi,"factory signed bounds at "+input+","+j+" values "+lo+","+hi);
                if(lowRows.containsKey(input))
                    require(lo==(short)word(e,lowCells+2*(6*lowRows.get(input)+j)),"low node");
                if(highRows.containsKey(input))
                    require(hi==(short)word(e,highCells+2*(6*highRows.get(input)+j)),"high node");
                pairs++;
                require((e.readRegister("r0").intValue()&65535)==stack,"restored stack");
                for(int candidate:new int[]{-32768,lo-1,lo,lo+1,0,hi-1,hi,hi+1,32767}){
                    candidate=(short)candidate;
                    e.writeRegister("r7",candidate&65535);
                    word(e,dest,0xabcd);
                    runTo(e,check,check+28);
                    int expected=(candidate<lo || candidate>hi)?candidate:0;
                    require((short)word(e,dest)==expected,"signed window at "+candidate+" limits "+lo+" "+hi);
                    gates++;
                }
            }
            println("WORD_GATE "+args[0]+" "+pairs+" "+gates);
        } finally {e.dispose();}
    }
}
