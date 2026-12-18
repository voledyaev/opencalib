// Indexed record loads and the bounded seven-word copy, with injected selector and emulator-only markers.
// @category opencalib
import ghidra.app.emulator.EmulatorHelper;
import java.util.Arrays;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.pcoderaw.PcodeOpRaw;

public class Probe797AdjacentRecords extends Probe797Maps2d {
    private int byteReg(EmulatorHelper e,int operand) {
        int value=e.readRegister("r"+(operand/2)).intValue();
        return (value>>(8*(operand%2)))&255;
    }

    @Override public void run() throws Exception {
        String[] args=getScriptArgs();
        long base=Long.parseLong(args[1]), copy=Long.parseLong(args[2]), callee=Long.parseLong(args[3]);
        long indirect=Long.parseLong(args[4]);
        calls.put(copy+34,callee);
        int count=0;
        for(int variant=0;variant<2;variant++) for(int idx=0;idx<2;idx++) {
            EmulatorHelper e=fresh(0);
            try {
                e.registerCallOtherCallback("__nop",new BreakCallBack(){
                    @Override public boolean pcodeCallback(PcodeOpRaw op) {
                        long pc=e.getExecutionAddress().getOffset();
                        if(word(e,pc)!=0x00cc) throw new IllegalStateException("unexpected NOP opcode");
                        return true;
                    }
                });
                if(variant==1) {
                    byte[] markers=new byte[28];
                    for(int i=0;i<markers.length;i++) markers[i]=(byte)(0x51+37*i);
                    e.writeMemory(toAddr(base),markers);
                }
                long record=base+14*idx;
                for(int i=5;i<args.length;i++) {
                    int[] t=Arrays.stream(args[i].split(",")).mapToInt(Integer::parseInt).toArray();
                    e.writeRegister("r"+t[2],idx);
                    runTo(e,t[0],t[0]+18);
                    require(byteReg(e,t[3])==by(e,record+t[1]),"direct indexed record");
                    count++;
                }
                e.writeRegister("r6",idx);
                runTo(e,indirect,indirect+28);
                require(byteReg(e,8)==by(e,record+1),"register-indexed record");
                count++;
                long stack=0xd800, out=stack+38;
                byte[] sentinels=new byte[16];
                Arrays.fill(sentinels,(byte)0xcd);
                e.writeMemory(toAddr(out-1),sentinels);
                e.writeRegister("r0",stack);
                runTo(e,copy,copy+8);
                // Resume with the selected record number after the caller's lookup.
                // The selector's upstream domain is not inferred here.
                e.writeRegister("r3",idx);
                runTo(e,copy+14,copy+38);
                byte[] result=e.readMemory(toAddr(out),14);
                require(Arrays.equals(result,e.readMemory(toAddr(record),14)),
                        "copy idx="+idx+" data="+Arrays.toString(result));
                require(by(e,out-1)==0xcd && by(e,out+14)==0xcd,"copy width");
                require(e.readRegister("r0").intValue()==stack,"copy stack");
                count++;
            } finally {e.dispose();}
        }
        println("RECORDS "+args[0]+" "+count);
    }
}
