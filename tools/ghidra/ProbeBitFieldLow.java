/* BFLDL word/flags checks against Infineon C166 instruction set, page53.
 * Synthetic instructions only; ordinary GPR and unprotected RAM bit operands.
 * @category opencalib
 */
import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;

public class ProbeBitFieldLow extends GhidraScript {
    private final int[][] pairs={{0,0},{0,255},{255,0},{255,255},{2,2},{0x55,0xaa}};
    private void check(long pc,int before,int mask,int data,int target,int prior)throws Exception{
        EmulatorHelper e=new EmulatorHelper(currentProgram);
        try{
            e.writeRegister(e.getPCRegister(),pc);e.writeRegister("PSW",prior);e.writeRegister("r5",before);
            e.writeMemory(toAddr(0xfd52),new byte[]{(byte)before,(byte)(before>>8)});
            if(!e.step(monitor))throw new Exception(e.getLastError());
            int expected=(before&0xff00)|((before&255)&(~mask&255))|data;
            byte[] mem=e.readMemory(toAddr(0xfd52),2);
            int actual=target==0?e.readRegister("r5").intValue():(mem[0]&255)|((mem[1]&255)<<8);
            int flags=(prior&~31)|(expected==0?8:0)|((expected&0x8000)!=0?1:0);
            if(actual!=expected || (e.readRegister("PSW").intValue()&65535)!=flags)throw new Exception("BFLDL word/flags mismatch before="+before+" mask="+mask+" data="+data+" target="+target+" actual="+actual+" expected="+expected+" psw="+e.readRegister("PSW")+" expected_flags="+flags);
        }finally{e.dispose();}
    }
    @Override public void run()throws Exception{
        long base=0x120000;int cases=0;
        currentProgram.getMemory().createInitializedBlock("probe_bfldl",toAddr(base),0x100,(byte)0,monitor,false);
        byte[] code=new byte[pairs.length*8];
        for(int i=0;i<pairs.length;i++)for(int target=0;target<2;target++){
            int at=i*8+target*4;code[at]=0x0a;code[at+1]=(byte)(target==0?0xf5:0x29);
            code[at+2]=(byte)pairs[i][1];code[at+3]=(byte)pairs[i][0];
        }
        setBytes(toAddr(base),code);disassemble(toAddr(base));
        for(int high:new int[]{0,0x8000})for(int low=0;low<256;low++)for(int prior:new int[]{0,65535}){
            check(base+4*8,high|low,2,2,0,prior);cases++;
        }
        for(int before:new int[]{0,1,255,256,0x8001,65535})for(int i=0;i<pairs.length;i++)for(int target=0;target<2;target++)for(int prior:new int[]{0,65535}){
            check(base+i*8+target*4,before,pairs[i][0],pairs[i][1],target,prior);cases++;
        }
        println("RESULT "+cases+"/1168 BFLDL cases passed");
    }
}
