/* C166 manual MOV/MOVB C,V preservation and PSW bit/register alias checks.
 * Synthetic instructions only, temporary read-only-program memory block.
 * @category opencalib
 */
import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;

public class ProbeMoveFlags extends GhidraScript {
    @Override public void run() throws Exception {
        long base=0x110000;
        currentProgram.getMemory().createInitializedBlock("probe_move_flags",toAddr(base),0x100,(byte)0,monitor,false);
        setBytes(toAddr(base),new byte[]{(byte)0xf0,(byte)0xcd,(byte)0xf1,(byte)0xcd,0x6f,(byte)0x88,0x6e,(byte)0x88});
        disassemble(toAddr(base));int cases=0,failed=0;
        for(int byteMode=0;byteMode<2;byteMode++)for(int cv=0;cv<4;cv++){
            int[] inputs=byteMode==0?new int[]{0,1,0x7fff,0x8000,0xffff}:new int[]{0,1,0x7f,0x80,0xff};
            for(int input:inputs){
                EmulatorHelper e=new EmulatorHelper(currentProgram);
                try{
                    int prior=0xa5e0|((cv&1)<<1)|((cv>>1)<<2);
                    e.writeRegister("PSW",prior);e.writeRegister("r13",input);
                    // F1 CD moves RH6 (r13 low byte) into RL6 (r12 low byte).
                    if(byteMode!=0)e.writeRegister("r6",input<<8);
                    e.writeRegister(e.getPCRegister(),base+2*byteMode);
                    if(!e.step(monitor))throw new Exception(e.getLastError());
                    int sign=byteMode==0?0x8000:0x80;
                    int expected=prior|((input&sign)!=0?1:0)|(input==0?8:0)|(input==sign?16:0);
                    int actual=e.readRegister("PSW").intValue()&0xffff;
                    if(actual!=expected){failed++;println("MOVE_FAIL byte="+byteMode+" input="+input+" cv="+cv+" expected="+expected+" actual="+actual);}
                    cases++;
                }finally{e.dispose();}
            }
        }
        for(int set=0;set<2;set++){
            EmulatorHelper e=new EmulatorHelper(currentProgram);
            try{
                e.writeRegister("PSW",set==1?0:0xffff);
                e.writeRegister(e.getPCRegister(),base+(set==1?4:6));
                if(!e.step(monitor))throw new Exception(e.getLastError());
                int expected=set==1?0x40:0xffbf;
                if((e.readRegister("PSW").intValue()&0xffff)!=expected){failed++;println("PSW_ALIAS_FAIL set="+set);}
                cases++;
            }finally{e.dispose();}
        }
        println("RESULT "+(cases-failed)+"/"+cases+" move/PSW cases passed");
        if(failed!=0)throw new Exception("MOV/PSW model mismatch");
    }
}
