/* Isolated primary-checksum byte predicate, beginning after the prologue.
 * No prologue, full caller, return, stack or device execution.
 * @category opencalib
 */
import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.memstate.MemoryState;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import java.util.Arrays;
public class Gate797Additional extends GhidraScript {
    private int word(byte[] b,int p){return (b[p]&255)|((b[p+1]&255)<<8);}
    private void put(byte[] b,int p,int v){b[p]=(byte)v;b[p+1]=(byte)(v>>8);}
    private class Translate extends BreakCallBack{private EmulatorHelper e;private int a,b;Translate(EmulatorHelper e,int a,int b){this.e=e;this.a=a;this.b=b;}@Override public boolean pcodeCallback(PcodeOpRaw op){MemoryState s=emulate.getMemoryState();long off=(s.getValue(op.getInput(a))+(b<0?0:s.getValue(op.getInput(b))))&65535;long address=off;if(off<0xfe00){int page=word(e.readMemory(toAddr(0xfe00+2*(off>>14)),2),0)&0x3ff;address=((long)page<<14)|(off&0x3fff);}s.setValue(op.getOutput(),address);return true;}}
    @Override public void run()throws Exception{long entry=Long.decode(getScriptArgs()[0]);byte[] jump=getBytes(toAddr(entry+14),4);if((jump[0]&255)!=0xea || (jump[1]&255)!=0x20)throw new Exception("gate JMPA differs");long bypass=(entry&~65535L)|word(jump,2);int cases=0;
        for(int dp0:new int[]{0x2e,0x3d})for(int source:new int[]{0,0x55}){EmulatorHelper e=new EmulatorHelper(currentProgram);try{e.registerCallOtherCallback("GetPagedOffset",new Translate(e,1,-1));e.registerCallOtherCallback("segment",new Translate(e,2,-1));e.registerCallOtherCallback("c166_reg_offset_addr",new Translate(e,1,2));byte[] ram=new byte[0x8000];for(int p=0;p<ram.length;p++)ram[p]=(byte)(p*73+19);byte[] expected=ram.clone();if(dp0==0x3d){ram[0x4341]=(byte)source;expected[0x4341]=(byte)source;}e.writeMemory(toAddr(0xf0000),ram);if(dp0==0x2e)e.writeMemory(toAddr(0xb8341),new byte[]{(byte)source});int[] dpp={dp0,0x2f,0x3c,3};for(int p=0;p<4;p++)e.writeMemory(toAddr(0xfe00+2*p),new byte[]{(byte)dpp[p],0});e.writeRegister("r0",0xa000);e.writeRegister("r6",0x6666);e.writeRegister("r7",0x7777);e.writeRegister("r8",0x8888);e.writeRegister(e.getPCRegister(),entry+6);for(int step=0;step<3;step++){if(getInstructionAt(e.getExecutionAddress())==null)disassemble(e.getExecutionAddress());if(!e.step(monitor))throw new Exception(e.getLastError());}long stop=source==0x55?bypass:entry+18;if(e.getExecutionAddress().getOffset()!=stop || !Arrays.equals(expected,e.readMemory(toAddr(0xf0000),ram.length)) || e.readRegister("r0").intValue()!=0xa000)throw new Exception("predicate mismatch pc="+e.getExecutionAddress()+" expected="+Long.toHexString(stop)+" r0="+e.readRegister("r0")+" r4="+e.readRegister("r4"));for(int p=0;p<4;p++)if(word(e.readMemory(toAddr(0xfe00+2*p),2),0)!=dpp[p])throw new Exception("gate DPP guard");cases++;}finally{e.dispose();}}
        println("RESULT "+cases+"/4 primary-entry gates passed; logical0341==55 bypasses; runtime DPP context unverified");
    }
}
