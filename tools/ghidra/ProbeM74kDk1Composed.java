/* Composed stock instruction execution, explicit bounded CALLS/RETS bridges.
 * Injected entry RAM/register state; no interrupts, hardware stack or engine.
 * @category opencalib
 */
import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.memstate.MemoryState;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import ghidra.program.model.listing.Instruction;
import java.util.*;
import java.nio.file.*;

public class ProbeM74kDk1Composed extends GhidraScript {
    private EmulatorHelper active;
    private int left; private long page; private int calls, steps;
    private long writer, thirdEntry; private int[][] patches; private int[] originalCurve;
    private void word(EmulatorHelper e,long a,int v){e.writeMemory(toAddr(a),new byte[]{(byte)v,(byte)(v>>8)});}
    private int word(EmulatorHelper e,long a){byte[] b=e.readMemory(toAddr(a),2);return (b[0]&255)|((b[1]&255)<<8);}
    private int byteAt(long a)throws Exception{return getByte(toAddr(a))&255;}
    private EmulatorHelper fresh(int variant,int input,int load,int profile)throws Exception{
        left=0;page=0;calls=0;steps=0;
        EmulatorHelper e=new EmulatorHelper(currentProgram);active=e;
        e.registerCallOtherCallback("c166_switch_load",new SwitchLoad());
        e.registerCallOtherCallback("GetPagedOffset",new Translate(1,-1));
        e.registerCallOtherCallback("segment",new Translate(2,-1));
        e.registerCallOtherCallback("c166_reg_offset_addr",new Translate(1,2));
        e.writeMemory(toAddr(0xf0000),new byte[0x8000]);
        e.writeMemory(toAddr(0xa000),new byte[0x400]);
        for(int a=0xfd00;a<0xfe00;a+=2)word(e,a,0);
        if(variant>0)for(int[] p:patches)e.writeMemory(toAddr(p[0]),new byte[]{(byte)p[2]});
        if(variant==3)for(long a:new long[]{0x770e6,0x770e7,0x770e8})e.writeMemory(toAddr(a),new byte[]{50});
        if(variant==2){e.writeMemory(toAddr(0x71978),new byte[16]);e.writeMemory(toAddr(0x71971),new byte[]{41});}
        for(int r=0;r<16;r++)e.writeRegister("r"+r,0);
        e.writeRegister("PSW",0);e.writeRegister("r0",0xa000);
        e.writeRegister("r6",load);e.writeRegister("r12",load);
        word(e,0xf406c,0x5a5a);word(e,0xfd00,0);
        // Execute the actual source selector/writer, then enter the later
        // permission procedure with its independently injected entry r12.
        e.writeRegister(e.getPCRegister(),writer);runTo(e,writer+40);
        if(word(e,0xf4068)!=load)throw new Exception("source composition mismatch");
        e.writeRegister("r12",0);
        word(e,0xf402a,input);word(e,0xf4062,6188);word(e,0xf403b,0);
        word(e,0xf400a,128);word(e,0xfd06,0x8000);word(e,0xfd08,0x20);
        word(e,0xfd00,(profile&1)<<7);word(e,0xfdb8,((profile>>1)&1)<<2);
        word(e,0xfdb6,0x8000);word(e,0xfd04,0xa558);word(e,0xfd1a,0x5aa1);
        word(e,0xa348,0xffff);word(e,0xa34a,0xffff);word(e,0xa34c,0xff);
        word(e,0xa34e,0xff);e.writeRegister(e.getPCRegister(),0x444c4);
        return e;
    }
    private void runTo(EmulatorHelper e,long stop)throws Exception{
        ArrayDeque<Long> returns=new ArrayDeque<>();
        while(e.getExecutionAddress().getOffset()!=stop){
            if(++steps>6000)throw new Exception("step limit");
            long pc=e.getExecutionAddress().getOffset();
            Instruction ins=getInstructionAt(toAddr(pc));
            if(ins==null){disassemble(toAddr(pc));ins=getInstructionAt(toAddr(pc));}
            if(ins==null)throw new Exception("decode "+Long.toHexString(pc));
            byte[] b=ins.getBytes();String m=ins.getMnemonicString().toLowerCase();
            if(m.equals("calls")){
                long target=((b[1]&255)<<16)|(b[2]&255)|((b[3]&255)<<8);
                boolean allowed=(pc==0x444f0||pc==0x4454e||pc==0x44582||pc==0x446d8||pc==0x4473a||pc==thirdEntry+16);
                if(!allowed||!returns.isEmpty())throw new Exception("unexpected CALLS "+ins);
                if(left!=0)throw new Exception("EXTP active at CALLS");
                returns.push(pc+4);calls++;e.writeRegister(e.getPCRegister(),target);continue;
            }
            if(m.equals("rets")){
                if(returns.isEmpty())throw new Exception("unexpected RETS");
                e.writeRegister(e.getPCRegister(),returns.pop());continue;
            }
            if(ins.getFlowType().isCall()||ins.getFlowType().isComputed())throw new Exception("unexpected flow "+ins);
            boolean extp=m.equals("extp");
            if(extp){
                if((b[0]&255)==0xdc)page=e.readRegister("r"+(b[1]&15)).longValue()&1023;
                else if((b[0]&255)==0xd7&&b.length==4)page=(b[2]&255)|((b[3]&255)<<8);
                else throw new Exception("unexpected EXTP");
                if(page!=0xf&&page!=0x11&&page!=0x1c&&page!=0x1d&&page!=0x3c&&page!=0x3d)throw new Exception("unknown page "+page);
                left=((b[1]>>4)&3)+1;
            }
            if(!e.step(monitor))throw new Exception(e.getLastError()+" at "+ins);
            if(!extp&&left>0)left--;
        }
        if(!returns.isEmpty())throw new Exception("unfinished call bridge");
    }
    @Override public void run()throws Exception{
        String[] args=getScriptArgs();writer=Long.decode(args[0]);thirdEntry=Long.decode(args[3]);
        List<int[]> p=new ArrayList<>();
        for(String line:Files.readAllLines(Paths.get(args[1]))){String[] a=line.split(" ");p.add(new int[]{Integer.parseInt(a[0],16),Integer.parseInt(a[1],16),Integer.parseInt(a[2],16)});}
        patches=p.toArray(new int[0][]);originalCurve=new int[256];
        for(String line:Files.readAllLines(Paths.get(args[2]))){String[] a=line.split(" ");originalCurve[Integer.parseInt(a[0])]=Integer.parseInt(a[1]);}
        if(args.length>4&&args[4].equals("followup")){followup();return;}
        int cases=0;int[] enabled=new int[4];
        String[] names={"stock","original_recipe","research_zero_curve_axis_restored","control_original_thermal_thresholds_restored"};
        int[] loads={0,1,420,421,2560,2561,65535};
        for(int variant=0;variant<4;variant++)for(int input=0;input<256;input++)for(int load:loads)for(int profile=0;profile<4;profile++){
            EmulatorHelper e=fresh(variant,input,load,profile);
            try{
                runTo(e,0x4483a);
                int upper=variant==0?2700:(variant==1||variant==3)?originalCurve[input]:0;
                int lower=variant==0?420:0;
                int threshold=e.readMemory(toAddr(0x770e6),1)[0]&255;
                int hysteresis=e.readMemory(toAddr(0x770e5),1)[0]&255;
                boolean eligible=input>=Math.min(255,threshold+hysteresis)||(input>threshold&&profile==0);
                boolean expected=eligible&&load>lower&&load<=upper;
                boolean actual=(word(e,0xfd04)&2)!=0;
                if(actual!=expected)throw new Exception("permission mismatch variant="+variant+" input="+input+" load="+load+" actual="+actual+" expected="+expected+" r8="+e.readRegister("r8").toString(16)+" FD="+Integer.toHexString(word(e,0xfdb6)));
                if(word(e,0xf4068)!=load || word(e,0xfd04)!=(0xa558|(actual?2:0)) || word(e,0xfd1a)!=(0x5aa1|(actual?4:0)))throw new Exception("output/guard mismatch");
                if(calls!=5)throw new Exception("expected five real callee bodies");
                if(actual)enabled[variant]++;
                if(input==125&&load==1&&profile==0)println("WITNESS variant="+names[variant]+" input=125 load=1 FD04="+Integer.toHexString(word(e,0xfd04))+" calls="+calls+" steps="+steps);
                cases++;
            }finally{e.dispose();}
        }
        println("RESULT cases="+cases+" stock_enabled="+enabled[0]+" original_enabled="+enabled[1]+" research_enabled="+enabled[2]+" restored_threshold_control_enabled="+enabled[3]+" PASS");
    }
    private void followup()throws Exception{
        int sources=0, learning=0, mutations=0;
        for(int option=0;option<2;option++)for(int flag=0;flag<2;flag++)for(int src:new int[]{0xffff,0x1234}){
            EmulatorHelper e=fresh(0,125,1,0);
            try{
                e.writeMemory(toAddr(0x773fa),new byte[]{(byte)option});
                word(e,0xfd00,flag<<6);word(e,0xf406c,src);
                e.writeRegister("r6",0x1111);e.writeRegister("r12",0x2222);
                left=0;e.writeRegister(e.getPCRegister(),writer-14);runTo(e,writer+40);
                int expected=src!=0xffff?src:option==0?0x1111:flag==0?0x2222:0xffff;
                if(word(e,0xf4068)!=expected)throw new Exception("full source guard mismatch");
                println("SOURCE option="+option+" FD00_6="+flag+" F406C="+Integer.toHexString(src)+" F4068="+Integer.toHexString(expected)+" PASS");
                sources++;
            }finally{e.dispose();}
        }
        for(int variant=0;variant<4;variant++)for(int load:new int[]{1,421}){
            EmulatorHelper e=fresh(variant,125,load,0);
            try{
                runTo(e,0x4483a);boolean permission=(word(e,0xfd04)&2)!=0;
                // Entry r8 is local to this other procedure. Preserve produced
                // FD04; inject unrelated learning entry gates as permissive.
                e.writeRegister("r8",0);word(e,0xfd16,0);word(e,0xfd18,0);
                word(e,0xf4132,0);word(e,0xfd6e,0xa155);
                left=0;e.writeRegister(e.getPCRegister(),thirdEntry);runTo(e,thirdEntry+72);
                if(((word(e,0xfd6e)&0x800)!=0)!=permission)throw new Exception("composed learning gate mismatch");
                if((word(e,0xfd6e)&~0x800)!=(0xa155&~0x800))throw new Exception("learning flag guard");
                println("LEARNING variant="+variant+" load="+load+" permission="+permission+" FD6E_11="+permission+" calls="+calls+" PASS");
                learning++;
            }finally{e.dispose();}
        }
        for(int mode=0;mode<3;mode++){
            int variant=mode==0?1:2;
            EmulatorHelper e=fresh(variant,mode==2?255:125,mode==2?0:1,0);
            try{
                runTo(e,0x4450c);
                if(mode==2)word(e,0xf4068,1);else word(e,0xf402a,255);
                runTo(e,0x4483a);
                boolean actual=(word(e,0xfd04)&2)!=0;
                boolean expected=mode!=1;
                if(actual!=expected)throw new Exception("synthetic mutation control mismatch "+mode);
                println("SYNTHETIC_MUTATION mode="+mode+" variant="+variant+" permission="+actual+" not_runtime_interrupt_proof PASS");
                mutations++;
            }finally{e.dispose();}
        }
        println("FOLLOWUP sources="+sources+" learning="+learning+" mutations="+mutations+" PASS");
    }
    private class SwitchLoad extends BreakCallBack{
        @Override public boolean pcodeCallback(PcodeOpRaw op){
            try{
                long pc=active.getExecutionAddress().getOffset();
                byte[] code=getInstructionAt(toAddr(pc)).getBytes();
                if((pc!=0x2ff56&&pc!=0x2ff12)||code.length!=2||(code[0]&255)!=0xa8||(code[1]&255)!=0x44||left<=0)
                    throw new IllegalStateException("unexpected special MOV load at "+Long.toHexString(pc));
                byte[] following=getBytes(toAddr(pc+2),4);
                if(!Arrays.equals(following,new byte[]{(byte)0xf0,0x7a,0x40,0x4e}))
                    throw new IllegalStateException("MOV flags may be consumed before CMP");
                MemoryState state=emulate.getMemoryState();
                long off=state.getValue(op.getInput(1))&65535;
                long physical=(page<<14)|(off&0x3fff);
                if(physical>=0x90000)throw new IllegalStateException("special MOV outside ROM");
                byte[] value=active.readMemory(toAddr(physical),2);
                state.setValue(op.getOutput(),(value[0]&255)|((value[1]&255)<<8));
                return true;
            }catch(Exception error){throw new IllegalStateException(error);}
        }
    }
    private class Translate extends BreakCallBack{
        private int a,b;Translate(int a,int b){this.a=a;this.b=b;}
        @Override public boolean pcodeCallback(PcodeOpRaw op){
            MemoryState s=emulate.getMemoryState();long off=(s.getValue(op.getInput(a))+(b<0?0:s.getValue(op.getInput(b))))&65535;
            long physical=off;
            if(left>0)physical=(page<<14)|(off&0x3fff);
            else if(!((off>=0xa000&&off<=0xa3ff)||off>=0xfd00))throw new IllegalStateException("unknown direct memory "+Long.toHexString(off));
            s.setValue(op.getOutput(),physical);return true;
        }
    }
}
