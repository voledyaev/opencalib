/* Native map-before-switch body plus explicitly reordered master-first control.
 * No peripheral model; only observed RAM/SFR storage. CALLS/RETS use PC bridges.
 * @category opencalib
 */
import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.memstate.MemoryState;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import ghidra.program.model.listing.Instruction;
import java.util.*;

public class ProbeM73AdsorberTransition extends GhidraScript{
    long page,entry,end,master,mapCall,mapHelper,leafCall,leaf,ramState,counter1,counter2,branchFlags;int left,mapCalls,leafCalls,observedTarget;ArrayDeque<Long> returns=new ArrayDeque<>();
    int u16(byte[] b,int i){return (b[i]&255)|((b[i+1]&255)<<8);}
    int word(EmulatorHelper e,long a){return u16(e.readMemory(toAddr(a),2),0);}
    void word(EmulatorHelper e,long a,int v){e.writeMemory(toAddr(a),new byte[]{(byte)v,(byte)(v>>8)});}
    void by(EmulatorHelper e,long a,int v){e.writeMemory(toAddr(a),new byte[]{(byte)v});}
    void bit(EmulatorHelper e,long a,int b,boolean v){int w=word(e,a);word(e,a,(w&~(1<<b))|(v?(1<<b):0));}
    void require(boolean v,String msg)throws Exception{if(!v)throw new Exception(msg);}
    void runTo(EmulatorHelper e,long start,long stop)throws Exception{left=0;page=0;returns.clear();e.writeRegister(e.getPCRegister(),start);int steps=0;
        while(true){long pc=e.getExecutionAddress().getOffset();if(pc==stop&&returns.isEmpty())return;Instruction ins=getInstructionAt(toAddr(pc));if(ins==null){disassemble(toAddr(pc));ins=getInstructionAt(toAddr(pc));}require(ins!=null&&++steps<10000,"decode/steps");String m=ins.getMnemonicString().toLowerCase();byte[] op=ins.getBytes();
            if(pc==mapCall+40)observedTarget=e.readRegister("r13").intValue()&65535;
            if(m.equals("calls")){long target=((long)(op[1]&255)<<16)|u16(op,2);require((pc==mapCall+24&&target==mapHelper)||(pc==leafCall&&target==leaf),"unexpected call "+Long.toHexString(pc)+" -> "+Long.toHexString(target));if(pc==mapCall+24)mapCalls++;else leafCalls++;returns.push(pc+4);e.writeRegister(e.getPCRegister(),target);continue;}
            if(m.equals("rets")){require(!returns.isEmpty(),"unexpected RETS");e.writeRegister(e.getPCRegister(),returns.pop());continue;}
            require(!m.equals("extr"),"peripheral EXTR branch outside selected storage-only profile");boolean ext=m.equals("extp");if(ext){if((op[0]&255)==0xdc)page=e.readRegister("r"+(op[1]&15)).longValue()&1023;else if((op[0]&255)==0xd7)page=(op[2]&255)|((op[3]&255)<<8);else throw new Exception("EXTP");require(page<=0x3d,"page");left=((op[1]>>4)&3)+1;}
            if(!e.step(monitor))throw new Exception(e.getLastError());if(!ext&&left>0)left--;
        }
    }
    @Override public void run()throws Exception{
        String[] args=getScriptArgs();entry=Long.decode(args[0]);master=Long.decode(args[1]);end=Long.decode(args[2]);mapCall=Long.decode(args[3]);mapHelper=Long.decode(args[4]);ramState=Long.decode(args[5]);counter1=Long.decode(args[6]);counter2=Long.decode(args[7]);leafCall=master-6;byte[] op=getBytes(toAddr(leafCall),4);require((op[0]&255)==0xda,"leaf CALL");leaf=((long)(op[1]&255)<<16)|u16(op,2);branchFlags=Long.decode(args[9]);
        long quantityAddress=Long.decode(args[10]),mirrorAddress=Long.decode(args[11]);int cases=0,firstRecipeResidual=0;String[] names={"stock","full_recipe","research_zero_65FBC","research_restore_85FBC"};
        for(int variant=0;variant<4;variant++)for(int order=0;order<2;order++)for(int prior=0;prior<2;prior++)for(int old:new int[]{0,2688})for(int alternative=0;alternative<2;alternative++){
            EmulatorHelper e=new EmulatorHelper(currentProgram);try{e.registerCallOtherCallback("GetPagedOffset",new Translate(1,-1));e.registerCallOtherCallback("segment",new Translate(2,-1));e.registerCallOtherCallback("c166_reg_offset_addr",new Translate(1,2));e.writeMemory(toAddr(0xfd00),new byte[256]);e.writeMemory(toAddr(0xf0000),new byte[0x8000]);
                if(variant>0)for(String patch:args[8].split(",")){String[] kv=patch.split(":");by(e,Long.parseLong(kv[0],16),Integer.parseInt(kv[1],16));}if(variant==2)by(e,0x65fbc,0);if(variant==3)by(e,0x85fbc,255);
                e.writeRegister("r0",0xa000);e.writeRegister("r6",0x1234);e.writeRegister("r7",0x5678);e.writeRegister("r8",0xa55a);e.writeRegister("r9",0x4321);word(e,ramState,old);word(e,counter1,0);word(e,counter2,0);word(e,0xf4068,960);word(e,0xf4062,1250);by(e,0xf402a,255);by(e,0xf403b,0);bit(e,0xfd5e,8,prior!=0);bit(e,0xfd04,1,alternative==0);bit(e,0xfd0e,5,alternative!=0);bit(e,0xfd00,14,true);
                // Prior branch state suppresses the separate peripheral EXTR mode
                // at zero; the selected nonzero path writes bare SFR storage only.
                int branchBit=getBytes(toAddr(master+148),4)[3]&15;bit(e,branchFlags,branchBit,true);
                boolean request=prior!=0;int smooth=old;
                for(int iteration=0;iteration<3;iteration++){
                    e.writeRegister("r13",65535);mapCalls=0;leafCalls=0;observedTarget=-1;byte[] beforeHigh=e.readMemory(toAddr(0xf0000),0x8000);byte[] stack=new byte[128];Arrays.fill(stack,(byte)0xa5);e.writeMemory(toAddr(0x9fc0),stack);
                    if(order==1){runTo(e,master,master+140);request=variant==0;}
                    int[] registers=new int[4];for(int i=0;i<4;i++)registers[i]=e.readRegister("r"+(6+i)).intValue();int target=request?(variant==2?0:21*128):0;int expected=smooth<target?Math.min(target,smooth+20):Math.max(target,smooth-256);
                    if(order==0)runTo(e,entry,end);else{runTo(e,entry,master);runTo(e,master+140,end);}
                    require(observedTarget==target,"map target transition");require(mapCalls==(request?1:0),"map call gating");require(word(e,ramState)==expected,"smoothed state");int quantized=expected>>7;require(word(e,quantityAddress)==quantized&&word(e,mirrorAddress)==quantized,"downstream RAM quantity");
                    int[] allowed={(int)(quantityAddress-0xf0000),(int)(mirrorAddress-0xf0000)};for(int off:allowed){beforeHigh[off]=(byte)quantized;beforeHigh[off+1]=(byte)(quantized>>8);}require(Arrays.equals(beforeHigh,e.readMemory(toAddr(0xf0000),0x8000)),"full RAM guard");
                    require(e.readRegister("r0").intValue()==0xa000,"stack ABI");for(int i=0;i<4;i++)require(e.readRegister("r"+(6+i)).intValue()==registers[i],"saved GPR ABI");byte[] afterStack=e.readMemory(toAddr(0x9fc0),128);for(int i=0;i<128;i++)if(i<0x30||i>=0x40)require(afterStack[i]==stack[i],"stack bounds");
                    boolean afterRequest=(word(e,0xfd5e)&256)!=0;require(afterRequest==(variant==0),"master output");require(word(e,counter1)==(variant==0?iteration+1:0)&&word(e,counter2)==0,"master counter transition");
                    if(leafCalls>0){require((word(e,0xfd5e)&64)==0,"unexpected peripheral enable branch");require(word(e,0xfe30)==((0x9897-quantized*153)&65535),"SFR storage arithmetic");}
                    if(variant==1&&order==0&&iteration==0&&prior==1&&old==0)firstRecipeResidual++;
                    if(alternative==0)println("TRANSITION variant="+names[variant]+" order="+(order==0?"native_map_before_master":"control_master_before_map")+" priorRequest="+prior+" initialState="+old+" iteration="+iteration+" target="+target+" state="+expected+" quantity="+quantized+" requestAfter="+(afterRequest?1:0)+" mapCalls="+mapCalls+" storageLeafCalls="+leafCalls);
                    request=afterRequest;smooth=expected;cases++;
                }
            }finally{e.dispose();}
        }
        require(firstRecipeResidual==2,"residual controls absent");println("RESULT "+cases+" M73 adsorber transition steps passed");
    }
    class Translate extends BreakCallBack{int x,y;Translate(int x,int y){this.x=x;this.y=y;}@Override public boolean pcodeCallback(PcodeOpRaw op){MemoryState st=emulate.getMemoryState();long off=(st.getValue(op.getInput(x))+(y>=0?st.getValue(op.getInput(y)):0))&65535;if(left<=0&&off<0xfe00&&!(off>=0x9f00&&off<0xb000))throw new IllegalStateException("unpaged "+Long.toHexString(off));st.setValue(op.getOutput(),left>0?(page<<14)|(off&0x3fff):off);return true;}}
}
