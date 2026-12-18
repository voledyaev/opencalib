/* Continuous M73 DK1 permission function with explicit validated call bridges.
 * Native inputs and state are injected only before entry, never between slices.
 * @category opencalib
 */
import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.memstate.MemoryState;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import ghidra.program.model.listing.Instruction;
import java.util.*;

public class ProbeM73Dk1Composed extends GhidraScript {
    EmulatorHelper active;long specialLoad;long page;int left;Map<Long,Long> calls=new HashMap<>();ArrayDeque<Long> returns=new ArrayDeque<>();
    int u16(byte[] b,int i){return (b[i]&255)|((b[i+1]&255)<<8);}
    int word(EmulatorHelper e,long at){return u16(e.readMemory(toAddr(at),2),0);}
    void word(EmulatorHelper e,long at,int v){e.writeMemory(toAddr(at),new byte[]{(byte)v,(byte)(v>>8)});}
    int by(EmulatorHelper e,long at){return e.readMemory(toAddr(at),1)[0]&255;}
    void by(EmulatorHelper e,long at,int v){e.writeMemory(toAddr(at),new byte[]{(byte)v});}
    void bit(EmulatorHelper e,long at,int b,boolean v){int w=word(e,at);word(e,at,(w&~(1<<b))|(v?(1<<b):0));}
    long ref(long pc)throws Exception{byte[] b=getBytes(toAddr(pc),4);return (0xfd00+2*(b[1]&255))*16L+((b[3]&255)>>4);}
    void refBit(EmulatorHelper e,long r,boolean v){bit(e,r/16,(int)(r%16),v);}
    boolean refBit(EmulatorHelper e,long r){return (word(e,r/16)&(1<<(r%16)))!=0;}
    long far(byte[] b,int i){return ((long)u16(b,i+2)<<14)|(u16(b,i)&0x3fff);}
    boolean latch(int input,int base,int delta,boolean prior){int upper=Math.min(255,base+delta);return input>=upper?true:(input<=base?false:prior);}
    int curve(EmulatorHelper e,long desc,int input,int aw,int vw){byte[] d=e.readMemory(toAddr(desc),10);int n=u16(d,0);long xp=far(d,2),vp=far(d,6);int[] xs=new int[n],vs=new int[n];for(int i=0;i<n;i++){xs[i]=aw==1?by(e,xp+i):word(e,xp+2*i);vs[i]=vw==1?by(e,vp+i):word(e,vp+2*i);}int hi=0;while(hi<n-1&&xs[hi]<input)hi++;if(hi==0||input>=xs[n-1])return vs[hi];return (vs[hi-1]*(xs[hi]-input)+vs[hi]*(input-xs[hi-1]))/(xs[hi]-xs[hi-1]);}
    void require(boolean v,String message)throws Exception{if(!v)throw new Exception(message);}
    void execute(EmulatorHelper e,long entry,long end)throws Exception{left=0;page=0;returns.clear();e.writeRegister(e.getPCRegister(),entry);int steps=0;
        while(true){long pc=e.getExecutionAddress().getOffset();if(pc==end&&returns.isEmpty())return;Instruction ins=getInstructionAt(toAddr(pc));if(ins==null){disassemble(toAddr(pc));ins=getInstructionAt(toAddr(pc));}if(ins==null||++steps>10000)throw new Exception("decode/steps "+Long.toHexString(pc));String mn=ins.getMnemonicString().toLowerCase();byte[] op=ins.getBytes();
            if(mn.equals("calls")){long target=((long)(op[1]&255)<<16)|u16(op,2);require(calls.containsKey(pc)&&calls.get(pc)==target,"unexpected call target");returns.push(pc+4);e.writeRegister(e.getPCRegister(),target);continue;}
            if(mn.equals("rets")){require(!returns.isEmpty(),"unexpected top return");e.writeRegister(e.getPCRegister(),returns.pop());continue;}
            boolean ext=mn.equals("extp");if(ext){if((op[0]&255)==0xdc)page=e.readRegister("r"+(op[1]&15)).longValue()&1023;else if((op[0]&255)==0xd7)page=(op[2]&255)|((op[3]&255)<<8);else throw new Exception("EXTP");require(page<=0x3d,"page");left=((op[1]>>4)&3)+1;}
            if(!e.step(monitor))throw new Exception(e.getLastError());if(!ext&&left>0)left--;
        }
    }
    @Override public void run()throws Exception{
        String[] args=getScriptArgs();long entry=Long.decode(args[0]),end=Long.decode(args[1]),timer=Long.decode(args[2]);long[] desc=new long[5],consumer=new long[5];for(int i=0;i<5;i++){String[] row=args[3+i].split(":");desc[i]=Long.parseLong(row[0],16);consumer[i]=Long.parseLong(row[1],16);long call=Long.parseLong(row[2],16),helper=Long.parseLong(row[3],16);calls.put(call,helper);}
        specialLoad=calls.get(Long.parseLong(args[7].split(":")[2],16))+0x5e;String patches=args[8];long firstCounter=u16(getBytes(toAddr(consumer[1]+2),2),0),byteCounter=u16(getBytes(toAddr(consumer[2]+2),2),0),timerCounter=u16(getBytes(toAddr(consumer[3]+2),2),0),smallCounter=u16(getBytes(toAddr(consumer[2]+30),2),0),highCounter=u16(getBytes(toAddr(consumer[4]+22),2),0);
        long A=ref(timer),B=ref(timer+10),C=ref(timer+20),D=ref(timer+30),T=ref(timer+36),E=ref(timer+130),G=ref(timer+248+34);int cases=0,stockEnabled=0,recipeEnabled=0,controlEnabled=0;
        for(int variant=0;variant<3;variant++)for(int temp:new int[]{0,125,254,255})for(int sample:new int[]{0,1,2560,2561,2700,65535})for(int profile=0;profile<4;profile++)for(int state=0;state<2;state++){
            EmulatorHelper e=new EmulatorHelper(currentProgram);active=e;try{e.registerCallOtherCallback("c166_switch_load",new SwitchLoad());e.registerCallOtherCallback("GetPagedOffset",new Translate(1,-1));e.registerCallOtherCallback("segment",new Translate(2,-1));e.registerCallOtherCallback("c166_reg_offset_addr",new Translate(1,2));e.writeMemory(toAddr(0xfd00),new byte[256]);e.writeMemory(toAddr(0xf0000),new byte[0x8000]);byte[] stack=new byte[128];Arrays.fill(stack,(byte)0xa5);e.writeMemory(toAddr(0x9fc0),stack);e.writeRegister("r0",0xa000);e.writeRegister("r8",0x5aa5);
                if(variant>0)for(String p:patches.split(",")){String[] kv=p.split(":");by(e,Long.parseLong(kv[0],16),Integer.parseInt(kv[1],16));}
                if(variant==2)for(long at:new long[]{0x600e6,0x600e7,0x600e8})by(e,at,getByte(toAddr(at))&255);
                boolean z=profile==1,external=profile!=2,otherBlock=profile==3,prior=state!=0;int count=state==0?0:65535,bcount=state==0?0:255;
                by(e,0xf402a,temp);word(e,0xf4068,sample);word(e,0xf4062,1200);word(e,0xf4074,65535);by(e,0xf400a,128);by(e,0xf403b,0);by(e,0xf402b,0);word(e,0xf40ce,0);
                bit(e,0xfd00,7,z);bit(e,0xfd06,15,external);bit(e,0xfd08,5,true);bit(e,0xfd08,3,profile==1);bit(e,0xfd46,10,otherBlock);bit(e,0xfd04,1,prior);bit(e,0xfd1a,2,prior);refBit(e,C,profile==1);for(long r:new long[]{A,B,D,T,E,G})refBit(e,r,prior);
                word(e,firstCounter,count);word(e,timerCounter,count);by(e,byteCounter,bcount);by(e,smallCounter,bcount);by(e,highCounter,bcount);
                int[] values={curve(e,desc[0],temp,1,2),curve(e,desc[1],0,1,2),curve(e,desc[2],0,1,1),curve(e,desc[3],0,1,2),curve(e,desc[4],1200,2,2)};
                boolean firstFlag=(z&&1200>word(e,0x600e0)&&sample>word(e,0x600e2))||sample>values[0];boolean a=latch(temp,by(e,0x600e6),by(e,0x600e5),prior),b=latch(temp,by(e,0x600e8),by(e,0x600e5),prior),d=latch(temp,by(e,0x600e7),by(e,0x600e5),prior),c=profile==1;
                boolean t=external&&count>=values[3],timerPermission=t&&((((!z&&a)||(z&&b))&&!c)||(c&&d));boolean high=sample>values[4]&&bcount>=by(e,0x600ed);boolean oldD=external&&bcount>=values[2];boolean smooth=oldD&&timerPermission&&high;boolean g=count>=values[1];boolean expected=external&&smooth&&!firstFlag&&g&&!otherBlock;
                byte[] highRam=e.readMemory(toAddr(0xf0000),0x8000);int limit=by(e,0x600e4)<<8;highRam[0x40ce]=(byte)limit;highRam[0x40cf]=(byte)(limit>>8);
                execute(e,entry,end);require(Arrays.equals(highRam,e.readMemory(toAddr(0xf0000),0x8000)),"high RAM guard");require(e.readRegister("r0").intValue()==0xa000&&e.readRegister("r8").intValue()==0x5aa5,"main ABI");byte[] after=e.readMemory(toAddr(0x9fc0),128);for(int i=0;i<128;i++)if(i<0x36||i>=0x40)require(after[i]==stack[i],"stack outside local stores");
                require(refBit(e,A)==a&&refBit(e,B)==b&&refBit(e,D)==d,"temperature latches");require(((word(e,0xfd0c)>>5)&1)==(firstFlag?1:0),"first threshold");require(refBit(e,T)==t&&refBit(e,E)==high&&refBit(e,G)==g,"counter gates");require(((word(e,0xfd0c)>>6)&1)==(timerPermission?1:0)&&((word(e,0xfd0c)>>3)&1)==(smooth?1:0),"permission composition");boolean actual=(word(e,0xfd04)&2)!=0;require(actual==expected&&((word(e,0xfd1a)&4)!=0)==expected,"final output");require(variant!=1||!actual,"full recipe output survived");
                require(word(e,firstCounter)==(count<values[1]?count+1:count),"first counter");require(word(e,timerCounter)==(!external?0:(count<values[3]?count+1:count)),"timer counter");require(by(e,byteCounter)==(!external?0:(bcount<values[2]?bcount+1:bcount)),"byte counter");require(by(e,smallCounter)==(!external?0:(bcount<by(e,0x600e9)?bcount+1:bcount)),"small counter");require(by(e,highCounter)==(sample<=values[4]?0:(bcount<by(e,0x600ed)?bcount+1:bcount)),"high counter");
                if(actual){if(variant==0)stockEnabled++;else if(variant==1)recipeEnabled++;else controlEnabled++;}if(state==1&&profile==0&&(temp==125||temp==255)&&(sample==0||sample==1||sample==2560))println("FULL variant="+variant+" temp="+temp+" sample="+sample+" firstFlag="+(firstFlag?1:0)+" timer="+(timerPermission?1:0)+" high="+(high?1:0)+" FD04.1="+(actual?1:0));cases++;
            }finally{e.dispose();}
        }
        require(stockEnabled>0,"positive stock control absent");require(recipeEnabled==0,"recipe output");require(controlEnabled>0,"thermal causal control absent");println("RESULT "+cases+" M73 DK1 composed cases passed; stockEnabled="+stockEnabled+" recipeEnabled="+recipeEnabled+" thermalControlEnabled="+controlEnabled);
    }
    class SwitchLoad extends BreakCallBack{@Override public boolean pcodeCallback(PcodeOpRaw op){try{long pc=active.getExecutionAddress().getOffset();require(pc==specialLoad&&left>0,"unexpected special MOV");require(Arrays.equals(getBytes(toAddr(pc),2),new byte[]{(byte)0xa8,0x22}),"special MOV opcode");require(Arrays.equals(getBytes(toAddr(pc+2),8),new byte[]{(byte)0xdc,0x41,(byte)0x98,(byte)0xdf,(byte)0xf0,(byte)0xce,0x20,(byte)0xcd}),"special MOV flags consumed before SUB");MemoryState st=emulate.getMemoryState();long off=st.getValue(op.getInput(1))&65535,physical=(page<<14)|(off&0x3fff);require(physical>=0x60000&&physical<0x68000,"special ROM access");st.setValue(op.getOutput(),word(active,physical));return true;}catch(Exception error){throw new IllegalStateException(error);}}}
    class Translate extends BreakCallBack{int x,y;Translate(int x,int y){this.x=x;this.y=y;}@Override public boolean pcodeCallback(PcodeOpRaw op){MemoryState st=emulate.getMemoryState();long off=(st.getValue(op.getInput(x))+(y>=0?st.getValue(op.getInput(y)):0))&65535;if(left<=0&&off<0xfe00&&!(off>=0x9f00&&off<0xb000))throw new IllegalStateException("unpaged "+Long.toHexString(off));st.setValue(op.getOutput(),left>0?(page<<14)|(off&0x3fff):off);return true;}}
}
