/* Native slices for existing ST10 misfire/adsorber recipes. No ECU model.
 * @category opencalib
 */
import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.memstate.MemoryState;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import ghidra.program.model.listing.Instruction;
import java.util.*;

public class ProbeSt10AuxSets extends GhidraScript {
    long page;int left,cases;long[] a;String[] patches;
    int u16(byte[] b,int i){return (b[i]&255)|((b[i+1]&255)<<8);}
    int word(EmulatorHelper e,long at){return u16(e.readMemory(toAddr(at),2),0);}
    void word(EmulatorHelper e,long at,int v){e.writeMemory(toAddr(at),new byte[]{(byte)v,(byte)(v>>8)});}
    int set(int w,int b,boolean v){return (w&~(1<<b))|(v?(1<<b):0);}
    void bit(EmulatorHelper e,long at,int b,boolean v){word(e,at,set(word(e,at),b,v));}
    long far(byte[] b,int i){return ((long)u16(b,i+2)<<14)|(u16(b,i)&0x3fff);}
    void patch(EmulatorHelper e,int which){for(String p:patches[which].split(",")){String[] kv=p.split(":");e.writeMemory(toAddr(Long.parseLong(kv[0],16)),new byte[]{(byte)Integer.parseInt(kv[1],16)});}}
    EmulatorHelper fresh(){EmulatorHelper e=new EmulatorHelper(currentProgram);e.registerCallOtherCallback("GetPagedOffset",new Translate(1,-1));e.registerCallOtherCallback("segment",new Translate(2,-1));e.registerCallOtherCallback("c166_reg_offset_addr",new Translate(1,2));e.writeRegister("r0",0xa000);e.writeRegister("r6",0x1234);e.writeRegister("r7",0x5678);e.writeRegister("r8",0xa55a);e.writeRegister("r9",0x4321);e.writeRegister("r14",0);e.writeRegister("r15",65535);e.writeMemory(toAddr(0xfd00),new byte[256]);return e;}
    void runTo(EmulatorHelper e,long start,long stop)throws Exception{left=0;page=0;e.writeRegister(e.getPCRegister(),start);int steps=0;
        while(stop<0||e.getExecutionAddress().getOffset()!=stop){var pc=e.getExecutionAddress();Instruction ins=getInstructionAt(pc);if(ins==null){disassemble(pc);ins=getInstructionAt(pc);}if(ins==null||++steps>5000)throw new Exception("decode/steps "+pc);String mn=ins.getMnemonicString().toLowerCase();if(mn.equals("calls"))throw new Exception("unbridged CALL "+pc);if(mn.equals("rets")){if(stop<0)return;throw new Exception("unexpected RETS");}
            byte[] op=ins.getBytes();boolean ext=mn.equals("extp");if(ext){if((op[0]&255)==0xdc)page=e.readRegister("r"+(op[1]&15)).longValue()&1023;else if((op[0]&255)==0xd7)page=(op[2]&255)|((op[3]&255)<<8);else throw new Exception("EXTP");if(page>0x3d)throw new Exception("page");left=((op[1]>>4)&3)+1;}
            if(!e.step(monitor))throw new Exception(e.getLastError());if(!ext&&left>0)left--;
        }
    }
    void require(boolean v,String msg)throws Exception{if(!v)throw new Exception(msg);}
    void flags(EmulatorHelper e,byte[] before,int[][] edits)throws Exception{byte[] expected=before.clone();for(int[] ed:edits){int off=ed[0]-0xfd00;int w=set(u16(expected,off),ed[1],ed[2]!=0);expected[off]=(byte)w;expected[off+1]=(byte)(w>>8);}require(Arrays.equals(expected,e.readMemory(toAddr(0xfd00),256)),"flag guard "+e.getExecutionAddress());}
    @Override public void run()throws Exception{
        String[] args=getScriptArgs();a=new long[15];for(int i=0;i<a.length;i++)a[i]=Long.decode(args[i]);patches=new String[]{args[15],args[16]};
        // a: lowword, windowentry, extraUpper, arithmeticentry, joint,
        // descriptor, helper, mapcall, enableentry, counter1, thresholdgate,
        // extraSwitchEntry(0 absent), counter2, calibrationPage, tableValues.
        long jointCounter=u16(getBytes(toAddr(a[4]+82),2),0),reason=0xf4000|u16(getBytes(toAddr(a[4]+120),2),0);byte[] inhibitOp=getBytes(toAddr(a[4]+98),2);long inhibitWord=0xfd00+2*(inhibitOp[1]&255);int inhibitBit=(inhibitOp[0]&255)>>4;
        int lower=u16(getBytes(toAddr(a[0]),2),0),upper=u16(getBytes(toAddr(a[0]+2),2),0);Set<Integer> speeds=new TreeSet<>(Arrays.asList(0,65535));for(int t:new int[]{lower,upper})for(int d=-1;d<=1;d++)speeds.add(Math.max(0,Math.min(65535,t+d)));
        for(int variant=0;variant<2;variant++)for(int speed:speeds){
            EmulatorHelper e=fresh();try{if(variant==1)patch(e,0);word(e,0xf4062,speed);byte[] before=e.readMemory(toAddr(0xfd00),256);runTo(e,a[1],a[1]+56);boolean high=speed<(variant==0?upper:0),low=speed>(variant==0?lower:65535);int expected=set(set(0xa55a,14,high),15,low);require(e.readRegister("r8").intValue()==expected,"misfire bounds");flags(e,before,new int[][]{});cases++;
                // Locally permitting all other inputs; compare real window to joint result.
                int r8=set(set(set(expected,10,false),11,true),13,false);e.writeRegister("r8",r8);e.writeRegister("r12",2);e.writeRegister("r14",0);e.writeRegister("r15",65535);bit(e,0xfd1c,11,true);bit(e,0xfd44,10,true);bit(e,0xfd04,7,false);e.writeMemory(toAddr(0xf4016),new byte[]{(byte)255});word(e,0xf0456,0);word(e,jointCounter,5);e.writeMemory(toAddr(reason),new byte[]{0x54});before=e.readMemory(toAddr(0xfd00),256);
                runTo(e,a[4],a[4]+224);boolean inhibit=!(high&&low);flags(e,before,new int[][]{{(int)inhibitWord,inhibitBit,inhibit?1:0},{0xfd1c,12,inhibit?1:0}});require(word(e,jointCounter)==(inhibit?0:5),"misfire joint counter");int meta=(0x54&~0x83)|(low?0:1)|(high?0:2)|(inhibit?0:128);require((e.readMemory(toAddr(reason),1)[0]&255)==meta,"misfire reason byte");cases++;
            }finally{e.dispose();}
            e=fresh();try{if(variant==1)patch(e,0);e.writeRegister("r9",speed);runTo(e,a[2],a[2]+20);require(((e.readRegister("r8").intValue()>>14)&1)==(speed<(variant==0?upper:0)?1:0),"second upper consumer");cases++;}finally{e.dispose();}
            for(int flag=0;flag<2;flag++){e=fresh();try{if(variant==1)patch(e,0);word(e,0xf4062,speed);bit(e,0xfd10,4,flag!=0);e.writeRegister("r13",123);int alternate=u16(getBytes(toAddr((a[13]<<14)|0x66a),2),0);if(a[13]==0x1d)alternate=u16(getBytes(toAddr((a[13]<<14)|0x366a),2),0);runTo(e,a[3],a[3]+36);int expected=speed>(variant==0?lower:65535)&&speed<alternate&&flag==0?123:0;require(e.readRegister("r13").intValue()==expected,"arithmetic alternate consumer");cases++;}finally{e.dispose();}}
        }
        println("MISFIRE threshold and second-consumer paths passed; recipe inhibits tested joint for all boundary inputs");
        byte[] desc=getBytes(toAddr(a[5]),16);int nx=u16(desc,0),ny=u16(desc,6);require(nx==8&&ny==8,"map shape");long xp=far(desc,2),yp=far(desc,8),vp=far(desc,12);require(vp==a[14],"map values");byte[] xs=getBytes(toAddr(xp),16),ys=getBytes(toAddr(yp),16),stock=getBytes(toAddr(vp),64);int residual=0;
        for(int variant=0;variant<2;variant++)for(int x=0;x<8;x++)for(int y=0;y<8;y++){EmulatorHelper e=fresh();try{if(variant==1)patch(e,1);e.writeRegister("r12",a[5]&0x3fff);e.writeRegister("r13",a[5]>>14);e.writeRegister("r14",u16(xs,2*x));e.writeRegister("r15",u16(ys,2*y));byte[] before=e.readMemory(toAddr(0xfd00),256);byte[] guard=new byte[128];Arrays.fill(guard,(byte)0xa5);e.writeMemory(toAddr(0x9fc0),guard);runTo(e,a[6],-1);int actual=e.readRegister("r4").intValue()&255;int expected=e.readMemory(toAddr(vp+x*8+y),1)[0]&255;require(actual==expected,"map node "+x+","+y);require(e.readRegister("r0").intValue()==0xa000&&e.readRegister("r6").intValue()==0x1234&&e.readRegister("r7").intValue()==0x5678&&e.readRegister("r8").intValue()==0xa55a&&e.readRegister("r9").intValue()==0x4321,"map ABI");byte[] expectedGuard=guard.clone();for(int j=0;j<4;j++){int value=new int[]{0x1234,0x5678,0xa55a,0x4321}[j];expectedGuard[0x38+2*j]=(byte)value;expectedGuard[0x39+2*j]=(byte)(value>>8);}require(Arrays.equals(expectedGuard,e.readMemory(toAddr(0x9fc0),128)),"map stack guard");flags(e,before,new int[][]{});
            runTo(e,a[7]+28,a[7]+40);require(e.readRegister("r13").intValue()==actual*128,"map target consumer");if(variant==1&&actual!=0){residual++;println("ADSORBER_RESIDUAL node="+x+","+y+" input="+u16(xs,2*x)+","+u16(ys,2*y)+" value="+actual+" target="+(actual*128)+" address="+Long.toHexString(vp+x*8+y));}cases++;
        }finally{e.dispose();}}
        println("ADSORBER_MAP 128 node-to-target cases passed; recipe residual nodes="+residual);
        for(int variant=0;variant<2;variant++)for(int point=0;point<3;point++){EmulatorHelper e=fresh();try{if(variant==1)patch(e,1);int xx=point==1?u16(xs,6):(u16(xs,4)+u16(xs,6))/2;int yy=point==0?u16(ys,0):(u16(ys,0)+u16(ys,2))/2;e.writeRegister("r12",a[5]&0x3fff);e.writeRegister("r13",a[5]>>14);e.writeRegister("r14",xx);e.writeRegister("r15",yy);byte[] before=e.readMemory(toAddr(0xfd00),256);byte[] values=e.readMemory(toAddr(vp),64);int expected=mapModel(xs,ys,values,xx,yy);runTo(e,a[6],-1);int actual=e.readRegister("r4").intValue()&255;require(actual==expected,"map independent midpoint interpolation");flags(e,before,new int[][]{});runTo(e,a[7]+28,a[7]+40);require(e.readRegister("r13").intValue()==actual*128,"interior target");println("ADSORBER_INTERIOR variant="+variant+" input="+xx+","+yy+" result="+actual);cases++;}finally{e.dispose();}}

        // Master switch path including the FD0E.5 alternative to FD04.1.
        int tempThreshold=getBytes(toAddr((a[13]<<14)|(a[13]==0x18?0xfa:0x30fa)),1)[0]&255;
        for(int variant=0;variant<2;variant++)for(int profile=0;profile<8;profile++)for(int prior=0;prior<2;prior++){EmulatorHelper e=fresh();try{if(variant==1)patch(e,1);e.writeRegister("r13",2);e.writeRegister("r14",0);e.writeRegister("r15",65535);word(e,a[9],variant==1?0x1234:0);word(e,a[12],variant==1?0x5678:0);bit(e,0xfd5e,8,prior!=0);bit(e,0xfd00,14,true);bit(e,0xfd04,1,profile!=1);bit(e,0xfd0e,5,profile==1);bit(e,0xfd26,1,profile==2);bit(e,0xfd6e,11,profile==3);bit(e,0xfd6e,12,profile==3);bit(e,0xfd14,11,profile==5);bit(e,0xfd14,4,profile==6);if(profile==7){bit(e,0xfd04,1,false);bit(e,0xfd0e,5,false);}e.writeMemory(toAddr(0xf402a),new byte[]{(byte)(profile==4?Math.max(0,tempThreshold-1):255)});byte[] before=e.readMemory(toAddr(0xfd00),256);
            runTo(e,a[8],a[8]+140);boolean enabled=variant==0&&(profile==0||profile==1);flags(e,before,new int[][]{{0xfd5e,8,enabled?1:0}});require(word(e,a[9])==(enabled?1:0)&&word(e,a[12])==0,"adsorber switch counters");cases++;
        }finally{e.dispose();}}
        println("ADSORBER_SWITCH 32 cases passed; recipe switch clears tested normal and FD0E.5 alternative");
        // Threshold edits choose another pre-existing flag; they do not force zero here.
        long select=a[10];byte[] selectBytes=getBytes(toAddr(select+36),4);long selectWord=0xfd00+2*(selectBytes[1]&255);int selectBit=(selectBytes[3]&255)>>4;byte[] andBytes=getBytes(toAddr(select+46),4);long andWord=0xfd00+2*(andBytes[1]&255);int andBit=(andBytes[3]&255)>>4;
        int ta=getBytes(toAddr((a[13]<<14)|(a[13]==0x18?0xeb:0x30eb)),1)[0]&255,tb=getBytes(toAddr((a[13]<<14)|(a[13]==0x18?0xea:0x30ea)),1)[0]&255;
        for(int variant=0;variant<2;variant++)for(int input:new int[]{0,ta,Math.min(255,ta+1),255})for(int input2:new int[]{0,tb,Math.min(255,tb+1),255})for(int mask=0;mask<8;mask++){EmulatorHelper e=fresh();try{if(variant==1)patch(e,1);e.writeMemory(toAddr(0xf403b),new byte[]{(byte)input});e.writeMemory(toAddr(0xf402b),new byte[]{(byte)input2});bit(e,selectWord,selectBit,(mask&1)!=0);bit(e,andWord,andBit,(mask&2)!=0);bit(e,0xfd06,15,(mask&4)!=0);byte[] before=e.readMemory(toAddr(0xfd00),256);boolean useCurve=input>(variant==0?ta:255)&&input2>(variant==0?tb:(a[13]==0x18?255:tb));boolean selected=useCurve?(mask&1)!=0:(mask&4)!=0;boolean result=selected&&(mask&2)!=0;runTo(e,select,select+68);flags(e,before,new int[][]{{0xfd06,6,result?1:0}});require(((e.readRegister("r8").intValue()>>13)&1)==(result?1:0),"threshold selection");cases++;}finally{e.dispose();}}
        if(a[11]!=0)for(int variant=0;variant<2;variant++){EmulatorHelper e=fresh();try{if(variant==1)patch(e,1);byte[] before=e.readMemory(toAddr(0xfd00),256);runTo(e,a[11],a[11]+(variant==0?14:178));flags(e,before,new int[][]{});cases++;}finally{e.dispose();}}
        println("RESULT "+cases+" ST10 aux cases passed");
    }
    int blend(int lo,int hi,int x0,int x1,int x){return (lo*(x1-x)+hi*(x-x0))/(x1-x0);}
    int mapModel(byte[] xs,byte[] ys,byte[] v,int x,int y){int ix=1,iy=1;while(ix<7&&u16(xs,2*ix)<x)ix++;while(iy<7&&u16(ys,2*iy)<y)iy++;int low=blend(v[(ix-1)*8+iy-1]&255,v[(ix-1)*8+iy]&255,u16(ys,2*iy-2),u16(ys,2*iy),y),high=blend(v[ix*8+iy-1]&255,v[ix*8+iy]&255,u16(ys,2*iy-2),u16(ys,2*iy),y);return blend(low,high,u16(xs,2*ix-2),u16(xs,2*ix),x);}
    class Translate extends BreakCallBack{int x,y;Translate(int x,int y){this.x=x;this.y=y;}@Override public boolean pcodeCallback(PcodeOpRaw op){MemoryState st=emulate.getMemoryState();long off=(st.getValue(op.getInput(x))+(y>=0?st.getValue(op.getInput(y)):0))&65535;if(left<=0&&off<0xfe00&&!(off>=0x9f00&&off<0xb000))throw new IllegalStateException("unpaged "+Long.toHexString(off));st.setValue(op.getOutput(),left>0?(page<<14)|(off&0x3fff):off);return true;}}
}
