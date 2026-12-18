/* Offline 797 2D lookup, axis writers and argument-preserving callsite slices.
 * Native instructions execute in Ghidra with explicit CALLS/RETS bridges.
 * No hardware or whole caller execution claim.
 * @category opencalib
 */
import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.memstate.MemoryState;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.address.Address;
import java.util.*;
public class Probe797Maps2d extends GhidraScript {
    EmulatorHelper active;long page;int left,cases;String patch;ArrayDeque<Long> returns=new ArrayDeque<>();Map<Long,Long> calls=new HashMap<>();
    int u16(byte[] b,int i){return (b[i]&255)|((b[i+1]&255)<<8);}
    int word(EmulatorHelper e,long a){return u16(e.readMemory(toAddr(a),2),0);}
    void word(EmulatorHelper e,long a,int v){e.writeMemory(toAddr(a),new byte[]{(byte)v,(byte)(v>>8)});}
    int by(EmulatorHelper e,long a){return e.readMemory(toAddr(a),1)[0]&255;}
    void by(EmulatorHelper e,long a,int v){e.writeMemory(toAddr(a),new byte[]{(byte)v});}
    void bit(EmulatorHelper e,long a,int b,boolean v){word(e,a,(word(e,a)&~(1<<b))|(v?(1<<b):0));}
    void require(boolean v,String m)throws Exception{if(!v)throw new Exception(m);}
    long physical(long logical){if(logical>=0xfe00||(logical>=0x9fc0&&logical<=0xa020))return logical;int pg=word(active,0xfe00+2*(int)(logical>>14))&1023;return ((long)pg<<14)|(logical&0x3fff);}
    void runTo(EmulatorHelper e,long start,long stop)throws Exception{left=0;page=0;returns.clear();e.writeRegister(e.getPCRegister(),start);int steps=0;
        while(true){long pc=e.getExecutionAddress().getOffset();if(pc==stop&&returns.isEmpty())return;Instruction ins=getInstructionAt(toAddr(pc));if(ins==null){disassemble(toAddr(pc));ins=getInstructionAt(toAddr(pc));}require(ins!=null&&++steps<10000,"decode/steps");String mn=ins.getMnemonicString().toLowerCase();byte[] op=ins.getBytes();
            if(mn.equals("calls")){long target=((long)(op[1]&255)<<16)|u16(op,2);require(calls.containsKey(pc)&&calls.get(pc)==target,"unexpected CALL "+Long.toHexString(pc));require(left==0,"EXTP at CALL");returns.push(pc+4);e.writeRegister(e.getPCRegister(),target);continue;}
            if(mn.equals("rets")){require(!returns.isEmpty(),"unexpected RETS");e.writeRegister(e.getPCRegister(),returns.pop());continue;}
            boolean ext=mn.equals("extp");if(ext){if((op[0]&255)==0xdc)page=e.readRegister("r"+(op[1]&15)).longValue()&1023;else if((op[0]&255)==0xd7)page=(op[2]&255)|((op[3]&255)<<8);else throw new Exception("EXTP");require((page>=0x2c&&page<=0x2f)||page==0x3d,"page");left=((op[1]>>4)&3)+1;}if(!e.step(monitor))throw new Exception(e.getLastError());if(!ext&&left>0)left--;
        }
    }
    EmulatorHelper fresh(int variant)throws Exception{EmulatorHelper e=new EmulatorHelper(currentProgram);active=e;e.registerCallOtherCallback("GetPagedOffset",new Translate(1,-1));e.registerCallOtherCallback("segment",new Translate(2,-1));e.registerCallOtherCallback("c166_reg_offset_addr",new Translate(1,2));runTo(e,0x258,0x268);int[] expected={0x2e,0x2f,0x3c,3};for(int i=0;i<4;i++)require(word(e,0xfe00+2*i)==expected[i],"startup DPP");e.writeMemory(toAddr(0xf0000),new byte[0x8000]);e.writeMemory(toAddr(0xf800),new byte[256]);e.writeMemory(toAddr(0xfd00),new byte[256]);e.writeRegister("r0",0xa000);e.writeRegister("r9",4096);return e;}
    void guard(EmulatorHelper e,byte[] before,int[][] writes)throws Exception{byte[] expected=before.clone();for(int[] w:writes){int off=w[0]-0xf0000;expected[off]=(byte)w[1];if(w[2]==2)expected[off+1]=(byte)(w[1]>>8);}require(Arrays.equals(expected,e.readMemory(toAddr(0xf0000),0x8000)),"RAM window guard pc="+e.getExecutionAddress()+" firstdiff="+java.util.Arrays.mismatch(expected,e.readMemory(toAddr(0xf0000),0x8000)));}
    int axis(byte[] xs,int x){int n=xs.length;if(x<=(xs[0]&255))return 0;if(x>=(xs[n-1]&255))return (n-1)<<8;int hi=1;while((xs[hi]&255)<=x)hi++;return ((hi-1)<<8)|((x-(xs[hi-1]&255))*256/((xs[hi]&255)-(xs[hi-1]&255)));}
    int map(byte[] v,int row,int col){int r=row>>8,c=col>>8,rf=row&255,cf=col&255;int lo=v[r*16+c]&255;if(cf!=0)lo+=Math.floorDiv(((v[r*16+c+1]&255)-lo)*cf,256);if(rf==0)return lo;int hi=v[(r+1)*16+c]&255;if(cf!=0)hi+=Math.floorDiv(((v[(r+1)*16+c+1]&255)-hi)*cf,256);return lo+Math.floorDiv((hi-lo)*rf,256);}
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
        for(Instruction i:seen.values()){StringBuilder bytes=new StringBuilder();for(byte value:i.getBytes())bytes.append(String.format("%02x",value&255));println("CODE "+role+" "+Long.toHexString(i.getAddress().getOffset())+" "+bytes+" "+i);}
        println("FUNCTION "+role+" "+Long.toHexString(start)+" "+Long.toHexString(end)+" "+seen.size()+" "+returns.size());
    }
    public void run() throws Exception {
        String[] args=getScriptArgs();
        if(args[0].equals("measure")){for(int i=1;i<args.length;i+=2)measure(args[i],Long.decode(args[i+1]));println("RESULT measured CFG");return;}
        long ah=Long.decode(args[0]),lh=Long.decode(args[1]),writer=Long.decode(args[2]),consumer=Long.decode(args[3]),rowsAt=Long.decode(args[4]),colsAt=Long.decode(args[5]),values=Long.decode(args[6]);
        long rowInput=Long.decode(args[7]),colInput=Long.decode(args[8]),rowRam=Long.decode(args[9]),colRam=Long.decode(args[10]),output=Long.decode(args[11]);
        measure("axis",ah);measure("lookup",lh);
        calls.put(writer+20,ah);calls.put(writer+52,ah);calls.put(consumer+36,lh);
        byte[] rows=getBytes(toAddr(rowsAt+1),12),cols=getBytes(toAddr(colsAt+1),16),original=getBytes(toAddr(0),0xd0000);
        require((getByte(toAddr(rowsAt))&255)==12&&(getByte(toAddr(colsAt))&255)==16,"counts");
        int axisCases=0,composition=0;
        for(int input=0;input<256;input++){
            EmulatorHelper e=fresh(0);try{by(e,rowInput,input);by(e,colInput,255-input);byte[] before=e.readMemory(toAddr(0xf0000),0x8000);
                runTo(e,writer,writer+64);int ri=axis(rows,input),ci=axis(cols,255-input);
                guard(e,before,new int[][]{{(int)rowRam,ri,2},{(int)colRam,ci,2}});axisCases++;}finally{e.dispose();}
        }
        List<int[]> coordinates=new ArrayList<>();for(byte row:rows)for(byte col:cols)coordinates.add(new int[]{row&255,col&255});
        for(int r:new int[]{0,5,10})for(int c:new int[]{0,7,14})coordinates.add(new int[]{((rows[r]&255)+(rows[r+1]&255))/2,((cols[c]&255)+(cols[c+1]&255))/2});
        for(int[] xy:new int[][]{{0,0},{255,255},{0,255},{255,0}})coordinates.add(xy);
        for(int variant=0;variant<2;variant++)for(int[] xy:coordinates){
            EmulatorHelper e=fresh(0);try{byte[] matrix=getBytes(toAddr(values),192);if(variant==1){for(int i=0;i<matrix.length;i++)matrix[i]=(byte)(i*73+i/16*31+19);e.writeMemory(toAddr(values),matrix);}
                by(e,rowInput,xy[0]);by(e,colInput,xy[1]);byte[] before=e.readMemory(toAddr(0xf0000),0x8000),romBefore=e.readMemory(toAddr(0),0xd0000);
                byte[] stack=new byte[128];Arrays.fill(stack,(byte)0xa5);e.writeMemory(toAddr(0x9fc0),stack);
                int ri=axis(rows,xy[0]),ci=axis(cols,xy[1]),expected=map(matrix,ri,ci);
                runTo(e,writer,writer+64);runTo(e,consumer,consumer+54);
                guard(e,before,new int[][]{{(int)rowRam,ri,2},{(int)colRam,ci,2},{(int)output,expected*32,2}});
                require(e.readRegister("r0").intValue()==0xa000,"stack pointer");byte[] expectedStack=stack.clone();expectedStack[60]=(byte)ri;expectedStack[61]=(byte)(ri>>8);expectedStack[62]=(byte)ci;expectedStack[63]=(byte)(ci>>8);require(Arrays.equals(expectedStack,e.readMemory(toAddr(0x9fc0),128)),"stack guard");
                byte[] after=e.readMemory(toAddr(0),0xd0000);for(int p=0;p<after.length;p++)if((p<0x9fc0||p>=0xa040)&&(p<0xfe00||p>=0x10000))require(after[p]==romBefore[p],"ROM guard");
                int[] dp={0x2e,0x2f,0x3c,3};for(int i=0;i<4;i++)require(word(e,0xfe00+2*i)==dp[i],"DPP guard");composition++;
            }finally{e.dispose();}
        }
        require(Arrays.equals(original,getBytes(toAddr(0),0xd0000)),"source program unchanged");
        println("RESULT "+axisCases+" axis-writer cases; "+composition+" composition cases; source program unchanged");
    }
    class Translate extends BreakCallBack{int a,b;Translate(int a,int b){this.a=a;this.b=b;}@Override public boolean pcodeCallback(PcodeOpRaw op){MemoryState s=emulate.getMemoryState();long off=(s.getValue(op.getInput(a))+(b>=0?s.getValue(op.getInput(b)):0))&65535;s.setValue(op.getOutput(),left>0?(page<<14)|(off&0x3fff):physical(off));return true;}}
}
