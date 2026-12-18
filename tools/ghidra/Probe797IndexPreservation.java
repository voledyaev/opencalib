// Static, bounded paths before a specific ROM data read. Unrecognized effects close the path.
// @category opencalib
import ghidra.app.script.GhidraScript;
import ghidra.app.util.PseudoDisassembler;
import ghidra.app.util.PseudoInstruction;
import ghidra.program.model.address.Address;
import ghidra.program.model.pcode.PcodeOp;
import java.util.*;

public class Probe797IndexPreservation extends GhidraScript {
    private PseudoDisassembler decoder;
    private Map<Long,PseudoInstruction> decoded=new HashMap<>();
    private long byteArrayStart, third, helper1, helper2;
    private boolean noAliasStores, allowStack;
    private PseudoInstruction ins(long pc){
        if(!decoded.containsKey(pc)){
            try{decoded.put(pc,decoder.disassemble(toAddr(pc)));}
            catch(Exception e){decoded.put(pc,null);}
        }
        return decoded.get(pc);
    }
    private boolean ordinary(PseudoInstruction i,long pc,boolean arrays) throws Exception{
        String mn=i.getMnemonicString().toLowerCase();
        if(i.getFlowType().isCall() || i.getFlowType().isComputed() || i.getFlowType().isTerminal())return false;
        byte[] b=i.getBytes();
        if(arrays && Set.of(84L,76L,68L,58L,50L).contains(third-pc) && (b[0]&255)==0xe4 && (b[1]&255)==0x85)
            return noAliasStores;
        // The condition on an ordinary disjoint data stack is explicit. Do not
        // silently treat the decrement-through-R0 store as a register write.
        if(pc>=helper1 && pc<helper1+96 && b.length==2 && (b[1]&255)==0xe6 &&
           ((b[0]&255)==0x5e || (b[0]&255)==0x5f))
            return mn.equals("bclr") || mn.equals("bset");
        if((b[0]&255)==0x88 && (b[1]&15)==0)return allowStack;
        if(mn.equals("push") || mn.equals("pop") || mn.startsWith("ext") || mn.equals("scxt"))return false;
        if(!(mn.startsWith("mov") || mn.startsWith("cmp") || i.getFlowType().isJump() ||
            Set.of("and","andb","or","orb","shr","shl","add","addb","sub","subb","xor","xorb","nop").contains(mn)))return false;
        if(!i.getFlowType().isJump() && !mn.startsWith("cmp") && !mn.equals("nop") &&
           !i.getDefaultOperandRepresentation(0).toLowerCase().matches("r([0-9]|1[0-5]|[lh][0-7])"))
            return false;
        for(PcodeOp op:i.getPcode())if(op.getOpcode()==PcodeOp.STORE)return false;
        for(Object out:i.getResultObjects())if(out instanceof Address)return false;
        return true;
    }
    // Find a path whose instructions preserve the two counters. At a target
    // return literal, verify the RETS is its immediately following instruction.
    private boolean path(long start,long end,long low,long high,boolean arrays,int result) throws Exception {
        ArrayDeque<Long> next=new ArrayDeque<>();Set<Long> visited=new HashSet<>();next.add(start);
        while(!next.isEmpty()){
            long pc=next.remove();
            if(pc<low || pc>=high || !visited.add(pc))continue;
            PseudoInstruction i=ins(pc);
            if(i==null)continue;
            byte[] b=i.getBytes();
            if(result==-1 && pc==end)return true;
            if(result==-2 && i.getMnemonicString().equalsIgnoreCase("rets"))return true;
            if(result>=0 && b.length==2 && (b[0]&255)==0xe1 && (b[1]&255)==(result<<4|8)){
                PseudoInstruction ret=ins(pc+2);
                if(ret!=null && ret.getMnemonicString().equalsIgnoreCase("rets"))return true;
            }
            if(!ordinary(i,pc,arrays))continue;
            if(i.getFallThrough()!=null)next.add(i.getFallThrough().getOffset());
            if(i.getFlowType().isJump())for(Address a:i.getFlows())next.add(a.getOffset());
        }
        return false;
    }
    // Check every decoded local exit. Calls and transfers with unknown targets
    // are counted as opaque exits, never traversed.
    private int[] exits(long start,int size) throws Exception {
        int[] result=new int[6]; // safe/opaque paths to literal 1 and 2, other unsafe or unresolved
        ArrayDeque<long[]> q=new ArrayDeque<>();Set<Long> seen=new HashSet<>();
        q.add(new long[]{start,0,0});
        while(!q.isEmpty()){
            long[] v=q.remove();long pc=v[0],taint=v[1],literal=v[2];
            if(pc<start || pc>=start+size){result[5]++;continue;}
            if(!seen.add((pc<<5)|(taint<<3)|literal))continue;
            PseudoInstruction i=ins(pc);
            if(i==null){result[5]++;continue;}
            if(i.getMnemonicString().equalsIgnoreCase("rets")){
                if(start==helper1 && taint!=0){result[4]++;continue;}
                if(literal==2 || literal==3)result[(int)(2*(literal-2)+taint)]++;
                else if(taint!=0 && literal!=1)result[4]++;
                continue;
            }
            if(i.getFlowType().isCall() || i.getFlowType().isComputed() || i.getFlowType().isTerminal()){
                result[5]++;continue;
            }
            long dirty=ordinary(i,pc,false)?taint:1;
            byte[] b=i.getBytes();
            long last=0;
            if(b.length==2 && (b[0]&255)==0xe1 && (b[1]&15)==8 && ((b[1]&255)>>4)<=2)
                last=1+((b[1]&255)>>4);
            if(i.getFallThrough()!=null)q.add(new long[]{i.getFallThrough().getOffset(),dirty,last});
            if(i.getFlowType().isJump())for(Address a:i.getFlows())q.add(new long[]{a.getOffset(),dirty,0});
        }
        return result;
    }
    @Override public void run() throws Exception {
        decoder=new PseudoDisassembler(currentProgram);
        long[] a=Arrays.stream(getScriptArgs()).mapToLong(Long::parseLong).toArray();
        third=a[0];byteArrayStart=third-92;long outer=a[1];
        helper1=a[2];helper2=a[3];long targetA=a[4],targetB=a[5];
        // Disabling the five independently verified isolated stores must block
        // the path. Enabling them opens it only on the reviewed row domain.
        noAliasStores=false;
        if(path(byteArrayStart,third-24,byteArrayStart,third,false,-1))throw new Exception("indexed store control");
        noAliasStores=true;
        if(!path(byteArrayStart,third-24,byteArrayStart,third,true,-1) ||
           !path(third-20,third,third-20,third+2,false,-1))throw new Exception("indexed prelude");
        println("ROW_ARRAYS 1");
        allowStack=true;
        boolean first=path(helper1,0,helper1,helper1+96,false,-2);
        boolean ret1=path(helper2,0,helper2,helper2+384,false,1);
        boolean ret2=path(helper2,0,helper2,helper2+384,false,2);
        boolean before=path(outer-88,outer-72,outer-88,outer-70,false,-1);
        boolean inputs=path(outer-68,outer-18,outer-68,outer-16,false,-1);
        boolean entryA=path(targetA-6,targetA,targetA-6,targetA+2,false,-1);
        boolean entryB=path(targetB-38,targetB,targetB-38,targetB+2,false,-1);
        int[] whole1=exits(helper1,96),whole2=exits(helper2,384);
        println("INDEX_EXITS "+Arrays.toString(whole1)+" "+Arrays.toString(whole2));
        allowStack=false;
        boolean stackFree=path(helper1,0,helper1,helper1+96,false,-2);
        println("PRESERVATION "+first+" "+ret1+" "+ret2+" "+before+" "+inputs+" "+entryA+" "+entryB+" "+stackFree);
    }
}
