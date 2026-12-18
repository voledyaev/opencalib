// Trace only local pre-read bounds. Never cross a call, computed edge, page override or unknown memory writer.
// @category opencalib
import ghidra.app.script.GhidraScript;
import ghidra.app.util.PseudoDisassembler;
import ghidra.app.util.PseudoInstruction;
import ghidra.program.model.address.Address;
import ghidra.program.model.pcode.PcodeOp;
import java.util.*;

public class Probe797IndexDataBounds extends GhidraScript {
    private PseudoDisassembler decoder;
    private Map<Long,PseudoInstruction> known=new HashMap<>();
    private PseudoInstruction ins(long pc){
        if(!known.containsKey(pc)) {
            try{known.put(pc,decoder.disassemble(toAddr(pc)));}
            catch(Exception e){known.put(pc,null);}
        }
        return known.get(pc);
    }
    private boolean safe(PseudoInstruction i) {
        String mn=i.getMnemonicString().toLowerCase();
        if(i.getFlowType().isCall() || i.getFlowType().isComputed() || i.getFlowType().isTerminal())return false;
        if(mn.startsWith("ext") || mn.equals("scxt") || mn.startsWith("pop") || mn.startsWith("push"))return false;
        // Use only register operations, load/compare, and branches between
        // the observed reset/guard and target. Refuse unclassified stores.
        if(!(mn.startsWith("mov") || mn.startsWith("cmp") || i.getFlowType().isJump()
             || Set.of("and","andb","shr","shl","add","addb","sub","subb","xor","xorb","nop").contains(mn)))return false;
        for(PcodeOp op:i.getPcode())if(op.getOpcode()==PcodeOp.STORE)return false;
        for(Object output:i.getResultObjects())
            if(output instanceof Address)return false;
        return true;
    }
    private Set<Integer> search(long start,int status,long target,long windowStart,long windowEnd,
                                Map<Long,Integer> zero,Map<Long,int[]> guards) {
        ArrayDeque<long[]> work=new ArrayDeque<>();
        Set<Long> visited=new HashSet<>();
        Set<Integer> results=new TreeSet<>();
        work.add(new long[]{start,status});
        while(!work.isEmpty()){
            long[] t=work.remove();long pc=t[0];int state=(int)t[1];
            if(pc<windowStart || pc>=windowEnd || !visited.add((pc<<6)|state))continue;
            if(pc==target){results.add(state);continue;}
            PseudoInstruction i=ins(pc);
            if(i==null)continue;
            if(zero.containsKey(pc)) {
                int reg=zero.get(pc);
                int next=reg==0 ? (state&12)|1 : (state&3)|4;
                work.add(new long[]{pc+4,next});continue;
            }
            // Treat the whole recognized increment/compare/unsigned branch
            // as a unit. The taken edge independently establishes the bound.
            if(guards.containsKey(pc)){
                int[] g=guards.get(pc);
                int next=g[0]==0 ? (state&12)|2 : (state&3)|8;
                work.add(new long[]{g[1],next});continue;
            }
            if(!safe(i))continue;
            if(i.getFallThrough()!=null)work.add(new long[]{i.getFallThrough().getOffset(),state});
            if(i.getFlowType().isJump())for(Address a:i.getFlows())work.add(new long[]{a.getOffset(),state});
        }
        return results;
    }
    @Override public void run() throws Exception {
        decoder=new PseudoDisassembler(currentProgram);
        String[] args=getScriptArgs();
        Map<Long,Integer> zero=new TreeMap<>();
        Map<Long,int[]> guards=new TreeMap<>();
        for(String a:args){
            String[] f=a.split(",");
            if(f[0].equals("z"))zero.put(Long.parseLong(f[1]),Integer.parseInt(f[2]));
            if(f[0].equals("g")) {
                long pc=Long.parseLong(f[1]); int dest=Integer.parseInt(f[3]);
                PseudoInstruction cmp=ins(pc+8),branch=ins(pc+10);
                if(cmp==null || !cmp.getMnemonicString().equalsIgnoreCase("cmp")
                   || branch==null || !branch.getFlowType().isConditional()
                   || Arrays.stream(branch.getFlows()).noneMatch(x->x.getOffset()==dest))
                    throw new Exception("reviewed guard decode");
                guards.put(pc,new int[]{Integer.parseInt(f[2]),dest});
            }
        }
        for(String a:args)if(a.startsWith("t,")){
            long target=Long.parseLong(a.substring(2));
            Set<Integer> result=new TreeSet<>();
            long low=target-512,high=target+512;
            for(long start:zero.keySet())if(start>=low&&start<high)result.addAll(search(start,0,target,low,high,zero,guards));
            for(long start:guards.keySet())if(start>=low&&start<high)result.addAll(search(start,0,target,low,high,zero,guards));
            StringBuilder text=new StringBuilder();
            for(int st:result)text.append(" ").append(st);
            println("INDEX_PATH "+target+text);
        }
    }
}
