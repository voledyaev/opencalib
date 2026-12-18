// Start at the continuation of the first data call. No target of any call is followed.
// @category opencalib
import ghidra.app.script.GhidraScript;
import ghidra.app.util.PseudoDisassembler;
import ghidra.app.util.PseudoInstruction;
import ghidra.program.model.address.Address;
import java.util.*;

public class Probe797CounterReload extends GhidraScript {
    private PseudoDisassembler decoder;
    private final Map<Long,PseudoInstruction> instructions=new HashMap<>();
    private PseudoInstruction at(long pc)throws Exception{
        if(!instructions.containsKey(pc))instructions.put(pc,decoder.disassemble(toAddr(pc)));
        PseudoInstruction i=instructions.get(pc);
        if(i==null)throw new Exception("missing instruction");
        return i;
    }
    private void walk(long read,long guard,boolean assumeReturn)throws Exception{
        long start=read+36;
        PseudoInstruction preceding=at(start-4);
        if(!preceding.getFlowType().isCall() || preceding.getFallThrough().getOffset()!=start)
            throw new Exception("unexpected data-call continuation");
        ArrayDeque<Long> q=new ArrayDeque<>();
        Set<Long> seen=new HashSet<>(),returns=new TreeSet<>(),calls=new TreeSet<>(),guards=new TreeSet<>();
        q.add(start);
        while(!q.isEmpty()){
            long pc=q.remove();
            if(!seen.add(pc))continue;
            if(pc==guard){guards.add(pc);continue;}
            if(pc<start || pc>=start+512)throw new Exception("path outside local post-read region");
            PseudoInstruction i=at(pc);
            if(i.getMnemonicString().equalsIgnoreCase("rets")){returns.add(pc);continue;}
            if(i.getFlowType().isCall()){
                calls.add(pc);
                if(assumeReturn && i.getFallThrough()!=null)q.add(i.getFallThrough().getOffset());
                continue;
            }
            if(i.getFlowType().isComputed() || i.getFlowType().isTerminal())
                throw new Exception("unresolved ordinary edge");
            if(i.getFallThrough()!=null)q.add(i.getFallThrough().getOffset());
            if(i.getFlowType().isJump())for(Address target:i.getFlows())q.add(target.getOffset());
        }
        println("POST_WALK "+read+" "+(assumeReturn?1:0)+" "+returns.size()+" "+guards.size()+" "+calls.size());
    }
    @Override public void run()throws Exception{
        decoder=new PseudoDisassembler(currentProgram);
        long[] v=Arrays.stream(getScriptArgs()).mapToLong(Long::parseLong).toArray();
        for(int j=0;j<3;j++)for(boolean opaque:new boolean[]{false,true})walk(v[j],j==2?v[3]:-1,opaque);
    }
}
