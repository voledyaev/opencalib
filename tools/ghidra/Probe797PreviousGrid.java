// Bound the predecessor and its three calibration helpers at complete instruction boundaries.
// @category opencalib
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Instruction;
import java.util.*;

public class Probe797PreviousGrid extends GhidraScript {
    @Override public void run() throws Exception {
        long wrapper=Long.parseLong(getScriptArgs()[0]), prior=wrapper-64;
        ArrayDeque<Long> routines=new ArrayDeque<>();
        routines.add(prior);
        Set<Long> complete=new HashSet<>();
        while(!routines.isEmpty()){
            long root=routines.remove();
            if(!complete.add(root)) continue;
            if(complete.size()>4) throw new Exception("unexpected additional helper");
            TreeSet<Long> visited=new TreeSet<>(), returns=new TreeSet<>();
            ArrayDeque<Long> queue=new ArrayDeque<>();
            queue.add(root);
            long end=root;
            while(!queue.isEmpty()){
                long pc=queue.remove();
                if(!visited.add(pc)) continue;
                if(pc==wrapper || pc<root || pc>=root+512 || (root==prior && pc>=wrapper))
                    throw new Exception("edge beyond routine");
                Address a=toAddr(pc);
                if(getInstructionAt(a)==null) disassemble(a);
                Instruction i=getInstructionAt(a);
                if(i==null) throw new Exception("invalid instruction");
                end=Math.max(end,pc+i.getLength());
                Address fall=i.getFallThrough();
                if(i.getMnemonicString().equalsIgnoreCase("rets")){
                    if(fall!=null || i.getFlows().length!=0) throw new Exception("unexpected RETS successor");
                    returns.add(pc);
                    continue;
                }
                if(i.getFlowType().isCall() || i.getFlowType().isJump()){
                    if(i.getFlows().length==0) throw new Exception("unresolved transfer");
                    for(Address target:i.getFlows()){
                        long t=target.getOffset();
                        if(t==wrapper) throw new Exception("transfer to unbound wrapper");
                        if(i.getFlowType().isCall()) {
                            if(fall==null) throw new Exception("unresolved call continuation");
                            routines.add(t);
                            println("PRIOR_CALL "+root+" "+pc+" "+t+" "+fall.getOffset());
                        } else {
                            queue.add(t);
                            if(root==prior) println("PRIOR_BRANCH "+pc+" "+t);
                        }
                    }
                }
                if(fall!=null) queue.add(fall.getOffset());
                else if(!i.getFlowType().isJump()) throw new Exception("unclassified exit");
            }
            if(returns.isEmpty()) throw new Exception("no normal return");
            if(root==prior && (end!=wrapper || !returns.equals(Set.of(wrapper-2))))
                throw new Exception("unexpected predecessor boundary");
            println("PRIOR_CFG "+root+" "+end+" "+visited.size()+" "+returns.size());
        }
        if(complete.size()!=4) throw new Exception("unexpected reachable helper count");
        println("PRIOR_DONE "+wrapper);
    }
}
