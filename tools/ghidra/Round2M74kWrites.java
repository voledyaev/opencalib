/* Bounded CFG/static write inventory. No firmware instruction is executed.
 * @category opencalib
 */
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.pcode.PcodeOp;
import java.util.*;

public class Round2M74kWrites extends GhidraScript {
    private Set<Long> seen = new TreeSet<>();
    private ArrayDeque<Address> todo = new ArrayDeque<>();
    public void run() throws Exception {
        for (String arg : getScriptArgs()) todo.add(toAddr(Long.decode(arg)));
        while (!todo.isEmpty()) {
            Address pc = todo.removeFirst();
            if (!seen.add(pc.getOffset())) continue;
            if (seen.size()>1500) throw new Exception("instruction bound exceeded");
            Instruction ins=getInstructionAt(pc);
            if(ins==null){disassemble(pc);ins=getInstructionAt(pc);}
            if(ins==null)throw new Exception("cannot decode "+pc);
            StringBuilder bytes=new StringBuilder();
            for(byte b:ins.getBytes())bytes.append(String.format("%02x",b&255));
            println("INS "+pc+" "+bytes+" "+ins);
            for(PcodeOp op:ins.getPcode()){
                if(op.getOpcode()==PcodeOp.STORE)println("STORE "+pc+" "+op);
                if(op.getOutput()!=null && op.getOutput().isAddress())println("MEMOUT "+pc+" "+op);
            }
            if(ins.getFlowType().isCall())println("CALL "+pc+" "+Arrays.toString(ins.getFlows()));
            if(ins.getFlowType().isComputed())println("COMPUTED "+pc+" "+ins);
            if(ins.getFlowType().isTerminal())continue;
            for(Address target:ins.getFlows())todo.add(target);
            Address next=ins.getFallThrough();
            if(next!=null)todo.add(next);
        }
        println("DONE instructions="+seen.size());
    }
}
