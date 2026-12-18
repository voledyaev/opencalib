// Measure the ordinary R0 stack writes on bounded helper paths.
// @category opencalib
import ghidra.app.script.GhidraScript;
import ghidra.app.util.PseudoDisassembler;
import ghidra.app.util.PseudoInstruction;
import ghidra.program.model.address.Address;
import java.util.*;

public class Probe797LocalFrames extends GhidraScript {
    record State(long pc, int depth, int saved, int result) {}
    PseudoDisassembler decoder;

    void check(long start, long end, boolean selector) throws Exception {
        var next = new ArrayDeque<State>();
        var seen = new HashSet<State>();
        var results = new HashSet<Integer>();
        next.add(new State(start, 0, 0, -1));
        while (!next.isEmpty()) {
            State state = next.remove();
            long pc = state.pc();
            if (!seen.add(state)) continue;
            if (pc < start || pc >= end || seen.size() > 2000)
                throw new Exception("local bounds");
            PseudoInstruction ins = decoder.disassemble(toAddr(pc));
            byte[] op = ins.getBytes();
            int depth = state.depth(), saved = state.saved(), result = -1;
            String mnemonic = ins.getMnemonicString().toLowerCase();
            if (mnemonic.equals("rets")) {
                if (!selector || state.result() == 1 || state.result() == 2) {
                    if (depth != 0 || saved != (selector ? 0 : 1))
                        throw new Exception("unbalanced local frame at " + ins);
                    results.add(selector ? state.result() : 0);
                }
                continue;
            }
            if (ins.getFlowType().isCall() || ins.getFlowType().isComputed() ||
                    ins.getFlowType().isTerminal()) throw new Exception("opaque exit");
            if (op.length == 2 && (op[0] & 255) == 0x88 && (op[1] & 15) == 0) {
                if (++depth > 8) throw new Exception("unbounded local frame");
                saved |= 1 << (depth - 1);
            } else if (op.length == 2 && (op[0] & 255) == 0x98 && (op[1] & 15) == 0) {
                if (--depth < 0) throw new Exception("unbalanced pop");
            } else {
                for (int i = 0; i < ins.getNumOperands(); i++)
                    if (ins.getDefaultOperandRepresentation(i).toLowerCase().matches(".*\\br0\\b.*"))
                        throw new Exception("unreviewed R0 use at " + ins);
            }
            if (op.length == 2 && (op[0] & 255) == 0xe1 && (op[1] & 15) == 8)
                result = (op[1] & 255) >> 4;
            if (ins.getFallThrough() != null)
                next.add(new State(ins.getFallThrough().getOffset(),depth,saved,result));
            if (ins.getFlowType().isJump()) for (Address dest : ins.getFlows())
                next.add(new State(dest.getOffset(),depth,saved,-1));
        }
        if (!results.equals(selector ? Set.of(1, 2) : Set.of(0)))
            throw new Exception("local return classes");
    }

    void checkCaller(long outer) throws Exception {
        long pc = outer - 92;
        while (pc < outer + 10) {
            PseudoInstruction ins = decoder.disassemble(toAddr(pc));
            for (int i = 0; i < ins.getNumOperands(); i++)
                if (ins.getDefaultOperandRepresentation(i).toLowerCase().matches(".*\\br0\\b.*"))
                    throw new Exception("caller changes local frame: " + ins);
            if (ins.getFlowType().isCall() &&
                    !Set.of(outer - 92, outer - 18, outer, outer + 6).contains(pc))
                throw new Exception("unexpected caller instruction");
            pc += ins.getLength();
        }
        if (pc != outer + 10) throw new Exception("caller boundary");
    }

    @Override public void run() throws Exception {
        String[] args = getScriptArgs();
        decoder = new PseudoDisassembler(currentProgram);
        long helper = Long.parseLong(args[0]), selector = Long.parseLong(args[1]);
        checkCaller(Long.parseLong(args[2]));
        check(helper, helper + 96, false);
        check(selector, selector + 384, true);
        println("LOCAL_FRAMES helper=2 selector=0");
    }
}
