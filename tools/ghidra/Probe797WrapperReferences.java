// Check the interpretation of exact address lookalikes, without executing their target routines.
// @category opencalib
import ghidra.app.emulator.EmulatorHelper;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.memstate.MemoryState;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import ghidra.app.util.PseudoDisassembler;
import ghidra.app.util.PseudoInstruction;
import ghidra.program.model.address.Address;
import java.nio.file.*;
import java.util.*;

public class Probe797WrapperReferences extends Probe797Maps2d {
    private PseudoDisassembler decoder;
    private final Map<Long,PseudoInstruction> cache = new HashMap<>();

    private PseudoInstruction ins(long pc) {
        if (!cache.containsKey(pc)) {
            PseudoInstruction result = null;
            try { result = decoder.disassemble(toAddr(pc)); } catch (Exception e) { /* closed path */ }
            cache.put(pc,result);
        }
        return cache.get(pc);
    }

    private boolean branch(long site, long dest, boolean call) {
        PseudoInstruction i = ins(site);
        if (i == null || !(call ? i.getFlowType().isCall() : i.getFlowType().isJump())) return false;
        for (Address a : i.getFlows()) if (a.getOffset()==dest) return true;
        return false;
    }

    private int distance(long entry, long pc) {
        Map<Long,Integer> dist = new HashMap<>();
        ArrayDeque<Long> queue = new ArrayDeque<>();
        dist.put(entry,1); queue.add(entry);
        while (!queue.isEmpty() && dist.size() < 12000) {
            long at = queue.removeFirst();
            PseudoInstruction i = ins(at);
            if (i==null) continue;
            if (at==pc) return dist.get(at);
            ArrayList<Address> next = new ArrayList<>();
            if (i.getFallThrough()!=null) next.add(i.getFallThrough());
            if (i.getFlowType().isJump()) next.addAll(Arrays.asList(i.getFlows()));
            for (Address a:next) {
                long dest=a.getOffset();
                if (dest<entry || dest>pc+1024 || (dest&1)!=0 || dist.containsKey(dest)) continue;
                dist.put(dest,dist.get(at)+1); queue.addLast(dest);
            }
        }
        return 0;
    }

    private void wordBoundary(String[] tokens) throws Exception {
        long at=Long.parseLong(tokens[0]);
        PseudoInstruction i=ins(at);
        require(i!=null && i.getLength()==2 && i.getMnemonicString().equalsIgnoreCase("shl"),
                "expected two-byte shift");
        for (int j=1;j<tokens.length;j++) {
            long[] p=Arrays.stream(tokens[j].split(",")).mapToLong(Long::parseLong).toArray();
            int kind=(int)p[0]; long entry=p[1], source=p[2];
            if ((kind==1 || kind==4) && !branch(source,entry,kind==1)) continue;
            int steps=distance(entry,at);
            if (steps>0) {
                println("SHORT_WORD "+at+" "+kind+" "+entry+" "+source+" "+steps);
                return;
            }
        }
        println("SHORT_WORD "+at+" 0 0 0 0");
    }

    private void adjacentObjects(String[] tokens) throws Exception {
        long[] t=Arrays.stream(tokens).mapToLong(Long::parseLong).toArray();
        long slot=t[0], jump=t[1], base=t[2], destination=t[3], setup=t[4], helper=t[5];
        int n=(int)t[6];
        EmulatorHelper e=fresh(0);
        try {
            e.registerCallOtherCallback("c166_switch_load",new BreakCallBack() {
                @Override public boolean pcodeCallback(PcodeOpRaw op) {
                    MemoryState state = emulate.getMemoryState();
                    long at = physical(state.getValue(op.getInput(1)) & 65535);
                    if (e.getExecutionAddress().getOffset()!=jump-2 || at<base || at>slot || (at&1)!=0)
                        throw new IllegalStateException("load outside reviewed near switch");
                    state.setValue(op.getOutput(),word(e,at));
                    return true;
                }
            });
            // Only the bounded table read is run. Stop at the selected address before its instruction.
            for (int idx=0;idx<5;idx++) {
                int expected=(int)((jump&0xff0000) | word(e,base+2*idx));
                e.writeRegister("r4",idx);
                runTo(e,jump-16,expected);
                require((e.readRegister("r4").intValue()&65535)==(expected&65535),"normal switch target");
                if (idx==4) require(base+8==slot && expected==destination,"last table word");
            }
            long call=setup+12;
            calls.put(call,helper);
            runTo(e,setup,call);
            require(physical(e.readRegister("r12").intValue()&65535)==slot+2,"next object pointer");
            require(branch(call,helper,true),"call to separate reader");
            runTo(e,helper,helper+6);
            require((e.readRegister("r2").intValue()&255)==n
                    && physical(e.readRegister("r12").intValue()&65535)==slot+3,"independent count load");
            runTo(e,setup,call+4);
            println("ADJACENT "+slot+" "+destination+" "+n+" 6");
        } finally { e.dispose(); }
    }

    @Override public void run() throws Exception {
        decoder=new PseudoDisassembler(currentProgram);
        String[] args=getScriptArgs();
        if (args[0].equals("objects")) {
            adjacentObjects(Arrays.copyOfRange(args,1,args.length)); return;
        }
        for (String line:Files.readAllLines(Paths.get(args[1]))) wordBoundary(line.split(" "));
    }
}
