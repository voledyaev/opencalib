// Trace each original R4 byte in the local CFG after the map-result store.
// @category opencalib
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import java.util.*;

public class VerifyI444CylinderR4 extends GhidraScript {
    private static final long STORE = 0xc26cfc, END = 0xc27704;
    private Address low;
    private final Set<Long> seen = new HashSet<>(), addresses = new TreeSet<>(),
            kills = new TreeSet<>(), reads = new TreeSet<>(), predicted = new TreeSet<>();
    private record State(long pc, int live) {}
    private void require(boolean ok, String why) { if (!ok) throw new IllegalStateException(why); }

    private int aliases(Varnode v) {
        if (v == null || !v.getAddress().getAddressSpace().equals(low.getAddressSpace())) return 0;
        long start=v.getOffset()-low.getOffset(), end=start+v.getSize();
        return (start<=0 && 0<end ? 1 : 0) | (start<=1 && 1<end ? 2 : 0);
    }

    protected int verifyPath(long storePC,int storeDest,long end) throws Exception {
        seen.clear(); addresses.clear(); reads.clear(); kills.clear(); predicted.clear();
        long start=storePC+4;
        low=currentProgram.getRegister("r4").getAddress();
        disassemble(toAddr(storePC));
        Instruction store=getInstructionAt(toAddr(storePC));
        require(store!=null && store.toString().equals("movb 0x"+Integer.toHexString(storeDest)+",RL4"),
                "expected initial store");
        boolean storeReads=false;
        for(PcodeOp op:store.getPcode())for(Varnode v:op.getInputs())storeReads|=aliases(v)==1;
        require(storeReads,"positive control: source-byte read");
        ArrayDeque<State> todo = new ArrayDeque<>();
        todo.add(new State(start,3));
        while (!todo.isEmpty()) {
            State state=todo.removeFirst(); long pc=state.pc(); int live=state.live();
            if (!seen.add(pc*4+live)) continue;
            require(pc>=start && pc<end,"unreviewed live edge "+Long.toHexString(pc));
            addresses.add(pc);
            Address at=toAddr(pc);
            byte[] bytes=getBytes(at,4);
            // The C166SV2 prediction bit is absent from some C166 language builds.
            if ((bytes[0]&255)==0xea && (bytes[1]&15)==1) {
                long dest=(pc&0xff0000L) | ((bytes[3]&255)<<8) | (bytes[2]&255);
                todo.add(new State(dest,live));
                if ((bytes[1]&0xf0)!=0) todo.add(new State(pc+4,live));
                predicted.add(pc);
                continue;
            }
            if (getInstructionAt(at)==null) disassemble(at);
            Instruction ins=getInstructionAt(at);
            require(ins!=null,"decode "+at);
            for (PcodeOp op:ins.getPcode()) {
                for (Varnode input:op.getInputs())
                    if ((aliases(input)&live)!=0) reads.add(pc);
                live &= ~aliases(op.getOutput());
            }
            if (live==0) { kills.add(pc); continue; }
            require(!ins.getFlowType().isCall() && !ins.getFlowType().isComputed() &&
                    !ins.getFlowType().isTerminal(),"unreviewed transfer with R4 live "+at+" "+ins);
            for (Address next:ins.getFlows()) todo.add(new State(next.getOffset(),live));
            Address fall=ins.getFallThrough();
            if(fall!=null) todo.add(new State(fall.getOffset(),live));
            require(fall!=null || ins.getFlows().length>0,"missing flow "+at);
        }
        require(reads.isEmpty() && !kills.isEmpty(),"reads "+reads+" kills "+kills);
        return addresses.size();
    }

    @Override public void run() throws Exception {
        require("166bbdd475930e5fc2f15035435505fc999e07d8a2d915595246f45fe0bff59b"
                .equalsIgnoreCase(currentProgram.getExecutableSHA256()),"factory SHA");
        Register r4=currentProgram.getRegister("r4");
        low=r4.getAddress();
        require(currentProgram.getRegister("RL4").getAddress().equals(low) &&
                currentProgram.getRegister("RH4").getAddress().equals(low.add(1)),"register alias layout");
        require(aliases(new Varnode(low,2))==3 && aliases(new Varnode(low.add(1),1))==2 &&
                aliases(new Varnode(low.add(2),2))==0,"word/high-byte/other-register controls");
        verifyPath(STORE,0x1797,END);
        require(addresses.containsAll(Set.of(0xc26de8L,0xc26fb4L,0xc276f6L)),"missing long branch");
        for(long pc:predicted) println("R4_PREDICTED "+toAddr(pc));
        for(long pc:reads) println("R4_READ "+toAddr(pc)+" "+getInstructionAt(toAddr(pc)));
        for(long pc:kills) println("R4_KILL "+toAddr(pc)+" "+getInstructionAt(toAddr(pc)));
        println("R4_COVERAGE "+addresses.size()+" instructions; "+predicted.size()+
                " predicted jumps; "+reads.size()+" further reads; "+kills.size()+" full overwrites");
        require(reads.isEmpty() && kills.equals(Set.of(0xc26e7aL,0xc27434L,0xc27700L)) &&
                addresses.size()==475 && predicted.size()==2,"graph or R4 access changed");
    }
}
