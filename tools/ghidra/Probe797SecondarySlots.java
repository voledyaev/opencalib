// Check the local R1-preserving branch to the second grid of ordinary slots.
// @category opencalib
import ghidra.app.emulator.EmulatorHelper;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Instruction;
import java.util.*;

public class Probe797SecondarySlots extends Probe797Maps2d {
    private boolean preserves(long join,long add) throws Exception {
        ArrayDeque<Long> q=new ArrayDeque<>();
        Set<Long> visited=new HashSet<>();
        boolean reached=false;
        q.add(join);
        while(!q.isEmpty()){
            long pc=q.remove();
            if(pc==add){reached=true;continue;}
            if(pc<join || pc>add || !visited.add(pc))continue;
            Address a=toAddr(pc);
            if(getInstructionAt(a)==null)disassemble(a);
            Instruction ins=getInstructionAt(a);
            require(ins!=null,"local decode");
            String mn=ins.getMnemonicString().toLowerCase();
            if(mn.equals("reti") || mn.equals("rets"))continue;
            // POP R1 restores the saved interrupt register in a returning arm;
            // its sole continuation must be a return and never the second ADD.
            if(mn.equals("pop") && ins.toString().toLowerCase().contains("r1")){
                Address next=ins.getFallThrough();
                if(getInstructionAt(next)==null)disassemble(next);
                require(getInstructionAt(next).getMnemonicString().equalsIgnoreCase("reti"),"POP not followed by RETI");
                continue;
            }
            for(Object out:ins.getResultObjects())
                require(!out.toString().equalsIgnoreCase("r1"),"intervening R1 write");
            require(!ins.getFlowType().isCall() && !ins.getFlowType().isComputed(),"unexpected local flow");
            if(ins.getFallThrough()!=null)q.add(ins.getFallThrough().getOffset());
            for(Address target:ins.getFlows())q.add(target.getOffset());
        }
        return reached;
    }
    @Override public void run() throws Exception {
        for(String arg:getScriptArgs()){
            long[] t=Arrays.stream(arg.split(",")).mapToLong(Long::parseLong).toArray();
            long first=t[0],join=t[1],second=t[2],unbound=t[3];
            require(preserves(join,second-4),"no R1-preserving path");
            EmulatorHelper e=fresh(0);
            try {
                for(int i=0;i<8;i++){
                    e.writeRegister("r1",i);
                    long slot=first+2+8*i, target=second+2+8*i;
                    runTo(e,first-6,slot);
                    // The prior slot's BFLDL side effect is outside the address proof.
                    require((e.readRegister("r1").intValue()&65535)==(slot&65535),"first vector");
                    runTo(e,second-4,target);
                    require(target!=unbound && (e.readRegister("r1").intValue()&65535)==(target&65535),"second vector");
                }
            } finally {e.dispose();}
            println("SECONDARY "+second+" 8");
        }
    }
}
