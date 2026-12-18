// Verify the RPM flag and matrix store; follow direct control flow to each first flag read.
// @category opencalib
import ghidra.app.emulator.EmulatorHelper;
import java.util.*;

public class VerifyI414Window extends VerifyI414Tables {
    private final Set<Long> helpers = new TreeSet<>(), readers = new TreeSet<>();
    private final Set<Integer> results = new TreeSet<>();
    private int runs, positions;
    private void flow(long start, boolean helper) throws Exception {
        var queue = new ArrayDeque<Long>();
        var seen = new HashSet<Long>();
        queue.add(start);
        while (!queue.isEmpty()) {
            long pc=queue.remove();
            if (!seen.add(pc)) continue;
            require(seen.size()<4000 && pc>=start && pc<start+0x3000,"flow bound "+toAddr(pc));
            var at=toAddr(pc);
            if (getInstructionAt(at)==null) disassemble(at);
            var ins=getInstructionAt(at);
            require(ins!=null,"decode "+at);
            String asm=ins.toString().toLowerCase(Locale.ROOT);
            if (asm.matches(".*\\br8\\b.*")) {
                if (!helper && asm.startsWith("jnb r8.0x1,")) {
                    readers.add(pc);
                    continue;
                }
                require(!helper && (pc==0xc0de3c && asm.startsWith("bmov r8.0x2,")
                        || pc==0xc0dee6 && asm.startsWith("jb r8.0x2,")), "R8 use "+at+" "+asm);
            }
            if (ins.getFlowType().isCall()) {
                require(ins.getFlows().length==1,"indirect call");
                long dest=ins.getFlows()[0].getOffset();
                if (helpers.add(dest)) flow(dest,true);
            } else {
                if (ins.getMnemonicString().equals("rets")) {
                    require(helper,"return before first use"); continue;
                }
                require(!ins.getFlowType().isJump() || ins.getFlows().length>0,"indirect jump");
                for(var target : ins.getFlows()) queue.add(target.getOffset());
            }
            if (ins.getFallThrough()!=null) queue.add(ins.getFallThrough().getOffset());
        }
        positions+=seen.size();
    }

    private int check(int x,int rpm,int low,int high) throws Exception {
        reset();
        word(active,0xc8028e,low);
        word(active,0xc806aa,high);
        word(active,0xbbdc,rpm);
        word(active,0xbc02,x);
        boolean inside=rpm>low && rpm<high;
        int other=0xa5a5 & ~2;
        active.writeRegister("r8",other | (inside?0:2));
        by(active,0xe00d24,0xfa);
        slice(0xc0d172,0xc0d19e);
        int expected=other | (inside?2:0);
        require(reg(8)==expected && reg(2)==0x6ea4 && reg(3)==x && reg(4)==rpm,"flag or arguments");
        lookup(0xc0d19e,0xc474c8);
        require(reg(8)==expected,"flag across grid");
        slice(0xc0d1a2,0xc0d1aa);
        int value=by(active,0xe00d24);
        require(value==(reg(2)&255) && value>=7 && value<=49,"result store");
        results.add(value);
        runs++;
        return value;
    }

    private final Map<Long,Integer> observed = new TreeMap<>();

    // Exhaust the five flag inputs between DE3C and the first test, with stable RAM.
    private void firstTest(int flags, boolean inside) throws Exception {
        reset();
        active.writeRegister("r8",inside?2:0);
        bit(active,0xfdb0,4,(flags&1)!=0);
        by(active,0xbffe,(flags>>1)&1);
        bit(active,0xfdbc,8,(flags&4)!=0);
        bit(active,0xfd3c,1,(flags&8)!=0);
        bit(active,0xfd90,3,(flags&16)!=0);
        active.writeRegister(active.getPCRegister(),0xc0de3c);
        left=0;
        for(int steps=0;steps<50;steps++) {
            long pc=active.getExecutionAddress().getOffset();
            require(pc>=0xc0de3c && pc<=0xc0df20,"guard slice");
            var at=toAddr(pc);
            if(getInstructionAt(at)==null) disassemble(at);
            var ins=getInstructionAt(at);
            boolean ext=ins.getMnemonicString().equals("extp");
            if(ext) {
                require(u16(ins.getBytes(),2)==2 && ins.getBytes()[1]==0x40,"guard EXTP");
                page=2; left=1;
            }
            require(active.step(monitor),"guard step "+at);
            if(!ext && left>0) left--;
            if(readers.contains(pc)) {
                long branch=ins.getFlows()[0].getOffset();
                require(active.getExecutionAddress().getOffset()==(inside?pc+4:branch),"bit branch");
                observed.merge(pc,1,Integer::sum);
                return;
            }
        }
        throw new Exception("no first bit test");
    }

    @Override public void run() throws Exception {
        require("dcbe56fe371c777fb6523274244d5a3bb5badddaf471cde6fab28d13dbfe90ce"
                .equalsIgnoreCase(currentProgram.getExecutableSHA256()),"stock SHA");
        active=new EmulatorHelper(currentProgram);
        try {
            active.registerCallOtherCallback("GetPagedOffset",new Translate(1,-1));
            active.registerCallOtherCallback("segment",new Translate(2,-1));
            active.registerCallOtherCallback("c166_reg_offset_addr",new Translate(1,2));
            reset(); word(active,0xfe06,3); runTo(active,0xc515b0,0xc515bc);
            require(word(active,0xc8028e)==3500 && word(active,0xc806aa)==5600,"thresholds");
            flow(0xc0d1aa,false);
            require(readers.equals(Set.of(0xc0de58L,0xc0defeL,0xc0df20L)),"first readers "+readers);
            for(int rpm:new int[]{600,3499,3500,3501,4500,5599,5600,5601,7500})
                for(int x:new int[]{180,1000,2700}) {
                    int value=check(x,rpm,3500,5600);
                    boolean inside=rpm>3500 && rpm<5600;
                    require(check(x,rpm,inside?rpm:0,inside?rpm:65535)==value,"flag affects value");
                    if((x==180 || x==2700) && (rpm==600 || rpm==7500))
                        require(value==by(active,0xc85d4c+(x==180?0:240)+(rpm==600?0:15)),"corner");
                }
            for(int flags=0;flags<32;flags++) for(boolean inside:new boolean[]{false,true})
                firstTest(flags,inside);
            require(observed.keySet().equals(Set.of(0xc0de58L,0xc0df20L)),"stable first "+observed);
            require(results.size()>3,"coordinate sensitivity");
            println("I414_WINDOW_OK runs="+runs+" values="+results+" first="+readers
                    +" stable="+observed+" instructions="+positions+" helper_targets="+helpers.size());
        } finally { active.dispose(); }
    }
}
