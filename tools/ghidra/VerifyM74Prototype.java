// Exercise the I414DA01 R2/R3/R4 interpolator on the original axes and cell arrays.
// @category opencalib
import ghidra.app.emulator.EmulatorHelper;
import java.util.HashSet;
import java.util.LinkedHashSet;
import ghidra.program.model.listing.Instruction;

public class VerifyM74Prototype extends Probe797Maps2d {
    @Override long physical(long logical) {
        if (logical >= 0xfe00) return logical;
        int dpp = word(active, 0xfe00 + 2*(int)(logical >> 14));
        return ((long)dpp << 14) | (logical & 0x3fff);
    }

    private int lookup(EmulatorHelper e, int desc, int x, int y) throws Exception {
        e.writeRegister("r2", desc);
        e.writeRegister("r3", x);
        e.writeRegister("r4", y);
        runTo(e, 0xc474c8, 0xc475de);
        require(e.readRegister("r15").intValue() == 0xe800, "unbalanced stack");
        return e.readRegister("r2").intValue() & 255;
    }

    // Start at each observed MOV R2. Two sites also allow an earlier MOV followed by JMPR.
    private int descriptor(EmulatorHelper e, long start, long call) throws Exception {
        left=0;
        e.writeRegister("r2",0);
        e.writeRegister(e.getPCRegister(),start);
        for (int steps=0; steps<12; steps++) {
            long pc=e.getExecutionAddress().getOffset();
            if (pc==call) {
                int ptr=e.readRegister("r2").intValue() & 65535;
                require(ptr==word(e,start+2) && left==0, "R2 at call");
                return ptr;
            }
            require(pc>=start && pc<call,"argument branch escaped");
            if (getInstructionAt(toAddr(pc))==null) disassemble(toAddr(pc));
            Instruction ins=getInstructionAt(toAddr(pc));
            require(ins!=null,"argument decode");
            boolean ext=ins.getMnemonicString().equals("extp");
            if (ext) {
                require(word(e,pc)==0x40d7 && word(e,pc+2)==2,"argument EXTP");
                page=2;
                left=1;
            }
            require(e.step(monitor),"argument step "+ins+" "+e.getLastError());
            if (!ext && left>0) left--;
        }
        throw new Exception("argument step bound");
    }

    private LinkedHashSet<Integer> descriptors(EmulatorHelper e) throws Exception {
        LinkedHashSet<Integer> result=new LinkedHashSet<>();
        byte[] code=e.readMemory(toAddr(0xc00000),0x60000);
        e.writeMemory(toAddr(0x8000),new byte[0x4000]);
        int direct=0;
        for (int p=0; p<=code.length-4; p+=2) {
            if (u16(code,p)!=0xc4da || u16(code,p+2)!=0x74c8) continue;
            direct++;
            int load=p-4;
            while (load>=p-28 && u16(code,load)!=0xf2e6) load-=2;
            require(load>=p-28,"no R2 load");
            if (u16(code,load-8)==0x033d && u16(code,load-6)==0xf2e6 && u16(code,load-2)==0x020d)
                result.add(descriptor(e,0xc00000L+load-6,0xc00000L+p));
            result.add(descriptor(e,0xc00000L+load,0xc00000L+p));
        }
        require(direct==26 && result.size()==28,"descriptor coverage");
        return result;
    }

    @Override public void run() throws Exception {
        require("dcbe56fe371c777fb6523274244d5a3bb5badddaf471cde6fab28d13dbfe90ce"
                .equalsIgnoreCase(currentProgram.getExecutableSHA256()), "wrong ROM");
        EmulatorHelper e = new EmulatorHelper(currentProgram);
        try {
            active = e;
            e.registerCallOtherCallback("GetPagedOffset", new Translate(1,-1));
            e.registerCallOtherCallback("segment", new Translate(2,-1));
            e.registerCallOtherCallback("c166_reg_offset_addr", new Translate(1,2));
            e.writeRegister("PSW", 0);
            e.writeRegister("MDC", 0);
            e.writeRegister("MDL", 0);
            for (int i=0;i<15;i++) e.writeRegister("r"+i,0);
            e.writeRegister("r15", 0xe800);
            word(e, 0xfe06, 3);
            runTo(e, 0xc515b0, 0xc515bc);
            require(physical(0) == 0xc84000 && physical(0x4000) == 0xc80000
                    && physical(0x8000) == 0xc88000, "DPP");
            HashSet<Long> arrays = new HashSet<>();
            int nodes = 0, controls = 0;
            for (int ptr : descriptors(e)) {
                String arg = Integer.toHexString(ptr);
                long d = physical(ptr);
                int nx = by(e,d), ny = by(e,d+4);
                long x = physical(word(e,d+2)), y = physical(word(e,d+6));
                long z = physical(word(e,d+8));
                arrays.add(z);
                for (int i=0; i<nx; i++) for (int j=0; j<ny; j++) {
                    int vx=word(e,x+2*i), vy=word(e,y+2*j);
                    int expected=by(e,z+i*ny+j);
                    int got=lookup(e,ptr,vx,vy);
                    require(got==expected, arg+" node "+i+","+j+" result "+got+" expected "+expected);
                    nodes++;
                }
                // A constant ROM grid cannot by itself expose a transposition.
                byte[] saved=e.readMemory(toAddr(z),nx*ny);
                try {
                    for (int i=0; i<saved.length; i++) by(e,z+i,i);
                    for (int i : new int[]{0,1,nx-1}) for (int j : new int[]{0,1,ny-1}) {
                        require(lookup(e,ptr,word(e,x+2*i),word(e,y+2*j))==i*ny+j,"stride "+arg);
                        controls++;
                    }
                    require(lookup(e,ptr,65535,65535)==nx*ny-1,"unsigned upper clamp "+arg);
                    require(lookup(e,ptr,0,0)==0,"lower clamp "+arg);
                    controls+=2;
                } finally { e.writeMemory(toAddr(z),saved); }
            }
            require(arrays.size()==25 && nodes==4140 && controls==308, "incomplete coverage");
            println("PROTOTYPE arrays="+arrays.size()+" nodes="+nodes+" controls="+controls);
        } finally { e.dispose(); }
    }
}
