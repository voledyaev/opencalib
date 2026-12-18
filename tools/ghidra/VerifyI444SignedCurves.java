// Execute all four signed-word-axis curve bindings and their two shared-axis peers.
// @category opencalib
import ghidra.app.emulator.EmulatorHelper;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.memstate.MemoryState;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import java.util.ArrayList;
import java.util.List;

public class VerifyI444SignedCurves extends Probe797Maps2d {
    private int expected(int[] axis, int[] cells, int x) {
        if (x <= axis[0]) return cells[0];
        for (int i=1; i<axis.length; i++) {
            if (x <= axis[i]) {
                return cells[i-1]+(cells[i]-cells[i-1])*(x-axis[i-1])/(axis[i]-axis[i-1]);
            }
        }
        return cells[cells.length-1];
    }

    private int check(int pc, int desc, boolean signed, boolean control) throws Exception {
        EmulatorHelper e = new EmulatorHelper(currentProgram);
        try {
            active = e;
            e.registerCallOtherCallback("GetPagedOffset",new Translate(1,-1));
            e.registerCallOtherCallback("segment",new Translate(2,-1));
            e.registerCallOtherCallback("c166_reg_offset_addr",new Translate(1,2));
            int[] pages={0x321,0x320,0x322,3};
            for (int i=0;i<pages.length;i++) {
                word(e,0xfe00+2*i,pages[i]);
                if(i<3) e.writeMemory(toAddr(i*0x4000),getBytes(toAddr(pages[i]*0x4000),0x4000));
            }
            int axisAddr=word(e,desc+2), cellAddr=word(e,desc+4);
            require(by(e,desc)==6,"six nodes");
            e.registerCallOtherCallback("c166_switch_load",new BreakCallBack() {
                @Override public boolean pcodeCallback(PcodeOpRaw op) {
                    MemoryState state=emulate.getMemoryState();
                    long ptr=state.getValue(op.getInput(1))&65535;
                    if(e.getExecutionAddress().getOffset()!=0xc1f9ce || ptr<cellAddr+2
                            || ptr>cellAddr+10 || (ptr&1)!=0) {
                        throw new IllegalStateException("unexpected indirect word load");
                    }
                    state.setValue(op.getOutput(),word(e,physical(ptr)));
                    return true;
                }
            });
            int[] axis=new int[6], cells=new int[6];
            int[] signedControl={-31000,123,18000,-1234,43,-14000};
            int[] unsignedControl={250,10,133,64,255,0};
            for (int i=0;i<6;i++) {
                axis[i]=(short)word(e,axisAddr+2*i);
                int at=cellAddr+i*(signed?2:1);
                cells[i]=signed?(short)word(e,at):by(e,at);
                if (control) {
                    cells[i]=signed?signedControl[i]:unsignedControl[i];
                    if (signed) {
                        word(e,at,cells[i]);
                        word(e,physical(at),cells[i]);
                    } else {
                        by(e,at,cells[i]);
                        by(e,physical(at),cells[i]);
                    }
                }
            }
            List<Integer> inputs=new ArrayList<>();
            inputs.add(-32768);
            inputs.add(32767);
            for (int i=0;i<axis.length;i++) {
                inputs.add(axis[i]);
                if(i>0) inputs.add((axis[i-1]+axis[i])/2);
            }
            calls.put((long)pc,signed?0xc1f98cL:0xc1f9f4L);
            for (int x : inputs) {
                e.writeRegister("r12",desc);
                e.writeRegister("r13",x&65535);
                runTo(e,pc,pc+4);
                int result=e.readRegister("r4").intValue();
                int actual=signed?(short)result:result&255;
                require(actual==expected(axis,cells,x),"lookup "+Integer.toHexString(pc)+" x="+x);
            }
            return inputs.size();
        } finally {e.dispose();}
    }

    @Override public void run() throws Exception {
        require("166bbdd475930e5fc2f15035435505fc999e07d8a2d915595246f45fe0bff59b"
                .equalsIgnoreCase(currentProgram.getExecutableSHA256()),"factory SHA");
        int count=0;
        int[][] sites={{0xc20a10,0x6100,0},{0xc40bc8,0x6956,0},{0xc20eea,0x610c,1},
            {0xc41308,0x6962,1},{0xc20a02,0x6106,0},{0xc40bb8,0x695c,0},
            {0xc20ed8,0x6112,1},{0xc412fa,0x6968,1}};
        for (int[] site:sites) for (boolean control:new boolean[]{false,true})
            count+=check(site[0],site[1],site[2]!=0,control);
        println("I444_SIGNED_CURVES_OK "+count+" node, midpoint and clamp cases");
    }
}
