// Execute the unsigned curve and grid helpers at the reviewed factory calls.
// @category opencalib
import ghidra.app.emulator.EmulatorHelper;

public class VerifyI444WarmGains extends Probe797Maps2d {
    @Override public void run() throws Exception {
        require("166bbdd475930e5fc2f15035435505fc999e07d8a2d915595246f45fe0bff59b"
                .equalsIgnoreCase(currentProgram.getExecutableSHA256()), "factory SHA");
        EmulatorHelper e = new EmulatorHelper(currentProgram);
        int tested = 0;
        try {
            active = e;
            e.registerCallOtherCallback("GetPagedOffset", new Translate(1,-1));
            e.registerCallOtherCallback("segment", new Translate(2,-1));
            e.registerCallOtherCallback("c166_reg_offset_addr", new Translate(1,2));
            int[] pages = {0x321, 0x320, 0x322, 3};
            for (int i=0; i<pages.length; i++) {
                word(e, 0xfe00 + 2*i, pages[i]);
                if (i < 3) e.writeMemory(toAddr(i*0x4000), getBytes(toAddr(pages[i]*0x4000),0x4000));
            }
            e.writeRegister("r0", 0x9ff0);
            byte[] xs = getBytes(toAddr(0xc8a50c),8);
            byte[] ys = getBytes(toAddr(0xc8a503),8);
            byte[] cells = getBytes(toAddr(0xc8a514),64);
            for (int variant=0; variant<2; variant++) {
                if (variant==1) {
                    for (int i=0; i<64; i++) cells[i]=(byte)(i*3+33);
                    e.writeMemory(toAddr(0xc8a514),cells);
                    e.writeMemory(toAddr(0xa514),cells);
                }
                for (int branch=0; branch<2; branch++) {
                    long pc = branch==0 ? 0xc176da : 0xc3d376;
                    calls.put(pc, 0xc1e272L);
                    for (int x=0; x<8; x++) for (int y=0; y<8; y++) {
                        e.writeRegister("r12", branch==0 ? 0x5e80 : 0x67c2);
                        e.writeRegister("r13", xs[x]&255);
                        e.writeRegister("r14", ys[y]&255);
                        runTo(e,pc,pc+4);
                        require((e.readRegister("r4").intValue()&255)==(cells[8*x+y]&255),
                                "grid node "+x+","+y+" variant "+variant);
                        tested++;
                    }
                    for (int x=0; x<7; x++) for (int y=0; y<7; y++) {
                        int dx=(xs[x+1]&255)-(xs[x]&255), dy=(ys[y+1]&255)-(ys[y]&255);
                        int u=dx/2, v=dy/2, i=8*x+y;
                        int top=((cells[i]&255)*(dy-v)+(cells[i+1]&255)*v)/dy;
                        int bottom=((cells[i+8]&255)*(dy-v)+(cells[i+9]&255)*v)/dy;
                        int expected=(top*(dx-u)+bottom*u)/dx;
                        e.writeRegister("r12", branch==0 ? 0x5e80 : 0x67c2);
                        e.writeRegister("r13",(xs[x]&255)+u);
                        e.writeRegister("r14",(ys[y]&255)+v);
                        runTo(e,pc,pc+4);
                        require((e.readRegister("r4").intValue()&255)==expected,"grid midpoint");
                        tested++;
                    }
                    e.writeRegister("r12", branch==0 ? 0x5e80 : 0x67c2);
                    e.writeRegister("r13",255);
                    e.writeRegister("r14",0);
                    runTo(e,pc,pc+4);
                    require((e.readRegister("r4").intValue()&255)==(cells[56]&255),"clamped grid");
                    tested++;
                }
            }
            calls.put(0xc161aeL,0xc5ea16L);
            for (int[] site : new int[][]{{0xc175ce,0x5e56},{0xc176be,0x5e62},{0xc3d27a,0x6794}}) {
                calls.put((long)site[0],0xc16142L);
                for (int i=0;i<16;i++) {
                    e.writeRegister("r12",site[1]);
                    e.writeRegister("r13",80*i);
                    runTo(e,site[0],site[0]+4);
                    require((e.readRegister("r4").intValue()&255)==(getByte(toAddr(0xc84fee+i))&255),
                            "curve node "+i);
                    tested++;
                }
            }
        } finally {e.dispose();}
        println("I444_WARM_GAINS_OK "+tested+" grid and curve cases");
    }
}
