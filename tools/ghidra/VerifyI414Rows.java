import ghidra.app.emulator.EmulatorHelper;

public class VerifyI414Rows extends I414TermProbe {
    void interval(EmulatorHelper e, int x, int y) throws Exception {
        int rpm = word(e, 0xc876fe + 2*x);
        int coordinate = word(e, 0xc8775e + 2*y);
        int cell = by(e, 0xc86d44 + 8*x + y);
        e.writeRegister("r3", rpm);
        word(e, 0xbbdc, rpm);
        word(e, 0xbebe, coordinate);
        chain(e, 0xc23832, 0xc238ec);
        int expected = Math.max(8, Math.min(232, (cell*rpm + 1000)/2000));
        require(by(e, 0xe00d28) == cell && word(e, 0xbbd2) == expected, "interval "+x+","+y);
        cases++;
    }

    @Override public void run() throws Exception {
        EmulatorHelper e = new EmulatorHelper(currentProgram);
        active = e;
        try {
            e.registerCallOtherCallback("GetPagedOffset", new Translate(1,-1));
            e.registerCallOtherCallback("segment", new Translate(2,-1));
            e.registerCallOtherCallback("c166_reg_offset_addr", new Translate(1,2));
            for (int j=0; j<4; j++) word(e, 0xfe00+2*j, new int[]{0x321,0x320,0x322,3}[j]);
            e.writeRegister("r15",0xf600);
            e.writeRegister("MDC",0);
            e.writeRegister("PSW",0);
            for (int x=0;x<8;x++) for (int y=0;y<8;y++) interval(e,x,y);
            for (int replacement : new int[]{0,255}) {
                by(e,0xc86d44,replacement);
                interval(e,0,0);
                require(word(e,0xbbd2)==(replacement==0?8:61),"node marker");
            }
            int[][] branches={{0xc4db6e,0xc4dbb6,0xfe60},{0xc517ce,0xc517f2,0xfe62},
                              {0xc4df84,0xc4dfc6,0xfe64},{0xc5181a,0xc5183e,0xfe66}};
            for (int[] branch : branches) for (int previous : new int[]{200,919,920,959}) {
                word(e,branch[2],previous);
                word(e,0xbbd2,40);
                chain(e,branch[0],branch[1]);
                require(word(e,branch[2])==(previous+40)%960,"phase register "+branch[2]);
                cases++;
            }
            println("I414_ROWS_OK "+cases+" PASS");
        } finally { e.dispose(); }
    }
}
