// Native producer of the calculated-load byte in the factory I414DA01 image.
// @category opencalib
import ghidra.app.emulator.EmulatorHelper;
import java.util.Arrays;

public class VerifyI414CalculatedLoad extends VerifyI414Tables {
    private int cases, pointerForms;

    private void checkLiteral(byte[] rom, int... values) throws Exception {
        byte[] pattern=new byte[values.length];
        for (int i=0; i<values.length; i++) pattern[i]=(byte)values[i];
        for (int p=0; p<=rom.length-pattern.length; p++)
            if (Arrays.equals(rom,p,p+pattern.length,pattern,0,pattern.length))
                throw new Exception("possible literal RAM pointer near "+Integer.toHexString(p));
        pointerForms++;
    }

    private void pointers() throws Exception {
        byte[] rom=getBytes(toAddr(0xc00000),0xd0000);
        require(currentProgram.getMemory().getBlock(toAddr(0xc00000)).getSize()==rom.length,"ROM extent");
        checkLiteral(rom,0x24,0x0d,0xe0);
        checkLiteral(rom,0xe0,0x0d,0x24);
        checkLiteral(rom,0x24,0x0d,0x80,0x03);
        checkLiteral(rom,0x80,0x03,0x24,0x0d);
        checkLiteral(rom,0x24,0x0d,0xe0,0);
        checkLiteral(rom,0xe0,0,0x24,0x0d);
    }

    private void load(int x, int control) throws Exception {
        reset();
        active.writeMemory(toAddr(0xbb00),new byte[0x500]);
        active.writeMemory(toAddr(0xe00700),new byte[0x800]);
        word(active,0xbc02,x);
        word(active,0xbc04,control);
        word(active,0xe00bb2,control);
        by(active,0xe00d24,control);
        by(active,0xe00e27,0xa5);
        slice(0xc2f29c,0xc2f2d0);
        require(reg(13)==x,"initial coordinate");
        lookup(0xc2f2d0,0xc539de);
        slice(0xc2f2d4,0xc2f3fe);
        lookup(0xc2f3fe,0xc4ed6e);
        slice(0xc2f402,0xc2f58e);
        require(reg(13)==x,"coordinate through both calls");
        slice(0xc2f58e,0xc2f5ba);
        lookup(0xc2f5ba,0xc4ed6e);
        slice(0xc2f5be,0xc2f5c6);
        int intermediate=((3*x)&65535)>>>1;
        require(word(active,0xe00bda)==intermediate,"intermediate");
        int expected=intermediate*153/2560;
        require(reg(2)==expected && by(active,0xe00e27)==(expected&255),"load "+x);
        cases++;
    }

    @Override public void run() throws Exception {
        require("dcbe56fe371c777fb6523274244d5a3bb5badddaf471cde6fab28d13dbfe90ce"
                .equalsIgnoreCase(currentProgram.getExecutableSHA256()),"factory SHA");
        pointers();
        active=new EmulatorHelper(currentProgram);
        try {
            active.registerCallOtherCallback("GetPagedOffset",new Translate(1,-1));
            active.registerCallOtherCallback("segment",new Translate(2,-1));
            active.registerCallOtherCallback("c166_reg_offset_addr",new Translate(1,2));
            reset();
            word(active,0xfe06,3);
            runTo(active,0xc515b0,0xc515bc);
            calls.put(0xc539f4L,0xc4ed6eL);
            for (int x : new int[]{1,11,12,180,450,1000,1950,2400,2700,2855,2856,2857,
                    21845,21846,32768,65535})
                for (int control : new int[]{0x1357,0xa6e8}) load(x,control);
            println("I414_LOAD_OK native="+cases+" absent_literal_forms="+pointerForms);
        } finally {
            active.dispose();
        }
    }
}
