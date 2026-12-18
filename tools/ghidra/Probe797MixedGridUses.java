// Six stock caller slices for byte-cell grids in the two 512 KiB ROMs.
// @category opencalib
import ghidra.app.emulator.EmulatorHelper;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.memstate.MemoryState;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import java.util.*;

public class Probe797MixedGridUses extends Probe797ExternalMixedGrid {
    void prepare(EmulatorHelper e, long startup) throws Exception {
        active = e;
        e.registerCallOtherCallback("__nop", new BreakCallBack() {
            public boolean pcodeCallback(PcodeOpRaw op) { return true; }
        });
        e.registerCallOtherCallback("GetPagedOffset", new Translate(1, -1));
        e.registerCallOtherCallback("segment", new Translate(2, -1));
        e.registerCallOtherCallback("c166_reg_offset_addr", new Translate(1, 2));
        e.registerCallOtherCallback("c166_switch_load", new BreakCallBack() {
            public boolean pcodeCallback(PcodeOpRaw op) {
                MemoryState s = emulate.getMemoryState();
                long offset = s.getValue(op.getInput(1)) & 65535;
                long address = left > 0 ? (page << 14) | (offset & 0x3fff) : physical(offset);
                s.setValue(op.getOutput(), word(e, address));
                return true;
            }
        });
        runTo(e, startup, startup + 16);
        require(word(e, 0xfe04) == 0xe0 && word(e, 0xfe06) == 3, "DPP2/3");
        e.writeRegister("r0", 0xe100);
    }

    void testSelector(EmulatorHelper e) throws Exception {
        for (int input = 0; input < 256; input++) {
            by(e, physical(0xb048), input);
            by(e, 0xf899, 0x5a);
            runTo(e, 0x8517bc, 0x8517dc);
            require(by(e, 0xf899) == (input == 0 ? 0 : 1), "selector " + input);
        }
        println("MIXSELECT 256");
    }

    void testWordGates(EmulatorHelper e, long call) throws Exception {
        boolean first = call == 0x84908e || call == 0x84afcc;
        boolean b103 = call == 0x84908e || call == 0x84927e;
        long start = b103 ? (first ? 0x848fc2 : 0x8491b2) : (first ? 0x84af00 : 0x84b0be);
        long skip = b103 ? (first ? 0x849180 : 0x849372) : (first ? 0x84b09e : 0x84b25e);
        for (int flags : new int[]{0, 0x40, 0x80, 0xc0}) {
            word(e, physical(b103 ? 0x8bc2 : 0x8c5a), flags);
            runTo(e, start, (flags & (first ? 0x40 : 0x80)) != 0 ? start+12 : skip);
        }
    }

    void checkGrid(long[] a, long startup) throws Exception {
        long start=a[0], call=a[1], entry=a[2], sink=a[3], rowInput=a[4], colInput=a[5];
        long row=a[6], col=a[7], cells=a[8];
        int nr=(int)a[9], nc=(int)a[10], selected=(int)a[11];
        EmulatorHelper e = new EmulatorHelper(currentProgram);
        try {
            prepare(e, startup);
            calls.clear();
            calls.put(call, entry);
            for (long inner : new long[]{entry + (nr == 8 ? 20 : 18), entry + 42, entry + 70}) {
                byte[] op = getBytes(toAddr(inner), 4);
                require((op[0] & 255) == 0xda, "lookup helper call");
                calls.put(inner, (op[1] & 255L) << 16 | u16(op, 2));
            }
            if (selected >= 0) {
                if (selected == 0) testSelector(e);
                by(e, physical(0xb048), selected == 0 ? 0 : 255);
                runTo(e, 0x8517bc, 0x8517dc);
            }
            if (nr == 8) {
                by(e, physical(a[12]), 1);
                by(e, physical(sink), 0xa5);
                runTo(e, start, a[13]);
                require(by(e, physical(sink)) == 0xa5, "guarded caller");
                by(e, physical(a[12]), 0);
            } else {
                testWordGates(e, call);
            }
            int cases = 0;
            byte[] original = getBytes(toAddr(cells), nr * nc);
            for (int variant = 0; variant < 2; variant++) {
                byte[] values = original.clone();
                if (variant == 1) {
                    for (int n=0; n<values.length; n++) values[n]=(byte)(31+13*n);
                    e.writeMemory(toAddr(cells), values);
                }
                for (int r=0; r<nr; r++) for (int c=0; c<nc; c++) {
                    if (nr == 8) {
                        by(e, physical(rowInput), by(e, row+r));
                        word(e, physical(colInput), word(e, col+2L*c));
                    } else {
                        word(e, physical(rowInput), word(e, row+2L*r));
                        e.writeRegister("r4", (by(e, col+c) << 8) | 0x5a);
                    }
                    int expected = values[r*nc+c] & 255;
                    by(e, physical(sink), expected ^ 255);
                    runTo(e, start, call + 12);
                    require(by(e, physical(sink)) == expected, "sink " + call + " " + r + "," + c);
                    require(e.readRegister("r0").intValue() == 0xe100, "stack");
                    if (nr == 5) require(by(e, physical(colInput)) == by(e, col+c), "column cache");
                    cases++;
                }
            }
            println("MIXUSE " + call + " " + cells + " " + cases);
        } finally { e.dispose(); }
    }

    public void run() throws Exception {
        String[] args = getScriptArgs();
        String digest = HexFormat.of().formatHex(java.security.MessageDigest.getInstance("SHA-256")
                .digest(getBytes(toAddr(0x800000), 0x80000)));
        require(digest.equals(args[0]), "image SHA");
        for (int i=2; i<args.length; i++) {
            checkGrid(Arrays.stream(args[i].split(",")).mapToLong(Long::parseLong).toArray(),
                    Long.parseLong(args[1]));
        }
        println("MIXIMAGE " + digest);
    }
}
