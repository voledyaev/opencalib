// Execute actual outer pointer setups, complete grid wrappers and their nested lookups.
// @category opencalib
import ghidra.app.emulator.EmulatorHelper;
import java.util.Arrays;

public class Probe797WrapperAxes extends Probe797Maps2d {
    private int[] points(EmulatorHelper emu, long start, int n, int width, boolean signed) {
        int[] out = new int[n];
        for (int i = 0; i < n; i++) {
            int v = width == 1 ? by(emu, start+i) : word(emu, start+2L*i);
            out[i] = signed ? (byte)v : v;
        }
        return out;
    }

    private int q8(int[] axis, int input) {
        if (input <= axis[0]) return 0;
        if (input >= axis[axis.length-1]) return (axis.length-1)*256;
        int cell = 0;
        while (input >= axis[cell+1]) cell++;
        return cell*256 + 256*(input-axis[cell])/(axis[cell+1]-axis[cell]);
    }

    private int mix(int a, int b, int frac) {
        return a + Math.floorDiv((b-a)*frac,256);
    }

    private int interpolate(byte[] cells, int nr, int nc, int qr, int qc) {
        int r = qr >>> 8, c = qc >>> 8;
        int nextRow = Math.min(r+1,nr-1), nextCol = Math.min(c+1,nc-1);
        int a = mix(cells[r*nc+c]&255,cells[r*nc+nextCol]&255,qc&255);
        int b = mix(cells[nextRow*nc+c]&255,cells[nextRow*nc+nextCol]&255,qc&255);
        return mix(a,b,qr&255);
    }

    @Override public void run() throws Exception {
        for (String arg : getScriptArgs()) {
            long[] v = Arrays.stream(arg.split(",")).mapToLong(Long::parseLong).toArray();
            long outer = v[0], setup = v[1], selector = v[2], selected = v[3];
            long start = v[4], innerMap = v[5], axisA = v[6], axisB = v[7], lookup = v[8];
            long desc = v[9], row = v[12], col = v[14], values = v[16];
            int nr = (int)v[10], nc = (int)v[11], rw = (int)v[13], cw = (int)v[15];
            boolean synthetic = outer == 0;
            calls.clear();
            if (!synthetic) calls.put(outer,start);
            calls.put(start + 14,axisA);
            calls.put(innerMap - 16,axisB);
            calls.put(innerMap,lookup);
            EmulatorHelper e = fresh(0);
            try {
                if (synthetic) {
                    by(e,desc,nr); by(e,desc+1,nc);
                    for (int i=0;i<nr;i++) by(e,row+i,-80+45*i);
                    for (int i=0;i<nc;i++) by(e,col+i,8+48*i);
                } else {
                    if (selector >= 0) by(e,physical(selector),(int)selected);
                    runTo(e,setup,outer);
                    int offset = e.readRegister("r12").intValue() & 65535;
                    int page = e.readRegister("r13").intValue() & 65535;
                    require(((page<<14)+offset) == desc, "outer descriptor");
                }
                int[] rows = points(e,row,nr,rw,synthetic), cols = points(e,col,nc,cw,false);
                int cases = 0;
                if (!synthetic) {
                    int sourceRow = e.readRegister("r14").intValue() & (rw == 1 ? 255 : 65535);
                    int sourceCol = e.readRegister("r15").intValue() & (cw == 1 ? 255 : 65535);
                    byte[] factoryCells = e.readMemory(toAddr(values), nr*nc);
                    int result = interpolate(factoryCells, nr, nc, q8(rows, sourceRow), q8(cols, sourceCol));
                    runTo(e, outer, outer + 4);
                    require((e.readRegister("r4").intValue() & 65535) == result, "complete outer call");
                    require((e.readRegister("r0").intValue() & 65535) == 0xa000, "outer return stack");
                    cases++;
                }
                int[][] coords = {
                    {rows[0],cols[0]}, {rows[nr-1],cols[nc-1]}, {rows[1],cols[nc-1]},
                    {rows[nr-1],cols[0]}, {(rows[0]+rows[1])/2,(cols[0]+cols[1])/2},
                    {(rows[nr-2]+rows[nr-1])/2,(cols[nc-2]+cols[nc-1])/2}
                };
                for (int variant = synthetic ? 1 : 0; variant < 2; variant++) {
                    byte[] cells = e.readMemory(toAddr(values),nr*nc);
                    if (variant == 1) {
                        for (int i=0;i<cells.length;i++) cells[i]=(byte)(19+67*i+23*(i/nc));
                        e.writeMemory(toAddr(values),cells);
                    }
                    for (int[] xy : coords) {
                        e.writeRegister("r12",desc & 0x3fff);
                        e.writeRegister("r13",desc >>> 14);
                        e.writeRegister("r14",xy[0] & 65535);
                        e.writeRegister("r15",xy[1] & 65535);
                        int qr=q8(rows,xy[0]), qc=q8(cols,xy[1]);
                        runTo(e,start,innerMap);
                        require(word(e,0x9ffc)==qr && word(e,0x9ffe)==qc,"packed coordinates");
                        require((e.readRegister("r12").intValue()&0xffff) == (values&0x3fff)
                                && (e.readRegister("r13").intValue()&0xffff)==(values>>>14),
                                "native value pointer");
                        require((e.readRegister("r14").intValue()&0xffff)==((desc+1)&0x3fff)
                                && (e.readRegister("r15").intValue()&0xffff)==(desc>>>14),
                                "native stride pointer");
                        runTo(e,innerMap,innerMap+6);
                        require((e.readRegister("r4").intValue()&65535)==interpolate(cells,nr,nc,qr,qc),
                                "native interpolated result");
                        require((e.readRegister("r0").intValue()&65535)==0xa000,"caller stack");
                        cases++;
                    }
                }
                println("GRID_WRAPPER "+outer+" "+selected+" "+desc+" "+cases);
            } finally { e.dispose(); }
        }
    }
}
