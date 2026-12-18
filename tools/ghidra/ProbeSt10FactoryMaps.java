// Exact factory argument loads and lookup nodes for the ST10 far 2D format.
// @category opencalib
import ghidra.app.emulator.EmulatorHelper;

public class ProbeSt10FactoryMaps extends ProbeSt10AuxSets {
    long callPC, xSource, ySource;

    // runTo stops before CALLS and RETS. This bridge runs the actual argument
    // loads and helper, without claiming dispatch from the enclosing task.
    void checkPoint(EmulatorHelper emu, long site, long descriptor, long helper,
                    int x, int y, int expected) throws Exception {
        if (xSource < 0) emu.writeRegister("r8", x);
        else word(emu, xSource, x);
        word(emu, ySource, y);
        runTo(emu, site, callPC);
        require(emu.readRegister("r12").intValue() == (descriptor & 0x3fff)
                && emu.readRegister("r13").intValue() == (descriptor >> 14)
                && emu.readRegister("r14").intValue() == x
                && emu.readRegister("r15").intValue() == y, "caller arguments");
        runTo(emu, helper, -1);
        require((emu.readRegister("r4").intValue() & 255) == expected,
                "unexpected lookup at " + Long.toHexString(site) + " for " + x + "," + y);
        require(emu.readRegister("r0").intValue() == 0xa000, "helper stack");
    }

    @Override public void run() throws Exception {
        for (String arg : getScriptArgs()) {
            String[] fields = arg.split(",");
            long site = Long.decode(fields[0]);
            long descriptor = Long.decode(fields[1]);
            long helper = Long.decode(fields[2]);
            callPC = Long.decode(fields[3]);
            byte[] loads = getBytes(toAddr(site + 8), (int)(callPC - site - 8));
            // The wrapper admits only MOV r14,r8 or page 3D MOV r14,mem
            // followed by page 3D MOV r15,mem. Read the actual RAM operands.
            require(loads.length == 10 || loads.length == 16, "argument load length");
            xSource = loads.length == 10 ? -1 : 0xf4000 | u16(loads, 6);
            ySource = 0xf4000 | u16(loads, loads.length - 2);
            require(xSource != ySource, "aliased test inputs");
            byte[] call = getBytes(toAddr(callPC), 4);
            require((call[0] & 255) == 0xda
                    && ((call[1] & 255) << 16 | u16(call, 2)) == helper, "CALLS target");
            byte[] desc = getBytes(toAddr(descriptor), 16);
            int nx = u16(desc, 0), ny = u16(desc, 6);
            long values = far(desc, 12);
            require(nx >= 2 && nx <= 32 && ny >= 2 && ny <= 32, "descriptor shape");
            byte[] xs = getBytes(toAddr(far(desc, 2)), nx * 2);
            byte[] ys = getBytes(toAddr(far(desc, 8)), ny * 2);
            byte[] cells = getBytes(toAddr(values), nx * ny);
            EmulatorHelper emu = fresh();
            try {
                for (int ix = 0; ix < nx; ix++) {
                    for (int iy = 0; iy < ny; iy++) {
                        checkPoint(emu, site, descriptor, helper, u16(xs, ix * 2),
                                   u16(ys, iy * 2), cells[ix * ny + iy] & 255);
                    }
                }
                // Clamp both axes separately, at the opposite pair of edges.
                int mx = nx / 2, my = ny / 2;
                int clamps = 0;
                if (u16(xs, 0) > 0) {
                    checkPoint(emu, site, descriptor, helper, u16(xs, 0) - 1,
                               u16(ys, my * 2), cells[my] & 255);
                    clamps++;
                }
                if (u16(xs, 2 * (nx - 1)) < 65535) {
                    checkPoint(emu, site, descriptor, helper, u16(xs, (nx - 1) * 2) + 1,
                               u16(ys, my * 2), cells[(nx - 1) * ny + my] & 255);
                    clamps++;
                }
                if (u16(ys, 0) > 0) {
                    checkPoint(emu, site, descriptor, helper, u16(xs, mx * 2),
                               u16(ys, 0) - 1, cells[mx * ny] & 255);
                    clamps++;
                }
                if (u16(ys, 2 * (ny - 1)) < 65535) {
                    checkPoint(emu, site, descriptor, helper, u16(xs, mx * 2),
                               u16(ys, (ny - 1) * 2) + 1, cells[mx * ny + ny - 1] & 255);
                    clamps++;
                }
                // Asymmetric cells expose a swapped stride on rectangular tables.
                for (int ix : new int[]{0, (nx - 1) / 2, nx - 2}) {
                    for (int iy : new int[]{0, (ny - 1) / 2, ny - 2}) {
                        int x0 = u16(xs, 2 * ix), x1 = u16(xs, 2 * ix + 2);
                        int y0 = u16(ys, 2 * iy), y1 = u16(ys, 2 * iy + 2);
                        int x = (x0 + x1) / 2, y = (y0 + y1) / 2;
                        require(x0 < x && x < x1 && y0 < y && y < y1, "interior point");
                        int low = blend(cells[ix * ny + iy] & 255, cells[ix * ny + iy + 1] & 255,
                                        y0, y1, y);
                        int high = blend(cells[(ix + 1) * ny + iy] & 255,
                                         cells[(ix + 1) * ny + iy + 1] & 255, y0, y1, y);
                        checkPoint(emu, site, descriptor, helper, x, y, blend(low, high, x0, x1, x));
                    }
                }
                // Constant or repeated factory cells can hide transposed axes.
                // This final control replaces only the emulator's values array.
                require(nx >= 3 && ny >= 3 && cells.length <= 256, "stride control geometry");
                byte[] indices = new byte[cells.length];
                for (int i = 0; i < indices.length; i++) indices[i] = (byte)i;
                emu.writeMemory(toAddr(values), indices);
                checkPoint(emu, site, descriptor, helper, u16(xs, 2), u16(ys, 4), ny + 2);
                checkPoint(emu, site, descriptor, helper, u16(xs, 4), u16(ys, 2), 2 * ny + 1);
                println("ST10_MAP " + site + " " + descriptor + " " + helper + " "
                        + values + " " + nx + " " + ny + " " + (nx * ny + 11 + clamps));
            } finally {
                emu.dispose();
            }
        }
    }
}
