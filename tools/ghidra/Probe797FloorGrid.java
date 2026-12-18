// Test normal factory callers and inspect the cell pointer and value selected by the callee.
// @category opencalib
import ghidra.app.emulator.EmulatorHelper;
import java.security.MessageDigest;
import java.util.*;

public class Probe797FloorGrid extends Probe797Maps2d {
    private int floorIndex(int[] axis, int input) {
        int i = 0;
        while (i + 1 < axis.length && input >= axis[i + 1]) i++;
        return i;
    }
    private int[] points(EmulatorHelper e, long base, int n) throws Exception {
        int[] axis = new int[n];
        for (int i = 0; i < n; i++) {
            axis[i] = by(e, base + i);
            require(i == 0 || axis[i] > axis[i - 1], "axis order");
        }
        return axis;
    }
    private Set<Integer> sample(int[] axis) {
        Set<Integer> inputs = new TreeSet<>(Set.of(0, 255));
        for (int v : axis) {
            inputs.add(v);
            if (v > 0) inputs.add(v - 1);
            if (v < 255) inputs.add(v + 1);
        }
        return inputs;
    }
    private void check(EmulatorHelper e, long call, int[] rows, int[] cols,
                       long values, byte[] cells) throws Exception {
        int r = floorIndex(rows, e.readRegister("r14").intValue() & 255);
        int c = floorIndex(cols, e.readRegister("r15").intValue() & 255);
        int index = r * cols.length + c;
        runTo(e, call, call + 4);
        int ptr = e.readRegister("r12").intValue() & 65535;
        int page = e.readRegister("r13").intValue() & 65535;
        require(((page << 14) + ptr) == values + index, "cell pointer");
        require((e.readRegister("r4").intValue() & 65535) == (cells[index] & 255), "cell value");
        require((e.readRegister("r0").intValue() & 65535) == 0xa000, "stack");
    }
    @Override public void run() throws Exception {
        String[] args = getScriptArgs();
        String sha = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
            .digest(getBytes(toAddr(0), 0xd0000)));
        require(sha.equals(args[0]), "factory SHA");
        for (int i = 1; i < args.length; i++) {
            long[] t = Arrays.stream(args[i].split(",")).mapToLong(Long::parseLong).toArray();
            long setup=t[0], call=t[1], target=t[2], select=t[3], choice=t[4], desc=t[5];
            EmulatorHelper e = fresh(0);
            try {
                calls.clear(); calls.put(call, target);
                if (select >= 0) by(e, physical(select), (int)choice);
                runTo(e, setup, call);
                int off=e.readRegister("r12").intValue() & 65535, page=e.readRegister("r13").intValue() & 65535;
                require(((page << 14) + off) == desc, "descriptor pointer");
                int nr=by(e,desc), nc=by(e,desc+1);
                int[] rows=points(e,desc+2,nr), cols=points(e,desc+2+nr,nc);
                long values=desc+2+nr+nc;
                byte[] cells=e.readMemory(toAddr(values),nr*nc);
                check(e,call,rows,cols,values,cells);
                int count=1;
                for (int variant=0;variant<2;variant++) {
                    if (variant==1) {
                        for (int j=0;j<cells.length;j++) cells[j]=(byte)(19+73*j);
                        e.writeMemory(toAddr(values),cells);
                    }
                    for (int x:sample(rows)) for (int y:sample(cols)) {
                        e.writeRegister("r12",off); e.writeRegister("r13",page);
                        e.writeRegister("r14",0x6900|x); e.writeRegister("r15",0xac00|y);
                        check(e,call,rows,cols,values,cells);
                        count++;
                    }
                }
                println("FLOOR_GRID "+call+" "+choice+" "+desc+" "+count);
            } finally {e.dispose();}
        }
    }
}
