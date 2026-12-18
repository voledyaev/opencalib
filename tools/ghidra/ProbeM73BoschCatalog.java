// Factory-only M73 Bosch map index, axis, cache and table checks.
// @category opencalib
import ghidra.app.emulator.EmulatorHelper;
import java.util.*;

public class ProbeM73BoschCatalog extends ProbeM73BoschMapGroups {
    private byte[] expectedRam;

    private static class Axis {
        long call, end, cache;
        int[] points;

        Axis(long[] row, int k, ProbeM73BoschCatalog script) throws Exception {
            call = row[k]; end = call + row[k+1]; cache = row[k+3];
            points = new int[(int)row[k+4]];
            for (int i = 0; i < points.length; i++) points[i] = script.getShort(script.toAddr(row[k+2] + 2*i));
        }
    }

    private void axisCall(EmulatorHelper emu, Axis axis, int input, Set<Long> allowed) throws Exception {
        emu.writeRegister("r9", input & 65535);
        execute(emu, axis.call, axis.end, allowed);
        expectedCache(expectedRam,axis.cache,packed(axis.points,input),input);
        if (word(emu,axis.cache) != packed(axis.points,input)
                || word(emu,axis.cache+2) != (input & 65535))
            throw new Exception("axis cache differs");
    }

    private void check(EmulatorHelper emu, Axis x, Axis y, int inputX, int inputY,
                       long caller, long values, Set<Long> allowed) throws Exception {
        axisCall(emu,x,inputX,allowed);
        if (y != null) axisCall(emu,y,inputY,allowed);
        execute(emu,caller,caller+8,allowed);
        int px = packed(x.points,inputX), py = y == null ? 0 : packed(y.points,inputY);
        int nx = x.points.length, fx = px & 255, fy = py & 255;
        long at = values + 2L * ((py >> 8) * nx + (px >> 8));
        int top = word(emu,at);
        if (fx != 0) top = lerp(top,word(emu,at+2),fx);
        int wanted = top;
        if (fy != 0) {
            long next = at + 2L * nx;
            int bottom = word(emu,next);
            if (fx != 0) bottom = lerp(bottom,word(emu,next+2),fx);
            wanted = lerp(top,bottom,fy);
        }
        if (!operandStack.isEmpty() || (emu.readRegister("r4").intValue() & 65535) != wanted)
            throw new Exception("lookup mismatch at " + inputX + "," + inputY);
    }

    private int checkTable(long[] row, long[] context, Set<Long> allowed) throws Exception {
        Axis x = new Axis(row,3,this);
        Axis y = row.length == 8 ? null : new Axis(row,8,this);
        int[] xs = x.points, ys = y == null ? new int[]{0} : y.points;
        long caller = row[0], values = row[2];
        EmulatorHelper emu = fresh();
        int cases = 0;
        try {
            execute(emu,context[0],-1,Collections.emptySet());
            long base = context[1], global = context[2];
            if (word(emu,global) != (base & 65535) || word(emu,global+2) != base >> 16)
                throw new Exception("initializer selected another pointer base");
            expectedRam = new byte[65536];
            Arrays.fill(expectedRam,(byte)0xa5);
            emu.writeMemory(toAddr(0xf0000),expectedRam);
            byte[] before = emu.readMemory(toAddr(0),0x90000);
            for (int i : xs) for (int j : ys) {
                check(emu,x,y,i,j,caller,values,allowed); cases++;
            }
            for (int i=1; i<xs.length; i++) {
                if (xs[i]-xs[i-1] < 2) continue;
                int xx = xs[i-1] + (xs[i]-xs[i-1])/2;
                if (y == null) {check(emu,x,null,xx,0,caller,values,allowed); cases++;}
                else for (int j=1; j<ys.length; j++) {
                    if (ys[j]-ys[j-1] < 2) continue;
                    int yy = ys[j-1] + (ys[j]-ys[j-1])/2;
                    check(emu,x,y,xx,yy,caller,values,allowed); cases++;
                }
            }
            if (xs[0] > -32768) {check(emu,x,y,xs[0]-1,ys[0],caller,values,allowed); cases++;}
            if (xs[xs.length-1] < 32767) {check(emu,x,y,xs[xs.length-1]+1,ys[0],caller,values,allowed); cases++;}
            if (y != null && ys[0] > -32768) {check(emu,x,y,xs[0],ys[0]-1,caller,values,allowed); cases++;}
            if (y != null && ys[ys.length-1] < 32767) {check(emu,x,y,xs[0],ys[ys.length-1]+1,caller,values,allowed); cases++;}
            byte[] after = emu.readMemory(toAddr(0),before.length);
            for (int k=0; k<before.length; k++)
                if ((k<0xfe00 || k>=0x10000) && before[k]!=after[k]) throw new Exception("ROM scope");
            // Replace only emulator cells for two distinguishing controls. This
            // catches transposition on flat or symmetric factory surfaces.
            int count = xs.length * ys.length;
            byte[] indices = new byte[count*2];
            for (int k=0; k<count; k++) {
                indices[2*k]=(byte)k;
                indices[2*k+1]=(byte)(k>>8);
            }
            emu.writeMemory(toAddr(values),indices);
            check(emu,x,y,xs[0],ys[ys.length-1],caller,values,allowed);
            check(emu,x,y,xs[xs.length-1],ys[0],caller,values,allowed);
            if (!Arrays.equals(expectedRam,emu.readMemory(toAddr(0xf0000),expectedRam.length)))
                throw new Exception("RAM scope");
            return cases+2;
        } finally { emu.dispose(); }
    }

    public void run() throws Exception {
        String[] a = getScriptArgs();
        long[] c = Arrays.stream(a[0].split(",")).mapToLong(Long::parseLong).toArray();
        axisSpecial = c[5]+0x54; mapSpecial = c[7]+(c[8]!=0 ? 0x58 : 0x4c);
        pushAt=c[5]+8; popAt=c[5]+0x86;
        Set<Long> allowed = new HashSet<>(Arrays.asList(c[3],c[4],c[5],c[6],c[7]));
        for (int i=1; i<a.length; i++) {
            long[] row=Arrays.stream(a[i].split(",")).mapToLong(Long::parseLong).toArray();
            try {
                int cases=checkTable(row,c,allowed);
                println("BOSCH_TABLE "+row[0]+" "+row[1]+" "+row[2]+" "+cases+" PASS");
            } catch (Exception error) {
                println("BOSCH_BLOCKED "+row[0]+" "+row[1]+" "+row[2]+" "+error.getMessage());
            }
        }
    }
}
