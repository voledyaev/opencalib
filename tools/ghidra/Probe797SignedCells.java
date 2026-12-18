// Compare native signed-byte cells against a signed bilinear model on unsigned axes.
// @category opencalib
import ghidra.app.emulator.EmulatorHelper;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

public class Probe797SignedCells extends Probe797Maps2d {
    private int[] coordinates(int[] axis) {
        List<Integer> points = new ArrayList<>();
        for (int i=0; i<axis.length; i++) {
            points.add(axis[i]);
            if (i>0 && axis[i]-axis[i-1]>1) points.add((axis[i]+axis[i-1])/2);
        }
        points.add(0);
        points.add(255);
        return points.stream().distinct().mapToInt(Integer::intValue).toArray();
    }
    private int q8(int[] axis, int v) {
        if (v<=axis[0]) return 0;
        for (int i=1;i<axis.length;i++)
            if (v<axis[i]) return (i-1)*256+(v-axis[i-1])*256/(axis[i]-axis[i-1]);
        return (axis.length-1)*256;
    }
    private int mix(int a, int b, int f) { return a + Math.floorDiv((b-a)*f,256); }
    private int sample(byte[] cells, int nr, int nc, int qr, int qc) {
        int i=qr>>8, j=qc>>8, k=Math.min(nr-1,i+1), l=Math.min(nc-1,j+1);
        int a=mix(cells[i*nc+j],cells[i*nc+l],qc&255);
        int b=mix(cells[k*nc+j],cells[k*nc+l],qc&255);
        return mix(a,b,qr&255);
    }
    @Override public void run() throws Exception {
        for (String arg : getScriptArgs()) {
            long[] p=Arrays.stream(arg.split(",")).mapToLong(Long::parseLong).toArray();
            long setup=p[0],call=p[1],target=p[2],desc=p[3];
            calls.clear(); calls.put(call,target);
            calls.put(target+14,p[4]); calls.put(target+34,p[5]); calls.put(target+50,p[6]);
            EmulatorHelper e=fresh(0);
            try {
                runTo(e,setup,call);
                int off=e.readRegister("r12").intValue()&65535, page=e.readRegister("r13").intValue()&65535;
                require((page<<14)+off==desc,"descriptor");
                int nr=by(e,desc),nc=by(e,desc+1);
                int[] rows=new int[nr],cols=new int[nc];
                for(int i=0;i<nr;i++) rows[i]=by(e,desc+2+i);
                for(int i=0;i<nc;i++) cols[i]=by(e,desc+2+nr+i);
                long values=desc+2+nr+nc;
                byte[] stock=e.readMemory(toAddr(values),nr*nc);
                int x=e.readRegister("r14").intValue()&255, y=e.readRegister("r15").intValue()&255;
                runTo(e,call,call+4);
                require(e.readRegister("r4").shortValue()==sample(stock,nr,nc,q8(rows,x),q8(cols,y)), "caller");
                require(e.readRegister("r0").intValue()==0xa000,"caller stack");
                int[] xs=coordinates(rows),ys=coordinates(cols);
                int count=1;
                for(int variant=0;variant<2;variant++) {
                    byte[] z=stock.clone();
                    if(variant==1) {
                        for(int i=0;i<z.length;i++) z[i]=(byte)(149+67*i);
                        e.writeMemory(toAddr(values),z);
                    }
                    for(int a:xs) for(int b:ys) {
                        e.writeRegister("r12",off); e.writeRegister("r13",page);
                        e.writeRegister("r14",a); e.writeRegister("r15",b);
                        runTo(e,call,call+4);
                        require(e.readRegister("r4").shortValue()==sample(z,nr,nc,q8(rows,a),q8(cols,b)), "signed sample");
                        require(e.readRegister("r0").intValue()==0xa000,"stack");
                        count++;
                    }
                }
                println("SIGNED_CELLS "+call+" "+desc+" "+count);
            } finally { e.dispose(); }
        }
    }
}
