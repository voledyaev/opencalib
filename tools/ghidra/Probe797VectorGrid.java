// Factory indexed pointer setup and monolithic unsigned bilinear lookup.
// @category opencalib
import ghidra.app.emulator.EmulatorHelper;
import java.security.MessageDigest;
import java.util.*;

public class Probe797VectorGrid extends Probe797Maps2d {
    private int interval(int[] axis, int input) {
        int i=0;
        while (i+1<axis.length && input >= axis[i+1]) i++;
        return i;
    }
    private int mix(int a, int b, int lo, int hi, int v) {
        if (v<=lo || lo==hi) return a;
        return a + (b-a)*(Math.min(v,hi)-lo)/(hi-lo);
    }
    private int result(int[] x, int[] y, byte[] z, int row, int col) {
        int i=interval(x,row), j=interval(y,col);
        int ii=Math.min(i+1,x.length-1), jj=Math.min(j+1,y.length-1), n=y.length;
        int a=mix(z[i*n+j]&255,z[i*n+jj]&255,y[j],y[jj],col);
        int b=mix(z[ii*n+j]&255,z[ii*n+jj]&255,y[j],y[jj],col);
        return mix(a,b,x[i],x[ii],row);
    }
    private int[] axis(EmulatorHelper e, long address, int n) throws Exception {
        int[] a=new int[n];
        for(int i=0;i<n;i++) {
            a[i]=by(e,address+i);
            require(i==0 || a[i]>a[i-1],"u8 axis order");
        }
        return a;
    }
    @Override public void run() throws Exception {
        String[] args=getScriptArgs();
        String sha=HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
            .digest(getBytes(toAddr(0),0xd0000)));
        require(sha.equals(args[0]),"factory SHA");
        for(int k=1;k<args.length;k++) {
            long[] v=Arrays.stream(args[k].split(",")).mapToLong(Long::parseLong).toArray();
            long setup=v[0], call=v[1], target=v[2], selector=v[3], value=v[4], slot=v[5], desc=v[6];
            boolean full=v[7]!=0;
            EmulatorHelper e=fresh(0);
            try {
                calls.clear(); calls.put(call,target);
                by(e,physical(selector),(int)value);
                runTo(e,setup,call);
                int off=e.readRegister("r12").intValue()&65535, page=e.readRegister("r13").intValue()&65535;
                require(word(e,slot)==off && word(e,slot+2)==page && (page<<14)+off==desc,"slot/argument");
                int nr=by(e,desc),nc=by(e,desc+1);
                int[] rows=axis(e,desc+2,nr), cols=axis(e,desc+2+nr,nc);
                long cells=desc+2+nr+nc;
                require(nr>=2 && nc>=2 && ((cells+nr*nc-1)>>>14)==page,"grid extent");
                byte[] stock=e.readMemory(toAddr(cells),nr*nc);
                int sourceX=e.readRegister("r14").intValue()&255,sourceY=e.readRegister("r15").intValue()&255;
                runTo(e,call,call+4);
                require((e.readRegister("r4").intValue()&65535)==result(rows,cols,stock,sourceX,sourceY),
                        "callsite input/result");
                int tested=1;
                if(full) for(int variant=0;variant<2;variant++) {
                    byte[] z=stock.clone();
                    if(variant==1) {
                        for(int i=0;i<z.length;i++) z[i]=(byte)(19+71*i+33*(i/nc));
                        e.writeMemory(toAddr(cells),z);
                    }
                    ArrayList<int[]> xy=new ArrayList<>();
                    for(int x:rows) for(int y:cols) xy.add(new int[]{x,y});
                    for(int x:new int[]{0,255}) for(int y:new int[]{0,255}) xy.add(new int[]{x,y});
                    for(int i=0;i<nr-1;i++) for(int j=0;j<nc-1;j++)
                        xy.add(new int[]{(rows[i]+rows[i+1])/2,(cols[j]+cols[j+1])/2});
                    for(int[] point:xy) {
                        e.writeRegister("r12",off); e.writeRegister("r13",page);
                        e.writeRegister("r14",0x6b00|point[0]); e.writeRegister("r15",0xd400|point[1]);
                        int expected=result(rows,cols,z,point[0],point[1]);
                        runTo(e,call,call+4);
                        int actual=e.readRegister("r4").intValue()&65535;
                        require(actual==expected, "grid "+Long.toHexString(desc)+" x="+point[0]+
                                " y="+point[1]+" expected="+expected+" actual="+actual);
                        require((e.readRegister("r0").intValue()&65535)==0xa000,"stack");
                        tested++;
                    }
                }
                println("VECTOR_GRID "+call+" "+value+" "+slot+" "+desc+" "+nr+" "+nc+" "+tested);
            } finally {e.dispose();}
        }
    }
}
