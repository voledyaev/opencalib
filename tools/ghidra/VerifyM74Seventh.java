// Run via audit_m74_seventh.py --headless. One segment per factory file;
// keeping the low 16 address bits preserves both absolute and relative local jumps.
// @category opencalib
import java.util.TreeMap;

public class VerifyM74Seventh extends VerifyI444CylinderR4 {
    @Override public void run() throws Exception {
        var counts=new TreeMap<Integer,Integer>();
        for(int n=0;n<119;n++) {
            long base=0x100000L+(n<<16);
            int start=getShort(toAddr(base))&65535;
            int dest=getShort(toAddr(base+2))&65535;
            if(start<4 || start+4096>65536 || dest==0 || dest>=0x4000)
                throw new Exception("bad segment "+n);
            int size=verifyPath(base+start,dest,base+start+4096);
            counts.merge(size,1,Integer::sum);
        }
        println("M74_SEVENTH_OK "+counts);
    }
}
