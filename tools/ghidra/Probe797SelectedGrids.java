// Execute factory axis CALL/store pairs and selector-dependent grid consumers.
// @category opencalib
import ghidra.app.emulator.EmulatorHelper;
import java.util.Arrays;

public class Probe797SelectedGrids extends Probe797Maps2d {
    private class Axis {
        int ram, header, count, site, target, after;
        boolean far, cached;
        byte[] points;

        Axis(int[] row, int i) throws Exception {
            ram=row[i]; header=row[i+1]; count=row[i+2]; site=row[i+3]; target=row[i+4];
            far=row[i+5]!=0; cached=row[i+6]!=0; after=row[i+7];
            points=getBytes(toAddr(header+1),count);
            calls.put((long)site,(long)target);
        }
        int produce(EmulatorHelper e, int input) throws Exception {
            int logical = far ? header & 0x3fff : header - (0x2e << 14);
            require(logical >= 0 && logical < 0x8000, "axis pointer");
            e.writeRegister("r12",logical);
            if (far) e.writeRegister("r13",header>>14);
            e.writeRegister(far ? "r14" : "r13",input);
            if (cached) e.writeRegister(far ? "r15" : "r14",0);
            runTo(e,site,after);
            int expected=axis(points,input);
            require(word(e,ram)==expected,"axis return/store at "+Long.toHexString(site));
            return expected;
        }
    }
    private int blend(int a,int b,int f) { return a + Math.floorDiv((b-a)*f,256); }

    private void sample(EmulatorHelper e,int start,int call,int data,Axis rows,Axis cols,
                        int rowInput,int colInput) throws Exception {
        int y=rows.produce(e,rowInput), x=cols.produce(e,colInput);
        int addr=data+(y>>8)*cols.count+(x>>8), fx=x&255, fy=y&255;
        int top=by(e,addr);
        if (fx!=0) top=blend(top,by(e,addr+1),fx);
        int wanted=top;
        if (fy!=0) {
            int next=addr+cols.count, bottom=by(e,next);
            if (fx!=0) bottom=blend(bottom,by(e,next+1),fx);
            wanted=blend(top,bottom,fy);
        }
        e.writeRegister("r0",0xa000);
        runTo(e,start,call+4);
        int actual=e.readRegister("r4").intValue() & 0xffff;
        require(actual==wanted && word(e,0x9ffc)==y && word(e,0x9ffe)==x,
                "lookup/stack at "+Long.toHexString(call)+" inputs "+rowInput+","+colInput+
                " expected "+wanted+" actual "+actual);
    }
    public void run() throws Exception {
        for (String arg : getScriptArgs()) {
            int[] row=Arrays.stream(arg.split(",")).mapToInt(Integer::parseInt).toArray();
            int call=row[0], start=row[2], total=0;
            calls.put((long)call,(long)row[1]);
            Axis y=new Axis(row,9), x=new Axis(row,17);
            EmulatorHelper e=fresh(0);
            try {
                for(int selector=0;selector<2;selector++){
                    by(e,row[8],selector==0 ? 0 : 0x80);
                    runTo(e,row[6],row[7]);
                    require(by(e,row[5])==selector,"selector result");
                    for (byte iy:y.points) for(byte ix:x.points){
                        sample(e,start,call,row[3+selector],y,x,iy&255,ix&255);total++;
                    }
                    for (int i=1;i<y.count;i++) for(int j=1;j<x.count;j++){
                        int loY=y.points[i-1]&255, hiY=y.points[i]&255;
                        int loX=x.points[j-1]&255, hiX=x.points[j]&255;
                        if(hiX-loX>1 && hiY-loY>1){
                            sample(e,start,call,row[3+selector],y,x,(loY+hiY)/2,(loX+hiX)/2);total++;
                        }
                    }
                    for(int iy:new int[]{0,255}) for(int ix:new int[]{0,255}){
                        sample(e,start,call,row[3+selector],y,x,iy,ix);total++;
                    }
                }
            }finally{e.dispose();}
            println("SELECTED_GRID "+call+" "+total+" PASS");
        }
    }
}
