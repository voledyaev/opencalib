// Run the measured split-argument external grid ABI at its normal wrapper entry.
// @category opencalib
import ghidra.app.emulator.EmulatorHelper;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.memstate.MemoryState;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import ghidra.program.model.listing.Instruction;
import java.util.*;

public class Probe797ExternalMixedGrid extends Probe797Maps2d {
    private long paged(long off) {
        return physical(off & 65535);
    }
    boolean allowedPage(long value) {
        return value==3 || value==0x206 || value==0x207;
    }
    @Override void runTo(EmulatorHelper e, long start, long stop) throws Exception {
        e.writeRegister(e.getPCRegister(),start);
        returns.clear(); left=0;
        for (int step=0;step<4000;step++) {
            long pc=e.getExecutionAddress().getOffset();
            if (pc==stop && returns.isEmpty()) return;
            if (getInstructionAt(toAddr(pc))==null) disassemble(toAddr(pc));
            Instruction ins=getInstructionAt(toAddr(pc));
            require(ins!=null,"external decode");
            byte[] op=ins.getBytes();
            String mn=ins.getMnemonicString().toLowerCase();
            if (mn.equals("calls")) {
                long dest=((op[1]&255L)<<16)|u16(op,2);
                require(Objects.equals(calls.get(pc),dest) && left==0,"external call");
                returns.push(pc+4); e.writeRegister(e.getPCRegister(),dest); continue;
            }
            if (mn.equals("rets")) {
                require(!returns.isEmpty(),"unexpected external return");
                e.writeRegister(e.getPCRegister(),returns.pop()); continue;
            }
            boolean ext=mn.equals("extp");
            if (ext) {
                page=(op[0]&255)==0xdc ? e.readRegister("r"+(op[1]&15)).intValue()&1023 : u16(op,2);
                require(allowedPage(page),"external EXTP");
                left=1+((op[1]>>4)&3);
            }
            require(e.step(monitor),"external step at "+Long.toHexString(pc));
            if (!ext && left>0) left--;
        }
        throw new Exception("external bounded run");
    }
    private int[] axisPoints(EmulatorHelper e,long at,int n,int width) {
        int[] p=new int[n];
        for (int i=0;i<n;i++) p[i]=width==1?by(e,at+i):word(e,at+2L*i);
        return p;
    }
    private int coord(int[] p,int v) {
        if (v<=p[0]) return 0;
        if (v>=p[p.length-1]) return 256*(p.length-1);
        int i=0; while (v>=p[i+1]) i++;
        return 256*i+256*(v-p[i])/(p[i+1]-p[i]);
    }
    private int mix(int a,int b,int f) {return a+Math.floorDiv((b-a)*f,256);}
    private int result(byte[] z,int nr,int nc,int qr,int qc) {
        int r=qr>>>8,c=qc>>>8, rr=Math.min(r+1,nr-1),cc=Math.min(c+1,nc-1);
        return mix(mix(z[r*nc+c]&255,z[r*nc+cc]&255,qc&255),
                   mix(z[rr*nc+c]&255,z[rr*nc+cc]&255,qc&255),qr&255);
    }
    @Override public void run() throws Exception {
        String[] args=getScriptArgs();
        String seen=HexFormat.of().formatHex(java.security.MessageDigest.getInstance("SHA-256")
            .digest(getBytes(toAddr(0x800000),0x80000)));
        require(seen.equals(args[0]),"external ROM SHA-256");
        println("EXTIMAGE "+seen);
        long startup=Long.parseLong(args[1]);
        for(int idx=2;idx<args.length;idx++){
            long[] t=Arrays.stream(args[idx].split(",")).mapToLong(Long::parseLong).toArray();
            long caller=t[0], entry=t[1], end=t[2], map=t[3], a=t[4],b=t[5],g=t[6];
            long desc=t[7], row=t[10], col=t[12], cells=t[14], stack=0xe100;
            int nr=(int)t[8],nc=(int)t[9],rw=(int)t[11],cw=(int)t[13];
            EmulatorHelper e=new EmulatorHelper(currentProgram); active=e;
            try {
                e.registerCallOtherCallback("GetPagedOffset",new Translate(1,-1));
                e.registerCallOtherCallback("segment",new Translate(2,-1));
                e.registerCallOtherCallback("c166_reg_offset_addr",new Translate(1,2));
                // MOV same-register indirect uses this p-code hook on the C166 backend.
                e.registerCallOtherCallback("c166_switch_load",new BreakCallBack() {
                    @Override public boolean pcodeCallback(PcodeOpRaw op) {
                        MemoryState s=emulate.getMemoryState();
                        long off=s.getValue(op.getInput(1))&65535;
                        long at=left>0 ? (page<<14)|(off&0x3fff) : paged(off);
                        s.setValue(op.getOutput(),word(e,at)); return true;
                    }
                });
                runTo(e,startup,startup+16);
                int[] dpp={0x204,0x205,0xe0,3};
                for(int j=0;j<4;j++)require(word(e,0xfe00+2*j)==dpp[j],"DPP");
                calls.clear(); calls.put(caller,entry);
                for(long pc=entry;pc<end;pc+=2){
                    if((getByte(toAddr(pc))&255)==0xda) {
                        long dest=((getByte(toAddr(pc+1))&255L)<<16)|u16(getBytes(toAddr(pc+2),2),0);
                        require(dest==a || dest==b || dest==g,"external unknown helper"); calls.put(pc,dest);
                    }
                }
                int[] rows=axisPoints(e,row,nr,rw),cols=axisPoints(e,col,nc,cw);
                int[][] pairs={{rows[0],cols[0]},{rows[nr-1],cols[nc-1]},{rows[1],cols[nc-1]},
                               {rows[nr-1],cols[0]},{(rows[0]+rows[1])/2,(cols[0]+cols[1])/2}};
                boolean signedWords=t[15]==1;
                if (signedWords) {
                    ArrayList<int[]> nodes=new ArrayList<>();
                    for (int i=-1;i<=nr;i++) {
                        int x=i<0 ? -32768 : (i==nr ? 32767 : (short)rows[i]);
                        for (int j=0;j<nc;j++) nodes.add(new int[]{x,cols[j]});
                    }
                    for(int i=0;i<nr;i++) rows[i]=(short)rows[i];
                    pairs=nodes.toArray(new int[0][]);
                }
                int count=0;
                for(int variant=0;variant<2;variant++){
                    byte[] z=e.readMemory(toAddr(cells),nr*nc*(signedWords?2:1));
                    if(variant==1){
                        for(int j=0;j<z.length;j++)z[j]=(byte)(31+57*j+19*(j/nc));
                        e.writeMemory(toAddr(cells),z);
                    }
                    for(int[] xy:pairs){
                        e.writeRegister("r0",stack); e.writeRegister("r12",nr);
                        e.writeRegister("r13",row&0x3fff); e.writeRegister("r14",row>>>14); e.writeRegister("r15",nc);
                        word(e,stack,(int)(col&0x3fff)); word(e,stack+2,(int)(col>>>14));
                        word(e,stack+4,(int)(cells&0x3fff)); word(e,stack+6,(int)(cells>>>14));
                        word(e,stack+8,xy[0]); word(e,stack+10,xy[1]);
                        runTo(e,caller,caller+4);
                        int qr=coord(rows,xy[0]), qc=coord(cols,xy[1]);
                        int expected=signedWords ? u16(z,2*((qr>>>8)*nc+(qc>>>8))) : result(z,nr,nc,qr,qc);
                        require((e.readRegister("r4").intValue()&65535)==expected,"external value at "+Long.toHexString(caller));
                        require((e.readRegister("r0").intValue()&65535)==stack,"external stack");
                        count++;
                    }
                }
                println("EXTGRID "+caller+" "+desc+" "+count);
            } finally {e.dispose();}
        }
    }
}
