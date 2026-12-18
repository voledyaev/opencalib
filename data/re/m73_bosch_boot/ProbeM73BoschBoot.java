/* Bounded static boot CFG and explicit external boundaries; no hardware claim.
 * @category opencalib
 */
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Instruction;
import java.util.*;
import ghidra.app.emulator.EmulatorHelper;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.memstate.MemoryState;
import ghidra.pcode.pcoderaw.PcodeOpRaw;

public class ProbeM73BoschBoot extends GhidraScript {
    private int left,watchdogs;private long segment;private EmulatorHelper active;
    private void word(EmulatorHelper e,long a,int v){e.writeMemory(toAddr(a),new byte[]{(byte)v,(byte)(v>>8)});}
    private int word(EmulatorHelper e,long a){byte[] b=e.readMemory(toAddr(a),2);return(b[0]&255)|((b[1]&255)<<8);}
    private long pair(EmulatorHelper e,String lo,String hi){return(e.readRegister(lo).longValue()&65535)|((e.readRegister(hi).longValue()&65535)<<16);}
    private EmulatorHelper fresh(){
        left=0;segment=0;watchdogs=0;EmulatorHelper e=new EmulatorHelper(currentProgram);active=e;
        e.registerCallOtherCallback("GetPagedOffset",new Translate(1,-1));e.registerCallOtherCallback("segment",new Translate(2,-1));e.registerCallOtherCallback("c166_reg_offset_addr",new Translate(1,2));
        for(int r=0;r<16;r++)e.writeRegister("r"+r,0);e.writeRegister("PSW",0);word(e,0xff1c,0);word(e,0xff1e,65535);
        for(int k=0;k<4;k++)word(e,0xfe00+k*2,k);return e;
    }
    private void execute(EmulatorHelper e,long start,long end)throws Exception{
        e.writeRegister(e.getPCRegister(),start);Long ret=null;
        for(int n=0;n<1000;n++){
            long pc=e.getExecutionAddress().getOffset();if(pc==end){if(ret!=null)throw new Exception("unfinished call");return;}
            Instruction ins=getInstructionAt(toAddr(pc));if(ins==null){disassemble(toAddr(pc));ins=getInstructionAt(toAddr(pc));}if(ins==null)throw new Exception("decode");
            byte[] b=ins.getBytes();String m=ins.getMnemonicString().toLowerCase();
            if(m.equals("calls")){long target=((b[1]&255)<<16)|(b[2]&255)|((b[3]&255)<<8);
                if(ret!=null||!((pc==0x8a702&&target==0x8a5b2)||((pc==0x8a72a||pc==0x8a7ce)&&target==0x8a58c)))throw new Exception("unexpected call "+ins);
                ret=pc+4;e.writeRegister(e.getPCRegister(),target);continue;}
            if(m.equals("rets")){if(ret==null||(pc!=0x8a5b0&&pc!=0x8a5c6))throw new Exception("unexpected return");e.writeRegister(e.getPCRegister(),ret);ret=null;continue;}
            boolean ext=m.equals("exts");if(ext){if((b[0]&255)==0xdc)segment=e.readRegister("r"+(b[1]&15)).longValue()&255;else if((b[0]&255)==0xd7)segment=(b[2]&255)|((b[3]&255)<<8);else throw new Exception("unknown EXTS");left=((b[1]>>4)&3)+1;}
            if(!e.step(monitor))throw new Exception(e.getLastError()+" at "+ins);if(!ext&&left>0)left--;
        }throw new Exception("step bound");
    }
    private void ramCrc()throws Exception{
        int initializations=0,sources=0,tails=0;
        for(int seed:new int[]{0,0x55,0xaa,255}){EmulatorHelper e=fresh();try{
            for(int r=2;r<16;r++)e.writeRegister("r"+r,(seed<<8)|seed);
            execute(e,0x8a6f6,0x8a710);
            if(pair(e,"r14","r15")!=0||pair(e,"r12","r13")!=0xffffffffL||pair(e,"r2","r3")!=0x8e26c)throw new Exception("RAM CRC initializer");initializations++;
        }finally{e.dispose();}}
        for(int address:new int[]{0x715c9,0x715ca,0x1015cb,0x8000}){EmulatorHelper e=fresh();try{
            e.writeMemory(toAddr(0x100000),new byte[0x20000]);e.writeMemory(toAddr(address),new byte[]{0x12});e.writeMemory(toAddr(0x1015ca),new byte[]{(byte)0xe7});
            e.writeRegister("r14",address&65535);e.writeRegister("r15",address>>16);e.writeRegister("r2",7);e.writeRegister("r3",0);
            execute(e,0x8a710,0x8a77e);
            int expected=address==0x715ca?0x1015ca:address;int value=address==0x715ca?0xffe7:0x12;
            if(pair(e,"r14","r15")!=expected||e.readRegister("r10").intValue()!=value)throw new Exception("RAM CRC source switch");
            if(address==0x715ca&&pair(e,"r2","r3")!=0x8e26c-0x715ca)throw new Exception("RAM CRC remaining length");
            println("RAM_SOURCE logical="+Integer.toHexString(address)+" actual="+Integer.toHexString(expected)+" byte="+Integer.toHexString(value)+" PASS");sources++;
        }finally{e.dispose();}}
        for(long crc:new long[]{0,0xffffffffL,0x12345678L,0x80000000L}){EmulatorHelper e=fresh();try{
            byte[] ram=new byte[0x20000];Arrays.fill(ram,(byte)0xa5);byte[] expected=ram.clone();e.writeMemory(toAddr(0x100000),ram);
            e.writeRegister("r12",crc&65535);e.writeRegister("r13",crc>>>16);
            execute(e,0x8a79c,0x8a7f6);long stored=(~crc)&0xffffffffL;
            for(int j=0;j<4;j++)expected[0x1e26c+j]=(byte)(stored>>(24-8*j));
            if(pair(e,"r14","r15")!=0x11e26c||!Arrays.equals(expected,e.readMemory(toAddr(0x100000),ram.length)))throw new Exception("RAM CRC tail scope");tails++;
        }finally{e.dispose();}}
        println("NATIVE_RAM_CRC init="+initializations+" sources="+sources+" tails="+tails+" updater_invocations=0 PASS");
    }
    private long reflected(byte[] bytes){long crc=0xffffffffL;for(byte value:bytes){crc^=value&255;for(int j=0;j<8;j++)crc=(crc>>>1)^((crc&1)!=0?0xedb88320L:0);}return crc^0xffffffffL;}
    private void query()throws Exception{
        int cases=0,totalWatchdogs=0,mirrors=0;
        for(int[] request:new int[][]{{0,32},{0x250,64},{0x7ff0,16},{0x80000,32},{0x1fffe,9},{0x20000,9}}){
            EmulatorHelper e=fresh();try{
                int start=request[0],end=start+request[1];if(start==0x1fffe||start==0x20000)e.writeMemory(toAddr(start),"123456789".getBytes("US-ASCII"));
                byte[] source=e.readMemory(toAddr(start),request[1]);long expected=reflected(source);byte[] table=e.readMemory(toAddr(0xd2c),1024);byte[] rom=e.readMemory(toAddr(0),0x90000);
                int[] rx={start&255,(start>>8)&255,(start>>16)&255,end&255,(end>>8)&255,(end>>16)&255};int received=0;List<Integer> tx=new ArrayList<>();
                e.writeRegister(e.getPCRegister(),0xc20);left=0;
                for(int step=0;step<40000&&e.getExecutionAddress().getOffset()!=0x368;step++){
                    long pc=e.getExecutionAddress().getOffset();Instruction ins=getInstructionAt(toAddr(pc));if(ins==null){disassemble(toAddr(pc));ins=getInstructionAt(toAddr(pc));}if(ins==null)throw new Exception("query decode");
                    byte[] b=ins.getBytes();String m=ins.getMnemonicString().toLowerCase();
                    if(m.equals("srvwdt")){if(!Arrays.equals(b,new byte[]{(byte)0xa7,0x58,(byte)0xa7,(byte)0xa7}))throw new Exception("watchdog opcode");watchdogs++;e.writeRegister(e.getPCRegister(),pc+4);continue;}
                    word(e,0xff6c,0x80);word(e,0xff6e,0x80);
                    if(b.length==4&&(b[0]&255)==0xf3&&(b[2]&255)==0xb2&&(b[3]&255)==0xfe){if(received>=rx.length)throw new Exception("RX count");e.writeMemory(toAddr(0xfeb2),new byte[]{(byte)rx[received++]});}
                    if(m.equals("exts")){segment=e.readRegister("r"+(b[1]&15)).longValue()&255;left=((b[1]>>4)&3)+1;}
                    byte[] oldMirror=null;long mirrorAt=0;
                    if(pc==0xca2&&segment!=0){
                        if(!Arrays.equals(b,new byte[]{(byte)0xa9,0x20})||left!=1)throw new Exception("unexpected R0 segmented load");
                        mirrorAt=e.readRegister("r0").longValue()&65535;
                        if(!(mirrorAt<0x20||mirrorAt>=0xfffe))throw new Exception("unreviewed R0 mirror alias");
                        long sourceAt=(segment<<16)|mirrorAt;oldMirror=e.readMemory(toAddr(mirrorAt),1);
                        e.writeMemory(toAddr(mirrorAt),e.readMemory(toAddr(sourceAt),1));mirrors++;
                    }
                    if(!e.step(monitor))throw new Exception(e.getLastError()+" query at "+ins);
                    if(oldMirror!=null)e.writeMemory(toAddr(mirrorAt),oldMirror);if(!m.equals("exts")&&left>0)left--;
                    if(b.length==4&&(b[0]&255)==0xf7&&(b[2]&255)==0xb0&&(b[3]&255)==0xfe)tx.add(e.readMemory(toAddr(0xfeb0),1)[0]&255);
                }
                if(e.getExecutionAddress().getOffset()!=0x368||received!=6||tx.size()!=5||tx.get(0)!=0x5a)throw new Exception("query completion");
                for(int j=0;j<4;j++)if(tx.get(j+1)!=(int)((expected>>(8*j))&255))throw new Exception("query CRC result start="+Integer.toHexString(start)+" expected="+Long.toHexString(expected)+" tx="+tx+" pointer="+Long.toHexString(pair(e,"r0","r3")));
                if(pair(e,"r0","r3")!=end||!Arrays.equals(table,e.readMemory(toAddr(0xd2c),1024)))throw new Exception("query pointer/table scope");
                byte[] after=e.readMemory(toAddr(0),rom.length);for(int at=0;at<rom.length;at++)if((at<0xfe00||at>=0x10000)&&after[at]!=rom[at])throw new Exception("query ROM restore scope");totalWatchdogs+=watchdogs;
                println("RANGE_QUERY start="+Integer.toHexString(start)+" end="+Integer.toHexString(end)+" CRC="+Long.toHexString(expected)+" RX6_TX_ACK_PLUS_CRC4 PASS");cases++;
            }finally{e.dispose();}
        }
        println("NATIVE_QUERY cases="+cases+" r0_EXTS_temporary_mirrors="+mirrors+" watchdog_service_modelled_noop_count="+totalWatchdogs+" peripheral_ready_and_RX_injected PASS");
    }
    private class Translate extends BreakCallBack{private final int a,b;Translate(int a,int b){this.a=a;this.b=b;}
        @Override public boolean pcodeCallback(PcodeOpRaw op){MemoryState s=emulate.getMemoryState();long off=(s.getValue(op.getInput(a))+(b<0?0:s.getValue(op.getInput(b))))&65535;long physical=off;if(left>0)physical=(segment<<16)|off;else if(off<0xfe00){int p=word(active,0xfe00+2*(int)(off>>14))&1023;physical=((long)p<<14)|(off&0x3fff);}s.setValue(op.getOutput(),physical);return true;}}
    @Override public void run()throws Exception{
        if(getScriptArgs().length>0&&getScriptArgs()[0].equals("ram")){ramCrc();return;}
        if(getScriptArgs().length>0&&getScriptArgs()[0].equals("query")){query();return;}
        Set<Long> seen=new TreeSet<>();ArrayDeque<Address> pending=new ArrayDeque<>();// A308 reset is 0250; 0202 is an ASCII header, not a shared entry.
        long reset=((getByte(toAddr(1))&255)<<16)|(getByte(toAddr(2))&255)|((getByte(toAddr(3))&255)<<8);pending.add(toAddr(reset));println("RESET_TARGET "+Long.toHexString(reset));
        if(getScriptArgs().length>0)pending.add(toAddr(Long.decode(getScriptArgs()[0])));
        while(!pending.isEmpty()){
            Address pc=pending.removeFirst();long at=pc.getOffset();
            if(at>=0x8000 && !(at>=0x6f000&&at<0x70000)){println("OUTSIDE_AUDIT "+pc);continue;}
            if(!seen.add(at))continue;if(seen.size()>7000){println("BOUND_LIMIT");break;}
            Instruction ins=getInstructionAt(pc);if(ins==null){disassemble(pc);ins=getInstructionAt(pc);}if(ins==null){println("UNDECODED "+pc);continue;}
            StringBuilder hex=new StringBuilder();for(byte b:ins.getBytes())hex.append(String.format("%02x",b&255));println("INS "+pc+" "+hex+" "+ins);
            if(ins.getFlowType().isCall())println("CALL "+pc+" "+Arrays.toString(ins.getFlows()));
            if(ins.getFlowType().isComputed())println("COMPUTED "+pc+" "+ins);
            if(ins.getFlowType().isTerminal())continue;
            for(Address target:ins.getFlows())pending.add(target);Address next=ins.getFallThrough();if(next!=null)pending.add(next);
        }
        println("CFG_DONE instructions="+seen.size());
    }
}
