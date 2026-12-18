// Native I414DA01 temperature conversion and two fan-request hysteresis paths.
// @category opencalib
import ghidra.app.emulator.EmulatorHelper;
import java.util.*;

public class VerifyI414Fan extends Probe797Maps2d {
    @Override long physical(long address) {
        if (address >= 0xfe00) return address;
        return ((long)word(active,0xfe00 + 2*(int)(address>>14)) << 14) | (address & 0x3fff);
    }

    void execute(long start,long end) throws Exception {
        var e=active;
        e.writeRegister(e.getPCRegister(),start);
        left=0;
        var returns=new ArrayDeque<Long>();
        for (int steps=0;steps<1000;steps++) {
            long pc=e.getExecutionAddress().getOffset();
            if (pc==end && returns.isEmpty()) return;
            var at=toAddr(pc);
            if (getInstructionAt(at)==null) disassemble(at);
            var ins=getInstructionAt(at);
            require(ins!=null,"decode "+at);
            String op=ins.getMnemonicString().toLowerCase(Locale.ROOT);
            if (op.equals("calls")) {
                require((pc==0xc52786 || pc==0xc290fc) && ins.getFlows()[0].getOffset()==0xc4f3b6,"sensor call");
                returns.push(pc+4);
                e.writeRegister(e.getPCRegister(),0xc4f3b6);
                continue;
            }
            if (op.equals("rets")) {
                e.writeRegister(e.getPCRegister(),returns.pop());
                continue;
            }
            boolean ext=op.equals("extp");
            if (ext) {
                byte[] bytes=ins.getBytes();
                require((bytes[0]&255)==0xd7,"unexpected page type");
                left=((bytes[1]>>4)&3)+1;
                page=(bytes[2]&255)|((bytes[3]&255)<<8);
            }
            require(e.step(monitor),"execution at "+at+" "+e.getLastError());
            if (!ext && left>0) left--;
        }
        throw new Exception("instruction limit");
    }

    int getBit(int addr,int bit) { return (word(active,addr)>>bit)&1; }
    int latch(int t,int off,int on,int previous) { return t>=on ? 1 : (t<=off ? 0 : previous); }

    void fans() throws Exception {
        var e=active;
        for (int apply=0;apply<2;apply++) {
            bit(e,0xfd22,9,apply==1);
            execute(0xc2c8ac,0xc2c8d6);
            int off=138-2*apply,on=141-2*apply;
            require(e.readRegister("RL4").intValue()==off && e.readRegister("RH5").intValue()==on,"limits");
            for (int t=0;t<256;t++) for (int old=0;old<2;old++) {
                by(e,0xe00c1b,t);
                bit(e,0xfd2e,8,false);
                bit(e,0xfd26,15,old==1);
                execute(0xc2c93a,0xc2c960);
                int expected=latch(t,off,on,old);
                require(getBit(0xfd26,15)==expected && getBit(0xfdd2,6)==expected,"first "+t);
                bit(e,0xfd2e,8,true);
                execute(0xc2c93a,0xc2c960);
                require(getBit(0xfd26,15)==0,"inhibit");
                if (apply==0) {
                    bit(e,0xfd2c,5,old==1);
                    execute(0xc2c5f8,0xc2c616);
                    require(getBit(0xfd2c,5)==latch(t,138,143,old),"second "+t);
                }
            }
        }
        // A changed calibration lives only in emulator memory and checks clipping to zero.
        by(e,0xc80011,255);
        execute(0xc2c8ac,0xc2c8d6);
        require(e.readRegister("RL4").intValue()==0 && e.readRegister("RH5").intValue()==0,"saturation");
    }

    void sensor() throws Exception {
        var e=active;
        // CMP R3,[R0] uses a direct address in the C166 module. Mirror the first knot.
        word(e,0x29fe,word(e,0xc869fe));
        for (int i=0;i<33;i++) {
            int adc=word(e,0xc869fe+2*i);
            e.writeRegister("r2",0x723a);
            e.writeRegister("r3",adc);
            execute(0xc4f3b6,0xc4f42c);
            require(e.readRegister("RL2").intValue()==by(e,0xc86f90+i),"sensor node "+i);
            word(e,0xbc54,adc);
            execute(0xc290d4,0xc2910c);
            require(by(e,0xe00c55)==by(e,0xc86f90+i),"second descriptor "+i);
        }
        for (int adc:new int[]{0,19,20,32,640,992,1000,1001,1023}) {
            if(adc>=20 && adc<=1000) {
                e.writeRegister("r2",0x723a);
                e.writeRegister("r3",adc);
                execute(0xc4f3b6,0xc4f42c);
            }
            int expected=adc<20 || adc>1000 ? 50 : e.readRegister("RL2").intValue();
            word(e,0xbc54,adc);
            execute(0xc52768,0xc527a2);
            require(by(e,0xe00c1b)==expected && by(e,0xe00c24)==expected && by(e,0xe00c55)==expected,
                    "sensor writer "+adc);
        }
    }

    @Override public void run() throws Exception {
        require("dcbe56fe371c777fb6523274244d5a3bb5badddaf471cde6fab28d13dbfe90ce"
            .equalsIgnoreCase(currentProgram.getExecutableSHA256()),"factory SHA");
        var e=new EmulatorHelper(currentProgram);
        try {
            active=e;
            e.registerCallOtherCallback("GetPagedOffset",new Translate(1,-1));
            e.registerCallOtherCallback("segment",new Translate(2,-1));
            e.registerCallOtherCallback("c166_reg_offset_addr",new Translate(1,2));
            for (int i=0;i<16;i++) e.writeRegister("r"+i,0);
            e.writeRegister("r15",0xe800);
            e.writeRegister("PSW",0);
            e.writeRegister("MDC",0);
            e.writeRegister("MDL",0);
            e.writeMemory(toAddr(0xfd00),new byte[256]);
            word(e,0xfe06,3);
            execute(0xc515b0,0xc515bc);
            sensor();
            fans();
            println("I414_FAN_OK nodes=33 second_copy=33 sensor_writes=9 first=1024 inhibit=1024 second=512 clip=1");
        } finally { e.dispose(); }
    }
}
