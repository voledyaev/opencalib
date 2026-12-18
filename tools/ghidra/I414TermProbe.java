// Shared C166 call and page handling for the prototype term and phase checks.
import ghidra.app.emulator.EmulatorHelper;
import java.util.ArrayDeque;

public class I414TermProbe extends Probe797Maps2d {
    int cases;
    void chain(EmulatorHelper e,int start,int end)throws Exception {
        e.writeRegister(e.getPCRegister(),start);
        left=0;
        var returns=new ArrayDeque<Long>();
        for(int n=0;n<4000;n++) {
            long pc=e.getExecutionAddress().getOffset();
            if(pc==end && returns.isEmpty()) return;
            if(getInstructionAt(toAddr(pc))==null)disassemble(toAddr(pc));
            var ins=getInstructionAt(toAddr(pc));String mn=ins.getMnemonicString();
            byte[] op=ins.getBytes();
            if(mn.equals("calls")){
                long target=((long)(op[1]&255)<<16)|u16(op,2);
                require(target==0xc474c8||target==0xc4f3b6||target==0xc4fbe8,"unexpected call");
                returns.push(pc+4);e.writeRegister(e.getPCRegister(),target);continue;
            }
            if(mn.equals("rets")){
                require(!returns.isEmpty(),"unexpected return");
                e.writeRegister(e.getPCRegister(),returns.pop());continue;
            }
            boolean ext=mn.equals("extp");
            if(ext){ require((op[0]&255)==0xd7,"page");page=u16(op,2);left=((op[1]>>4)&3)+1; }
            require(e.step(monitor),"step "+ins+" "+e.getLastError());
            if(!ext && left>0)left--;
        }
        throw new Exception("step bound");
    }
    int field(EmulatorHelper e,int desc,int off){return (int)physical(word(e,desc+off));}
    void coordinates(EmulatorHelper e,int x,int y,int temp){
        word(e,0xbc02,word(e,0xc87232+2*x));word(e,0xbbdc,word(e,0xc87392+2*y));
        by(e,0xe00c1b,by(e,field(e,0xc836fc,2)+temp));
    }
    void select(EmulatorHelper e,int x,int y,int temp,boolean zero,boolean override,int old,int limit)throws Exception{
        coordinates(e,x,y,temp);bit(e,0xfd54,12,zero);bit(e,0xfdbc,10,override);
        word(e,0xbd2a,old);by(e,0xbd29,limit);
        int map=by(e,0xc84f4c+16*x+y);
        int rpm=zero?0:by(e,field(e,0xc836f6,4)+y);
        int correction=by(e,field(e,0xc836fc,4)+temp);
        int target=Math.min(255,Math.min(255,map+rpm)+correction)*256;
        int state=target>old?target:Math.max(0,old-126);
        int factor=override?230:((state>>>8)<limit?51:255);
        chain(e,0xc285d0,0xc28698);
        require(word(e,0xbd2a)==state && by(e,0xe00cc4)==factor,"selection mismatch");
        cases++;
    }
    void add(EmulatorHelper e,int x,int y,int temp,int prior,int old,int factor,boolean replace)throws Exception{
        coordinates(e,x,y,temp);bit(e,0xfdbc,6,replace);
        e.writeRegister("r6",prior<<8);e.writeRegister("r7",factor<<8);word(e,0xbd20,old);
        int sum=Math.min(255,prior+by(e,0xc8564c+16*x+y));
        int target=replace ?
            by(e,field(e,0xc83720,4)+y)+by(e,field(e,0xc83726,4)+temp):
            sum+by(e,field(e,0xc8372c,4)+temp);
        target=Math.min(255,target)*256;
        int state=old<=target?target:Math.max(0,old-180);
        chain(e,0xc28896,0xc2896e);
        require(by(e,0xe00c64)==sum && word(e,0xbd20)==state &&
                word(e,0xbe78)==state*factor/512,"addition mismatch");
        cases++;
    }
    @Override public void run()throws Exception {
        EmulatorHelper e=new EmulatorHelper(currentProgram);active=e;
        try{
            e.registerCallOtherCallback("GetPagedOffset",new Translate(1,-1));
            e.registerCallOtherCallback("segment",new Translate(2,-1));
            e.registerCallOtherCallback("c166_reg_offset_addr",new Translate(1,2));
            for(int j=0;j<4;j++)word(e,0xfe00+2*j,new int[]{0x321,0x320,0x322,3}[j]);
            e.writeRegister("PSW",0);e.writeRegister("MDC",0);e.writeRegister("r15",0xf600);
            for(int x:new int[]{0,5,15})for(int y:new int[]{0,8,15})for(int temp:new int[]{0,15}){
                for(int old:new int[]{0,42000,65535}){
                    select(e,x,y,temp,false,false,old,120);
                    select(e,x,y,temp,true,false,old,200);
                    select(e,x,y,temp,true,true,old,80);
                    add(e,x,y,temp,10,old,51,false);
                    add(e,x,y,temp,250,old,255,false);
                    add(e,x,y,temp,10,old,51,true);
                }
            }
            // Same inputs, change exactly one stock node in the emulator overlay.
            int orig=by(e,0xc84f4c), alt=orig==1 ? 2:1;
            by(e,0xc84f4c,alt);select(e,0,0,0,true,false,0,30);
            int low=word(e,0xbd2a), lowFactor=by(e,0xe00cc4);
            by(e,0xc84f4c,orig);select(e,0,0,0,true,false,0,30);
            require(low!=word(e,0xbd2a) && lowFactor==51 && by(e,0xe00cc4)==255,"selection-node marker had no effect");
            select(e,0,0,0,true,false,12288,30);
            require(word(e,0xbd2a)==12162,"selection equality");
            int origAdd=by(e,0xc8564c);
            add(e,0,0,0,0,12288,51,false);
            require(word(e,0xbd20)==12288 && word(e,0xbe78)==1224,"addition equality");
            add(e,0,0,0,0,0,255,false);int normal=word(e,0xbe78);
            by(e,0xc8564c,0);add(e,0,0,0,0,0,255,false);
            require(normal!=word(e,0xbe78),"addition-node marker had no effect");
            add(e,0,0,0,0,0,255,true);int bypass=word(e,0xbe78);
            by(e,0xc8564c,origAdd);add(e,0,0,0,0,0,255,true);
            require(bypass==word(e,0xbe78),"replacement still depends on addition");
            require(e.readRegister("r15").intValue()==0xf600,"stack changed");
            println("I414_TERMS_OK "+cases);
        }finally{e.dispose();}
    }
}
