"""Verify two prototype grid consumers and the four-channel event threshold on I414DA01."""

import argparse
import hashlib
import os
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STOCK = "dcbe56fe371c777fb6523274244d5a3bb5badddaf471cde6fab28d13dbfe90ce"
SPANS = {
    (0x28650, 0x2897C): "4a0862bb5de1d6a510797d58b89de8c1aaae68a2120cf0542052607f9361d081",
    (0x304BC, 0x3051E): "6080ca9ada8c02df06a203768a15499e85f2f97f900cdb296abd00e0d3d57566",
    (0xE086, 0xE188): "39f5881bfb5283d1935877c4234a2a65e1faca3a7b59703ca31af759eb1b6e55",
    (0x4F3B6, 0x4F42E): "aa09e320ce5f0f7c0ab8dc379747d5dce51e5b9b32b7472917f2e1a97fbf8849",
    (0x4FBE8, 0x4FC56): "a81d2dda385a27fa9fc9c61493e414e619dbbf7ff97c7294cd9a851f7153f8f9",
    (0x474C8, 0x475E0): "07244f67cbb5df7161033ef9372d93fb1ec4a0e3562f430f441cf23863f717e8",
    (0x515B0, 0x515BC): "e4841afa304d258fd9d05280e3bebabe2223ef5117030709fd99658392455749",
}
P2 = bytes.fromhex("d7400200")
P380 = bytes.fromhex("d7408003")
GRID = bytes.fromhex("dac4c874")


def require(condition, msg):
    if not condition:
        raise ValueError(msg)


def offset(pointer):
    return (([0x321, 0x320, 0x322, 3][pointer >> 14] << 14) | (pointer & 0x3FFF)) - 0xC00000


def structural_roles(rom):
    for cells, desc, call in ((0x84B4C, 0x82ECC, 0x2868A), (0x85C4C, 0x82C88, 0x304DA)):
        require(rom[call - 20 : call - 18] == bytes.fromhex("e6f2"), "descriptor register")
        require(offset(struct.unpack_from("<H", rom, call - 18)[0]) == desc, "descriptor address")
        require(
            rom[call - 16 : call + 4]
            == P2 + bytes.fromhex("f2f3023c") + P2 + bytes.fromhex("f2f4dc3b") + GRID,
            "grid arguments",
        )
        nx, x, ny, y, ptr = struct.unpack_from("<5H", rom, desc)
        require(
            (nx, offset(x), ny, offset(y), offset(ptr)) == (16, 0x87232, 16, 0x87392, cells),
            "grid pointers",
        )
    for (start, end), expected in SPANS.items():
        require(hashlib.sha256(rom[start:end]).hexdigest() == expected, f"code at {start:#x}")
    # Same page and word for threshold producer, consumer and decision point.
    dest = rom[0x2896C:0x2896E]
    require(
        rom[0x28966:0x2896E] == P2 + b"\xf6\xf5" + dest
        and rom[0x304DE:0x304E6] == P2 + b"\xf2\xfc" + dest
        and rom[0x0E08E:0x0E096] == P2 + b"\xf2\xf5" + dest,
        "threshold link",
    )
    require(rom[0x8008E:0x80090] == b"\x1a\0" and rom[0x802BA] == 230, "factory constants")
    return {0x84B4C: "factor", 0x85C4C: "scale"}


def roles(rom):
    require(hashlib.sha256(rom).hexdigest() == STOCK, "requires factory I414DA01")
    return structural_roles(rom)


NATIVE = """
import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.util.PseudoDisassembler;
import java.util.*;
public class I414FactorProbe extends Probe797Maps2d {
    int operations;
    void slice(EmulatorHelper e,int start,int end)throws Exception {
        e.writeRegister(e.getPCRegister(),start); left=0;
        for(int n=0;n<250;n++) {
            long pc=e.getExecutionAddress().getOffset();
            if(pc==end) return;
            require(pc>=start && pc<end,"slice left bounds");
            if(getInstructionAt(toAddr(pc))==null)disassemble(toAddr(pc));
            var ins=getInstructionAt(toAddr(pc));
            boolean ext=ins.getMnemonicString().equals("extp");
            if(ext) {
                byte[] op=ins.getBytes();
                if ((op[0]&255)==0xdc) page=e.readRegister("r"+(op[1]&15)).intValue()&1023;
                else page=u16(op,2);
                left=((op[1]>>4)&3)+1;
            }
            require(e.step(monitor), "step "+ins+" "+e.getLastError());
            if(!ext && left>0)left--;
        }
        throw new Exception("step bound");
    }
    void preservation()throws Exception {
        var decoder=new PseudoDisassembler(currentProgram);
        var allowed=Set.of("calls 0xc4f3b6","calls 0xc474c8","calls 0xc4fbe8");
        int helpers=0;
        int[][] regions={{0xc28690,0xc28944},{0xc4f3b6,0xc4f42e},{0xc474c8,0xc475e0},
                         {0xc4fbe8,0xc4fc56}};
        for(int[] r:regions) for(int pc=r[0];pc<r[1];) {
            var i=decoder.disassemble(toAddr(pc));
            String text=i.toString();
            if(pc==0xc28694)require(text.equals("movb 0xcc4,RH7"),"copy");
            else require(!text.matches(".*\\\\b(r7|RL7|RH7)\\\\b.*"), "R7 touched "+text);
            if(i.getFlowType().isCall()){
                require(r[0]==0xc28690 && allowed.contains(text),"unreviewed call");
                helpers++;
            } else if(i.getFlowType().isJump()) {
                var targets=i.getFlows();
                require(targets.length==1 && targets[0].getOffset()>=r[0] &&
                        targets[0].getOffset()<=r[1],"jump leaves range "+text);
            }
            pc+=i.getLength();
            require(pc<=r[1],"instruction boundary");
        }
        require(helpers==9,"call count "+helpers);
    }
    @Override public void run()throws Exception {
        preservation();
        EmulatorHelper e=new EmulatorHelper(currentProgram);active=e;
        try{
            e.registerCallOtherCallback("GetPagedOffset",new Translate(1,-1));
            e.registerCallOtherCallback("segment",new Translate(2,-1));
            e.registerCallOtherCallback("c166_reg_offset_addr",new Translate(1,2));
            for(int j=0;j<4;j++)word(e,0xfe00+2*j,new int[]{0x321,0x320,0x322,3}[j]);
            e.writeRegister("PSW",0);e.writeRegister("MDC",0);
            for(int m:new int[]{0,51,128,230,255})for(int source:new int[]{0,257,4096,65535}){
                e.writeRegister("r2",m);
                slice(e,0xc2868e,0xc28698); // Place returned RL2 in RH7.
                require(by(e,0xe00cc4)==m,"marker lost");
                e.writeRegister("r12",source);
                slice(e,0xc28944,0xc2896e);
                require(word(e,0xbd1e)==source*m/256 && word(e,0xbe78)==source*m/512,"factor");
                operations++;
            }
            for(int t:new int[]{0,32769,65535})for(int m:new int[]{128,174,255})
                for(int old:new int[]{12,32000,65535}){
                    e.writeRegister("r2",m);word(e,0xbe78,t);word(e,0xe00798,old);
                    slice(e,0xc304de,0xc3051e);
                    int target=t*m/256;
                    require(word(e,0xe00798)==(old<=target?target:Math.max(0,old-26))
                            && word(e,0xbe78)==t,"scale");
                    operations++;
                }
            for(int signal:new int[]{-1,99,100,101}) {
                e.writeRegister("r15",0xc000);word(e,0xc00a,signal);word(e,0xbe78,100);
                slice(e,0xc0e086,0xc0e0a0);
                require(e.readRegister("r11").intValue()==(signal>=100?1:0),"threshold test");
                operations++;
            }
            for(int index=0;index<4;index++) for(int event:new int[]{0,1}){
                e.writeRegister("r11",event);
                by(e,0xe00ce2,index);
                int startMask=event==0 ? 0xff : 0;
                by(e,0xe00cc3,startMask);
                slice(e,0xc0e0b2,0xc0e188);
                int bits=(1<<index)|16;
                require(by(e,0xe00cc3)==(event==0 ? startMask&~bits : bits),"event mask");
                operations++;
            }
            println("I414_FACTORS_OK "+operations);
        }finally{e.dispose();}
    }
}
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "image", nargs="?", type=Path, default=ROOT / "images/stock_public/I414DA01.bin"
    )
    parser.add_argument("--headless", default=os.environ.get("GHIDRA_HEADLESS"))
    args = parser.parse_args()
    rom = args.image.read_bytes()
    require(hashlib.sha256(rom).hexdigest() == STOCK, "requires factory I414DA01")
    print(roles(rom))
    points = (
        0x28678,
        0x82ED4,
        0x2868F,
        0x2874C,
        0x28945,
        0x28965,
        0x2896C,
        0x304C8,
        0x82C90,
        0x304E4,
        0x304FC,
        0x30518,
        0xE094,
        0xE09C,
        0xE0CA,
        0xE154,
        0x8008E,
    )
    for point in points:
        changed = bytearray(rom)
        changed[point] ^= 1
        try:
            structural_roles(changed)
        except ValueError:
            continue
        raise ValueError(f"accepted altered field {point:#x}")
    print(len(points), "negative controls")
    if args.headless:
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            (folder / "I414FactorProbe.java").write_text(NATIVE)
            shutil.copy(ROOT / "tools/ghidra/Probe797Maps2d.java", folder)
            cmd = [
                args.headless,
                folder,
                "factors",
                "-import",
                args.image.resolve(),
                "-readOnly",
                "-noanalysis",
                "-loader",
                "BinaryLoader",
                "-loader-baseAddr",
                "0xC00000",
                "-processor",
                "C166:LE:16:default",
                "-scriptPath",
                folder,
                "-postScript",
                "I414FactorProbe.java",
            ]
            out = subprocess.run(
                cmd, check=False, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True
            )
            if out.returncode or "I414_FACTORS_OK 59 " not in out.stdout:
                raise ValueError(out.stdout[-2700:])
            print("I414_FACTORS_OK 59")


if __name__ == "__main__":
    main()
