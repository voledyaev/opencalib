"""Trace I414DA01 grid 0x84C4C to one word and its four comparison sites."""
import argparse
import struct
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

from audit_i414_weights import PAGE_2, ROM_SHA, ROOT, digest, expect, word

CODE = {
    (0x283b8, 0x287f2): "3e5057fe3010c291aee29fc8d5cbdebd2df48a5a23f6728391f1387a38c652c8",
    (0x287f2, 0x2886e): "1f78e7b4f372b5f1ef68d86a0fa78fdd6a45dc91f4523b886de558b2fbf86b89",
    (0xe230, 0xe49a): "eaea93e10da26c3255afcf5bd3626567c752e8dbd85c5a1c693d21924865cab9",
    (0x474c8, 0x475e0): "07244f67cbb5df7161033ef9372d93fb1ec4a0e3562f430f441cf23863f717e8",
    (0x4fbe8, 0x4fc56): "a81d2dda385a27fa9fc9c61493e414e619dbbf7ff97c7294cd9a851f7153f8f9",
    (0x4f3b6, 0x4f42e): "aa09e320ce5f0f7c0ab8dc379747d5dce51e5b9b32b7472917f2e1a97fbf8849",
    (0x54472, 0x5448a): "67afdb2a71bdc5fa328049a6e0cc1e6629e01282957f10b4ffb964d16337ee24",
}
COMPARISONS = {0xe258: "40b0 3840 cd01 e11d", 0xe30c: "40b0 304c cd01 e11b",
               0xe3d0: "40c0 304d cd01 e11b", 0xe492: "4020 3043 cd01 e11b"}


def check(rom):
    expect(rom[0x515b0:0x515bc] == bytes.fromhex("e6002103 e6012003 e6022203"), "startup DPP")
    expect(struct.unpack_from("<5H", rom, 0x82eb8) == (16, 0x3232, 16, 0x3392, 0x0c4c),
           "descriptor")
    args = (bytes.fromhex("e6f2b86e") + PAGE_2 + bytes.fromhex("f2f3023c")
            + PAGE_2 + bytes.fromhex("f2f4dc3b dac4c874 c049"))
    expect(rom.startswith(args, 0x283b8), "descriptor setup, lookup and unsigned result")
    dest = rom[0x2886c:0x2886e]
    expect(rom.startswith(PAGE_2 + bytes.fromhex("f6f8") + word(0x3d26), 0x28866), "threshold store")
    expect(rom.startswith(PAGE_2 + bytes.fromhex("f2f0") + dest, 0xe242), "threshold load")
    for pc, expected in COMPARISONS.items():
        expect(rom.startswith(bytes.fromhex(expected), pc), f"comparison {pc:#x}")
    for (start, end), fingerprint in CODE.items():
        expect(digest(rom[start:end]) == fingerprint, f"decoded block {start:#x}")


PROBE = """
import ghidra.app.script.GhidraScript;
import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.util.PseudoDisassembler;
import ghidra.app.util.PseudoInstruction;
import java.util.*;

public class I414FourPath extends GhidraScript {
    PseudoDisassembler decoder;
    void need(boolean ok, String what) { if (!ok) throw new IllegalStateException(what); }
    boolean writes(PseudoInstruction i, String name) {
        var reg=currentProgram.getRegister(name).getAddress();
        for (var op:i.getPcode()) {
            var out=op.getOutput();
            if (out!=null && out.getAddress().getAddressSpace().equals(reg.getAddressSpace())
                    && out.getOffset() < reg.getOffset()+2 && out.getOffset()+out.getSize()>reg.getOffset())
                return true;
        }
        return false;
    }
    Set<Long> walk(long start, long end, String reg, Set<Long> stops, Set<Long> calls) throws Exception {
        var pending=new ArrayDeque<Long>(); var seen=new TreeSet<Long>(); pending.add(start);
        while (!pending.isEmpty()) {
            long pc=pending.remove();
            if (!seen.add(pc) || stops.contains(pc)) continue;
            need(pc>=start && pc<end,"edge "+toAddr(pc));
            var ins=decoder.disassemble(toAddr(pc));
            need(ins!=null && !writes(ins,reg),"decode/clobber "+toAddr(pc)+" "+ins);
            if (ins.getFlowType().isCall()) {
                var targets=ins.getFlows();
                need(targets.length==1 && calls.contains(targets[0].getOffset()),"unknown call "+ins);
            } else {
                need(!ins.getFlowType().isTerminal() && !ins.getFlowType().isComputed(),"exit "+ins);
                for (var addr:ins.getFlows()) pending.add(addr.getOffset());
            }
            if (ins.getFallThrough()!=null) pending.add(ins.getFallThrough().getOffset());
        }
        need(seen.containsAll(stops),"missing endpoint");
        return seen;
    }
    int verifyBounds() throws Exception {
        int cases=0;
        int[][] sites={{0xc0e258,11,-1,6},{0xc0e30c,11,12,5},
                       {0xc0e3d0,12,13,5},{0xc0e492,2,3,5}};
        var e=new EmulatorHelper(currentProgram);
        try {
            for (int[] s:sites) {
                for (int value:new int[]{-32768,-1,0,1,126,127,128,32767}) {
                    for (int threshold:new int[]{0,1,127,128,32767,32768,65535}) {
                        e.writeRegister("PSW",0);
                        e.writeRegister("r0",threshold);
                        e.writeRegister("r"+s[1],value&65535);
                        e.writeRegister("r4",value<0?65535:0);
                        if(s[2]>=0) e.writeRegister("r"+s[2],0);
                        e.writeRegister("r"+s[3],0);
                        e.writeRegister(e.getPCRegister(),s[0]);
                        int steps=0;
                        while(e.getExecutionAddress().getOffset()!=s[0]+8) {
                            need(++steps<=4 && e.step(monitor),"comparison step "+e.getLastError());
                        }
                        int flag=(e.readRegister("r"+s[3]).intValue()>>8)&255;
                        need(flag==(value>=threshold?1:0),"comparison boundary "+value+"/"+threshold);
                        cases++;
                    }
                }
            }
        } finally { e.dispose(); }
        return cases;
    }
    public void run() throws Exception {
        decoder=new PseudoDisassembler(currentProgram);
        var grid=Set.of(0xc474c8L,0xc4fbe8L,0xc4f3b6L);
        var fromGrid=walk(0xc283d2L,0xc287f4L,"r9",Set.of(0xc287c8L,0xc287f2L),grid);
        // Straight-line, single-entry interpolator prologue and single RETS epilogue save/restore R9.
        need(decoder.disassemble(toAddr(0xc474cc)).toString().equals("mov [-r15],r9"),"grid save");
        need(decoder.disassemble(toAddr(0xc475d8)).toString().equals("mov r9,[r15+]"),"grid restore");
        for(long[] routine:new long[][]{{0xc4fbe8,0xc4fc56},{0xc4f3b6,0xc4f42e},{0xc54472,0xc5448a}}) {
            for(long pc=routine[0];pc<routine[1];) {
                var ins=decoder.disassemble(toAddr(pc));
                need(ins!=null && !ins.getFlowType().isCall() &&
                    !writes(ins,routine[0]==0xc54472?"r0":"r9"),"helper "+toAddr(pc));
                pc+=ins.getLength();
            }
        }
        var seen=walk(0xc0e24aL,0xc0e49aL,"r0",Set.of(0xc0e49aL),Set.of(0xc54472L));
        need(seen.containsAll(Set.of(0xc0e258L,0xc0e30cL,0xc0e3d0L,0xc0e492L)),"four comparisons");
        println("I414_FOUR_OK producer="+fromGrid.size()+" consumer="+seen.size()+" cases="+verifyBounds());
    }
}
"""


def verify_native(headless, path):
    with TemporaryDirectory() as work:
        Path(work, "I414FourPath.java").write_text(PROBE)
        run = subprocess.run([headless, work, "four", "-import", str(path), "-readOnly", "-noanalysis",
                              "-loader", "BinaryLoader", "-loader-baseAddr", "0xC00000",
                              "-processor", "C166:LE:16:default", "-scriptPath", work,
                              "-postScript", "I414FourPath.java"], text=True, capture_output=True, check=True)
        lines = [line for line in (run.stdout + run.stderr).splitlines() if "I414_FOUR_OK" in line]
        if not lines:
            raise ValueError((run.stdout + run.stderr)[-3500:])
        print(lines[0])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", type=Path, nargs="?", default=ROOT / "images/stock_public/I414DA01.bin")
    parser.add_argument("--headless", type=Path)
    args = parser.parse_args()
    rom = args.file.read_bytes()
    expect(digest(rom) == ROM_SHA, "I414DA01 SHA-256")
    check(rom)
    changes = (0x82ec0, 0x283cc, 0x283d0, 0x285e6, 0x475d8, 0x287c8, 0x287f2, 0x28822,
               0x28850, 0x2886c, 0xe248, 0xe24c, 0xe258, 0xe30e, 0xe3d4, 0xe498, 0x54472)
    for pc in changes:
        changed = bytearray(rom)
        changed[pc] ^= 1
        try:
            check(changed)
        except ValueError:
            continue
        raise ValueError(f"accepted mutation at {pc:#x}")
    if args.headless:
        verify_native(args.headless, args.file)
    print(f"0x84C4C -> 0xBD26 -> four signed comparisons; {len(changes)} negative controls")


if __name__ == "__main__":
    main()
