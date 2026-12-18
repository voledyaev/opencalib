"""Verify I414DA01's four accumulator arms and the separate E00D24 result store."""
import argparse
import hashlib
import struct
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
ROM_SHA = "dcbe56fe371c777fb6523274244d5a3bb5badddaf471cde6fab28d13dbfe90ce"
PAGE_RAM = bytes.fromhex("d7408003")
PAGE_2 = bytes.fromhex("d7400200")
WORDS = (0x3e8a, 0x3e90, 0x3e92, 0x3e94)
LOADS = (0x27840, 0x27860, 0x27880, 0x2789e)
# Decoded blocks independently anchor the event mask and cylinder selector,
# the branch conditions for four additions and the complete register-liveness window.
SPANS = (
    (0xe0b2, 0xe16a, "14992560d049653a7056e382562b0adf5aa1f388f2652eba1f69c2c089384b3c"),
    (0x160ca, 0x1611c, "59ff521c666f9651225fc58e55252911465facf0b45a7544dfea594e87481e60"),
    (0x27808, 0x278ae, "4d598970dfdba7f6ab6fa549804032fbec6d9c9415fc0bbdae4c150cc8fdad37"),
    (0x4507e, 0x450a8, "b2c368a6c4064a27bda86aa39b1088497dd620c72abafb9d0e6975a28423659a"),
    (0xd174, 0xd1aa, "3bcd1056667187330f98980ebf61bfc889c9f4f1245c9da940aa6ec80b72503a"),
    (0xd1aa, 0xdac6, "29910361f5a8f7449857779ce1d484e27aca1c56da51af0fc6b36c57d6c2736b"),
)


def word(n):
    return struct.pack("<H", n)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def expect(ok, what):
    if not ok:
        raise ValueError(what)


def aliases(rom, address):
    hits = set()
    for selector in range(4):
        operand = word(address | selector << 14)
        at = rom.find(operand)
        while at >= 0:
            if not at % 2:
                hits.add(at)
            at = rom.find(operand, at + 1)
    return hits


def check(rom):
    expect(rom[0x515b0:0x515bc] == bytes.fromhex("e6002103 e6012003 e6022203"), "startup DPP")
    expect(digest(rom[0x474c8:0x475e0]) ==
           "07244f67cbb5df7161033ef9372d93fb1ec4a0e3562f430f441cf23863f717e8", "u8 ABI")
    for desc, ptr, pc, ram, coords in (
        (0x82eae, 0x8ba2, 0x28356, 0xccb, PAGE_2 + bytes.fromhex("f2f3023c")
         + PAGE_2 + bytes.fromhex("f2f4dc3b")),
        (0x82ea4, 0x1d4c, 0xd19e, 0xd24, PAGE_2 + bytes.fromhex("f2f3023c")),
    ):
        expect(struct.unpack_from("<5H", rom, desc) == (16, 0x3232, 16, 0x3392, ptr), "descriptor")
        setup = bytes.fromhex("e6f2") + word(0x4000 | desc & 0x3fff) + coords
        expect(rom.startswith(setup, pc - len(setup)), "R2 and coordinates")
        expect(rom.startswith(bytes.fromhex("dac4c874") + PAGE_RAM + bytes.fromhex("f7f4")
                              + word(ram), pc), "interpolator and store")
    for at, counter in zip(LOADS, WORDS):
        expect(rom.startswith(PAGE_RAM + bytes.fromhex("c2fbcb0c") + PAGE_2 +
                              bytes.fromhex("04fb") + word(counter), at-4), "weighted add")
    expect(rom.startswith(bytes.fromhex("dac47e50"), 0x278aa), "sum call")
    total = b"".join(PAGE_2 + bytes.fromhex(op) + word(WORDS[i])
                     for i, op in ((1, "f2fb"), (0, "02fb"), (2, "02fb"), (3, "02fb")))
    expect(rom.startswith(total, 0x4507e), "sum of same words")
    expect(aliases(rom, 0xd24) == {0xd1a8, 0x26646}, "E00D24 literal")
    expect(rom.startswith(bytes.fromhex("06ff1600 4afb240d f6f000c1"), 0x26640), "bit operand")
    for start, end, reference in SPANS:
        expect(digest(rom[start:end]) == reference, f"decoded block {start:#x}")


# Use the installed processor's p-code to handle RL2 aliases, branches, and partial writes.
PROBE = """
import ghidra.app.script.GhidraScript;
import ghidra.program.model.pcode.Varnode;
import java.util.*;

public class I414WeightRegister extends GhidraScript {
    boolean touches(Varnode v) {
        var low = currentProgram.getRegister("RL2").getAddress();
        return v != null && v.getAddress().getAddressSpace().equals(low.getAddressSpace())
            && v.getOffset() <= low.getOffset() && low.getOffset() < v.getOffset() + v.getSize();
    }
    public void run() throws Exception {
        var pending = new ArrayDeque<Long>();
        var seen = new HashSet<Long>();
        var kills = new TreeSet<Long>();
        pending.add(0xc0d1aaL);
        while (!pending.isEmpty()) {
            long pc = pending.remove();
            if (!seen.add(pc)) continue;
            if (pc < 0xc0d1aaL || pc > 0xc0dac4L) throw new Exception("unexpected edge");
            var a = toAddr(pc);
            byte[] raw = getBytes(a,4);
            if ((raw[0]&255)==0xea && (raw[1]&15)==1) {
                pending.add((pc&0xff0000L) | ((raw[3]&255)<<8) | (raw[2]&255));
                if ((raw[1]&0xf0)!=0) pending.add(pc+4);
                continue;
            }
            if (getInstructionAt(a)==null) disassemble(a);
            var ins = getInstructionAt(a);
            boolean killed = false;
            for (var op:ins.getPcode()) {
                for (var arg:op.getInputs()) if (touches(arg)) throw new Exception("read "+a);
                if (touches(op.getOutput())) { killed = true; break; }
            }
            if (killed) { kills.add(pc); continue; }
            if (ins.getFlowType().isCall() || ins.getFlowType().isComputed()
                || ins.getFlowType().isTerminal()) throw new Exception("unreviewed edge "+a);
            for (var target:ins.getFlows()) pending.add(target.getOffset());
            if (ins.getFallThrough()!=null) pending.add(ins.getFallThrough().getOffset());
        }
        if (seen.size()!=418 || !kills.equals(Set.of(0xc0d348L,0xc0d79eL,0xc0dac4L)))
            throw new Exception("liveness changed");
        println("I414_RL2_OK");
    }
}
"""


def verify_register(headless, image):
    with TemporaryDirectory() as work:
        Path(work, "I414WeightRegister.java").write_text(PROBE)
        run = subprocess.run([headless, work, "weights", "-import", str(image), "-readOnly",
                              "-noanalysis", "-loader", "BinaryLoader", "-loader-baseAddr", "0xC00000",
                              "-processor", "C166:LE:16:default", "-scriptPath", work, "-postScript",
                              "I414WeightRegister.java"], capture_output=True, text=True, check=True)
        expect("I414WeightRegister.java> I414_RL2_OK" in run.stdout + run.stderr,
               "Ghidra did not verify RL2")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", nargs="?", type=Path, default=ROOT / "images/stock_public/I414DA01.bin")
    parser.add_argument("--headless", type=Path)
    args = parser.parse_args()
    rom = args.file.read_bytes()
    expect(digest(rom) == ROM_SHA, "I414DA01 factory SHA-256")
    check(rom)
    mutations = (0x82eae + 8, 0x28356, 0x28360, 0xe0cc, 0x1611a, 0x27836,
                 0x27862, 0x27888, 0x4508c, 0x82ea4 + 2, 0xd178, 0xd1a8, 0xd348, 0x26644)
    for at in mutations:
        altered = bytearray(rom)
        altered[at] ^= 1
        try:
            check(altered)
        except ValueError:
            continue
        raise ValueError(f"accepted negative control {at:#x}")
    if args.headless:
        verify_register(args.headless, args.file)
    print(f"0x88BA2: four gated accumulator additions; 0x85D4C: store E00D24; {len(mutations)} controls")


if __name__ == "__main__":
    main()
