"""Check two I414DA01 lookup results and the modulo-960 interval consumers."""
import argparse
import hashlib
import os
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path

from audit_i414_factors import ROOT, STOCK, offset, require
from audit_m74_seventh import GRID, PAGE_FIRST, first_paged_operands

SPANS = {
    (0x23832, 0x238EC): "a5155e9728b22eb8020a19f9227d8355cd7d073d6ae3649cd9d80f9749ed848f",
    (0x4DB6E, 0x4DBB6): "6ca2dbda16558cdfa597bbeb2453451ea5f2b007467ffcad514dd6ab7f8fc767",
    (0x517CE, 0x517F2): "7e297120e19d07651f3ab3ad1a8850854448bd45372bd8a44e07fb6b4ac08bb1",
    (0x4DF84, 0x4DFC6): "8bb000e79dcd6e7f1291dbf1ca4b06bb7e9450ec34ab8729190c2c56728078f1",
    (0x5181A, 0x5183E): "f9bda9a751661254d5e53fd76c7867732c8baf388407d60f0a19a83680298053",
    (0xD18A, 0xD1AA): "b8ab18399fd77b9a2ed9636e3a748578e1bb5b33f9bc22d9c08e5d17cebcffbc",
    (0x85D4C, 0x85E4C): GRID,
}


def check(rom):
    for (start, end), digest in SPANS.items():
        require(hashlib.sha256(rom[start:end]).hexdigest() == digest, f"changed range {start:#x}")
    nx, x, ny, y, cells = struct.unpack_from("<5H", rom, 0x82BAC)
    require((nx, offset(x), ny, offset(y), offset(cells)) ==
            (8, 0x876FE, 8, 0x8775E, 0x86D44), "grid descriptor")
    require(struct.unpack_from("<2H", rom, 0x8075A) == (232, 8), "interval bounds")
    require(first_paged_operands(rom, 0xD24) == {0xD1A2, 0x308A4}, "paged byte/word aliases")
    literals = {at for at in range(0, 0x80000, 2)
                if struct.unpack_from("<H", rom, at)[0] & 0x3fff == 0xd24}
    require(literals == {0xD1A8, 0x26646}, "unreviewed address operand")
    for pattern in ("240de0", "e00d24", "240d8003", "8003240d"):
        require(bytes.fromhex(pattern) not in rom, "possible full pointer")
    for m in PAGE_FIRST.finditer(rom, 0, 0x80000):
        start = m.start()
        if start % 2 or rom[start + 4] not in (0xD4, 0xF4):
            continue
        base = int.from_bytes(m[1], "little") & 0x3fff
        require(not 0xC25 <= base <= 0xD24, "indexed load within one unsigned byte")


def native(image, launcher):
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        for name in ("Probe797Maps2d.java", "I414TermProbe.java", "VerifyI414Rows.java"):
            shutil.copy(ROOT / "tools/ghidra" / name, folder)
        cmd = [launcher, folder, "rows", "-import", image.resolve(), "-readOnly",
               "-noanalysis", "-loader", "BinaryLoader", "-loader-baseAddr", "0xC00000",
               "-processor", "C166:LE:16:default", "-scriptPath", folder,
               "-postScript", "VerifyI414Rows.java"]
        run = subprocess.run(cmd, check=False, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        require(run.returncode == 0 and "I414_ROWS_OK 82 PASS" in run.stdout, run.stdout[-3500:])
        print("I414_ROWS_OK 82 PASS")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", nargs="?", type=Path, default=ROOT / "images/stock_public/I414DA01.bin")
    parser.add_argument("--headless", default=os.environ.get("GHIDRA_HEADLESS"))
    args = parser.parse_args()
    rom = args.image.read_bytes()
    require(hashlib.sha256(rom).hexdigest() == STOCK, "requires factory I414DA01")
    check(rom)
    for at in (0x82BB4, 0x238A6, 0x8075C, 0x4DB72, 0x517D2, 0x4DF88, 0x5181E, 0xD1A6):
        changed = bytearray(rom)
        changed[at] ^= 1
        try:
            check(changed)
        except ValueError:
            continue
        raise ValueError(f"accepted mutation {at:#x}")
    print("I414 structural checks and 8 controls passed")
    if args.headless:
        native(args.image, args.headless)


if __name__ == "__main__":
    main()
