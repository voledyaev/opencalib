"""Trace the selection base and additive threshold term in the I414DA01 prototype."""

import argparse
import hashlib
import os
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path

import audit_i414_factors as downstream

ROOT = Path(__file__).resolve().parents[1]
SPANS = {
    (0x2859A, 0x28698): "213af36527747672a530181d6e1a721e10077b400cd640b9dad6d70773e6f0a5",
    (0x2886E, 0x2896E): "7c1acb93fade6c06bac740bbf02df0e44e3c762078fed4d7744eb6a7b162c781",
    (0x836F6, 0x83702): "015fd59b4f14eac1009fb387554e9888987d3961e91d9ccbf4d7233c86a38db4",
    (0x83720, 0x83732): "745a9540dc48bde777cae42ac8312ec3b35b22e43b1283da3e860bbaf757f7fb",
}


def structural_roles(rom):
    downstream.structural_roles(rom)
    for addr, desc, pc in [(0x84F4C, 0x82EC2, 0x285E4), (0x8564C, 0x82ED6, 0x288AA)]:
        setup = rom[pc - 20 : pc + 4]
        if (
            setup[:2] != b"\xe6\xf2"
            or downstream.offset(struct.unpack_from("<H", setup, 2)[0]) != desc
            or setup[4:]
            != downstream.P2
            + bytes.fromhex("f2f3023c")
            + downstream.P2
            + bytes.fromhex("f2f4dc3b")
            + downstream.GRID
        ):
            raise ValueError("grid arguments")
        nx, x, ny, y, ptr = struct.unpack_from("<5H", rom, desc)
        if (nx, downstream.offset(x), ny, downstream.offset(y), downstream.offset(ptr)) != (
            16,
            0x87232,
            16,
            0x87392,
            addr,
        ):
            raise ValueError("grid descriptor")
    for (start, end), expected in SPANS.items():
        if hashlib.sha256(rom[start:end]).hexdigest() != expected:
            raise ValueError(f"changed consumer at {start:#x}")
    if (
        struct.unpack_from("<H", rom, 0x8069E)[0] != 126
        or struct.unpack_from("<H", rom, 0x806A2)[0] != 180
    ):
        raise ValueError("factory steps")
    return {0x84F4C: "selection", 0x8564C: "addition"}


def roles(rom):
    if hashlib.sha256(rom).hexdigest() != downstream.STOCK:
        raise ValueError("requires factory I414DA01")
    return structural_roles(rom)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "image", nargs="?", type=Path, default=ROOT / "images/stock_public/I414DA01.bin"
    )
    parser.add_argument("--headless", default=os.environ.get("GHIDRA_HEADLESS"))
    args = parser.parse_args()
    rom = args.image.read_bytes()
    print(roles(rom))
    points = (
        0x285D2,
        0x82ECA,
        0x285E9,
        0x28604,
        0x28622,
        0x2863C,
        0x2866E,
        0x8069E,
        0x28898,
        0x82EDE,
        0x288B0,
        0x288C6,
        0x28914,
        0x2892E,
        0x28946,
        0x2896C,
        0x806A2,
    )
    for at in points:
        changed = bytearray(rom)
        changed[at] ^= 1
        try:
            structural_roles(changed)
        except ValueError:
            continue
        raise ValueError(f"accepted mutation {at:#x}")
    print(len(points), "structural controls")
    if args.headless:
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            shutil.copy(ROOT / "tools/ghidra/I414TermProbe.java", folder)
            shutil.copy(ROOT / "tools/ghidra/Probe797Maps2d.java", folder)
            cmd = [
                args.headless,
                folder,
                "terms",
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
                "I414TermProbe.java",
            ]
            out = subprocess.run(
                cmd, check=False, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True
            )
            if out.returncode or "I414_TERMS_OK 332 " not in out.stdout:
                raise ValueError(out.stdout[-3000:])
            print("I414_TERMS_OK 332")


if __name__ == "__main__":
    main()
