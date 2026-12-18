"""Inventory direct BC02, BBFC and E00C24 writers and distinguish I414DA01's two grids."""
import argparse
import struct
from pathlib import Path

from audit_i414_weights import ROM_SHA, ROOT, digest, expect

WRITERS = {
    (0x3c02, 2): (0xccc0, 0x16a42, 0x1f4aa, 0x44262),
    (0x3bfc, 2): (0x169b6, 0x438b6, 0x4a2f8, 0x4f2ac, 0x54008),
    (0x0c24, 0x380): (0x29586, 0x52796),
}


def check(rom):
    # Search both MOV and MOVB and every selector, without assuming the preceding page.
    for (low, page), reference in WRITERS.items():
        hits = []
        for selector in range(4):
            needle = struct.pack("<H", low | selector << 14)
            pos = rom.find(needle, 2, 0x60000)
            while pos >= 0:
                if not pos % 2 and rom[pos-2] in (0xf6, 0xf7):
                    hits.append(pos-2)
                pos = rom.find(needle, pos+1, 0x60000)
        expect(tuple(sorted(hits)) == reference, f"aligned writes {low:#x}")
        for pc in hits:
            expect(rom[pc] == (0xf7 if page == 0x380 else 0xf6), "writer width")
            expect(rom[pc-4:pc] == bytes.fromhex("d740") + struct.pack("<H", page), "writer page")
    expect(rom[0x80784:0x80786] == struct.pack("<H", 2700) and rom[0x808bd] == 1, "stock initializers")
    expect(struct.unpack_from("<5H", rom, 0x82aa8) == (12, 0x3c5a, 12, 0x3c66, 0x25f1), "thermal grid")
    axis = bytes([10, 15, 20, 25, 33, 40, 52, 60, 71, 90, 125, 150])
    expect(rom[0x87c5a:0x87c72] == axis*2, "two distinct temperature arrays")
    expect(rom[0x46586:0x4659e] == bytes.fromhex(
        "e6f2a86a d7408003 f3f6240c d7408003 f3f71b0c dac4d68e"), "snapshot/current arguments")
    expect(rom[0x4656c:0x46584] == bytes.fromhex(
        "e6f29e6a d7400200 f2f3023c d7400200 f2f4dc3b dac4c874"), "BC02/RPM arguments")
    expect(rom[0x0ccaa:0x0ccbc] == bytes.fromhex(
        "ecf7 f4ef2600 4af7fe00 fcf7 9afe0100 f0bd"), "R7 save / selector / restore")
    expect(rom[0x2957a:0x2958a] == bytes.fromhex(
        "8afb0200 9af80460 d7408003 f7f8240c"), "snapshot gates")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", type=Path, nargs="?", default=ROOT / "images/stock_public/I414DA01.bin")
    rom = parser.parse_args().file.read_bytes()
    expect(digest(rom) == ROM_SHA, "factory SHA-256")
    check(rom)
    for pc in (0xccc2, 0x438b4, 0x52796, 0x2957a, 0x4658e, 0x46596, 0x46574, 0x87c5a):
        changed = bytearray(rom)
        changed[pc] ^= 1
        try:
            check(changed)
        except ValueError:
            continue
        raise ValueError(f"accepted change at {pc:#x}")
    print("BC02: four direct stores; E00C24: two direct stores; eight mutation controls")


if __name__ == "__main__":
    main()
