"""Report catalogue curves with the direct coolant-byte load at every listed call."""

import argparse
import hashlib
import json
import struct
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FACTORY = "166bbdd475930e5fc2f15035435505fc999e07d8a2d915595246f45fe0bff59b"
FLASH = 0xC00000
LOAD_X = bytes.fromhex("d7 40 80 03 c2 fd 14 21")
HELPERS = {"FUN_c165c4": ("u16", 0xC165C4), "FUN_c35794": ("u8", 0xC35794)}


def offset(pointer):
    pages = (0x321, 0x320, 0x322, 3)
    return ((pages[pointer >> 14] << 14) | (pointer & 0x3FFF)) - FLASH


def site(rom, m, addr):
    pc = addr - FLASH
    # Both callers pass the descriptor to C1551C, which loads the same
    # coolant byte into R13 and forwards R12 to FUN_c35794.
    via_wrapper = pc in (0x1550A, 0x1574C)
    if via_wrapper:
        if (rom[pc - 4:pc - 2] != b"\xe6\xfc" or rom[pc:pc + 4] != bytes.fromhex("da c1 1c 55")
                or rom[0x1551C:0x15526] != b"\x88\x60" + LOAD_X):
            return None
        operand = pc - 2
        pc = 0x15526
    else:
        operand = pc - 10
    if not via_wrapper and (rom[pc - 12 : pc - 10] != b"\xe6\xfc" or rom[pc - 8 : pc] != LOAD_X):
        return None
    dtype, helper = HELPERS[m["interp"]]
    call = bytes((0xDA, helper >> 16)) + struct.pack("<H", helper & 0xFFFF)
    if rom[pc : pc + 4] != call or m["dtype"] != dtype:
        return None
    desc = offset(struct.unpack_from("<H", rom, operand)[0])
    if not 0x80000 <= desc <= 0x8BFFA:
        return None
    n, axis, cells = struct.unpack_from("<BxHH", rom, desc)
    if (n, offset(axis), offset(cells)) != (m["shape"][0], m["x"]["addr"], m["data"]):
        return None
    return desc


def audit(rom, catalog):
    if hashlib.sha256(rom).hexdigest() != FACTORY or catalog["_meta"]["image_sha256"] != FACTORY:
        raise ValueError("requires the reviewed factory I444GI04 image and catalogue")
    rows = []
    for m in catalog["maps"]:
        if m["interp"] not in HELPERS or m["kind"] != "1D" or m["x"]["dtype"] != "u8":
            continue
        callers = [int(c, 16) for c in m["callers"]]
        descriptors = [site(rom, m, pc) for pc in callers]
        if not callers or None in descriptors:
            continue
        axis = m["x"]["addr"]
        n = m["shape"][0]
        raw = list(rom[axis : axis + n])
        width = 2 if m["dtype"] == "u16" else 1
        cells = list(struct.unpack_from(f"<{n}{'H' if width == 2 else 'B'}", rom, m["data"]))
        if raw != m["x"]["stock"] or cells != m["stock"]:
            raise ValueError(f"catalogue differs from stock at {m['data']:#x}")
        rows.append(
            {
                "data": m["data"],
                "axis": axis,
                "callers": callers,
                "descriptors": descriptors,
                "raw": raw,
                "celsius": [v - 40 for v in raw],
            }
        )
    return sorted(rows, key=lambda row: row["data"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path, nargs="?", default=ROOT / "images/I444GI04_stock.bin")
    args = parser.parse_args()
    catalog = json.loads((ROOT / "data/maps/I444GI04.json").read_text())
    rom = args.image.read_bytes()
    rows = audit(rom, catalog)
    # Independent full-ROM scan includes sites from mixed-input curves.
    calls = {bytes((0xDA, h >> 16)) + struct.pack("<H", h & 0xFFFF) for _, h in HELPERS.values()}
    found = {
        pc + FLASH
        for pc in range(12, len(rom) - 3, 2)
        if rom[pc - 8 : pc] == LOAD_X
        and rom[pc - 12 : pc - 10] == b"\xe6\xfc"
        and rom[pc : pc + 4] in calls
    }
    covered = {pc for row in rows for pc in row["callers"]}
    if len(covered) != 54 or found | {0xC1550A, 0xC1574C} != covered | {0xC1DC68}:
        raise ValueError("whole-image call inventory differs")
    print(json.dumps(rows, indent=2))


if __name__ == "__main__":
    main()
