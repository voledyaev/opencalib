"""Verify factory I444GI04 warm-curve factors, descriptors and inputs."""

import argparse
import hashlib
import json
import struct
from pathlib import Path

from audit_i444gi04_coolant_axes import FACTORY, FLASH, offset

ROOT = Path(__file__).resolve().parents[1]
PAGE = bytes.fromhex("d7 40 80 03")


def ensure(ok, message):
    if not ok:
        raise ValueError(message)


def check_bytes(rom, address, expected):
    ensure(rom[address : address + len(expected)] == expected, f"unexpected bytes at {address:#x}")


def word(value):
    return struct.pack("<H", value)


def descriptor_arg(pointer):
    return b"\xe6\xfc" + word(pointer)


def call(target):
    return bytes((0xDA, target >> 16)) + word(target & 0xFFFF)


def _grid(rom):
    descs, callers = [], []
    for address, pointer, register in ((0x176DA, 0x5E80, 9), (0x3D376, 0x67C2, 7)):
        start = descriptor_arg(pointer)
        start += PAGE + bytes.fromhex("c2 fd a8 1f") + PAGE + bytes.fromhex("c2 fe 12 13")
        check_bytes(rom, address - len(start), start + call(0xC1E272))
        check_bytes(rom, address + 4, bytes((0xC0, 0x8C, 0x1B, 0xC0 | register)))
        desc = offset(pointer)
        nx, x, ny, y, cells = struct.unpack_from("<5H", rom, desc)
        ensure(
            (nx, ny, offset(x), offset(y), offset(cells)) == (8, 8, 0x8A50C, 0x8A503, 0x8A514),
            f"descriptor {desc:#x}",
        )
        descs.append(desc)
        callers.append(address + FLASH)

    def axis(address, n):
        raw = list(rom[address : address + n])
        ensure(len(raw) == n and all(a < b for a, b in zip(raw, raw[1:])), "axis ordering")
        return {"addr": address, "n": n, "dtype": "u8", "unit": "", "stock": raw}

    return {
        "kind": "2D",
        "desc": descs[0],
        "data": offset(cells),
        "dtype": "u8",
        "shape": [nx, ny],
        "x": axis(offset(x), nx),
        "y": axis(offset(y), ny),
        "stock": list(rom[offset(cells) : offset(cells) + nx * ny]),
        "interp": "FUN_c1e272",
        "callers": [f"0x{pc:X}" for pc in callers],
        "caller_descriptors": descs,
    }


def warm_grid(rom):
    """Return the measured 8×8 grid on the exact reviewed factory image."""
    ensure(hashlib.sha256(rom).hexdigest() == FACTORY, "expected factory I444GI04")
    return _grid(rom)


def ranges(m):
    width = int(m["dtype"][1:]) // 8
    yield "data", m["data"], width * len(m["stock"])
    for key in ("x", "y"):
        if key in m:
            axis = m[key]
            yield key, axis["addr"], axis["n"] * (int(axis["dtype"][1:]) // 8)
    for addr in {m["desc"], *m.get("caller_descriptors", []), *m.get("coolant_descriptors", [])}:
        yield "descriptor", addr, 10 if m["kind"] == "2D" else 6


def check_neighbors(rom, maps):
    by_data = {m["data"]: m for m in maps}
    for data, sites, helper, load in [
        (0x85CE4, [(0x176A6, 0x5E7A, 0x2114), (0x3D33C, 0x67BC, 0x2114)], 0xC165C4, 0xC2),
        (
            0x84FEE,
            [(0x175CE, 0x5E56, 0x15F0), (0x176BE, 0x5E62, 0x1C34), (0x3D27A, 0x6794, 0x15F0)],
            0xC16142,
            0xF2,
        ),
    ]:
        m = by_data[data]
        ensure({int(c, 16) - FLASH for c in m["callers"]} == {pc for pc, _, _ in sites}, "callers")
        for pc, pointer, source in sites:
            check_bytes(
                rom,
                pc - 12,
                descriptor_arg(pointer) + PAGE + bytes((load, 0xFD)) + word(source) + call(helper),
            )
            size, axis, cells = struct.unpack_from("<3H", rom, offset(pointer))
            ensure(
                (size, offset(axis), offset(cells)) == (16, m["x"]["addr"], data), "curve binding"
            )
            if data == 0x85CE4:
                check_bytes(rom, pc - 16, bytes.fromhex("9a 20 0a 10"))
                check_bytes(rom, pc - 40, bytes.fromhex("9a 37 0a 00"))
        fmt = "H" if m["dtype"] == "u16" else "B"
        ensure(list(struct.unpack_from("<16" + fmt, rom, data)) == m["stock"], "curve values")
    check_bytes(rom, 0x176F0, bytes.fromhex("1b 7c f2 f9 0e fe f2 fc 0c fe 7c 89 5c 8c 70 9c"))
    check_bytes(
        rom,
        0x15446,
        descriptor_arg(0x5D72)
        + PAGE
        + bytes.fromhex("c2 fd 14 21")
        + call(0xC15E42)
        + bytes.fromhex("f0 94"),
    )
    check_bytes(
        rom, 0x154DC, PAGE + bytes.fromhex("f2 f8 34 1c 42 f8 44 40 9d 02 1f 20 0d 01 1e 20")
    )
    ensure(struct.unpack_from("<H", rom, 0x80044)[0] == 400, "factory speed threshold")
    check_bytes(rom, 0x15482, PAGE + bytes.fromhex("42 f9 34 1c"))
    check_bytes(rom, 0x154D4, PAGE + bytes.fromhex("f6 f9 f0 15"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path, nargs="?", default=ROOT / "images/I444GI04_stock.bin")
    args = parser.parse_args()
    rom = args.image.read_bytes()
    grid = warm_grid(rom)
    maps = json.loads((ROOT / "data/maps/I444GI04.json").read_text())["maps"]
    check_neighbors(rom, maps)
    for m in maps:
        if m["data"] == grid["data"]:
            continue
        for part, start, size in ranges(grid):
            for role, addr, n in ranges(m):
                ensure(
                    max(start, addr) >= min(start + size, addr + n),
                    f"overlap: {part} with {m['data']:#x} {role}",
                )
    # Reject a plausible but different second alias, input, or consuming register.
    for location in (0x827C2 + 8, 0x3D372 + 2, 0x3D37C + 1):
        candidate = bytearray(rom)
        candidate[location] ^= 1
        try:
            _grid(candidate)
        except ValueError:
            continue
        raise ValueError(f"missed negative control at {location:#x}")
    print(json.dumps(grid, indent=2))


if __name__ == "__main__":
    main()
