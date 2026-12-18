"""Resolve signed-axis lookup calls on the exact stock I444GI04 ROM."""

import argparse
import hashlib
import json
import struct
from pathlib import Path

from audit_i444gi04_coolant_axes import FACTORY, FLASH, offset

ROOT = Path(__file__).resolve().parents[1]
# Only contiguous argument preparations decoded at the reviewed calls.
ARGUMENTS = {
    bytes.fromhex(s)
    for s in (
        "d7 40 80 03 d2 fd 80 1f",
        "d0 cd",
        "f4 c0 02 00 d0 cd",
        "f4 20 0c 00 d0 2d",
        "f4 20 10 00 d0 2d",
        "f4 e0 40 00 d0 ed",
        "f4 20 40 00 d0 2d",
        "f0 d6",
        "a8 d0",
        "f0 d7",
        "d4 d0 06 00",
        "f0 d1",
        "d7 40 80 03 f2 fd f4 1b",
        "d7 40 80 03 f2 fd 28 22",
    )
}
HELPERS = {
    0x1F98C: (0x1F9F4, "9a8840f77a742e3b48aa04cfa756c6c1fa65df47ca03eb54c4d62c9e2b5588ad", "s16"),
    0x1F9F4: (0x1FA64, "20f9a86d68a2bce89b795d431a989722cf8e670dcf8490f608eb105d4db5fb29", "u8"),
    0x1FA64: (0x1FAEE, "e24f3ba9b58f0c28ea201d5e69162e206b1bcecd27b84b8aa17b29e3fa559c1d", "u8"),
}
EXPECTED = {
    0x86748: (0x86736, [0xC20A10, 0xC40BC8], [0x82100, 0x82956]),
    0x88D74: (0x88D68, [0xC20EEA, 0xC41308], [0x8210C, 0x82962]),
    0x86742: (0x86736, [0xC20A02, 0xC40BB8], [0x82106, 0x8295C]),
    0x88D80: (0x88D68, [0xC20ED8, 0xC412FA], [0x82112, 0x82968]),
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def _lookup_calls(rom):
    rows = {}
    for helper, (end, digest, dtype) in HELPERS.items():
        require(hashlib.sha256(rom[helper:end]).hexdigest() == digest, "helper code changed")
        target = bytes((0xDA, 0xC1)) + struct.pack("<H", helper & 65535)
        pos = rom.find(target)
        count = 0
        while pos >= 0:
            if pos % 2 == 0:
                candidates = []
                for arg in ARGUMENTS:
                    start = pos - len(arg) - 4
                    if rom[start : start + 2] == b"\xe6\xfc" and rom[start + 4 : pos] == arg:
                        candidates.append(offset(struct.unpack_from("<H", rom, start + 2)[0]))
                require(len(candidates) == 1, f"unresolved R12 at {FLASH + pos:#x}")
                desc = candidates[0]
                n, x, value = struct.unpack_from("<BxHH", rom, desc)
                key = (helper, dtype, offset(value), offset(x), n)
                rows.setdefault(key, []).append((FLASH + pos, desc))
                count += 1
            pos = rom.find(target, pos + 1)
        require(count == {0x1F98C: 4, 0x1F9F4: 10, 0x1FA64: 17}[helper], "call coverage")
    return rows


def _reviewed(rom):
    selected = {}
    for (helper, dtype, data, axis, n), sites in _lookup_calls(rom).items():
        if data not in EXPECTED:
            continue
        pointers = [desc for _, desc in sites]
        calls = [pc for pc, _ in sites]
        require(
            (axis, calls, pointers) == EXPECTED[data] and n == 6,
            f"native layout differs at {data:#x}",
        )
        expected_type = "s16" if axis == 0x88D68 else "u8"
        require(dtype == expected_type and helper != 0x1FA64, "curve type differs")
        xs = list(struct.unpack_from("<6h", rom, axis))
        require(all(lo < hi for lo, hi in zip(xs, xs[1:])), "unordered signed axis")
        selected[data] = {
            "kind": "1D",
            "data": data,
            "desc": pointers[0],
            "caller_descriptors": pointers,
            "callers": [f"0x{pc:X}" for pc in calls],
            "interp": f"FUN_{FLASH + helper:x}",
            "x": {"addr": axis, "n": n, "dtype": "u16", "signed": True, "unit": "", "stock": xs},
            "shape": [n],
            "dtype": dtype,
            "stock": list(struct.unpack_from("<6h" if dtype == "s16" else "<6B", rom, data)),
            "read_only": True,
            "expected_image_sha256": FACTORY,
        }
    require(set(selected) == set(EXPECTED), "missing curve")
    return selected


def reviewed_curves(rom):
    require(hashlib.sha256(rom).hexdigest() == FACTORY, "requires exact stock I444GI04")
    return _reviewed(rom)


def signed_curves(rom):
    """The two corrected catalogue entries. Both retain the factory-only read flag."""
    rows = reviewed_curves(rom)
    return [rows[0x86748], rows[0x88D74]]


def signed_curve_axis_owners(rom):
    """Verified sibling curves using the same two six-word axes."""
    rows = reviewed_curves(rom)
    return [rows[0x86742], rows[0x88D80]]


def curve_fields(row):
    yield "data", row["data"], len(row["stock"]) * (int(row["dtype"][1:]) // 8)
    for key in ("x", "y"):
        if key in row:
            axis = row[key]
            yield key, axis["addr"], axis["n"] * (int(axis["dtype"][1:]) // 8)
    for desc in {
        row["desc"],
        *row.get("caller_descriptors", []),
        *row.get("coolant_descriptors", []),
    }:
        yield "desc", desc, 6 if row["kind"] == "1D" else 10


def check_overlaps(rows, catalog):
    # Replace the obsolete interpretations before measuring the merged field layout.
    remaining = [m for m in catalog if m["data"] not in {*rows, 0x86222}]
    for addr, row in rows.items():
        for other in [*remaining, *rows.values()]:
            if other["data"] == addr:
                continue
            for role, first, n in curve_fields(row):
                for second_role, second, m in curve_fields(other):
                    if max(first, second) >= min(first + n, second + m):
                        continue
                    require(
                        role == second_role == "x"
                        and first == second
                        and n == m
                        and other["data"] in rows,
                        f"unexpected {role}/{second_role} overlap at {max(first, second):#x}",
                    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path, nargs="?", default=ROOT / "images/I444GI04_stock.bin")
    args = parser.parse_args()
    rom = args.image.read_bytes()
    rows = reviewed_curves(rom)
    catalog = json.loads((ROOT / "data/maps/I444GI04.json").read_text())["maps"]
    check_overlaps(rows, catalog)
    lookup = _lookup_calls(rom)
    byte_helper = {
        hex(data): [hex(pc) for pc, _ in sites]
        for (h, _, data, _, _), sites in lookup.items()
        if h == 0x1FA64
    }
    require(len(byte_helper) == 9 and "0x86222" not in byte_helper, "false descriptor")
    # The former descriptor is an indexed byte array for the preceding helper.
    for pc, stack_offset in ((0x20238, 0x2C), (0x4024E, 0x76)):
        expected = (
            bytes.fromhex("e6 fc 27 8d e6 fd")
            + struct.pack("<H", stack_offset)
            + bytes.fromhex("00 d0 da c1 90 fb")
        )
        require(rom[pc - 10 : pc + 4] == expected, "indexed-array caller")
    require(
        rom[0x1FB90:0x1FB98] == bytes.fromhex("99 8d c0 8e 00 ce 99 8c"), "indexed-array helper"
    )
    for pc in (0x82962 + 4, 0x82100, 0x40BC8 - 6, 0x1F9D8, 0x1FA3E):
        variant = bytearray(rom)
        variant[pc] ^= 1
        try:
            _reviewed(variant)
        except ValueError:
            continue
        raise ValueError(f"missed negative control {pc:#x}")
    print(json.dumps({"reviewed": list(rows.values()), "byte_axis_calls": byte_helper}, indent=2))


if __name__ == "__main__":
    main()
