"""Read-only search for M74K hysteresis gates; see docs/re/m74k_params.md.

Addresses come from matched instructions, independently of markup. This narrow
signature covers I428RF09/I429RF02; no match says nothing about other layouts.
Physical units and actuator identity are not inferred from byte patterns.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import struct


CUT = re.compile(
    rb"\xd7\x40([\x3c\x3d])\x00\xf2\xfc(..)"
    rb"\xd7\x40([\x1a\x1d])\x00\x42\xfc(..)\xfd\x01(.)(.)"
    rb"\xd7\x40\1\x00\xf2\xfc\2\xd7\x40\3\x00\x42\xfc(..)\x9d\x01(.)(.)",
    re.S,
)
FAN = re.compile(
    rb"\xd7\x40([\x3c\x3d])\x00\xf3\xf2(..)"
    rb"\xd7\x40([\x1a\x1d])\x00\x43\xf2(..)\x8d\x02(.)(.)\x0d\x0a"
    rb"\xd7\x40\1\x00\xf3\xf2\2\xd7\x40\3\x00\x43\xf2(..)\xed\x01(.)(.)",
    re.S,
)


def u16(data):
    return struct.unpack("<H", data)[0]


def physical(page, operand):
    return (page << 14) | (operand & 0x3FFF)


def derive(data):
    result = {"size": len(data), "sha256": hashlib.sha256(data).hexdigest(), "gates": []}
    # Do not apply the ST10 address model to XC2765X or an arbitrary blob.
    if len(data) != 0x90000 or data[:2] != b"\xfa\x00":
        result["status"] = "not applicable: expected ST10 image with reset in segment zero"
        return result
    for kind, pattern, width, conditions in (
        ("cutoff", CUT, 2, [">", "<"]),
        ("fan", FAN, 1, [">=", "<="]),
    ):
        for m in pattern.finditer(data[:0x68000]):
            if m.start() % 2:
                continue
            ram_page, variable, cal_page, on, set_op, set_bit, off, clear_op, clear_bit = m.groups()
            # Both branches must change the very same bit (BSET/BCLR).
            if set_op[0] & 15 != 15 or clear_op[0] != set_op[0] - 1 or set_bit != clear_bit:
                continue
            addresses = [physical(cal_page[0], u16(a)) for a in (on, off)]
            if any(a + width > len(data) for a in addresses):
                continue
            values = [int.from_bytes(data[a:a + width], "little") for a in addresses]
            bit_number = set_op[0] >> 4
            bit_offset = set_bit[0]
            # C166 bit offsets 0x80..0xEF denote SFR; this search expects bit RAM.
            if bit_offset >= 0x80:
                continue
            branches = []
            for i in range(0, 0x68000 - 3, 2):
                if (data[i] in (0x8A, 0x9A) and data[i + 1] == bit_offset
                        and data[i + 3] >> 4 == bit_number and data[i + 3] & 15 == 0):
                    displacement = int.from_bytes(data[i + 2:i + 3], "little", signed=True)
                    branches.append({"pc": i, "op": "jb" if data[i] == 0x8A else "jnb",
                                     "target": i + 4 + 2 * displacement})
            result["gates"].append({
                "kind": kind, "pc": m.start(), "bytes": m.group().hex(),
                "variable": physical(ram_page[0], u16(variable)),
                "bit_address": 0xFD00 + 2 * bit_offset, "bit": bit_number,
                "on_address": addresses[0], "off_address": addresses[1],
                "on_raw": values[0], "off_raw": values[1],
                "on_condition": conditions[0], "off_condition": conditions[1],
                "bit_branch_candidates": branches,
            })
    result["status"] = "matched" if result["gates"] else "not established: signature not found"
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("images", type=Path)
    args = parser.parse_args()
    paths = sorted(args.images.glob("*.bin")) if args.images.is_dir() else [args.images]
    print(json.dumps([{"file": p.name, **derive(p.read_bytes())} for p in paths], indent=2))


if __name__ == "__main__":
    main()
