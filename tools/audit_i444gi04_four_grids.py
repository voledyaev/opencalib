"""Resolve the stock descriptors and direct callers of four signed I444GI04 grids."""

import argparse
import hashlib
import json
import re
import struct
from pathlib import Path

from audit_i444gi04_coolant_axes import FACTORY, FLASH, ROOT, offset

STARTS = {0x84772, 0x848B6, 0x849FA, 0x84C82}
HELPER_HASH = "c51ec862db7d99407bec861e8c2bce6a099094ae2a2109eed4dadde87cb031c9"
CALL = bytes.fromhex("da c1 22 60")
INPUTS = bytes.fromhex("d740 8003 f2fd 681d d740 8003 f2fe 341c")
EXPECTED_CALLS = {0xC144D8, 0xC14500, 0xC1451C, 0xC14538, 0xC158A4, 0xC158C8, 0xC158E4}


def derive_four_grids(data):
    """Return explicit catalogue geometry and each measured (caller, descriptor) pair."""
    if hashlib.sha256(data).hexdigest() != FACTORY:
        raise ValueError("requires stock I444GI04")
    if hashlib.sha256(data[0x16022:0x16142]).hexdigest() != HELPER_HASH:
        raise ValueError("signed interpolator changed")
    if bytes.fromhex("e600 2103 e601 2003 e602 2203") not in data[:0x80000]:
        raise ValueError("factory DPP initialization missing")
    rows = {}
    for hit in re.finditer(re.escape(CALL), data[:0x80000]):
        pc = hit.start()
        if (
            pc % 2
            or data[pc - 20 : pc - 18] != bytes.fromhex("e6fc")
            or data[pc - 16 : pc] != INPUTS
        ):
            continue
        desc = offset(struct.unpack_from("<H", data, pc - 18)[0])
        nx, xp, ny, yp, vp = struct.unpack_from("<BxHBxHH", data, desc)
        ax, ay, values = map(offset, (xp, yp, vp))
        if values not in STARTS:
            continue
        if (nx, ny) != (16, 16) or data[pc + 4 : pc + 6] != bytes.fromhex("f1c8"):
            raise ValueError("frame shape or result consumer changed")
        x = list(struct.unpack_from("<16H", data, ax))
        y = list(struct.unpack_from("<16H", data, ay))
        if sorted(set(x)) != x or sorted(set(y)) != y:
            raise ValueError("axis is not strictly increasing")
        row = {
            "data": values,
            "shape": [nx, ny],
            "dtype": "s8",
            "x": {"addr": ax, "stock": x, "dtype": "u16", "unit": ""},
            "y": {"addr": ay, "stock": y, "dtype": "u16", "unit": "об/мин"},
            "stock": list(struct.unpack_from("<256b", data, values)),
            "sites": [],
        }
        old = rows.setdefault(values, row)
        if (old["x"], old["y"]) != (row["x"], row["y"]):
            raise ValueError("alternative descriptor uses other axes")
        old["sites"].append({"call": FLASH + pc, "descriptor": desc})
    calls = {site["call"] for row in rows.values() for site in row["sites"]}
    if set(rows) != STARTS or calls != EXPECTED_CALLS:
        raise ValueError("stock lookups differ")
    return [rows[k] for k in sorted(rows)]


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("image", nargs="?", type=Path, default=ROOT / "images/I444GI04_stock.bin")
    p.add_argument("--donor", type=Path)
    args = p.parse_args()
    rows = derive_four_grids(args.image.read_bytes())
    if args.donor:
        donor = args.donor.read_bytes()
        if (
            hashlib.sha256(donor).hexdigest()
            != "fc9531f88ec4f64f5797892857ba7da649ed98ba037d98f8c90967fade3e88a9"
        ):
            raise ValueError("requires reference donor")
        for row in rows:
            delta = [
                b - a
                for a, b in zip(
                    row["stock"], struct.unpack_from("<256b", donor, row["data"]), strict=True
                )
            ]
            row["donor_difference"] = [min(delta), max(delta), sum(n != 0 for n in delta)]
    print(json.dumps(rows, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
