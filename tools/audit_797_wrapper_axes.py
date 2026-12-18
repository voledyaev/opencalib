"""Bind explicit upper callers of the three 797 wrapper layouts to factory calibration arrays."""
import argparse
from collections import Counter
import json
from pathlib import Path
import re
import struct

from audit_797_grid_axes import STARTUP, allowed, near, possible_direct_entries
from audit_797_indirect_map_sites import ROOT, call_target, digest, lookup_sites, wrapper

FOLDER = ROOT / "data/re/797_wrapper_axes"
EXT = bytes.fromhex("d7403d00")
EXT_OPT = b"(?:" + re.escape(EXT) + b")?"
# Outer words R14/R15 contain coordinates; retain the instruction bytes that
# fill them to prove they preserve the preceding descriptor pointer in R12:R13.
INPUTS = (EXT_OPT + rb"(?:\xc2\xfe|\xf2\xfe).." +
          b"(?:" + EXT_OPT + rb"(?:\xc2\xff|\xf2\xff)..|\xc0\x8f)")
LITERAL = re.compile(rb"\xe6\xfc(..)\xe6\xfd(..)" + INPUTS + b"$", re.S)
INDEXED = re.compile(rb"\xc2\xf4(..)\x5c\x24\xd4\xc4(..)\xd4\xd4(..)" + INPUTS + b"$", re.S)
# B120EQ16 full nested helpers, excluding the following function.
HELPERS = {(0x21c4a, 0x21c8a): (1, False), (0x21c8a, 0x21cca): (1, True),
           (0x21cca, 0x21d12): (2, False)}


def word(data):
    return int.from_bytes(data, "little")


def pointer(offset, page):
    if offset >= 0x4000 or not 0x2c <= page <= 0x2f:
        raise ValueError("descriptor pointer outside calibration pages")
    return (page << 14) + offset


def upper(data, site):
    window = data[site - 40:site]
    literal = LITERAL.search(window)
    indexed = INDEXED.search(window)
    if bool(literal) == bool(indexed):
        raise ValueError(f"unresolved outer pointer at {site:#x}")
    if literal:
        return {"kind": "literal", "setup": site - 40 + literal.start()}, [pointer(*map(word, literal.groups()))]
    selector, lo, hi = map(word, indexed.groups())
    if hi != lo + 2:
        raise ValueError("pointer halves not adjacent")
    descriptors = []
    for value in (0, 1):
        low = near((lo + 4 * value) & 0xffff)
        high = near((hi + 4 * value) & 0xffff)
        descriptors.append(pointer(word(data[low:low + 2]), word(data[high:high + 2])))
    return {"kind": "indexed", "setup": site - 40 + indexed.start(),
            "selector_operand": selector, "slot_operand": lo}, descriptors


def layout(data, desc, row_type, col_type, align_col):
    rows, cols = data[desc:desc + 2]
    if not 2 <= rows <= 255 or not 2 <= cols <= 255:
        raise ValueError("invalid axis sizes")
    row_width, row_signed = row_type
    col_width, col_signed = col_type
    row_axis = desc + 2
    col_axis = row_axis + rows * row_width
    if align_col:
        col_axis += col_axis % 2
    cells = col_axis + cols * col_width
    if not allowed(desc, cells + rows * cols - desc):
        raise ValueError("descriptor/axes/matrix cross the calibration or page bound")
    for address, n, width, signed in ((row_axis, rows, row_width, row_signed),
                                      (col_axis, cols, col_width, col_signed)):
        if width == 2 and address % 2:
            raise ValueError("unaligned word axis")
        fmt = ("b" if signed else "B") if width == 1 else ("h" if signed else "H")
        points = struct.unpack_from(f"<{n}{fmt}", data, address)
        if any(a >= b for a, b in zip(points, points[1:])):
            raise ValueError("axis is not increasing")
    return [desc, rows, cols, row_axis, row_width, col_axis, col_width, cells]


def unattached_entry(data, address, end):
    # Search inside the complete image for the two common word-pair address
    # representations. A byte match is not a use by an indirect call.
    pointers = {}
    for label, raw in (("linear32", struct.pack("<I", address)),
                       ("offset_page", struct.pack("<HH", address & 0x3fff, address >> 14))):
        pointers[label] = [m.start() for m in re.finditer(re.escape(raw), data) if m.start() % 2 == 0]
    incoming = possible_direct_entries(data, set(range(address, end, 2)))
    interior = [[target, at] for target, sources in incoming.items() if target != address
                for at in sources if not address <= at < end]
    return {"previous_is_rets": data[address - 2:address] == bytes.fromhex("db00"),
            "direct_transfers": incoming.get(address, []), "interior_transfers": sorted(interior),
            **pointers}


def negative_controls(data, cases, row_type, col_type, align_col):
    # Disturb each contract separately in memory. At least one known-good
    # descriptor is used per exercised wrapper and per factory SHA.
    case = cases[0]
    grid = case["grids"][0]
    changed = bytearray(data)
    changed[case["setup"] + 1] ^= 1
    try:
        upper(changed, case["call"])
    except ValueError:
        pass
    else:
        raise ValueError("changed outer pointer register accepted")
    for axis, width in ((grid[3], grid[4]), (grid[5], grid[6])):
        changed = bytearray(data)
        changed[axis + width:axis + 2 * width] = changed[axis:axis + width]
        try:
            layout(changed, grid[0], row_type, col_type, align_col)
        except ValueError:
            pass
        else:
            raise ValueError("repeated axis point accepted")
    # Leave a valid 3x3 header at the last two bytes of a calibration page.
    changed = bytearray(data)
    changed[0xb3ffe:0xb4000] = bytes((3, 3))
    try:
        layout(changed, 0xb3ffe, row_type, col_type, align_col)
    except ValueError:
        return 4
    raise ValueError("cross-page grid accepted")


def inventory(folder):
    registry = json.loads((ROOT / "data/re/797_indirect_map_sites/sites.json").read_bytes())["profiles"]
    ref = (folder / "B120EQ16.bin").read_bytes()
    rows = []
    for profile in registry:
        software = profile["software"]
        data = (folder / (software + ".bin")).read_bytes()
        if digest(data) != profile["sha256"] or data[0x258:0x268] != STARTUP:
            raise ValueError(f"snapshot or DPP startup changed for {software}")
        helpers = {}
        for (start, end), typ in HELPERS.items():
            body = ref[start:end]
            hit = data.find(body, 0, 0xb0000)
            if hit < 0 or hit % 2 or data.find(body, hit + 1, 0xb0000) != -1:
                raise ValueError("nested helper body not unique")
            helpers[hit] = typ
        wrappers = []
        controls = 0
        for entry in profile["wrappers"]:
            target = entry["entry"]
            call = entry["call"]
            if (wrapper(data, call) != entry or call_target(data, call) != profile["lookup"]
                    or lookup_sites(data[:0xb0000], target) != entry["immediate_calls_to_entry"]):
                raise ValueError("source wrapper or upper calls differ")
            row_type, col_type = (helpers[t] for t in entry["inner_targets"])
            cases = []
            for site in entry["immediate_calls_to_entry"]:
                info, descriptors = upper(data, site)
                grids = [layout(data, d, row_type, col_type, entry["word_alignment"]) for d in descriptors]
                cases.append({"call": site, **info, "grids": grids})
            item = {"entry": target, "lookup_call": call, "helper_pair": entry["inner_targets"],
                    "row_type": row_type, "column_type": col_type, "cases": cases}
            if cases:
                controls += negative_controls(data, cases, row_type, col_type, entry["word_alignment"])
            else:
                item["entry_search"] = unattached_entry(data, target, entry["end"])
            wrappers.append(item)
        rows.append({"software": software, "sha256": digest(data), "wrappers": wrappers,
                     "negative_controls": controls})
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--images", type=Path, default=ROOT / "images/stock_public_797")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    rows = inventory(args.images)
    counts = Counter()
    for row in rows:
        counts["negative_controls"] += row["negative_controls"]
        unique = {}
        for w in row["wrappers"]:
            if not w["cases"]:
                counts["without_direct_caller"] += 1
            for case in w["cases"]:
                counts[case["kind"]] += 1
                for grid in case["grids"]:
                    if grid[-1] in unique and grid != unique[grid[-1]]:
                        raise ValueError("conflicting geometry for shared array")
                    unique[grid[-1]] = grid
        counts["distinct_matrices"] += len(unique)
    path = FOLDER / "layouts.json"
    result = json.dumps(rows, separators=(",", ":")) + "\n"
    if args.write:
        path.write_text(result)
    elif path.read_text() != result:
        raise SystemExit("reviewed wrapper layouts differ")
    for kind, n in counts.items():
        print(kind, n)


if __name__ == "__main__":
    main()
