"""Intersect stock-only differences with SHA-selected Bosch table values and native reads."""

import argparse
import hashlib
import json
import struct
from collections import Counter, defaultdict
from itertools import combinations
from math import prod
from pathlib import Path

from m73_bosch_checksum_candidate import verify

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "data/re/m73_bosch_checksum"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def read(path):
    return json.loads(path.read_bytes())


def inspect(row, images):
    rom = (images / row["file"]).read_bytes()
    sha = digest(rom)
    doc = read(ROOT / "data/maps" / (row["software"] + ".json"))
    catalog = doc if doc["_meta"]["image_sha256"] == sha else doc["_variants"][sha]
    if catalog["_meta"]["image_sha256"] != sha or verify(rom):
        raise ValueError("factory identity or application CRC differs")
    field = int(row["field"], 16)
    updater = int(row["updater"], 16)
    if (
        digest(rom[:0x70000] + rom[field + 4 :]) != row["protected_sha256"]
        or digest(rom[updater : updater + 0x19C]) != row["code_sha256"]
    ):
        raise ValueError("protected bytes differ from the recorded factory profile")
    cells, axes, mirrors, desc, look = set(), set(), set(), set(), set()
    layouts = {}
    overhangs = []
    for m in catalog["maps"]:
        if m["expected_image_sha256"] != sha or m["dtype"] != "u16":
            raise ValueError("map family differs")
        n = prod(m["shape"])
        a = m["data"]
        end = a + 2 * n
        if list(struct.unpack_from(f"<{n}H", rom, a)) != m["stock"]:
            raise ValueError("raw cells differ")
        guard = m["consumer_read_guard"]
        if guard["addr"] != a or digest(rom[a : a + guard["size"]]) != guard["sha256"]:
            raise ValueError("guarded native read differs")
        stop = a + guard["size"]
        if stop - end != m["unconditional_lookahead_bytes"] or stop > len(rom):
            raise ValueError("lookahead differs")
        cells.update(range(a, end))
        look.update(range(end, stop))
        overhangs.append(range(end, stop))
        for axis in ("x", "y"):
            if axis not in m:
                continue
            x = m[axis]
            p = x["addr"]
            nx = x["n"]
            if list(struct.unpack_from(f"<{nx}H", rom, p)) != x["stock"]:
                raise ValueError("axis bytes differ")
            axes.update(range(p, p + 2 * nx))
        for x in m["native_axis_sources"]:
            ref = x["inline"]
            count = next(m[k]["n"] for k in ("x", "y") if k in m and m[k]["addr"] == ref)
            p = x["mirror"]
            if bool(rom[p : p + 2 * count] == rom[ref : ref + 2 * count]) != x["mirror_equal"]:
                raise ValueError("axis mirror observation differs")
            mirrors.update(range(p, p + 2 * count))
        binding = []
        for caller, p in zip(m["callers"], m["caller_descriptors"], strict=True):
            pos = int(caller, 16)
            idx = struct.unpack_from("<H", rom, pos + 2)[0]
            slot = m["native_table_base"] + 4 * idx
            dsize = 40 if m["kind"] == "2D" else 30
            if (
                struct.unpack_from("<I", rom, slot)[0] != p
                or struct.unpack_from("<I", rom, p + dsize - 4)[0] != a
            ):
                raise ValueError("native descriptor binding differs")
            desc.update(range(p, p + dsize))
            binding.append((pos, p, idx))
        key = (
            a,
            tuple(m["shape"]),
            tuple((m[k]["addr"], m[k]["n"]) for k in ("x", "y") if k in m),
            tuple(sorted(binding)),
        )
        layouts[key] = range(a, end)
    if len(layouts) != len(catalog["maps"]):
        raise ValueError("duplicate table identity")
    below = {p for p in cells if p < 0x70000}
    after = {p for p in cells if p >= field}
    meta = {
        "file": row["file"],
        "software": row["software"],
        "sha256": sha,
        "maps": len(layouts),
        "cell_bytes": len(cells),
        "cells_before_70000": len(below),
        "cells_at_or_after_crc": len(after),
        "cell_bytes_also_axis_or_mirror": len(cells & (axes | mirrors)),
        "cell_bytes_also_descriptor": len(cells & desc),
        "cell_bytes_also_lookahead": len(cells & look),
        "lookahead_intersects_other_cells": sum(any(p in cells for p in span) for span in overhangs),
        "guard_window_bytes": field - 0x70000,
        "guard_window_outside_cells": field - 0x70000 - len(cells - below - after),
    }
    return meta, rom, layouts, cells, axes, mirrors, desc, field


def compare(left, right):
    l, data, lmap, lc, la, lm, ld, lf = left
    r, other, rmap, rc, ra, rm, rd, rf = right
    diff = {i for i, (a, b) in enumerate(zip(data, other, strict=True)) if a != b}
    shared = lmap.keys() & rmap.keys()
    common = set().union(*(set(lmap[k]) for k in shared))
    changed_tables = sorted(k[0] for k in shared if any(a in diff for a in lmap[k]))
    effective = [p for p in sorted(diff) if p < min(lf, rf) and not 0x8000 <= p < 0x18000]
    return {
        "crc_input_difference_count": len(effective) if lf == rf else None,
        "short_crc_input_differences": effective if lf == rf and len(effective) <= 16 else None,
        "masked_differences": sum(0x8000 <= p < 0x18000 for p in diff),
        "stored_crc_xor": bytes(
            a ^ b for a, b in zip(data[lf : lf + 4], other[rf : rf + 4], strict=True)
        ).hex(),
        "files": [l["file"], r["file"]],
        "software_ids": [l["software"], r["software"]],
        "different_bytes": len(diff),
        "identical_bound_tables": len(shared),
        "changed_identical_bound_tables": len(changed_tables),
        "changed_bound_table_addresses": changed_tables,
        "differences_in_identical_bound_cells": len(diff & common),
        "differences_in_cells_on_both_sides": len(diff & lc & rc),
        "differences_in_cells_on_one_side_only": len(diff & (lc ^ rc)),
        "differences_outside_both_cell_sets": len(diff - (lc | rc)),
        "differences_in_axis_or_mirror_on_either_side": len(diff & (la | ra | lm | rm)),
        "differences_in_descriptor_on_either_side": len(diff & (ld | rd)),
        "differences_before_70000": sum(p < 0x70000 for p in diff),
        "differences_in_either_crc_field": len(
            diff & (set(range(lf, lf + 4)) | set(range(rf, rf + 4)))
        ),
        "crc_field_same_address": lf == rf,
        "stored_crc_equal": data[lf : lf + 4] == other[rf : rf + 4],
    }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--images", type=Path, default=ROOT / "images/stock_public_c166")
    p.add_argument("--write", action="store_true")
    args = p.parse_args()
    rows = read(OUT / "profile_guards.json")
    ids = Counter(r["software"] for r in rows)
    grouped = defaultdict(list)
    guard_groups = defaultdict(list)
    profiles = []
    for row in rows:
        measured = inspect(row, args.images)
        profiles.append(measured[0])
        group = tuple(row[k] for k in ("protected_sha256", "code_sha256", "field", "table"))
        guard_groups[group].append(measured)
        if ids[row["software"]] > 1:
            grouped[row["software"]].append(measured)
    pairs = [compare(a, b) for group in grouped.values() for a, b in combinations(group, 2)]
    related = [
        compare(a, b)
        for group in guard_groups.values()
        for a, b in combinations(group, 2)
        if a[0]["software"] != b[0]["software"]
    ]
    result = {"profiles": profiles, "same_id_pairs": pairs, "different_id_shared_guards": related}
    path = OUT / "factory_differences.json"
    if args.write:
        path.write_text(json.dumps(result, indent=2) + "\n")
    elif result != read(path):
        raise SystemExit("factory data comparison differs")
    print(
        "SHA",
        len(profiles),
        "tables",
        sum(r["maps"] for r in profiles),
        "same-ID pairs",
        len(pairs),
    )


if __name__ == "__main__":
    main()
