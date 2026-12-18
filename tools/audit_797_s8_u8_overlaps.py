"""Compare unbound s8/u8 shape candidates with caller-bound objects on each factory SHA."""

import argparse
import hashlib
import json
import struct
from collections import Counter
from pathlib import Path

from audit_797_grid_axes import DPP, STARTUP, near
from audit_797_wrapper_references import CAL, FOLDER, ROOT


def load(path):
    return json.loads(path.read_bytes())


def shapes(data):
    for lo, hi in CAL:
        for start in range(lo, hi - 2):
            rows, cols = data[start : start + 2]
            end = start + 2 + rows + cols + rows * cols
            if min(rows, cols) < 2 or end > hi or start // 16384 != (end - 1) // 16384:
                continue
            x = memoryview(data)[start + 2 : start + 2 + rows].cast("b")
            y = data[start + 2 + rows : start + 2 + rows + cols]
            if all(b > a for a, b in zip(x, x[1:])) and all(b > a for a, b in zip(y, y[1:])):
                yield start, end, x[0] < 0 <= x[-1]


def catalog_objects(catalog):
    for m in catalog["maps"] + catalog["factory_maps"]:
        calls = tuple(int(c, 16) for c in m["callers"])
        if m["kind"] == "1D":
            yield m["desc"], m["data"] + m["shape"][0], "1d_inline", calls
        else:
            for axis in (m["x"], m["y"]):
                yield axis["addr"] - 1, axis["addr"] + axis["n"], "axis", calls[:1]
            rows, cols = m["shape"]
            yield m["data"], m["data"] + rows * cols, "matrix", calls[1:]


def instant_objects(direct, indexed):
    for values, rows, cols, r, rw, c, cw, callers in direct["groups"]:
        yield values, values + rows * cols, "matrix", tuple(call[0] for call in callers)
        for addr, n, width, field in ((r, rows, rw, 3), (c, cols, cw, 4)):
            sites = {site for call in callers for site, _ in call[field]}
            yield addr, addr + (n + 1) * width, "axis", tuple(sorted(sites))
    for grid in indexed:
        rows, cols = (a["count"] for a in grid["axes"])
        for addr in grid["data"]:
            yield addr, addr + rows * cols, "matrix", (grid["call"],)
        for a in grid["axes"]:
            addr = a["header"]
            yield addr, addr + a["count"] + 1, "axis", tuple(p[0] for p in a["producers"])


def wrappers(bound, related):
    for wrapper in bound["wrappers"] + related["signed_word_wrappers"]:
        signed_word = "callers" in wrapper
        for call in wrapper["callers"] if signed_word else wrapper["cases"]:
            for start, rows, cols, _, _, _, _, cells in call["grids"]:
                width = 2 if signed_word else 1
                kind = (
                    "inline_s16_u8"
                    if signed_word
                    else "inline_"
                    + "_".join(
                        ("s" if signed else "u") + str(w * 8)
                        for w, signed in (wrapper["row_type"], wrapper["column_type"])
                    )
                )
                yield start, cells + rows * cols * width, kind, (call["call"],)


def locations(data, needle):
    at = data.find(needle)
    while at >= 0:
        yield at
        at = data.find(needle, at + 1)


def pointer_inventory(data, addr):
    offset, page = addr & 0x3FFF, addr >> 14
    pairs = []
    for tag in range(4):
        off = offset | (tag << 14)
        for order, words in (("off_page", (off, page)), ("page_off", (page, off))):
            for addr_in_rom in locations(data, struct.pack("<HH", *words)):
                pairs.append([addr_in_rom, order, tag])
    near_words = []
    for selector, startup_page in enumerate(DPP):
        if page == startup_page:
            near_word = offset | (selector << 14)
            near_words.extend(locations(data, struct.pack("<H", near_word)))
    return {"far_pairs": sorted(pairs), "startup_near_words": sorted(near_words)}


def pointers(data, report, bound):
    if data[0x258:0x268] != STARTUP:
        raise ValueError("startup DPP configuration differs")
    controls = []
    for wrapper in bound["wrappers"]:
        for case in wrapper["cases"]:
            if case["kind"] != "indexed":
                continue
            for selector, grid in enumerate(case["grids"]):
                addr = grid[0]
                slot = near(case["slot_operand"] + 4 * selector)
                if [slot, "off_page", 0] not in pointer_inventory(data, addr)["far_pairs"]:
                    raise ValueError("known pointer slot missed")
                controls.append([case["call"], selector, slot, addr])
    report["indexed_pointer_controls"] = controls
    report["crossing_pointers"] = [
        [start, pointer_inventory(data, start)]
        for start, _, crossing, _, _ in report["candidates"]
        if crossing
    ]


def transfer(data, at):
    return (data[at + 1] << 16) | int.from_bytes(data[at + 2 : at + 4], "little")


def near_binding(data, report, reference):
    # The normal caller gives r12 a near pointer, r13 a signed byte and r14 an unsigned byte.
    template = reference[0x22F9C:0x22FCE]
    hits = []
    for desc, inventory in report["crossing_pointers"]:
        for at in inventory["startup_near_words"]:
            start = at - 2
            if start < 0 or start % 2:
                continue
            if any(
                data[start + i : start + i + 2] != op
                for i, op in (
                    (0, b"\xe6\xfc"),
                    (4, b"\xd2\xfd"),
                    (8, b"\xc2\xfe"),
                    (12, b"\xda\x02"),
                )
            ):
                continue
            entry = transfer(data, start + 12)
            body = bytearray(data[entry : entry + len(template)])
            helpers = []
            for off, lo, hi in (
                (12, 0x21B9A, 0x21BD0),
                (30, 0x21B66, 0x21B9A),
                (44, 0x2335A, 0x233B2),
            ):
                dest = transfer(data, entry + off)
                if data[dest : dest + hi - lo] != reference[lo:hi]:
                    raise ValueError("near helper body differs")
                helpers.append(dest)
                body[off + 1 : off + 4] = template[off + 1 : off + 4]
            if body != template:
                raise ValueError("near wrapper body differs")
            call = start + 12
            sites = [x for x in locations(data[:0xB0000], data[call : call + 4]) if x % 2 == 0]
            if sites != [call]:
                raise ValueError("unexpected near CALLS inventory")
            hits.append(
                {
                    "desc": desc,
                    "setup": start,
                    "call": call,
                    "entry": entry,
                    "helpers": helpers,
                    "axes": [
                        list(memoryview(data)[desc + 2 : desc + 7].cast("b")),
                        list(data[desc + 7 : desc + 11]),
                    ],
                }
            )
            if data[desc : desc + 2] != bytes((5, 4)):
                raise ValueError("near shape differs")
    if len(hits) != 1:
        raise ValueError("near bindings differ")
    binding = hits[0]
    siblings = []
    for at in locations(data[:0xB0000], template[:12]):
        if at % 2:
            continue
        body = bytearray(data[at : at + len(template)])
        targets = []
        for off in (12, 30, 44):
            targets.append(transfer(data, at + off))
            body[off + 1 : off + 4] = template[off + 1 : off + 4]
        if body == template:
            siblings.append([at, *targets])
    if [s[0] for s in siblings if s[1:] == binding["helpers"]] != [binding["entry"]]:
        raise ValueError("near wrapper helper combination differs")
    binding["same_instructions"] = siblings
    report["near_s8_u8"] = binding


def by_sha(records):
    return {p["sha256"]: p for p in records}


def compare(sw, sha, data, ref, objects):
    if hashlib.sha256(data).hexdigest() != sha:
        raise ValueError(f"{sw}: factory SHA mismatch")
    merged = {}
    for start, end, kind, calls in objects:
        if not calls or not 0 <= start < end <= len(data):
            raise ValueError(f"{sw}: invalid bound object")
        merged.setdefault((start, end, kind), set()).update(calls)
    intervals = sorted(merged)
    counts = Counter()
    cross_counts = Counter()
    results = []
    for start, end, crossing in shapes(data):
        hits = [i for i, (lo, hi, _) in enumerate(intervals) if start < hi and lo < end]
        if any(intervals[i][:2] == (start, end) for i in hits):
            status = "exact_extent"
        elif any(intervals[i][0] == start for i in hits):
            status = "same_start"
        else:
            status = "overlap" if hits else "unmapped"
        counts[status] += 1
        if crossing:
            cross_counts[status] += 1
        results.append([start, end, crossing, status, hits])
    if len(results) != ref["all_shapes"] or [r[0] for r in results if r[2]] != ref["sign_crossing"]:
        raise ValueError(f"{sw}: independent shape survey disagrees")
    return {
        "software": sw,
        "sha256": sha,
        "counts": counts,
        "crossing_counts": cross_counts,
        "objects": [[*item, sorted(merged[item])] for item in intervals],
        "candidates": results,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--images", type=Path, default=ROOT / "images/stock_public_797")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    re_dir = FOLDER.parent
    direct = by_sha(load(re_dir / "797_grid_axes/bindings.json"))
    indexed = by_sha(load(re_dir / "797_grid_selector/grids.json")["profiles"])
    bound = by_sha(load(FOLDER / "layouts.json"))
    related = by_sha(load(FOLDER / "relatives.json")["matches"])
    reference = (args.images / "B120EQ16.bin").read_bytes()
    if (
        hashlib.sha256(reference).hexdigest()
        != "ec6ccc8228bce456cba9ba2ff3c2bd916446f40c9b7e838abb57f9d90b9edb7b"
    ):
        raise ValueError("near reference differs")
    out = []
    for profile in load(FOLDER / "references.json"):
        sw, sha = profile["software"], profile["sha256"]
        cat = load(ROOT / "data/maps" / (sw + ".json"))
        if cat["_meta"]["image_sha256"] != sha:
            raise ValueError(f"{sw}: catalog SHA mismatch")
        objects = [
            *catalog_objects(cat),
            *instant_objects(direct[sha], indexed.get(sha, {}).get("grids", [])),
            *wrappers(bound[sha], related[sha]),
        ]
        data = (args.images / (sw + ".bin")).read_bytes()
        report = compare(sw, sha, data, profile["descriptor_lookalikes"], objects)
        pointers(data, report, bound[sha])
        near_binding(data, report, reference)
        out.append(report)
    encoded = json.dumps(out, separators=(",", ":")) + "\n"
    path = FOLDER / "s8_u8_overlaps.json"
    if args.write:
        path.write_text(encoded)
    elif path.read_text() != encoded:
        raise SystemExit("reviewed ROM overlaps differ")
    for field in ("counts", "crossing_counts"):
        print(field, dict(sum((Counter(row[field]) for row in out), Counter())))


if __name__ == "__main__":
    main()
