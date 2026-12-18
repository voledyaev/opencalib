"""Measure conditional factory-calibration read bounds from the stock byte index window."""

import argparse
import json
from collections import Counter
from pathlib import Path

from audit_797_indirect_grid_bases import (
    FAR,
    FOLDER,
    ROOT,
    STARTUP,
    STORE_PAIR,
    load,
    memory_operand,
    register_loads,
    sha,
    suffix,
)
from audit_797_known_vector_routes import ordinary_slots
from audit_797_wrapper_references import CAL

INDEX = suffix("f2fd BASE f2fe PAGE f017 c027 00d7 dc4e a9ed c0e7 5c27")


def names(m):
    return memory_operand(m, "BASE"), memory_operand(m, "PAGE")


def literal(m):
    off, page, lo, hi = (int.from_bytes(m[k], "little") for k in (2, 4, 5, 6))
    if m.start() % 2 or m[1] == m[3] or off >= 16384 or page >= 1024:
        raise ValueError("literal form differs")
    return (lo, hi), (page << 14) + off


def in_cal(start, end):
    return start >> 14 == (end - 1) >> 14 and any(lo <= start < end <= hi for lo, hi in CAL)


def inspect(row, old, unsigned, layouts, indirect, literal_grids, signed_grids, images):
    data = (images / (row["software"] + ".bin")).read_bytes()
    if sha(data) != row["sha256"] or data[0x258:0x268] != STARTUP:
        raise ValueError("factory image or startup DPP differs")
    code = data[:0xB0000]
    shapes = Counter()
    locals_ = {}
    index_words = None
    for pc in register_loads(code):
        window = code[pc - 64 : pc]
        for kind, op in enumerate(FAR):
            m = op.search(window)
            if not m:
                continue
            shapes[kind] += 1
            if kind not in (2, 3):
                continue
            locals_[kind] = names(m)
            if kind == 2:
                index = INDEX.search(window[: m.start()])
                if not index:
                    raise ValueError("unsigned index source differs")
                index_words = names(index)
    if sum(shapes.values()) != old["local_sources"]["far"] or shapes[2] != 1 or shapes[3] != 1:
        raise ValueError("far load counts differ")
    if locals_[2] != locals_[3] or old["far_sites_with_calibration_page_store"] != 2:
        raise ValueError("two load sites no longer share a calibration-page definition")
    definitions = []
    for m in STORE_PAIR.finditer(code):
        if (
            m.start() % 2
            or (int.from_bytes(m[5], "little"), int.from_bytes(m[6], "little")) != locals_[2]
        ):
            continue
        _, base = literal(m)
        if not in_cal(base, base + 4):
            continue
        second = STORE_PAIR.match(code, m.end())
        if not second:
            raise ValueError("missing adjacent index-array definition")
        source, index_base = literal(second)
        if source != index_words or not in_cal(index_base, index_base + 256):
            raise ValueError("index byte load outside the measured literal window")
        definitions.append((base, index_base))
    if len(definitions) != 1:
        raise ValueError("ambiguous paired calibration bases")
    base, index_base = definitions[0]
    index = data[index_base : index_base + 256]
    offsets = {4 * v for v in index}
    if not in_cal(base, base + 1024) or not offsets:
        raise ValueError("byte-scaled bound crosses a page")
    objects = {(a, b) for a, b, _, _ in row["objects"]}
    for _, start in unsigned["slots"]:
        nr, nc = data[start : start + 2]
        objects.add((start, start + 2 + nr + nc + nr * nc))
    _, slots, _ = ordinary_slots(data, layouts, indirect, unsigned)
    objects.update((a, a + 4) for a in slots)

    prior_intervals = len(objects)
    included = {}
    for kind, descriptors in (
        ("literal_u8_cells", literal_grids["shapes"]),
        ("literal_s8_cells", [site[2:5] for site in signed_grids["sites"]]),
    ):
        extents = set()
        for start, nr, nc in descriptors:
            end = start + 2 + nr + nc + nr * nc
            if tuple(data[start : start + 2]) != (nr, nc) or not in_cal(start, end):
                raise ValueError("factory grid extent differs")
            extents.add((start, end))
        included[kind] = len(extents)
        objects.update(extents)

    def overlaps(start, end):
        return sum(lo < end and start < hi for lo, hi in objects)

    # Scan addresses as intervals only. No selected four-byte contents are used.
    return {
        "software": row["software"],
        "sha256": row["sha256"],
        "far_loads": sum(shapes.values()),
        "calibration_base": base,
        "index_window": [index_base, index_base + 256],
        "unindexed_window": [base, base + 4],
        "unindexed_object_overlaps": overlaps(base, base + 4),
        "conditional_read_envelope": [base + min(offsets), base + max(offsets) + 4],
        "distinct_conditional_reads": len(offsets),
        "conditional_reads_overlapping_objects": sum(
            overlaps(base + o, base + o + 4) > 0 for o in offsets
        ),
        "index_window_overlaps": overlaps(index_base, index_base + 256),
        "known_object_intervals": len(objects),
        "literal_tables_surveyed": included,
        "new_distinct_intervals": len(objects) - prior_intervals,
    }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--images", type=Path, default=ROOT / "images/stock_public_797")
    p.add_argument("--write", action="store_true")
    args = p.parse_args()
    sources = [
        load(FOLDER / "indirect_grid_bases.json"),
        load(FOLDER / "unsigned_vectors.json"),
        load(FOLDER / "layouts.json"),
        load(FOLDER.parent / "797_indirect_map_sites/sites.json")["profiles"],
        load(FOLDER / "literal_grid_nodes.json")["profiles"],
        load(FOLDER / "signed_cell_grids.json")["profiles"],
    ]
    by_sha = [{r["sha256"]: r for r in source} for source in sources]
    out = [
        inspect(r, *(src[r["sha256"]] for src in by_sha), args.images)
        for r in load(FOLDER / "s8_u8_overlaps.json")
    ]
    path = FOLDER / "cal_page_bounds.json"
    if args.write:
        path.write_text(json.dumps(out, separators=(",", ":")) + "\n")
    elif load(path) != out:
        raise SystemExit("reviewed calibration read bounds differ")
    print(
        "conditional distinct reads",
        dict(Counter(r["distinct_conditional_reads"] for r in out)),
        "overlaps",
        sum(r["conditional_reads_overlapping_objects"] for r in out),
    )


if __name__ == "__main__":
    main()
