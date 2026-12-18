"""Reconcile structural s8/u8 candidates with measured data extents in each stock image."""

import argparse
import hashlib
import json
from collections import Counter, defaultdict
from pathlib import Path

from audit_797_wrapper_axes import FOLDER, ROOT


def profiles(name):
    report = json.loads((FOLDER / (name + ".json")).read_bytes())
    return {p["sha256"]: p for p in (report["profiles"] if isinstance(report, dict) else report)}


def spans(s):
    # Keep each operand-backed span separate. The coverage of a candidate may use
    # several adjacent objects, even when none starts at the candidate.
    for lo, hi, kind, _ in s["s8_u8_overlaps"]["objects"]:
        yield lo, hi, kind
    near = s["s8_u8_overlaps"]["near_s8_u8"]["desc"]
    yield near, near + 31, "near_s8_u8"
    for desc, nr, nc in s["literal_grid_nodes"]["shapes"]:
        yield desc, desc + 2 + nr + nc + nr * nc, "inline_u8"
    for _, _, _, desc, nr, nc, _ in s["unsigned_vectors_native"]["grids"]:
        yield desc, desc + 2 + nr + nc + nr * nc, "inline_u8"
    for _, _, desc, nr, nc, *_ in s["signed_cell_grids"]["sites"]:
        yield desc, desc + 2 + nr + nc + nr * nc, "signed_cells"
    for site in s["floor_grids"]["sites"]:
        nr, nc = site["shape"]
        desc = site["descriptor"]
        yield desc, desc + 2 + nr + nc + nr * nc, "floor_u8"
    for group in s["all_high_byte"]["groups"]:
        n = len(group["points"])
        yield group["axis"], group["axis"] + 1 + n, "byte_axis"
        for _, values in group["sites"]:
            yield values, values + n, "byte_array"
    rec = s["adjacent_records"]
    for i in (0, 1):
        start = rec["base"] + i * rec["stride"]
        yield start, start + rec["stride"], "record14"
    for base in s["record_pair_comparison"]["bases"]:
        for row in range(5):
            start = base + row * 18
            yield start, start + 18, "record18"
    if "word_overlaps" in s:
        axis = s["word_overlaps"]["axis"]
        yield axis, axis + 2 + 2 * len(s["word_overlaps"]["points"]), "word_axis"
        for start in s["word_overlaps"]["starts"]:
            yield start, start + 14, "seven_words"


def measure(lo, hi, objects):
    hits = []
    cursor = lo
    covered = 0
    exact = False
    for start, stop, kind in objects:
        if stop <= lo:
            continue
        if start >= hi:
            break
        hits.append([start, stop, kind])
        exact |= (start, stop) == (lo, hi)
        end = min(hi, stop)
        covered += max(0, end - max(cursor, start))
        cursor = max(cursor, end)
    if exact:
        status = "same_extent"
    elif covered == hi - lo:
        status = "covered"
    elif covered:
        status = "partial"
    else:
        status = "no_overlap"
    return status, covered, hits


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--images", type=Path, default=ROOT / "images/stock_public_797")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    reports = {
        name: profiles(name)
        for name in (
            "s8_u8_overlaps",
            "literal_grid_nodes",
            "unsigned_vectors_native",
            "signed_cell_grids",
            "floor_grids",
            "all_high_byte",
            "adjacent_records",
            "record_pair_comparison",
            "word_overlaps",
        )
    }
    totals = defaultdict(Counter)
    results = []
    for digest, original in reports["s8_u8_overlaps"].items():
        sw = original["software"]
        data = (args.images / (sw + ".bin")).read_bytes()
        if hashlib.sha256(data).hexdigest() != digest:
            raise ValueError(f"{sw}: factory image differs")
        sources = {
            n: by_sha[digest]
            for n, by_sha in reports.items()
            if n != "word_overlaps" or digest in by_sha
        }
        objects = sorted(set(spans(sources)))
        if any(not 0 <= start < end <= len(data) for start, end, _ in objects):
            raise ValueError("invalid reviewed extent")
        candidates = []
        for lo, hi, crosses, *_ in original["candidates"]:
            status, length, overlaps = measure(lo, hi, objects)
            totals["all"][status] += 1
            if crosses:
                totals["crossing"][status] += 1
                if length != hi - lo:
                    raise ValueError("previously explained crossing candidate lacks coverage")
            candidates.append([lo, hi, status, length, overlaps])
        results.append({"software": sw, "sha256": digest, "candidates": candidates})
    out = {"totals": dict(totals), "profiles": results}
    path = FOLDER / "candidate_coverage.json"
    if args.write:
        path.write_text(json.dumps(out, separators=(",", ":")) + "\n")
    elif json.loads(path.read_bytes()) != out:
        raise ValueError("reviewed candidate coverage differs")
    print(json.dumps(totals))


if __name__ == "__main__":
    main()
