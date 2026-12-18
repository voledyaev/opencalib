"""Replay every indexed monolithic u8 grid found from code and explain the signed-shape filter."""

import argparse
import hashlib
import json
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from audit_797_wrapper_references import CAL
from verify_797_vector_grids import FOLDER, PROBE, ROOT, SCRIPTS, load, verify


def inspect(row, previous, args):
    data = (args.images / (row["software"] + ".bin")).read_bytes()
    if hashlib.sha256(data).hexdigest() != row["sha256"]:
        raise ValueError("factory SHA differs")
    sources = {(s["call"], v, slot, desc) for s in row["sites"] for v, slot, desc in s["grids"]}
    old = {tuple(v[:4]) for v in previous["grids"]}
    if not old <= sources:
        raise ValueError("an earlier native callsite is absent")
    slots = sorted({(slot, desc) for _, _, slot, desc in sources})
    examined = verify({**row, "slots": slots}, args)
    old_desc = {v[3] for v in old}
    exclusions = []
    for desc in sorted({v[3] for v in sources}):
        nr, nc = data[desc : desc + 2]
        end = desc + 2 + nr + nc + nr * nc
        if (
            min(nr, nc) < 2
            or not any(lo <= desc < end <= hi for lo, hi in CAL)
            or (desc >> 14) != ((end - 1) >> 14)
        ):
            raise ValueError("dimensions, page or calibration window differ")
        x = data[desc + 2 : desc + 2 + nr]
        y = data[desc + 2 + nr : desc + 2 + nr + nc]
        if any(b <= a for axis in (x, y) for a, b in zip(axis, axis[1:])):
            raise ValueError("axes not strictly increasing as u8")
        drops = [i for i, (a, b) in enumerate(zip(x, x[1:])) if (a ^ 128) >= (b ^ 128)]
        if bool(drops) == (desc in old_desc):
            raise ValueError("signed-axis exclusion disagrees with previous inventory")
        if drops:
            (i,) = drops
            exclusions.append([desc, i, x[i], x[i + 1]])
    examined["signed_row_exclusions"] = exclusions
    return examined


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--images", type=Path, default=ROOT / "images/stock_public_797")
    p.add_argument("--headless", type=Path, required=True)
    p.add_argument("--jobs", type=int, default=3)
    p.add_argument("--write", action="store_true")
    args = p.parse_args()
    full = load(FOLDER / "unsigned_vectors.json")
    prior = {r["sha256"]: r for r in load(FOLDER / "candidate_vectors_native.json")["profiles"]}
    if {r["sha256"] for r in full} != set(prior):
        raise ValueError("profile set differs")
    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        results = list(pool.map(lambda r: inspect(r, prior[r["sha256"]], args), full))
    (sla,) = (args.headless.resolve().parent.parent / "Ghidra").rglob("c166.sla")
    out = {
        "sha256": {
            f.name: hashlib.sha256(f.read_bytes()).hexdigest()
            for f in (SCRIPTS / PROBE, SCRIPTS / "Probe797Maps2d.java", sla)
        },
        "profiles": results,
    }
    path = FOLDER / "unsigned_vectors_native.json"
    if args.write:
        path.write_text(json.dumps(out, separators=(",", ":")) + "\n")
    elif load(path) != out:
        raise SystemExit("reviewed unsigned vectors differ")
    shapes = Counter((g[4], g[5]) for r in results for g in r["grids"] if g[-1] > 1)
    print("shapes:", dict(shapes), "native cases:", sum(g[-1] for r in results for g in r["grids"]))


if __name__ == "__main__":
    main()
