"""Find every direct CALLS to the measured 797 unsigned node picker and replay its factory descriptors."""

import argparse
import hashlib
import json
import re
import struct
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from audit_797_candidate_calls import callee
from audit_797_s8_u8_overlaps import FOLDER, ROOT, load, locations
from audit_797_wrapper_axes import layout, near, upper

SCRIPTS = ROOT / "tools/ghidra"
PROBE = "Probe797FloorGrid.java"


def samples(axis):
    return {0, 255} | {v + d for v in axis for d in (-1, 0, 1) if 0 <= v + d <= 255}


def verify(row, reference, args):
    image = args.images / (row["software"] + ".bin")
    data = image.read_bytes()
    if hashlib.sha256(data).hexdigest() != row["sha256"]:
        raise ValueError("factory SHA")
    (target,) = [a for a, v in row["targets"] if v["kind"] == "unsigned_node_search"]
    lo, hi = 0x238C8, 0x23938
    if [a for a in locations(data[:0xB0000], reference[lo:hi]) if a % 2 == 0] != [target]:
        raise ValueError("full helper body location differs")
    if callee(data, target, reference)[0] != "unsigned_node_search":
        raise ValueError("target differs")
    sites, arguments, expected = [], [], []
    for call in locations(data[:0xB0000], struct.pack("<BBH", 0xDA, target >> 16, target & 65535)):
        if call % 2:
            continue
        info, descriptors = upper(data, call)
        selected = info.get("selector_operand", -1)
        for i, desc in enumerate(descriptors):
            _, nr, nc, rows, _, cols, _, values = layout(data, desc, (1, False), (1, False), False)
            if values != desc + 2 + nr + nc:
                raise ValueError("cell start differs")
            slot = None if selected < 0 else near(info["slot_operand"] + 4 * i)
            count = 1 + 2 * len(samples(data[rows : rows + nr])) * len(
                samples(data[cols : cols + nc])
            )
            choice = i if selected >= 0 else -1
            sites.append(
                {
                    "setup": info["setup"],
                    "call": call,
                    "selector_operand": selected,
                    "choice": choice,
                    "slot": slot,
                    "descriptor": desc,
                    "shape": [nr, nc],
                    "cases": count,
                }
            )
            arguments.append(
                ",".join(map(str, (info["setup"], call, target, selected, choice, desc)))
            )
            expected.append([call, choice, desc, count])
    with tempfile.TemporaryDirectory(prefix="797-floor-") as temp:
        cmd = [
            str(args.headless),
            temp,
            "floor",
            "-import",
            str(image.resolve()),
            "-readOnly",
            "-noanalysis",
            "-loader",
            "BinaryLoader",
            "-processor",
            "C166:LE:16:default",
            "-scriptPath",
            str(SCRIPTS),
            "-postScript",
            PROBE,
            row["sha256"],
            *arguments,
        ]
        run = subprocess.run(cmd, capture_output=True, text=True, timeout=360, check=False)
    log = run.stdout + run.stderr
    observed = [list(map(int, x.split())) for x in re.findall(r"FLOOR_GRID ([-0-9 ]+)", log)]
    if run.returncode or "ERROR" in log or observed != expected:
        raise ValueError(f"{row['software']} floor grid replay failed\n{log[-3000:]}")
    return {"software": row["software"], "sha256": row["sha256"], "target": target, "sites": sites}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--images", type=Path, default=ROOT / "images/stock_public_797")
    p.add_argument("--headless", type=Path, required=True)
    p.add_argument("--jobs", type=int, default=3)
    p.add_argument("--write", action="store_true")
    args = p.parse_args()
    rows = load(FOLDER / "candidate_calls.json")
    ref = (args.images / "B120EQ16.bin").read_bytes()
    if hashlib.sha256(ref).hexdigest() != next(
        r["sha256"] for r in rows if r["software"] == "B120EQ16"
    ):
        raise ValueError("reference SHA")
    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        profiles = list(pool.map(lambda r: verify(r, ref, args), rows))
    (sla,) = (args.headless.resolve().parent.parent / "Ghidra").rglob("c166.sla")
    out = {
        "tools": {
            f.name: hashlib.sha256(f.read_bytes()).hexdigest()
            for f in (sla, SCRIPTS / PROBE, SCRIPTS / "Probe797Maps2d.java")
        },
        "profiles": profiles,
    }
    path = FOLDER / "floor_grids.json"
    if args.write:
        path.write_text(json.dumps(out, separators=(",", ":")) + "\n")
    elif load(path) != out:
        raise SystemExit("reviewed floor-grid results differ")
    print(sum(s["cases"] for r in profiles for s in r["sites"]), "native cases")


if __name__ == "__main__":
    main()
