"""Replay normal near-pointer s8/u8 callsites on each factory ROM in Ghidra C166."""

import argparse
import hashlib
import json
import re
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from audit_797_s8_u8_overlaps import FOLDER, ROOT, load

SCRIPTS = ROOT / "tools/ghidra"
PROBE = "Probe797NearSignedGrid.java"


def verify(row, headless, images, far=None):
    item = row["near_s8_u8"]
    sw, sha = row["software"], row["sha256"]
    image = images / (sw + ".bin")
    arguments = [item["desc"], item["setup"], item["entry"], *item["helpers"][:2]]
    scripts = [PROBE, sha, *map(str, arguments)]
    if far is not None:
        data = image.read_bytes()
        inner = far["lookup_call"]
        if hashlib.sha256(data).hexdigest() != sha or data[inner] != 0xDA:
            raise ValueError("unexpected ROM or lookup call")
        target = data[inner + 1] << 16 | int.from_bytes(data[inner + 2 : inner + 4], "little")
        arguments.extend([far["entry"], *far["helper_pair"], inner, target])
        scripts = [
            "VerifyImage.java",
            str(len(data)),
            sha,
            "-postScript",
            "Compare797SignedGridAbi.java",
            *map(str, arguments),
        ]
    with tempfile.TemporaryDirectory(prefix="797-near-s8-") as temp:
        cmd = [
            str(headless),
            temp,
            "near-grid",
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
            *scripts,
        ]
        run = subprocess.run(cmd, check=False, capture_output=True, text=True, timeout=180)
    output = run.stdout + run.stderr
    if far is not None:
        if (
            run.returncode
            or "ERROR" in output
            or "GRID_ABI_MATCH 42" not in output
            or f"IMAGE {len(data)} {sha} PASS" not in output
        ):
            raise ValueError(f"{sw}: ABI comparison failed\n{output[-3500:]}")
        return {
            "software": sw,
            "sha256": sha,
            "desc": item["desc"],
            "near_call": item["call"],
            "far_entry": far["entry"],
            "comparisons": 42,
        }
    if (
        run.returncode
        or "ERROR" in output
        or not re.search(f"NEAR_SIGNED_GRID {sha} cases=42", output)
    ):
        raise ValueError(f"{sw}: failed native replay\n{output[-2500:]}")
    interiors = [
        list(map(int, m)) for m in re.findall(r"NEAR_INTERIOR ([01]) (\d+) (\d+) (\d+)", output)
    ]
    if [r[0] for r in interiors] != [0, 1]:
        raise ValueError("missing interior results")
    return {
        "software": sw,
        "sha256": sha,
        "call": item["call"],
        "descriptor": item["desc"],
        "stock_nodes": 20,
        "changed_nodes": 20,
        "interiors": interiors,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--images", type=Path, default=ROOT / "images/stock_public_797")
    parser.add_argument("--headless", type=Path, required=True)
    parser.add_argument("--jobs", type=int, default=3)
    parser.add_argument("--write", action="store_true")
    parser.add_argument(
        "--compare-abi",
        action="store_true",
        help="supply the measured near descriptor at the far entry",
    )
    args = parser.parse_args()
    rows = load(FOLDER / "s8_u8_overlaps.json")
    far_by_sha = {}
    if args.compare_abi:
        for profile in load(FOLDER / "layouts.json"):
            (far,) = [
                w
                for w in profile["wrappers"]
                if w["row_type"] == [1, True] and w["column_type"] == [1, False]
            ]
            far_by_sha[profile["sha256"]] = far
    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        results = list(
            pool.map(
                lambda row: verify(
                    row,
                    args.headless,
                    args.images,
                    far_by_sha[row["sha256"]] if args.compare_abi else None,
                ),
                rows,
            )
        )
    (sla,) = (args.headless.resolve().parent.parent / "Ghidra").rglob("c166.sla")
    files = [SCRIPTS / PROBE, SCRIPTS / "Probe797Maps2d.java", sla]
    if args.compare_abi:
        files = [SCRIPTS / "VerifyImage.java", SCRIPTS / "Compare797SignedGridAbi.java", *files[1:]]
    out = {
        "sha256": {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in files},
        "profiles": results,
    }
    path = FOLDER / ("signed_grid_abi.json" if args.compare_abi else "near_s8_u8_native.json")
    if args.write:
        path.write_text(json.dumps(out, separators=(",", ":")) + "\n")
    elif load(path) != out:
        raise SystemExit("reviewed near-grid replay differs")
    print(f"{len(results)} factory images, {42 * len(results)} native cases")


if __name__ == "__main__":
    main()
