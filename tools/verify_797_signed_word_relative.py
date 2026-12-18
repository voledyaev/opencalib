"""Check signed-word 797 row coordinates and word grid nodes from all inline factory callers."""

import argparse
import json
import re
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from audit_797_indirect_map_sites import ROOT, digest
from audit_797_wrapper_axes import FOLDER

SCRIPTS = ROOT / "tools/ghidra"
PROBE = SCRIPTS / "Probe797SignedWordGrid.java"
PARENT = SCRIPTS / "Probe797Maps2d.java"


def verify(row, images, headless, probe, intervals):
    software = row["software"]
    image = images / (software + ".bin")
    data = image.read_bytes()
    if digest(data) != row["sha256"]:
        raise ValueError("reviewed ROM differs")
    arguments, expected = [], []
    for wrapper in row["signed_word_wrappers"]:
        for caller in wrapper["callers"]:
            for grid in caller["grids"]:
                args = [caller["call"], wrapper["entry"], *wrapper["inner"], *grid]
                arguments.append(",".join(map(str, args)))
                cases = 5 * (grid[1] - 1) * grid[2] if intervals else 2 * (grid[1] + 2) * grid[2]
                expected.append([caller["call"], grid[0], cases])
    with tempfile.TemporaryDirectory(prefix="797-wrapper-axis-") as work:
        command = [
            str(headless),
            work,
            "grid",
            "-import",
            str(image.resolve()),
            "-readOnly",
            "-noanalysis",
            "-loader",
            "BinaryLoader",
            "-loader-baseAddr",
            "0",
            "-processor",
            "C166:LE:16:default",
            "-scriptPath",
            str(SCRIPTS),
            "-postScript",
            "VerifyImage.java",
            str(len(data)),
            row["sha256"],
            "-postScript",
            probe.name,
            *arguments,
        ]
        run = subprocess.run(command, check=False, capture_output=True, text=True, timeout=180)
    log = run.stdout + run.stderr
    hits = [list(map(int, match.split())) for match in re.findall(r"WORDGRID ([0-9 -]+)", log)]
    if (
        run.returncode
        or "ERROR" in log
        or hits != expected
        or f"IMAGE {len(data)} {row['sha256']} PASS" not in log
    ):
        errors = [s for s in log.splitlines() if "ERROR" in s or "Exception" in s]
        raise ValueError(f"{software}: native arguments/grid differ\n" + "\n".join(errors[-8:]))
    print(software, sum(r[-1] for r in hits), flush=True)
    return {"software": software, "sha256": row["sha256"], "cases": hits}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--images", type=Path, default=ROOT / "images/stock_public_797")
    parser.add_argument("--headless", type=Path, required=True)
    parser.add_argument("--jobs", type=int, default=2)
    parser.add_argument(
        "--intervals", action="store_true", help="check stock words between row nodes"
    )
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--software", help="check one profile against the matching evidence row")
    args = parser.parse_args()
    rows = [
        r for r in json.loads((FOLDER / "relatives.json").read_bytes())["matches"] if not r["base"]
    ]
    if args.software:
        if args.write:
            parser.error("--write requires the complete corpus")
        rows = [r for r in rows if r["software"] == args.software]
        if not rows:
            parser.error("unknown profile")
    probe = SCRIPTS / "Probe797WordIntervals.java" if args.intervals else PROBE
    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        profiles = list(
            pool.map(lambda r: verify(r, args.images, args.headless, probe, args.intervals), rows)
        )
    (decoder,) = (args.headless.resolve().parent.parent / "Ghidra").rglob("c166.sla")
    report = {
        "probe_sha256": digest(probe.read_bytes()),
        "parent_sha256": digest(PARENT.read_bytes()),
        "decoder_sha256": digest(decoder.read_bytes()),
        "profiles": profiles,
    }
    path = FOLDER / ("word_intervals.json" if args.intervals else "signed_word_native.json")
    if args.write:
        path.write_text(json.dumps(report, separators=(",", ":")) + "\n")
    else:
        expected = json.loads(path.read_bytes())
        if args.software:
            expected["profiles"] = [
                r for r in expected["profiles"] if r["software"] == args.software
            ]
        if report != expected:
            raise SystemExit("reviewed native wrapper results differ")


if __name__ == "__main__":
    main()
