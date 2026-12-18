"""Decode the routine before the unbound far signed-byte grid and all its local callees."""

import argparse
import json
import re
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from audit_797_wrapper_relatives import FOLDER, ROOT, digest

SCRIPTS = ROOT / "tools/ghidra"
PROBE = "Probe797PreviousGrid.java"


def profile(row, images, headless):
    image = images / (row["software"] + ".bin")
    data = image.read_bytes()
    if digest(data) != row["sha256"]:
        raise ValueError("ROM differs")
    (entry,) = [s["entry"] for s in row["signed_consumers"] if s["kind"] == "inline_signed_2d"]
    previous = entry - 64
    if data[previous - 2 : previous] != bytes.fromhex("db00") or data[
        previous : previous + 6
    ] != bytes.fromhex("f01c f05f f0fe"):
        raise ValueError("unexpected predecessor entry boundary")
    with tempfile.TemporaryDirectory(prefix="797-prior-") as tmp:
        cmd = [
            str(headless),
            tmp,
            "prior",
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
            PROBE,
            str(entry),
        ]
        run = subprocess.run(cmd, check=False, capture_output=True, text=True, timeout=180)
    log = run.stdout + run.stderr
    if (
        run.returncode
        or "ERROR" in log
        or f"PRIOR_DONE {entry}" not in log
        or f"{row['sha256']} PASS" not in log
    ):
        lines = [line for line in log.splitlines() if "ERROR" in line or "Exception" in line]
        raise ValueError(row["software"] + " CFG mismatch\n" + "\n".join(lines[-5:]))

    def numbers(tag):
        return sorted(
            list(map(int, s.split())) for s in re.findall("PRIOR_" + tag + r" ([0-9 ]+)", log)
        )

    return {
        "software": row["software"],
        "sha256": row["sha256"],
        "entry": entry,
        "previous": previous,
        "routines": numbers("CFG"),
        "calls": numbers("CALL"),
        "branches": numbers("BRANCH"),
    }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--images", type=Path, default=ROOT / "images/stock_public_797")
    p.add_argument("--headless", type=Path, required=True)
    p.add_argument("--jobs", type=int, default=3)
    p.add_argument("--write", action="store_true")
    p.add_argument("--software")
    args = p.parse_args()
    rows = [
        r for r in json.loads((FOLDER / "relatives.json").read_bytes())["matches"] if not r["base"]
    ]
    if args.software:
        if args.write:
            p.error("--write requires the full corpus")
        rows = [r for r in rows if r["software"] == args.software]
        if not rows:
            p.error("unknown software")
    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        profiles = list(pool.map(lambda r: profile(r, args.images, args.headless), rows))
    (sla,) = (args.headless.resolve().parent.parent / "Ghidra").rglob("c166.sla")
    result = {
        "decoder": digest(sla.read_bytes()),
        "probe": digest((SCRIPTS / PROBE).read_bytes()),
        "profiles": profiles,
    }
    path = FOLDER / "previous_grid.json"
    if args.write:
        path.write_text(json.dumps(result, separators=(",", ":")) + "\n")
    else:
        expected = json.loads(path.read_bytes())
        if args.software:
            expected["profiles"] = [
                r for r in expected["profiles"] if r["software"] == args.software
            ]
        if result != expected:
            raise SystemExit("predecessor CFG differs")
    print("complete profiles", len(profiles))


if __name__ == "__main__":
    main()
