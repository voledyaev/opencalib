"""Replay candidate-vector consumers and check u8 rows, columns and interpolated values."""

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
PROBE = "Probe797VectorGrid.java"


def verify(row, args):
    image = args.images / (row["software"] + ".bin")
    data = image.read_bytes()
    if hashlib.sha256(data).hexdigest() != row["sha256"]:
        raise ValueError("factory image differs")
    inputs, expected, done = [], [], set()
    for s in row["sites"]:
        if s["kind"] != "inline_unsigned_search":
            raise ValueError("unsupported target")
        for v, slot, desc in s["grids"]:
            full = desc not in done
            done.add(desc)
            inputs.append(
                ",".join(
                    map(
                        str,
                        [
                            s["setup"],
                            s["call"],
                            s["target"],
                            s["selector_operand"],
                            v,
                            slot,
                            desc,
                            int(full),
                        ],
                    )
                )
            )
            nr, nc = data[desc : desc + 2]
            cases = 1 + int(full) * 2 * (nr * nc + 4 + (nr - 1) * (nc - 1))
            expected.append([s["call"], v, slot, desc, nr, nc, cases])
    if {desc for _, desc in row["slots"]} != done:
        raise ValueError("uncovered candidate slot")
    with tempfile.TemporaryDirectory(prefix="797-vector-grid-") as temp:
        cmd = [
            str(args.headless),
            temp,
            "grid",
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
            *inputs,
        ]
        run = subprocess.run(cmd, check=False, capture_output=True, text=True, timeout=360)
    log = run.stdout + run.stderr
    got = [list(map(int, v.split())) for v in re.findall(r"VECTOR_GRID ([0-9 ]+)", log)]
    if run.returncode or "ERROR" in log or got != expected:
        raise ValueError(f"{row['software']} native grid mismatch\n{log[-3000:]}")
    return {"software": row["software"], "sha256": row["sha256"], "grids": got}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--images", type=Path, default=ROOT / "images/stock_public_797")
    p.add_argument("--headless", type=Path, required=True)
    p.add_argument("--jobs", type=int, default=3)
    p.add_argument("--write", action="store_true")
    args = p.parse_args()
    rows = load(FOLDER / "candidate_vectors.json")
    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        results = list(pool.map(lambda row: verify(row, args), rows))
    (sla,) = (args.headless.resolve().parent.parent / "Ghidra").rglob("c166.sla")
    out = {
        "sha256": {
            f.name: hashlib.sha256(f.read_bytes()).hexdigest()
            for f in (SCRIPTS / PROBE, SCRIPTS / "Probe797Maps2d.java", sla)
        },
        "profiles": results,
    }
    path = FOLDER / "candidate_vectors_native.json"
    if args.write:
        path.write_text(json.dumps(out, separators=(",", ":")) + "\n")
    elif load(path) != out:
        raise SystemExit("reviewed native candidate vectors differ")
    print(sum(g[-1] for r in results for g in r["grids"]), "native cases")


if __name__ == "__main__":
    main()
