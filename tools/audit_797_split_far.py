"""Trace separated immediate offset/page pairs on bounded factory C166 instruction streams."""

import argparse
import hashlib
import json
import re
import subprocess
import tempfile
from bisect import bisect_left, bisect_right
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from audit_797_s8_u8_overlaps import FOLDER, ROOT, load

SCRIPTS = ROOT / "tools/ghidra"
PROBE = "Trace797SplitFar.java"
WINDOW = 128


def pairs(data, candidates):
    """Search aligned starts with overlaps; a two-byte immediate can itself resemble an opcode."""
    low = re.compile(rb"(?=(\xe6\xfc(..)))", re.DOTALL)
    high = re.compile(rb"(?=(\xe6\xfd([\x2c-\x2f])\x00))")
    pages = {m.start(): m[2][0] for m in high.finditer(data) if not m.start() % 2}
    pcs = sorted(pages)
    result = {}
    for m in low.finditer(data):
        off, pc = int.from_bytes(m[2], "little"), m.start()
        if off >= 0x4000 or pc % 2:
            continue
        for other in pcs[bisect_left(pcs, pc - WINDOW) : bisect_right(pcs, pc + WINDOW)]:
            desc = pages[other] * 0x4000 + off
            if desc in candidates:
                result[pc, other] = desc
    return result


def audit(row, old, args):
    sw, sha = row["software"], row["sha256"]
    image = args.images / (sw + ".bin")
    data = image.read_bytes()
    if hashlib.sha256(data).hexdigest() != sha:
        raise ValueError(f"{sw}: factory SHA")
    items = pairs(data[:0xB0000], {c[0] for c in row["candidates"]})
    with tempfile.TemporaryDirectory(prefix="797-split-far-") as folder:
        file = Path(folder) / "operands.txt"
        file.write_text("".join(f"{lo} {hi}\n" for lo, hi in items))
        cmd = [
            str(args.headless),
            folder,
            "split",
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
            sha,
            str(file),
        ]
        if sw == "B120EQ16":
            cmd.append("controls")
        run = subprocess.run(cmd, capture_output=True, text=True, timeout=180, check=False)
    log = run.stdout + run.stderr
    if run.returncode or "ERROR" in log or (sw == "B120EQ16" and "SPLIT_CONTROLS 4" not in log):
        raise ValueError(f"{sw} Ghidra trace failed\n{log[-3000:]}")
    traces = []
    for lo, hi, pc, reason, target in re.findall(r"FARTRACE (\d+) (\d+) (\d+) (\w+) (\d+)", log):
        lo, hi, pc, target = map(int, (lo, hi, pc, target))
        traces.append([items[lo, hi], lo, hi, pc, reason, target])
    if [tuple(t[1:3]) for t in traces] != list(items):
        raise ValueError(f"{sw}: incomplete trace")
    adjacent = sorted(
        [desc, lo, pc, target]
        for desc, lo, hi, pc, why, target in traces
        if why == "bound" and hi == lo + 4
    )
    if adjacent != sorted(old["sites"]):
        raise ValueError(f"{sw}: prior adjacent controls diverge")
    return {"software": sw, "sha256": sha, "traces": traces}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--images", type=Path, default=ROOT / "images/stock_public_797")
    parser.add_argument("--headless", type=Path, required=True)
    parser.add_argument("--jobs", type=int, default=3)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    rows = load(FOLDER / "s8_u8_overlaps.json")
    prior = {r["sha256"]: r for r in load(FOLDER / "candidate_calls.json")}
    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        results = list(pool.map(lambda r: audit(r, prior[r["sha256"]], args), rows))
    (sla,) = (args.headless.resolve().parent.parent / "Ghidra").rglob("c166.sla")
    out = {
        "max_operand_distance": WINDOW,
        "after_second_bytes": 64,
        "probe_sha256": hashlib.sha256((SCRIPTS / PROBE).read_bytes()).hexdigest(),
        "sla_sha256": hashlib.sha256(sla.read_bytes()).hexdigest(),
        "profiles": results,
    }
    path = FOLDER / "split_far.json"
    if args.write:
        path.write_text(json.dumps(out, separators=(",", ":")) + "\n")
    elif load(path) != out:
        raise SystemExit("reviewed split far traces differ")
    print(Counter(t[4] for r in results for t in r["traces"]))


if __name__ == "__main__":
    main()
