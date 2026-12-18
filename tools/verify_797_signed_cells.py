"""Trace normal 797 u8/u8 axis callers and verify the signed lookup result."""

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
from audit_797_s8_u8_overlaps import locations
from audit_797_wrapper_axes import FOLDER, LITERAL, ROOT, layout, word

SCRIPTS = ROOT / "tools/ghidra"
PROBE = "Probe797SignedCells.java"


def points(axis):
    mids = {(x + y) // 2 for x, y in zip(axis, axis[1:]) if y - x > 1}
    return set(axis) | mids | {0, 255}


def verify(profile, reference, args):
    sw = profile["software"]
    image = args.images / (sw + ".bin")
    data = image.read_bytes()
    if hashlib.sha256(data).hexdigest() != profile["sha256"]:
        raise ValueError("unexpected SHA")
    (target,) = [t for t, v in profile["targets"] if v["kind"] == "two_unsigned_helpers"]
    kind, inner = callee(data, target, reference)
    if kind != "two_unsigned_helpers":
        raise ValueError("callee differs")
    arguments, expected, sites = [], [], []
    for call in locations(data[:0xB0000], struct.pack("<BBH", 0xDA, target >> 16, target & 65535)):
        if call % 2:
            continue
        match = LITERAL.search(data[call - 40 : call])
        if not match:
            raise ValueError(f"{sw}: unknown setup at {call:#x}")
        off, page = map(word, match.groups())
        if off >= 0x4000:
            raise ValueError("offset")
        desc = page * 16384 + off
        _, nr, nc, rows, _, cols, _, values = layout(data, desc, (1, False), (1, False), False)
        raw = memoryview(data)[values : values + nr * nc].cast("b")
        setup = call - 40 + match.start()
        arguments.append(",".join(map(str, [setup, call, target, desc, *inner])))
        count = 1 + 2 * len(points(data[rows : rows + nr])) * len(points(data[cols : cols + nc]))
        expected.append([call, desc, count])
        sites.append([setup, call, desc, nr, nc, min(raw), max(raw), count])
    with tempfile.TemporaryDirectory(prefix="797-signed-cells-") as tmp:
        cmd = [
            str(args.headless),
            tmp,
            "cells",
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
            "VerifyImage.java",
            str(len(data)),
            profile["sha256"],
            "-postScript",
            PROBE,
            *arguments,
        ]
        run = subprocess.run(cmd, check=False, capture_output=True, text=True, timeout=480)
    log = run.stdout + run.stderr
    hits = [list(map(int, m.split())) for m in re.findall(r"SIGNED_CELLS ([0-9 ]+)", log)]
    if (
        run.returncode
        or "ERROR" in log
        or hits != expected
        or f"IMAGE {len(data)} {profile['sha256']} PASS" not in log
    ):
        raise ValueError(
            f"{sw}: signed cell replay failed; "
            + str([s for s in log.splitlines() if "ERROR" in s])
        )
    return {
        "software": sw,
        "sha256": profile["sha256"],
        "target": target,
        "inner": inner,
        "sites": sites,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--images", type=Path, default=ROOT / "images/stock_public_797")
    parser.add_argument("--headless", type=Path, required=True)
    parser.add_argument("--jobs", type=int, default=3)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    rows = json.loads((FOLDER / "candidate_calls.json").read_bytes())
    ref = (args.images / "B120EQ16.bin").read_bytes()
    if hashlib.sha256(ref).hexdigest() != next(
        r["sha256"] for r in rows if r["software"] == "B120EQ16"
    ):
        raise ValueError("reference differs")
    with ThreadPoolExecutor(args.jobs) as pool:
        results = list(pool.map(lambda p: verify(p, ref, args), rows))
    (sla,) = (args.headless.resolve().parent.parent / "Ghidra").rglob("c166.sla")
    files = [sla, SCRIPTS / PROBE, SCRIPTS / "Probe797Maps2d.java", SCRIPTS / "VerifyImage.java"]
    report = {
        "tools": {f.name: hashlib.sha256(f.read_bytes()).hexdigest() for f in files},
        "profiles": results,
    }
    path = FOLDER / "signed_cell_grids.json"
    if args.write:
        path.write_text(json.dumps(report, separators=(",", ":")) + "\n")
    elif json.loads(path.read_bytes()) != report:
        raise ValueError("signed cell report differs")
    print(
        len(rows),
        sum(len(p["sites"]) for p in results),
        sum(s[-1] for p in results for s in p["sites"]),
    )


if __name__ == "__main__":
    main()
