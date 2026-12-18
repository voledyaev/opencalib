"""Verify which RAM counters the ordinary post-read loops constrain afresh on each factory ROM."""

import argparse
import json
import re
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from audit_797_index_preservation import (
    FOLDER,
    INDEXED,
    ROOT,
    SCRIPTS,
    guards_to,
    load,
    sha,
    transfers,
)
from audit_797_indexed_grid_steps import register_loads

PROBE = "Probe797CounterReload.java"


def guard_size(code, guard):
    branch = code[guard + 10 : guard + 12]
    if branch[0] == 0x8D:
        return 12
    if branch == bytes.fromhex("ea80"):
        return 14
    raise ValueError("unexpected unsigned guard")


def measure(row, images, headless):
    image = images / (row["software"] + ".bin")
    data = image.read_bytes()
    if sha(data) != row["sha256"]:
        raise ValueError("ROM SHA differs")
    code = data[:0xB0000]
    a, b = row["outer_data_sites"]
    third = row["array_site"]
    arms = {}
    for site in register_loads(code):
        m = INDEXED[0].search(code[site - 40 : site])
        if m and (p := site - 40 + m.start()) in (a, b, third):
            if site != p + 32:
                raise ValueError("different post-read continuation")
            arms[p] = m
    if set(arms) != {a, b, third}:
        raise ValueError("missing data sites")
    col, row_var = arms[third]["INDEX"], arms[third]["OTHER"]
    if any((m["INDEX"], m["OTHER"]) != (col, row_var) for m in arms.values()):
        raise ValueError("different counters")
    (caller_a,) = transfers(data, a - 6, 0, 0xB0000)
    (caller_b,) = transfers(data, b - 38, 0, 0xB0000)
    outer_col = guards_to(code, col, 4, caller_b - 68)
    outer_row = guards_to(code, row_var, 5, caller_b - 92)
    local_col = guards_to(code, col, 4, third - 20)
    local_row = guards_to(code, row_var, 5, third - 92)
    # On ordinary return of A continue directly; B's two-byte jump skips A.
    if (
        caller_a + 4 != outer_col
        or code[caller_b + 4 : caller_b + 6] != bytes.fromhex("0d02")
        or caller_b + 10 != outer_col
    ):
        raise ValueError("return does not converge on the column update")
    for c, r in ((outer_col, outer_row), (local_col, local_row)):
        if c + guard_size(code, c) != r:
            raise ValueError("column failure does not lead straight to fresh row update")
    if (
        code[third - 24 : third - 20] != b"\xf6\x8e" + col
        or code[caller_b - 72 : caller_b - 68] != b"\xf6\x8e" + col
    ):
        raise ValueError("column reset differs")
    with tempfile.TemporaryDirectory(prefix="797-new-counters-") as tmp:
        cmd = [
            str(headless),
            tmp,
            "bounds",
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
            *map(str, (a, b, third, local_col)),
        ]
        run = subprocess.run(cmd, check=False, capture_output=True, text=True, timeout=180)
        log = run.stdout + run.stderr
        if "NoSuchFileException" in log and "felixcache" in log:
            # Parallel Ghidra instances can race while initializing the OSGi cache.
            run = subprocess.run(cmd, check=False, capture_output=True, text=True, timeout=180)
            log = run.stdout + run.stderr
    results = [list(map(int, line.split())) for line in re.findall(r"POST_WALK ([0-9 ]+)", log)]
    if run.returncode or "ERROR" in log or f"{row['sha256']} PASS" not in log or len(results) != 6:
        lines = [t for t in log.splitlines() if "ERROR" in t or "Exception" in t]
        raise ValueError(row["software"] + " post-read CFG failed\n" + "\n".join(lines[-4:]))
    if [record[0] for record in results] != [a, a, b, b, third, third]:
        raise ValueError("post-read graph report differs")
    if [record[2:4] for record in results] != [[1, 0]] * 4 + [[0, 1]] * 2:
        raise ValueError("unexpected guard or return before recheck")
    return {
        "software": row["software"],
        "sha256": row["sha256"],
        "outer_guards": [outer_col, outer_row],
        "local_guards": [local_col, local_row],
        "walks": results,
    }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--images", type=Path, default=ROOT / "images/stock_public_797")
    p.add_argument("--headless", type=Path, required=True)
    p.add_argument("--jobs", type=int, default=3)
    p.add_argument("--write", action="store_true")
    args = p.parse_args()
    prior = load(FOLDER / "index_preservation.json")["profiles"]
    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        profiles = list(pool.map(lambda r: measure(r, args.images, args.headless), prior))
    (decoder,) = (args.headless.resolve().parent.parent / "Ghidra").rglob("c166.sla")
    domains = {
        str(limit): sorted({new for raw in range(65536) if (new := (raw + 1) & 65535) < limit})
        for limit in (4, 5)
    }
    report = {
        "decoder": sha(decoder.read_bytes()),
        "probe": sha((SCRIPTS / PROBE).read_bytes()),
        "accepted": domains,
        "profiles": profiles,
    }
    file = FOLDER / "counter_reload.json"
    if args.write:
        file.write_text(json.dumps(report, separators=(",", ":")) + "\n")
    elif report != load(file):
        raise SystemExit("counter reload report differs")
    print("profiles", len(prior), "data sites", 3 * len(prior))


if __name__ == "__main__":
    main()
