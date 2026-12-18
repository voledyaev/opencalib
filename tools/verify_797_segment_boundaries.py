"""Classify aligned 9C/AB bytes using disassembly in the segment of the unbound signed-byte wrapper."""

import argparse
import json
import re
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from audit_797_wrapper_relatives import FOLDER, ROOT, digest, u16
from verify_797_grid_offcuts import RETURNS, entry_calls

SCRIPTS = ROOT / "tools/ghidra"
PROBE = "Probe797SegmentBoundaries.java"


def indexed(name):
    payload = json.loads((FOLDER / (name + ".json")).read_bytes())
    if isinstance(payload, dict):
        payload = payload["profiles"]
    return {r["sha256"]: r for r in payload}


def trace(row, sources, images, headless, points_of_interest=None, local_starts=()):
    sha = row["sha256"]
    sw = row["software"]
    image = images / (sw + ".bin")
    data = image.read_bytes()
    if digest(data) != sha:
        raise ValueError("factory image mismatch")
    base = row["entry"] & ~65535

    def member(addr):
        return base <= addr < base + 65536

    raw = [i for i in range(base, base + 65536, 2) if data[i] in (0x9C, 0xAB)]
    if points_of_interest is not None:
        raw = sorted(points_of_interest)
    layouts, refs, slots, words = [s[sha] for s in sources]
    roots = {pc for pc, _, _, _ in row["routines"]}
    for w in layouts["wrappers"]:
        roots.update(w["helper_pair"])
        if w["cases"]:
            roots.add(w["entry"])
        for c in w["cases"]:
            roots.add(c["setup"])
    for c in words["calls"]:
        roots.add(c["call"] - 16)
    roots.add(words["compare"])
    roots.update(local_starts)
    edges = {}
    for pc, table, size, _ in refs["segment_switches"]:
        edges[pc] = [base | u16(data, table + 2 * i) for i in range(size)]
    for v in slots["vectors"]:
        roots.add(v["dispatch"] + 4)
        edges[v["base"] - 2] = [v["base"] + 8 * i for i in range(8)]
    lines = [f"A {p}" for p in sorted(roots) if member(p)]
    entries = entry_calls(data)
    for p, origins in sorted(entries.items()):
        if member(p):
            lines.extend(f"B {p} {src}" for src in origins)
    # An independent local entry witness: a full address after a return, held
    # among multiple other full addresses after returns in the calibration ROM.
    pointer_entries = {}

    def after_return(addr):
        return 2 <= addr < 0xB0000 and not addr % 2 and data[addr - 2 : addr] in RETURNS

    for pos in range(0xB0010, 0xBFFF0, 2):
        entry = int.from_bytes(data[pos : pos + 4], "little")
        if not member(entry) or not after_return(entry):
            continue
        neighbors = [
            int.from_bytes(data[pos + d : pos + d + 4], "little")
            for d in (-16, -12, -8, -4, 4, 8, 12, 16)
        ]
        if len({p for p in neighbors if p != entry and after_return(p)}) >= 2:
            pointer_entries.setdefault(entry, pos)
    lines.extend(f"V {p} {slot}" for p, slot in sorted(pointer_entries.items()))
    lines.extend(f"R {r}" for r in raw)
    lines.extend("E " + " ".join(map(str, [pc, *target])) for pc, target in edges.items())
    with tempfile.TemporaryDirectory(prefix="797-seg-") as temp:
        cfg = Path(temp) / "roots"
        cfg.write_text("\n".join(lines) + "\n")
        cmd = [
            str(headless),
            temp,
            "seg",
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
            sha,
            "-postScript",
            PROBE,
            str(cfg),
        ]
        run = subprocess.run(cmd, check=False, capture_output=True, text=True, timeout=240)
    log = run.stdout + run.stderr
    points = re.findall(r"SEG_POINT (\d+) (\d+) (-?\d+) (-?\d+) ([a-z0-9-]+)", log)
    classes = [list(map(int, s.split())) for s in re.findall(r"SEG_ROOTS ([0-9 ]+)", log)]
    if run.returncode or "ERROR" in log or len(points) != 3 * len(raw) or f"{sha} PASS" not in log:
        lines = [line for line in log.splitlines() if "ERROR" in line or "Exception" in line]
        raise ValueError(sw + " segment probe failed\n" + "\n".join(lines[-5:]))
    states = {r: [] for r in raw}
    for _, at, start, off, mn in points:
        states[int(at)].append([int(start), int(off), mn])
    seen = []
    for at, witnesses in states.items():
        start = any(p[0] >= 0 for p in witnesses)
        off = any(p[1] >= 0 for p in witnesses)
        status = (
            "both"
            if start and off
            else ("instruction" if start else ("operand" if off else "unknown"))
        )
        seen.append([at, data[at], status, at in edges, *witnesses])
    print(sw, len(raw), sum(s[2] == "unknown" for s in seen), flush=True)
    return {
        "software": sw,
        "sha256": sha,
        "roots": classes,
        "pointer_entries": [list(pair) for pair in sorted(pointer_entries.items())],
        "points": seen,
    }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--images", type=Path, default=ROOT / "images/stock_public_797")
    p.add_argument("--headless", type=Path, required=True)
    p.add_argument("--jobs", type=int, default=3)
    p.add_argument("--write", action="store_true")
    p.add_argument("--software")
    args = p.parse_args()
    rows = list(indexed("previous_grid").values())
    if args.software:
        if args.write:
            p.error("--write requires full corpus")
        rows = [r for r in rows if r["software"] == args.software]
        if not rows:
            p.error("unknown software")
    sources = [
        indexed(name) for name in ("layouts", "references", "inline_slots", "word_consumers")
    ]
    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        profiles = list(pool.map(lambda r: trace(r, sources, args.images, args.headless), rows))
    (sla,) = (args.headless.resolve().parent.parent / "Ghidra").rglob("c166.sla")
    result = {
        "decoder": digest(sla.read_bytes()),
        "probe": digest((SCRIPTS / PROBE).read_bytes()),
        "profiles": profiles,
    }
    path = FOLDER / "segment_boundaries.json"
    if args.write:
        path.write_text(json.dumps(result, separators=(",", ":")) + "\n")
    else:
        expected = json.loads(path.read_bytes())
        if args.software:
            expected["profiles"] = [
                r for r in expected["profiles"] if r["software"] == args.software
            ]
        if result != expected:
            raise SystemExit("segment boundary evidence differs")


if __name__ == "__main__":
    main()
