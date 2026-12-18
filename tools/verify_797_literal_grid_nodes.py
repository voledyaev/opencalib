"""Resolve the immediate descriptor callers of the verified unsigned 797 interpolator."""

import argparse
import json
import re
import struct
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from audit_797_candidate_calls import BODIES
from audit_797_grid_axes import allowed
from audit_797_indirect_map_sites import digest
from audit_797_s8_u8_overlaps import locations
from audit_797_wrapper_axes import FOLDER, INDEXED, ROOT, layout, word

SCRIPTS = ROOT / "tools/ghidra"
PROBE = "Probe797LiteralGridNodes.java"
# MOVBZ, optionally preceded by a one-instruction page override; the final byte
# coordinate may instead be copied from a register or initialized to zero.
EXT = rb"(?:\xd7\x40[\x3c\x3d]\x00)?"
ARGS = re.compile(
    rb"\xe6\xfc(..)\xe6\xfd(..)"
    + EXT
    + rb"\xc2\xfe..(?:"
    + EXT
    + rb"\xc2\xff..|\xc0\x8f|\xe0\x0f)$",
    re.DOTALL,
)


def read_grid(data, desc):
    grid = layout(data, desc, (1, False), (1, False), False)
    _, nr, nc, rows, _, cols, _, cells = grid
    return data[rows : rows + nr], data[cols : cols + nc], data[cells : cells + nr * nc]


def interpolate(points, values, x):
    if x <= points[0]:
        return values[0]
    for i in range(1, len(points)):
        if x < points[i]:
            delta = (values[i] - values[i - 1]) * (x - points[i - 1])
            step = abs(delta) // (points[i] - points[i - 1])
            return values[i - 1] + (step if delta >= 0 else -step)
    return values[-1]


def verify(profile, ref_body, args):
    sw = profile["software"]
    image = args.images / (sw + ".bin")
    data = image.read_bytes()
    if digest(data) != profile["sha256"]:
        raise ValueError(f"{sw}: image differs")
    (target,) = locations(data, ref_body)
    opcode = bytes((0xDA, target >> 16)) + struct.pack("<H", target & 65535)
    arguments, sites, grids, indexed = [], {}, {}, set()
    for call in locations(data[:0xB0000], opcode):
        if call % 2:
            continue
        window = data[call - 40 : call]
        if INDEXED.search(window):
            indexed.add(call)
            continue
        m = ARGS.search(window)
        if not m:
            raise ValueError(f"{sw}: unresolved setup at {call:#x}")
        off, page = map(word, m.groups())
        desc = page * 16384 + off
        if off >= 16384 or not allowed(desc, 2):
            raise ValueError("invalid pointer")
        setup = call - 40 + m.start()
        first = desc not in grids
        if first:
            grids[desc] = read_grid(data, desc)
        arguments.append(",".join(map(str, (setup, call, target, desc, int(first)))))
        sites[call] = (setup, desc, first)
    if indexed != {s["call"] for s in profile["sites"]}:
        raise ValueError("indexed controls differ")
    with tempfile.TemporaryDirectory(prefix="797-literal-nodes-") as tmp:
        cmd = [
            str(args.headless),
            tmp,
            "lookup",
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
        run = subprocess.run(cmd, check=False, capture_output=True, text=True, timeout=300)
    log = run.stdout + run.stderr
    if run.returncode or "ERROR" in log or f"IMAGE {len(data)} {profile['sha256']} PASS" not in log:
        raise ValueError(
            f"{sw}: native probe failed\n{[line for line in log.splitlines() if 'ERROR' in line or 'Exception:' in line]}"
        )
    hits = [list(map(int, x.split())) for x in re.findall(r"LITERAL_GRID ([0-9 ]+)", log)]
    if [h[0] for h in hits] != list(sites):
        raise ValueError("missing measurements")
    for call, desc, x, y, actual, nodes in hits:
        _, addr, first = sites[call]
        rows, cols, z = grids[addr]
        nc = len(cols)
        sample = [interpolate(cols, z[i : i + nc], y) for i in range(0, len(z), nc)]
        if addr != desc or nodes != len(z) * first or actual != interpolate(rows, sample, x):
            raise ValueError(f"{sw}: caller mismatch at {call:#x}")
    indexed_desc = {d for _, d in profile["slots"]}
    return {
        "software": sw,
        "sha256": profile["sha256"],
        "target": target,
        "indexed_calls": len(indexed),
        "shapes": [[addr, len(rows), len(cols)] for addr, (rows, cols, _) in sorted(grids.items())],
        "shared_descriptors": sorted(indexed_desc & grids.keys()),
        "sites": [[sites[h[0]][0], *h] for h in hits],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--headless", type=Path, required=True)
    parser.add_argument("--images", type=Path, default=ROOT / "images/stock_public_797")
    parser.add_argument("--jobs", type=int, default=3)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    profiles = json.loads((FOLDER / "unsigned_vectors.json").read_bytes())
    data = (args.images / "B120EQ16.bin").read_bytes()
    if digest(data) != next(p["sha256"] for p in profiles if p["software"] == "B120EQ16"):
        raise ValueError("reference differs")
    lo, hi = BODIES["inline_unsigned_search"]
    with ThreadPoolExecutor(args.jobs) as pool:
        rows = list(pool.map(lambda p: verify(p, data[lo:hi], args), profiles))
    (sla,) = (args.headless.resolve().parent.parent / "Ghidra").rglob("c166.sla")
    files = [sla, SCRIPTS / PROBE, SCRIPTS / "Probe797Maps2d.java", SCRIPTS / "VerifyImage.java"]
    results = {"tools": {f.name: digest(f.read_bytes()) for f in files}, "profiles": rows}
    path = FOLDER / "literal_grid_nodes.json"
    if args.write:
        path.write_text(json.dumps(results, separators=(",", ":")) + "\n")
    elif json.loads(path.read_bytes()) != results:
        raise ValueError("native results differ")
    print(
        "profiles",
        len(rows),
        "calls",
        sum(len(p["sites"]) for p in rows),
        "nodes",
        sum(s[-1] for p in rows for s in p["sites"]),
    )


if __name__ == "__main__":
    main()
