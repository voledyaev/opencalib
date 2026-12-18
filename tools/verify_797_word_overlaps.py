"""Replay the scalar word lookups covering the thirteen crossing 3x2 byte shapes."""

import argparse
import hashlib
import json
import re
import struct
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from audit_797_s8_u8_overlaps import FOLDER, ROOT, load

PROBE = ROOT / "tools/ghidra/Probe797WordOverlap.java"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def far_call(data, at):
    if data[at] != 0xDA:
        raise ValueError(f"missing CALLS at {at:#x}")
    return data[at + 1] << 16 | int.from_bytes(data[at + 2 : at + 4], "little")


def check(row, shape, images, headless):
    image = images / (row["software"] + ".bin")
    data = image.read_bytes()
    if digest(data) != row["sha256"] or data[shape : shape + 2] != bytes([3, 2]):
        raise ValueError("unexpected candidate or image")
    starts = [shape - 20, shape - 6, shape + 8]
    calls = []
    coordinate = set()
    helpers = set()
    for start in starts:
        pointer = (
            b"\xe6\xfc"
            + struct.pack("<H", start % 16384)
            + b"\xe6\xfd"
            + struct.pack("<H", start // 16384)
        )
        sites = [m.start() for m in re.finditer(re.escape(pointer), data) if not m.start() % 2]
        if len(sites) != (2 if start == starts[-1] else 1):
            raise ValueError("new pointer use")
        for site in sites:
            if data[site + 8 : site + 14] != bytes.fromhex("d7403d00 f2fe"):
                raise ValueError("unexpected Q8 source")
            coordinate.add(data[site + 14 : site + 16])
            helpers.add(far_call(data, site + 16))
        calls.extend(sites)
    (slot,) = coordinate
    (lookup,) = helpers
    write = bytes.fromhex("d7403d00 f6f4") + slot
    (producer,) = (m.start() - 24 for m in re.finditer(re.escape(write), data) if not m.start() % 2)
    if (
        data[producer : producer + 2] != bytes.fromhex("e6fc")
        or data[producer + 4 : producer + 6] != bytes.fromhex("e6fd")
        or data[producer + 8 : producer + 10] != bytes.fromhex("f2fe")
        or data[producer + 12 : producer + 20] != bytes.fromhex("d7403d00 f2ff") + slot
    ):
        raise ValueError("unreviewed producer")
    axis = (int.from_bytes(data[producer + 6 : producer + 8], "little") << 14) | int.from_bytes(
        data[producer + 2 : producer + 4], "little"
    )
    n, *points = struct.unpack_from("<8H", data, axis)
    if n != 7 or sorted(set(points)) != points:
        raise ValueError("unexpected shared word axis")
    with tempfile.TemporaryDirectory(prefix="797-overlap-") as temp:
        cmd = [
            str(headless),
            temp,
            "overlap",
            "-import",
            str(image.resolve()),
            "-readOnly",
            "-noanalysis",
            "-loader",
            "BinaryLoader",
            "-processor",
            "C166:LE:16:default",
            "-scriptPath",
            str(PROBE.parent),
            "-postScript",
            PROBE.name,
            row["sha256"],
            *map(str, [producer, starts[0], *calls]),
        ]
        run = subprocess.run(cmd, check=False, capture_output=True, text=True, timeout=180)
    log = run.stdout + run.stderr
    count = 4 * 15 * 2 * 2
    if (
        run.returncode
        or "ERROR" in log
        or f"WORD_OVERLAP {row['sha256']} cases={count} byte_controls=13" not in log
    ):
        raise ValueError(f"{image.stem}: {log[-3500:]}")
    return {
        "software": image.stem,
        "sha256": row["sha256"],
        "candidate": shape,
        "axis": axis,
        "points": points,
        "raw_operand": int.from_bytes(data[producer + 10 : producer + 12], "little"),
        "q8": 0xF4000 + int.from_bytes(slot, "little"),
        "producer": producer,
        "axis_helper": far_call(data, producer + 20),
        "scalar_helper": lookup,
        "starts": starts,
        "words": [struct.unpack_from("<7H", data, start) for start in starts],
        "setups": calls,
        "cases": count,
        "individual_byte_controls": 13,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--images", type=Path, default=ROOT / "images/stock_public_797")
    parser.add_argument("--headless", required=True, type=Path)
    parser.add_argument("--jobs", type=int, default=3)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    candidates = [
        (row, start)
        for row in load(FOLDER / "s8_u8_overlaps.json")
        for start, end, crossing, *_ in row["candidates"]
        if crossing and end - start == 13
    ]
    if len(candidates) != 13:
        raise ValueError("3x2 crossing inventory changed")
    with ThreadPoolExecutor(args.jobs) as pool:
        results = list(pool.map(lambda item: check(*item, args.images, args.headless), candidates))
    (decoder,) = (args.headless.resolve().parent.parent / "Ghidra").rglob("c166.sla")
    artifacts = [PROBE, PROBE.with_name("Probe797Maps2d.java"), decoder]
    report = {"sha256": {p.name: digest(p.read_bytes()) for p in artifacts}, "profiles": results}
    encoded = json.dumps(report, indent=2) + "\n"
    path = FOLDER / "word_overlaps.json"
    if args.write:
        path.write_text(encoded)
    elif path.read_text() != encoded:
        raise ValueError("archived word overlap report mismatch")
    print(f"{len(results)} images, {sum(r['cases'] for r in results)} native compositions")


if __name__ == "__main__":
    main()
