"""Verify all 26 high-byte lookup candidates through both observed byte-axis producers."""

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
from verify_797_word_overlaps import far_call

PROBE = ROOT / "tools/ghidra/Probe797HighByteIndex.java"


def pointer(data, at):
    if data[at : at + 2] != bytes.fromhex("e6fc") or data[at + 4 : at + 6] != bytes.fromhex("e6fd"):
        raise ValueError("missing literal far pointer")
    offset, page = struct.unpack_from("<H2xH", data, at + 2)
    if offset >= 0x4000:
        raise ValueError("noncanonical data offset")
    return (page << 14) + offset


def inspect(task, headless):
    row, (values, setup, call, helper) = task
    sw = row["software"]
    image = ROOT / "images/stock_public_797" / (sw + ".bin")
    data = image.read_bytes()
    if hashlib.sha256(data).hexdigest() != row["sha256"] or pointer(data, setup) != values:
        raise ValueError(f"{sw}: image or pointer")
    if (
        call != setup + 16
        or far_call(data, call) != helper
        or data[setup + 8 : setup + 14] != bytes.fromhex("d7403d00 f2fe")
    ):
        raise ValueError(f"{sw}: consumer")
    slot = data[setup + 14 : call]
    stores = bytes.fromhex("d7403d00 f6f4") + slot
    writers = [
        m.start() - 16 for m in re.finditer(re.escape(stores), data[:0xB0000]) if m.start() % 2 == 0
    ]
    if len(writers) != 2:
        raise ValueError(f"{sw}: producer count")
    sources = set()
    for writer in writers:
        if data[writer + 8 : writer + 10] != bytes.fromhex("c2fe"):
            raise ValueError("raw input width")
        sources.add(
            (
                pointer(data, writer),
                int.from_bytes(data[writer + 10 : writer + 12], "little"),
                far_call(data, writer + 12),
            )
        )
    ((axis, raw, axis_helper),) = sources
    xs = list(data[axis + 1 : axis + 17])
    if data[axis] != 16 or sorted(set(xs)) != xs:
        raise ValueError("axis length or ordering")
    ram = 0xF4000 + int.from_bytes(slot, "little")
    with tempfile.TemporaryDirectory(prefix="797-high-byte-") as tmp:
        cmd = [
            str(headless),
            tmp,
            "high",
            "-import",
            str(image),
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
            *map(str, (values, setup, axis, ram, raw, helper, axis_helper, *writers)),
        ]
        run = subprocess.run(cmd, check=False, capture_output=True, text=True, timeout=180)
    log = run.stdout + run.stderr
    if run.returncode or "ERROR" in log or f"HIGH_BYTE {row['sha256']} cases=512" not in log:
        raise ValueError(f"{sw}: {log[-4500:]}")
    return {
        "software": sw,
        "sha256": row["sha256"],
        "values": values,
        "setup": setup,
        "axis": axis,
        "points": xs,
        "raw_operand": raw,
        "ram": ram,
        "producer_setups": writers,
        "axis_helper": axis_helper,
        "lookup": helper,
        "native_cases": 512,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--headless", type=Path, required=True)
    parser.add_argument("--jobs", type=int, default=3)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    tasks = [
        (r, s)
        for r in load(FOLDER / "candidate_calls.json")
        for s in r["sites"]
        if dict(r["targets"])[s[3]]["kind"] == "high_byte_index"
    ]
    if len(tasks) != 26:
        raise ValueError("candidate inventory")
    with ThreadPoolExecutor(args.jobs) as pool:
        rows = list(pool.map(lambda task: inspect(task, args.headless), tasks))
    (sla,) = (args.headless.resolve().parents[1] / "Ghidra").rglob("c166.sla")
    artifacts = [PROBE, PROBE.with_name("Probe797Maps2d.java"), sla]
    result = {
        "sha256": {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in artifacts},
        "profiles": rows,
    }
    path = FOLDER / "high_byte_index.json"
    encoded = json.dumps(result, indent=2) + "\n"
    if args.write:
        path.write_text(encoded)
    elif path.read_text() != encoded:
        raise ValueError("archived evidence differs")
    images = len({row["sha256"] for row in rows})
    print(
        f"{len(rows)} tables, {images} images, {sum(row['native_cases'] for row in rows)} native cases"
    )


if __name__ == "__main__":
    main()
