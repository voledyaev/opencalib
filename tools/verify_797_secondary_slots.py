"""Measure the newly decoded secondary indexed jumps, restricted to the eight defined slots."""

import argparse
import json
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from verify_797_segment_boundaries import FOLDER, ROOT, SCRIPTS, digest, indexed, u16

PROBE = "Probe797SecondarySlots.java"


def inspect(row, slots, ref, images):
    data = (images / (row["software"] + ".bin")).read_bytes()
    if digest(data) != row["sha256"]:
        raise ValueError("image differs")
    records = []
    for at, op, state, known, *_ in row["points"]:
        if state != "instruction" or known:
            continue
        if (
            op != 0x9C
            or data[at - 4 : at - 2] != bytes.fromhex("06f1")
            or data[at : at + 2] != bytes.fromhex("9c01")
        ):
            raise ValueError("unclassified observed indirect instruction")
        (predecessor,) = [v for v in slots["vectors"] if v["base"] + u16(data, at - 2) == at + 2]
        base = at + 2
        end = base + 60
        for i in range(8):
            slot = base + 8 * i
            if data[slot : slot + 2] != bytes.fromhex("0ae0"):
                raise ValueError("unknown slot")
            if i < 7 and data[slot + 4 : slot + 8] != bytes.fromhex("ea00") + (
                end & 65535
            ).to_bytes(2, "little"):
                raise ValueError("slot join mismatch")
        records.append([predecessor["base"] - 2, predecessor["join"], at, ref["entry"]])
    return {"software": row["software"], "sha256": row["sha256"], "vectors": records}


def execute(row, images, headless):
    if not row["vectors"]:
        return
    image = images / (row["software"] + ".bin")
    with tempfile.TemporaryDirectory(prefix="797-second-slots-") as tmp:
        cmd = [
            str(headless),
            tmp,
            "slots",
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
            str(image.stat().st_size),
            row["sha256"],
            "-postScript",
            PROBE,
            *[",".join(map(str, v)) for v in row["vectors"]],
        ]
        run = subprocess.run(cmd, check=False, capture_output=True, text=True, timeout=180)
    log = run.stdout + run.stderr
    if (
        run.returncode
        or "ERROR" in log
        or f"{row['sha256']} PASS" not in log
        or any(f"SECONDARY {v[2]} 8" not in log for v in row["vectors"])
    ):
        lines = [line for line in log.splitlines() if "ERROR" in line or "Exception" in line]
        raise ValueError(row["software"] + " slot probe failed\n" + "\n".join(lines[-4:]))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--images", type=Path, default=ROOT / "images/stock_public_797")
    p.add_argument("--headless", type=Path, required=True)
    p.add_argument("--jobs", type=int, default=3)
    p.add_argument("--write", action="store_true")
    args = p.parse_args()
    slots = indexed("inline_slots")
    refs = indexed("previous_grid")
    records = [
        inspect(r, slots[sha], refs[sha], args.images)
        for sha, r in indexed("segment_boundaries").items()
    ]
    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        list(pool.map(lambda r: execute(r, args.images, args.headless), records))
    (sla,) = (args.headless.resolve().parent.parent / "Ghidra").rglob("c166.sla")
    result = {
        "decoder": digest(sla.read_bytes()),
        "scripts": {n: digest((SCRIPTS / n).read_bytes()) for n in (PROBE, "Probe797Maps2d.java")},
        "profiles": records,
        "slot_cases": 8 * sum(len(r["vectors"]) for r in records),
    }
    path = FOLDER / "secondary_slots.json"
    if args.write:
        path.write_text(json.dumps(result, separators=(",", ":")) + "\n")
    elif result != json.loads(path.read_bytes()):
        raise SystemExit("secondary slot evidence differs")
    print("verified secondary slot cases", result["slot_cases"])


if __name__ == "__main__":
    main()
