"""Resolve the ten-byte shape against independent indexed record readers and a seven-word copy."""

import argparse
import json
import re
import struct
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from audit_797_s8_u8_overlaps import FOLDER, ROOT
from audit_797_wrapper_relatives import digest, u16

SCRIPTS = ROOT / "tools/ghidra"
PROBE = "Probe797AdjacentRecords.java"


def hits(data, pattern):
    return [m.start() for m in re.finditer(re.escape(pattern), data) if not m.start() % 2]


def audit(image, row, reference):
    data = image.read_bytes()
    if digest(data) != row["sha256"]:
        raise ValueError("different ROM")
    (shape,) = [s for s, e, cross, _, _ in row["candidates"] if cross and e - s == 10]
    code = data[:0xB0000]
    # Find every literal record base followed by this independently identified
    # pointer/stride/copy sequence in a 32-byte neighborhood of the shape.
    copy_sites = []
    for base in range(shape - 32, shape + 1):
        init = (
            b"\xe6\xf4"
            + struct.pack("<H", base & 0x3FFF)
            + b"\xe6\xf5"
            + struct.pack("<H", base >> 14)
        )
        for at in hits(code, init + bytes.fromhex("c0c2 f462")):
            suffix = bytes.fromhex("c062 f032 5c33 2032 5c13 0043 e6fa 2600 00a0 e073")
            if code[at + 14 : at + 34] == suffix and code[at + 34] == 0xDA:
                copy_sites.append((base, at))
    ((base, copy),) = copy_sites
    callee = (code[copy + 35] << 16) | u16(code, copy + 36)
    if code[callee : callee + 56] != reference[0x18C92 : 0x18C92 + 56]:
        raise ValueError("different record copy helper")
    readers = []
    for pc in hits(code, bytes.fromhex("d750") + struct.pack("<H", base >> 14) + b"\xf4"):
        dest, idx = divmod(code[pc + 5], 16)
        offset = u16(code, pc + 6) - (base & 0x3FFF)
        pair = code[pc - 7]
        if (
            0 <= offset < 14
            and pair >> 4 == idx
            and code[pc - 8] == 0xF0
            and code[pc - 6 : pc] == bytes((0x5C, 0x30 + idx, 0x20, pair, 0x5C, 0x10 + idx))
            and code[pc + 8 : pc + 10] == bytes.fromhex("cc00")
        ):
            readers.append([pc - 8, offset, pair & 15, dest])
    if not readers:
        raise ValueError("no independently scaled direct byte readers")
    indirect_pattern = (
        b"\xe6\xf7"
        + struct.pack("<H", base & 0x3FFF)
        + b"\xe6\xf8"
        + struct.pack("<H", base >> 14)
        + bytes.fromhex("c0c4 f054 5c35 2054 5c15 0075 dc58 f487 0100 cc00")
    )
    (indirect,) = hits(code, indirect_pattern)
    return {
        "software": row["software"],
        "sha256": row["sha256"],
        "shape": shape,
        "base": base,
        "stride": 14,
        "copy": copy,
        "callee": callee,
        "register_reader": indirect,
        "direct_readers": readers,
    }


def native(row, image, headless):
    args = [
        row["sha256"],
        str(row["base"]),
        str(row["copy"]),
        str(row["callee"]),
        str(row["register_reader"]),
    ]
    args.extend(",".join(map(str, reader)) for reader in row["direct_readers"])
    with tempfile.TemporaryDirectory(prefix="797-records-") as temp:
        command = [
            str(headless),
            temp,
            "records",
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
            *args,
        ]
        run = subprocess.run(command, check=False, capture_output=True, text=True, timeout=180)
    log = run.stdout + run.stderr
    count = 4 * (len(row["direct_readers"]) + 2)
    if (
        run.returncode
        or "ERROR" in log
        or f"RECORDS {row['sha256']} {count}" not in log
        or f"{row['sha256']} PASS" not in log
    ):
        lines = [line for line in log.splitlines() if "ERROR" in line or "Exception" in line]
        raise ValueError(row["software"] + " record probe mismatch\n" + "\n".join(lines[-6:]))
    print(row["software"], count, flush=True)
    return {"software": row["software"], "sha256": row["sha256"], "cases": count}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--images", type=Path, default=ROOT / "images/stock_public_797")
    p.add_argument("--headless", type=Path)
    p.add_argument("--jobs", type=int, default=3)
    p.add_argument("--software")
    p.add_argument("--write", action="store_true")
    args = p.parse_args()
    source = json.loads((FOLDER / "s8_u8_overlaps.json").read_bytes())
    if args.software:
        if args.write:
            p.error("--write requires the full corpus")
        source = [r for r in source if r["software"] == args.software]
        if not source:
            p.error("unknown software")
    ref = (args.images / "B120EQ16.bin").read_bytes()
    files = [args.images / (r["software"] + ".bin") for r in source]
    rows = [audit(image, r, ref) for image, r in zip(files, source, strict=True)]
    result = {"profiles": rows}
    path = FOLDER / "adjacent_records.json"
    if args.headless:
        with ThreadPoolExecutor(max_workers=args.jobs) as pool:
            result = {
                "profiles": list(
                    pool.map(lambda v: native(*v, args.headless), zip(rows, files, strict=True))
                )
            }
        (sla,) = (args.headless.resolve().parent.parent / "Ghidra").rglob("c166.sla")
        result["decoder"] = digest(sla.read_bytes())
        result["probes"] = {
            name: digest((SCRIPTS / name).read_bytes())
            for name in (PROBE, "Probe797Maps2d.java", "VerifyImage.java")
        }
        path = FOLDER / "adjacent_records_native.json"
    if args.write:
        path.write_text(json.dumps(result, separators=(",", ":")) + "\n")
    else:
        expected = json.loads(path.read_bytes())
        if args.software:
            expected["profiles"] = [
                r for r in expected["profiles"] if r["software"] == args.software
            ]
        if result != expected:
            raise SystemExit("record evidence differs")
    print("profiles", len(rows))


if __name__ == "__main__":
    main()
