"""Verify the direct normalized-byte producer feeding the indexed 797 grid calls."""

import argparse
import json
import re
import struct
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from audit_797_indirect_map_sites import OUT as PARENT
from audit_797_indirect_map_sites import ROOT, digest, inventory, lookup_sites, word

OUT = ROOT / "data/re/797_grid_selector"
SCRIPTS = ROOT / "tools/ghidra"


def matches(code, pattern):
    return [m.start() for m in re.finditer(re.escape(pattern), code) if not m.start() % 2]


def survey(profile, data):
    sites = profile["indexed"]
    (selector,) = {s["selector_operand"] for s in sites}
    code = data[:0xB0000]
    target = struct.pack("<H", selector)
    # Search all register encodings for direct byte stores to this literal.
    stores = [
        m.start()
        for m in re.finditer(b"\xf7." + re.escape(target), code, re.DOTALL)
        if not m.start() % 2
    ]
    (store,) = stores
    if data[store + 1] != 0xF8:
        raise ValueError("selector store source differs")
    start, prefix = store - 42, store - 28
    body = data[prefix:store]
    if (
        body[:20] != bytes.fromhex("f3fa f4a9 3d02 e108 0d01 e118 4980 3a88 8836 4a88")
        or body[22:25] != bytes.fromhex("e1084a")
        or body[26] != 0xF4
        or body[20] != body[25]
        or body[21] >> 4 != 6
        or body[21] & 15 != body[27] >> 4
        or body[27] & 15
        or body[20] >= 128
        or data[start - 2 : start + 2] != bytes.fromhex("db00 e108")
        or data[start + 6 : start + 10] != bytes.fromhex("f7f8") + struct.pack("<H", selector - 1)
        or data[store + 4 : store + 6] != bytes.fromhex("db00")
    ):
        raise ValueError(f"selector writer shape differs at {store:#x}")
    entries = lookup_sites(code, start)
    if len(entries) != 3 or any(data[a + 4 : a + 6] != bytes.fromhex("db00") for a in entries):
        raise ValueError("three caller stubs differ")
    references = matches(code, target)
    read_sites = [a - 2 for a in references if code[a - 2] == 0xC2]
    if set(references) != {store + 2, *(a + 2 for a in read_sites)}:
        raise ValueError("unaccounted aligned selector literal")
    if not all(s["call"] - 22 in read_sites for s in sites):
        raise ValueError("indexed consumer lacks its own selector load")
    # Aligned word stores to the preceding even address would also cover this odd byte.
    overlap = [
        m.start()
        for m in re.finditer(
            b"\xf6." + re.escape(struct.pack("<H", selector & ~1)), code, re.DOTALL
        )
        if not m.start() % 2
    ]
    if overlap:
        raise ValueError("additional direct MOV word store overlaps the selector")
    source = word(body, 2)
    operands = matches(code, struct.pack("<H", source))
    # F4 A9 following the 2-byte D0 8C is the opcode of an indexed move.
    # EA 00 takes a control-flow address. Neither accesses the source byte by literal.
    indexed_opcodes = [a for a in operands if code[a - 2 : a] == bytes.fromhex("d08c")]
    jumps = [a - 2 for a in operands if code[a - 2 : a] == bytes.fromhex("ea00")]
    if set(operands) != {prefix + 2, *indexed_opcodes, *(a + 2 for a in jumps)}:
        raise ValueError("another aligned source literal needs classification")
    dpp2 = word(data, 0x262)
    return {
        "software": profile["software"],
        "sha256": profile["sha256"],
        "entry": start,
        "source_read": prefix,
        "store": store,
        "end": store + 6,
        "body_sha256": digest(data[start : store + 6]),
        "source_operand": source,
        "source_physical": (dpp2 << 14) | (source & 0x3FFF),
        "flag_word": 0xFD00 + 2 * body[20],
        "flag_bit": body[21] & 15,
        "selector": selector,
        "direct_writer_call_stubs": entries,
        "selector_direct_reads": read_sites,
        "calls_to_each_stub": [lookup_sites(code, stub) for stub in entries],
        "source_collisions": {"indexed_opcodes": indexed_opcodes, "jump_addresses": jumps},
        "consumers": [s["call"] for s in sites],
    }


def execute(profile, row, folder, headless):
    image = folder / (row["software"] + ".bin")
    setup = [
        row[k] for k in ("entry", "store", "source_physical", "selector", "flag_word", "flag_bit")
    ]
    setup[1] += 4  # stop just before the return
    sites = [
        [s["call"], *s["data_if_selector_0_or_1"], s["stride_pointer"], s["stride"]]
        for s in profile["indexed"]
    ]
    with tempfile.TemporaryDirectory(prefix="opencalib-797-selector-") as tmp:
        cmd = [
            str(headless),
            tmp,
            "selector",
            "-import",
            str(image),
            "-readOnly",
            "-loader",
            "BinaryLoader",
            "-loader-baseAddr",
            "0",
            "-processor",
            "C166:LE:16:default",
            "-noanalysis",
            "-scriptPath",
            str(SCRIPTS),
            "-postScript",
            "VerifyImage.java",
            str(image.stat().st_size),
            row["sha256"],
            "-postScript",
            "ProbeMoveFlags.java",
            "-postScript",
            "Probe797GridSelector.java",
        ]
        cmd.extend(",".join(map(str, r)) for r in [setup, *sites])
        run = subprocess.run(cmd, check=False, capture_output=True, text=True, timeout=180)
    log = run.stdout + run.stderr
    count = len(sites) * 256
    if (
        run.returncode
        or "ERROR" in log
        or f"IMAGE 851968 {row['sha256']} PASS" not in log
        or "RESULT 42/42 move/PSW cases passed" not in log
        or f"GRID_SELECTOR {row['entry']} 256 {count} PASS" not in log
    ):
        raise ValueError(
            row["software"]
            + "\n"
            + "\n".join(
                line for line in log.splitlines() if "ERROR" in line or "Exception" in line
            )[-2500:]
        )
    print(row["software"], 256, count, flush=True)
    return dict(**row, producer_cases=256, consumer_cases=count, move_psw_cases=42)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--images", type=Path, default=ROOT / "images/stock_public_797")
    parser.add_argument("--headless", type=Path)
    parser.add_argument("--jobs", type=int, default=1)
    parser.add_argument("--out", type=Path, default=OUT / "controls.json")
    parser.add_argument("software", nargs="*")
    args = parser.parse_args()
    parent = inventory(args.images)
    if parent != json.loads(PARENT.read_text()):
        raise ValueError("source survey differs")
    profiles = [p for p in parent["profiles"] if p["indexed"]]
    if args.software:
        requested = set(args.software)
        profiles = [p for p in profiles if p["software"] in requested]
        if (
            len(profiles) != len(requested)
            or args.out.resolve() == (OUT / "controls.json").resolve()
        ):
            parser.error("subset requires known indexed software IDs and separate --out")
    rows = [survey(p, (args.images / (p["software"] + ".bin")).read_bytes()) for p in profiles]
    if not args.headless:
        archive = json.loads(args.out.read_text())["profiles"]
        if len(rows) != len(archive):
            raise ValueError("archived profile count differs")
        for row, saved in zip(rows, archive):
            if any(saved[k] != v for k, v in row.items()):
                raise ValueError("saved factory evidence differs")
        print(len(rows), "factory profiles match archived survey")
        return
    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        results = list(
            pool.map(lambda pair: execute(*pair, args.images, args.headless), zip(profiles, rows))
        )
    module = args.headless.resolve().parent.parent / "Ghidra"
    (sla,) = list(module.rglob("c166.sla"))
    names = (
        "Probe797GridSelector.java",
        "Probe797Maps2d.java",
        "ProbeMoveFlags.java",
        "VerifyImage.java",
    )
    report = {
        "sla_sha256": digest(sla.read_bytes()),
        "java_sha256": {n: digest((SCRIPTS / n).read_bytes()) for n in names},
        "profiles": results,
    }
    args.out.write_text(json.dumps(report, indent=1) + "\n")


if __name__ == "__main__":
    main()
