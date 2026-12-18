"""Find every full-body 797 high-byte lookup, bind both producer forms and replay all direct CALLS."""

import argparse
import hashlib
import json
import re
import struct
import subprocess
import tempfile
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from audit_797_grid_axes import STARTUP, STORE_PATTERN, WORD_STORES, allowed
from audit_797_s8_u8_overlaps import FOLDER, ROOT, load, locations
from verify_797_high_byte_index import far_call, pointer

SCRIPTS = ROOT / "tools/ghidra"
PROBE = "Probe797AllHighByte.java"


def group(data, code, slot, sites, reference):
    writes = [a for a in locations(code, bytes.fromhex("d7403d00 f6f4") + slot) if not a % 2]
    # Broaden the memory destination check to other known direct stores to either byte.
    expected = int.from_bytes(slot, "little")
    for match in STORE_PATTERN.finditer(code):
        pc = match.start()
        if pc % 2 or code[pc - 4 : pc] != bytes.fromhex("d7403d00"):
            continue
        operand = struct.unpack_from("<H", code, pc + 2)[0]
        if (operand & ~1) != expected or (code[pc] in WORD_STORES and operand % 2):
            continue
        if pc - 4 not in writes:
            raise ValueError("another explicit direct writer to this Q8 word")
    sources = set()
    writers = []
    for store in writes:
        cached = data[store - 12 : store - 6] == bytes.fromhex("d7403d00 f2ff")
        at = store - (24 if cached else 16)
        if data[at + 8 : at + 10] != b"\xc2\xfe" or (
            cached and data[store - 6 : store - 4] != slot
        ):
            raise ValueError("unresolved producer setup")
        axis = pointer(data, at)
        raw = struct.unpack_from("<H", data, at + 10)[0]
        target = far_call(data, store - 4)
        lo, hi = (0x221F6, 0x22278) if cached else (0x21EFA, 0x21F40)
        if data[target : target + hi - lo] != reference[lo:hi]:
            raise ValueError("complete axis helper differs")
        sources.add((axis, raw, target, cached))
        writers.append(at)
    if len(sources) != 1:
        raise ValueError("axis provenance differs between stores")
    ((axis, raw, target, cached),) = sources
    n = data[axis]
    points = list(data[axis + 1 : axis + 1 + n])
    if n < 2 or not allowed(axis, n + 1) or sorted(set(points)) != points:
        raise ValueError("invalid factory axis")
    if not all(allowed(values, n) for _, values in sites):
        raise ValueError("value extent crosses calibration bounds")
    ram = 0xF4000 + int.from_bytes(slot, "little")
    cases = 256 * (n if cached else 1) * len(writers) * len(sites)
    meta = [axis, ram, raw, target, n, int(cached)]
    pair_list = [v for pair in sites for v in pair]
    arg = "/".join(",".join(map(str, items)) for items in (meta, writers, pair_list))
    out = {
        "axis": axis,
        "points": points,
        "ram": ram,
        "input_operand": raw,
        "axis_helper": target,
        "cached": cached,
        "writers": writers,
        "sites": sites,
        "cases": cases,
    }
    return arg, out


def verify(row, controls, reference, args):
    image = args.images / (row["software"] + ".bin")
    data = image.read_bytes()
    if hashlib.sha256(data).hexdigest() != row["sha256"] or data[0x258:0x268] != STARTUP:
        raise ValueError("factory image or startup DPP differs")
    code = data[:0xB0000]
    (target,) = [pc for pc in locations(code, reference[0x23848:0x23854]) if not pc % 2]
    sites = defaultdict(list)
    for call in locations(code, struct.pack("<BBH", 0xDA, target >> 16, target & 65535)):
        if call % 2:
            continue
        at = call - 16
        if code[at + 8 : at + 14] != bytes.fromhex("d7403d00 f2fe"):
            raise ValueError("unknown direct callsite")
        sites[code[call - 2 : call]].append([at, pointer(data, at)])
    groups = []
    arguments = []
    for slot, users in sorted(sites.items()):
        arg, g = group(data, code, slot, users, reference)
        groups.append(g)
        arguments.append(arg)
    candidates = {
        (v["setup"], v["values"], v["axis"], tuple(v["producer_setups"])) for v in controls
    }
    seen = {(at, val, g["axis"], tuple(g["writers"])) for g in groups for at, val in g["sites"]}
    if not candidates <= seen:
        raise ValueError("prior measured binding missing")
    with tempfile.TemporaryDirectory(prefix="797-all-byte-") as folder:
        cmd = [
            str(args.headless),
            folder,
            "all",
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
            row["sha256"],
            str(target),
            *arguments,
        ]
        run = subprocess.run(cmd, text=True, capture_output=True, timeout=360, check=False)
    log = run.stdout + run.stderr
    observed = [
        list(map(int, fields)) for fields in re.findall(r"ALL_HIGH_BYTE (\d+) (\d+) (\d+)", log)
    ]
    if (
        run.returncode
        or "ERROR" in log
        or observed != [[g["axis"], g["ram"], g["cases"]] for g in groups]
    ):
        raise ValueError(f"{row['software']} native group failed\n{log[-3000:]}")
    return {
        "software": row["software"],
        "sha256": row["sha256"],
        "target": target,
        "controls": len(candidates),
        "groups": groups,
    }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--headless", type=Path, required=True)
    p.add_argument("--images", type=Path, default=ROOT / "images/stock_public_797")
    p.add_argument("--jobs", type=int, default=3)
    p.add_argument("--write", action="store_true")
    args = p.parse_args()
    rows = load(FOLDER / "layouts.json")
    controls = defaultdict(list)
    for c in load(FOLDER / "high_byte_index.json")["profiles"]:
        controls[c["sha256"]].append(c)
    ref = (args.images / "B120EQ16.bin").read_bytes()
    if hashlib.sha256(ref).hexdigest() != next(
        r["sha256"] for r in rows if r["software"] == "B120EQ16"
    ):
        raise ValueError("reference image differs")
    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        profiles = list(pool.map(lambda r: verify(r, controls[r["sha256"]], ref, args), rows))
    (sla,) = (args.headless.resolve().parent.parent / "Ghidra").rglob("c166.sla")
    files = [
        sla,
        SCRIPTS / PROBE,
        SCRIPTS / "Probe797HighByteIndex.java",
        SCRIPTS / "Probe797Maps2d.java",
    ]
    out = {
        "tools": {f.name: hashlib.sha256(f.read_bytes()).hexdigest() for f in files},
        "profiles": profiles,
    }
    path = FOLDER / "all_high_byte.json"
    if args.write:
        path.write_text(json.dumps(out, separators=(",", ":")) + "\n")
    elif load(path) != out:
        raise SystemExit("reviewed full high-byte inventory differs")
    print(sum(g["cases"] for r in profiles for g in r["groups"]), "native cases")


if __name__ == "__main__":
    main()
