"""Verify caller operands, branch conditions and result bytes for seven external grids."""

import argparse
import json
import re
import struct
import subprocess
import tempfile
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from audit_797_wrapper_relatives import EXTERNAL, FOLDER, ROOT, digest, occurrences, transfers

SCRIPTS = ROOT / "tools/ghidra"
PROBE = SCRIPTS / "Probe797MixedGridUses.java"
# Slice start, sink, row input, column input/cache, gate byte and taken skip target.
SLICES = {
    0x536A8: (0x53662, 0x95C9, 0x8B5B, 0x9C10, 0x8AA2, 0x5378A),
    0x4908E: (0x4904E, 0x898C, 0x92DA, 0x898A, 0, 0),
    0x4927E: (0x4923E, 0x898B, 0x92D6, 0x8989, 0, 0),
    0x55FCC: (0x55F5E, 0x965D, 0x8BF3, 0x9CB4, 0x8B35, 0x560E4),
    0x4AFCC: (0x4AF8C, 0x8A08, 0x9392, 0x8A06, 0, 0),
    0x4B18A: (0x4B14A, 0x8A07, 0x938E, 0x8A05, 0, 0),
}
OUTER = {"B103EQ09": [0x53624, 0x48FBA], "B1C02Q05": [0x55F18, 0x4AEF8]}


def match_originals(rows, original_layouts, folder):
    # The three external 8x8 records are byte-identical. Count a match once per
    # stock image and address, retaining all external source addresses.
    signatures = defaultdict(list)
    for row in rows:
        data = (folder / (row["software"] + ".bin")).read_bytes()
        for wrapper in row["mixed_wrappers"]:
            for site in wrapper["callers"]:
                for desc, nr, nc, _, _, _, _, cells in site["grids"]:
                    signatures[data[desc : cells + nr * nc]].append([row["software"], desc])
    matches = {sig: [] for sig in signatures}
    for row in original_layouts:
        data = (folder / (row["software"] + ".bin")).read_bytes()
        if digest(data) != row["sha256"]:
            raise ValueError("original grid corpus mismatch")
        known = defaultdict(list)
        for wrapper in row["wrappers"]:
            for case in wrapper["cases"]:
                for grid in case["grids"]:
                    known[grid[0]].append((wrapper, case))
        for sig, found in matches.items():
            position = data.find(sig)
            while position >= 0:
                owners = known[position]
                if len(owners) != 1:
                    raise ValueError(f"new or ambiguous grid at {row['software']} {position:#x}")
                wrapper, case = owners[0]
                if wrapper["row_type"][1] or wrapper["column_type"][1]:
                    raise ValueError("signed owner requires independent investigation")
                found.append([row["software"], position, case["call"], wrapper["entry"]])
                position = data.find(sig, position + 1)
    return [{"sources": signatures[sig], "matches": found} for sig, found in matches.items()]


def consumer_fields(data, call, sink):
    # The 8x8 result is extended and shifted; the two 5x3 results are forwarded
    # to a near-ROM helper outside these dumps along with another lookup's byte.
    readers = {
        0x536A8: 0x5393C,
        0x55FCC: 0x56298,
        0x4908E: 0x490C4,
        0x4927E: 0x492B4,
        0x4AFCC: 0x4B002,
        0x4B18A: 0x4B1C0,
    }
    read = readers[call]
    operand = struct.pack("<H", sink)
    if call in (0x536A8, 0x55FCC):
        expected = bytes.fromhex("c2f8") + operand + bytes.fromhex("5c78")
    else:
        expected = bytes.fromhex("c2fc") + operand + bytes.fromhex("da00446a f6f4")
    if data[read : read + len(expected)] != expected:
        raise ValueError("unexpected downstream dataflow")
    return read + EXTERNAL


def profile(row, folder, headless):
    sw = row["software"]
    image = folder / (sw + ".bin")
    data = image.read_bytes()
    if digest(data) != row["sha256"]:
        raise ValueError("external SHA mismatch")
    args = [row["sha256"], str(row["dpp_start"] + EXTERNAL)]
    expected = []
    consumers = []
    for wrapper in row["mixed_wrappers"]:
        for site in wrapper["callers"]:
            call = site["call"]
            start, sink, row_input, col_input, gate, skip = SLICES[call]
            consumers.append([EXTERNAL + call, sink, consumer_fields(data, call, sink)])
            for index, grid in enumerate(site["grids"]):
                _, nr, nc, ra, _, ca, _, cells = grid
                choice = index if len(site["grids"]) > 1 else -1
                spec = (
                    EXTERNAL + start,
                    EXTERNAL + call,
                    EXTERNAL + wrapper["entry"],
                    sink,
                    row_input,
                    col_input,
                    EXTERNAL + ra,
                    EXTERNAL + ca,
                    EXTERNAL + cells,
                    nr,
                    nc,
                    choice,
                    gate,
                    EXTERNAL + skip,
                )
                args.append(",".join(map(str, spec)))
                expected.append([call + EXTERNAL, cells + EXTERNAL, nr * nc * 2])
    with tempfile.TemporaryDirectory(prefix="797-grid-use-") as temp:
        result = subprocess.run(
            [
                str(headless),
                temp,
                "uses",
                "-import",
                str(image.resolve()),
                "-readOnly",
                "-noanalysis",
                "-loader",
                "BinaryLoader",
                "-loader-baseAddr",
                "0x800000",
                "-processor",
                "C166:LE:16:default",
                "-scriptPath",
                str(SCRIPTS),
                "-postScript",
                PROBE.name,
                *args,
            ],
            check=False,
            text=True,
            capture_output=True,
            timeout=180,
        )
    log = result.stdout + result.stderr
    seen = [list(map(int, words.split())) for words in re.findall(r"MIXUSE ([0-9 ]+)", log)]
    selector = re.findall(r"MIXSELECT (\d+)", log)
    if (
        result.returncode
        or "ERROR" in log
        or seen != expected
        or f"MIXIMAGE {row['sha256']}" not in log
        or selector != (["256"] if sw == "B1C02Q05" else [])
    ):
        raise ValueError(f"{sw}: {log[-4500:]}")
    tables = []
    for entry in OUTER[sw]:
        target = EXTERNAL + entry
        packed = struct.pack("<HH", target & 0xFFFF, target >> 16)
        slots = occurrences(data, packed)
        if len(slots) != 1:
            raise ValueError("outer code pointer table mismatch")
        tables.append({"target": target, "slot": EXTERNAL + slots[0]})
    return {
        "software": sw,
        "sha256": row["sha256"],
        "node_cases": seen,
        "outer_slots": tables,
        "selector_inputs": sum(map(int, selector)),
        "consumers": consumers,
        "producer_transfers": [EXTERNAL + s for s in transfers(data, 0x517AE, EXTERNAL)]
        if selector
        else [],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--headless", required=True, type=Path)
    parser.add_argument("--images", type=Path, default=ROOT / "images/stock_public_797")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    manifest = json.loads((FOLDER / "relatives.json").read_bytes())
    rows = [row for row in manifest["matches"] if row["base"] == EXTERNAL]
    with ThreadPoolExecutor(max_workers=2) as pool:
        profiles = list(pool.map(lambda row: profile(row, args.images, args.headless), rows))
    (decoder,) = (args.headless.resolve().parent.parent / "Ghidra").rglob("c166.sla")
    files = [
        PROBE,
        SCRIPTS / "Probe797Maps2d.java",
        SCRIPTS / "Probe797ExternalMixedGrid.java",
        decoder,
    ]
    original_layouts = json.loads((FOLDER / "layouts.json").read_bytes())
    result = {
        "exact_original_matches": match_originals(rows, original_layouts, args.images),
        "sha256": {f.name: digest(f.read_bytes()) for f in files},
        "profiles": profiles,
    }
    path = FOLDER / "mixed_uses.json"
    if args.write:
        path.write_text(json.dumps(result, indent=2) + "\n")
    elif json.loads(path.read_bytes()) != result:
        raise ValueError("archived caller evidence differs")
    print("verified", sum(c[-1] for p in profiles for c in p["node_cases"]), "node cases")


if __name__ == "__main__":
    main()
