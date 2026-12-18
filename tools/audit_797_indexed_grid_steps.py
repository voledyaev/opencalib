"""Measure the 18-byte record, two indexed-source expressions and bounded overlap with factory vector slots."""

import argparse
import json
import re
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from audit_797_indirect_grid_bases import (
    FOLDER,
    INDEXED,
    ROOT,
    STARTUP,
    load,
    near,
    ordinary_slots,
    register_loads,
    sha,
)

SCRIPTS = ROOT / "tools/ghidra"
PROBE = "Probe797IndexDataBounds.java"


def guards(code, operand, limit):
    result = []
    prefix = (
        re.escape(bytes.fromhex("248f") + operand)
        + rb"\xf2([\xf0-\xff])"
        + re.escape(operand)
        + rb"\x48(.)"
    )
    for m in re.finditer(prefix, code, re.DOTALL):
        at = m.start()
        if at % 2 or m[2][0] != ((m[1][0] & 15) * 16 + limit):
            continue
        branch = m.end()
        if code[branch] == 0x8D:
            dest = (
                branch
                + 2
                + 2 * int.from_bytes(code[branch + 1 : branch + 2], "little", signed=True)
            )
        elif code[branch : branch + 2] == bytes.fromhex("ea80"):
            dest = (at & ~65535) | int.from_bytes(code[branch + 2 : branch + 4], "little")
        else:
            continue
        result.append([at, dest])
    return result


def profile(row, ins, unsigned, images, headless):
    image = images / (row["software"] + ".bin")
    data = image.read_bytes()
    if sha(data) != row["sha256"] or data[0x258:0x268] != STARTUP:
        raise ValueError("image or DPP differs")
    code = data[:0xB0000]
    _, known, _ = ordinary_slots(data, row, ins, unsigned)
    words = set()
    word_sites = []
    bytes_sites = 0
    for site in register_loads(code):
        for mode, pattern in enumerate(INDEXED):
            m = pattern.search(code[site - 40 : site])
            if not m:
                continue
            start = site - 40 + m.start()
            if mode == 0:
                word_sites.append(start)
                words.add((m["BASE"], m["INDEX"], m["OTHER"]))
            else:
                p = code[start - 18 : start]
                if (
                    p[:2] != bytes.fromhex("c2f4")
                    or p[4:12] != bytes.fromhex("c084 7c24 f094 c2f8")
                    or p[14:] != bytes.fromhex("6883 e00c")
                    or p[2:4] != p[12:14]
                ):
                    raise ValueError("packed-byte producer differs")
                byte_base = m["BASE"]
                bytes_sites += 1
    ((base_slot, col_word, row_word),) = words
    if len(word_sites) != 8 or bytes_sites != 1 or byte_base != base_slot:
        raise ValueError("different indexed population")
    literal = re.compile(rb"\xe6([\xf0-\xff])(..)\xf6\1" + re.escape(base_slot), re.DOTALL)
    bases = sorted(
        {int.from_bytes(m[2], "little") for m in literal.finditer(code) if not m.start() % 2}
    )
    if len(bases) != 2 or near(bases[1]) - near(bases[0]) != 90:
        raise ValueError("different literal base spacing")
    all_known = {a + i for a in known for i in range(4)}
    zero = []
    guard = []
    for index, (operand, limit) in enumerate(((col_word, 4), (row_word, 5))):
        zero.extend(
            (m.start(), index)
            for m in re.finditer(re.escape(b"\xf6\x8e" + operand), code)
            if not m.start() % 2
        )
        guard.extend((pos, index, dest) for pos, dest in guards(code, operand, limit))
    starts = []
    for bound in (5, 64):
        offsets = {2 + 18 * r + 4 * c for r in range(bound) for c in range(4)}
        begin = {near((b + o) & 65535) for o in offsets for b in bases}
        occupied = {a + i for a in begin for i in range(4)}
        if not all(0xB0000 <= a < 0xC0000 for a in occupied):
            raise ValueError("bounded input leaves calibration ROM")
        starts.append(
            {
                "rows": bound,
                "slot_inputs_per_base": len(offsets),
                "unique_addresses": len(begin),
                "matches": len(begin & known.keys()),
                "shared_bytes": len(occupied & all_known),
            }
        )
    result = {
        "software": row["software"],
        "sha256": row["sha256"],
        "byte_sites": bytes_sites,
        "word_sites": len(word_sites),
        "physical_candidate_bases": [near(b) for b in bases],
        "field_offset": 2,
        "row_stride": 18,
        "column_stride": 4,
        "guard_counts": [sum(i == j for _, i, _ in guard) for j in (0, 1)],
        "bounded": starts,
    }
    if not headless:
        return result
    with tempfile.TemporaryDirectory(prefix="797-index-data-") as temp:
        arguments = [
            *(f"t,{p}" for p in word_sites),
            *(f"z,{p},{i}" for p, i in zero),
            *(f"g,{p},{i},{d}" for p, i, d in guard),
        ]
        cmd = [
            str(headless),
            temp,
            "data",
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
            *arguments,
        ]
        run = subprocess.run(cmd, check=False, capture_output=True, text=True, timeout=180)
    log = run.stdout + run.stderr
    records = [list(map(int, v.split())) for v in re.findall(r"INDEX_PATH ([0-9 ]+)", log)]
    if (
        run.returncode
        or "ERROR" in log
        or [r[0] for r in records] != word_sites
        or f"{row['sha256']} PASS" not in log
    ):
        lines = [line for line in log.splitlines() if "ERROR" in line or "Exception" in line]
        raise ValueError(row["software"] + " bound probe failed\n" + "\n".join(lines[-4:]))
    return {
        "software": row["software"],
        "sha256": row["sha256"],
        "paths": [rec[1:] for rec in records],
    }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--images", type=Path, default=ROOT / "images/stock_public_797")
    p.add_argument("--headless", type=Path)
    p.add_argument("--jobs", type=int, default=3)
    p.add_argument("--write", action="store_true")
    args = p.parse_args()
    rows = load(FOLDER / "layouts.json")
    direct = {
        r["sha256"]: r
        for r in load(FOLDER.parent / "797_indirect_map_sites/sites.json")["profiles"]
    }
    unsigned = {r["sha256"]: r for r in load(FOLDER / "unsigned_vectors.json")}
    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        out = list(
            pool.map(
                lambda r: profile(
                    r, direct[r["sha256"]], unsigned[r["sha256"]], args.images, args.headless
                ),
                rows,
            )
        )
    result = {"profiles": out}
    path = FOLDER / "indexed_grid_steps.json"
    if args.headless:
        (decoder,) = (args.headless.resolve().parent.parent / "Ghidra").rglob("c166.sla")
        result.update(decoder=sha(decoder.read_bytes()), probe=sha((SCRIPTS / PROBE).read_bytes()))
        path = FOLDER / "indexed_grid_paths.json"
    if args.write:
        path.write_text(json.dumps(result, separators=(",", ":")) + "\n")
    elif result != load(path):
        raise SystemExit("index evidence differs")
    print("verified factory profiles", len(rows))


if __name__ == "__main__":
    main()
