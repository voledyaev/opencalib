"""Refine the three remaining word-index cases without traversing unknown handlers."""

import argparse
import json
import re
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from audit_797_indexed_grid_steps import (
    FOLDER,
    INDEXED,
    ROOT,
    SCRIPTS,
    guards,
    load,
    near,
    register_loads,
    sha,
)
from audit_797_wrapper_relatives import transfers


def word(data, at):
    return int.from_bytes(data[at : at + 2], "little")


def call_target(data, at):
    if data[at] != 0xDA:
        raise ValueError("expected direct call")
    return data[at + 1] << 16 | word(data, at + 2)


def guards_to(code, mem, maximum, target):
    sites = [pc for pc, dest in guards(code, mem, maximum) if dest == target]
    if len(sites) != 1:
        raise ValueError("expected distinct counted edge")
    return sites[0]


def profile(row, original, images, headless):
    data = (images / (row["software"] + ".bin")).read_bytes()
    if sha(data) != row["sha256"]:
        raise ValueError("factory image differs")
    code = data[:0xB0000]
    sites = []
    for at in register_loads(code):
        m = INDEXED[0].search(code[at - 40 : at])
        if m:
            sites.append((at - 40 + m.start(), m))
    if len(sites) != 8:
        raise ValueError("word-index sites changed")
    unknown = [p for (p, _), paths in zip(sites, original["paths"], strict=True) if not paths]
    (partial,) = [
        (p, m)
        for (p, m), paths in zip(sites, original["paths"], strict=True)
        if paths and not any((s & 3) and (s & 12) for s in paths)
    ]
    third, m = partial
    col, row_mem = m["INDEX"], m["OTHER"]
    (a,) = [p for p in unknown if code[p - 6 : p] == bytes.fromhex("8860 2802 e00c")]
    (b,) = [p for p in unknown if code[p - 38 : p - 30] == bytes.fromhex("8880 8870 8860 2802")]
    calls = [transfers(data, entry, 0, 0xB0000) for entry in [a - 6, b - 38]]
    if not all(len(c) == 1 and code[c[0]] == 0xDA for c in calls):
        raise ValueError("unclassified direct caller")
    outer = calls[1][0]
    if calls[0][0] != outer + 6 or code[outer - 14 : outer] != bytes.fromhex(
        "4981 2d03 4982 2d06 0d07 f048 c08c"
    ):
        raise ValueError("direct result branches changed")
    if (
        code[outer - 96 : outer - 92] != b"\xf6\x8e" + row_mem
        or code[outer - 72 : outer - 68] != b"\xf6\x8e" + col
        or code[third - 96 : third - 92] != b"\xf6\x8e" + row_mem
        or code[third - 24 : third - 20] != b"\xf6\x8e" + col
    ):
        raise ValueError("counter resets differ")
    guards_to(code, row_mem, 5, third - 92)
    guards_to(code, col, 4, third - 20)
    guards_to(code, row_mem, 5, outer - 92)
    guards_to(code, col, 4, outer - 68)
    helper1 = call_target(code, outer - 92)
    helper2 = call_target(code, outer - 18)
    # In the local array initializer only these five indexed byte stores
    # are admitted. Each source register is loaded from the row counter.
    starts = [third + n for n in (-84, -76, -68, -58, -50)]
    fields = []
    for at in starts:
        if code[at - 4 : at + 2] != b"\xf2\xf5" + row_mem + b"\xe4\x85":
            raise ValueError("changed byte-index setup")
        fields.append(word(code, at + 2))
    counters = {near(int.from_bytes(q, "little") + b) for q in (row_mem, col) for b in (0, 1)}
    writes = {near(f + i) for f in fields for i in range(5)}
    if len(writes) != 25 or writes & counters:
        raise ValueError("indexing may alias counters")
    args = [third, outer, helper1, helper2, a, b]
    with tempfile.TemporaryDirectory(prefix="797-preserve-") as temp:
        cmd = [
            str(headless),
            temp,
            "bounds",
            "-import",
            str((images / (row["software"] + ".bin")).resolve()),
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
            "Probe797IndexPreservation.java",
            *map(str, args),
        ]
        run = subprocess.run(cmd, check=False, capture_output=True, text=True, timeout=180)
    log = run.stdout + run.stderr
    check = re.findall(r"PRESERVATION ((?:true|false)(?: (?:true|false)){7})", log)
    if (
        run.returncode
        or "ERROR" in log
        or f"{row['sha256']} PASS" not in log
        or "ROW_ARRAYS 1" not in log
        or len(check) != 1
    ):
        lines = [s for s in log.splitlines() if "ERROR" in s or "Exception" in s]
        raise ValueError(row["software"] + " preservation failed\n" + "\n".join(lines[-4:]))
    exits = re.findall(r"INDEX_EXITS (\[[0-9, ]+\]) (\[[0-9, ]+\])", log)
    if len(exits) != 1:
        raise ValueError("missing exit proof")
    summary = [json.loads(x) for x in exits[0]]
    local = [s == "true" for s in check[0].split()]
    if local != [True] * 7 + [False] or summary[0] != [0] * 6 or summary[1] != [2, 0, 2, 0, 0, 0]:
        raise ValueError("local counter preservation or negative controls differ")
    return {
        "helper_exits": summary,
        "software": row["software"],
        "sha256": row["sha256"],
        "array_site": third,
        "array_offsets_from_row": [f - int.from_bytes(row_mem, "little") for f in fields],
        "outer_data_sites": [a, b],
        "local_checks": local,
    }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--images", type=Path, default=ROOT / "images/stock_public_797")
    p.add_argument("--headless", type=Path, required=True)
    p.add_argument("--jobs", type=int, default=3)
    p.add_argument("--write", action="store_true")
    args = p.parse_args()
    rows = load(FOLDER / "layouts.json")
    prior = {r["sha256"]: r for r in load(FOLDER / "indexed_grid_paths.json")["profiles"]}
    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        profiles = list(
            pool.map(lambda r: profile(r, prior[r["sha256"]], args.images, args.headless), rows)
        )
    (sla,) = (args.headless.resolve().parent.parent / "Ghidra").rglob("c166.sla")
    out = {
        "decoder": sha(sla.read_bytes()),
        "probe": sha((SCRIPTS / "Probe797IndexPreservation.java").read_bytes()),
        "profiles": profiles,
    }
    path = FOLDER / "index_preservation.json"
    if args.write:
        path.write_text(json.dumps(out, separators=(",", ":")) + "\n")
    elif out != load(path):
        raise SystemExit("index preservation evidence differs")
    print("verified profiles", len(rows))


if __name__ == "__main__":
    main()
