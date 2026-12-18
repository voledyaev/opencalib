"""Trace the paired word-table results to the local two-threshold RAM consumer."""

import argparse
import json
import re
import struct
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from audit_797_wrapper_relatives import FOLDER, ROOT, digest, u16

SCRIPTS = ROOT / "tools/ghidra"
PROBE = SCRIPTS / "Probe797WordConsumers.java"


def analyze(row, data):
    if digest(data) != row["sha256"]:
        raise ValueError("factory SHA differs")
    base = row["base"]
    start = row.get("dpp_start", 0x258)
    ins = data[start : start + 16]
    if any(ins[i * 4 : i * 4 + 2] != bytes((0xE6, i)) for i in range(4)):
        raise ValueError("invalid DPP setup")
    pages = [u16(ins, i * 4 + 2) for i in range(4)]

    def ram(logical):
        if logical >> 14 != 2:
            raise ValueError("unexpected RAM page")
        return (pages[2] << 14) | (logical & 0x3FFF)

    (wrapper,) = row["signed_word_wrappers"]
    uses = []
    for i, caller in enumerate(wrapper["callers"]):
        site = caller["call"]
        if base:
            reg = 0xF4 + i
            prefix = data[site - 60 : site - 48]
            if (
                prefix[:2] != bytes((0xC2, reg))
                or prefix[6:8] != bytes((0xF2, reg))
                or prefix[4:6] != bytes((0x88, (reg & 15) << 4))
                or prefix[10:12] != prefix[4:6]
            ):
                raise ValueError("external coordinate push order")
            x, y = u16(prefix, 8), u16(prefix, 2)
            if data[site + 4 : site + 8] != bytes.fromhex("06f0 0c00"):
                raise ValueError("external stack cleanup")
        else:
            if data[site - 8 : site - 6] != bytes.fromhex("f2fe") or data[
                site - 4 : site - 2
            ] != bytes.fromhex("c2ff"):
                raise ValueError("inline coordinates")
            x, y = u16(data, site - 6), u16(data, site - 2)
        store = site + (8 if base else 4)
        if data[store : store + 2] != bytes.fromhex("f6f4"):
            raise ValueError("result store")
        output = u16(data, store + 2)
        (grid,) = caller["grids"]
        uses.append(
            {
                "call": site + base,
                "store": store + base,
                "row": ram(x),
                "column": ram(y),
                "result": ram(output),
                "logical_result": output,
                "grid": grid,
            }
        )

    lo, hi = uses
    if lo["row"] != hi["row"] or lo["column"] != hi["column"]:
        raise ValueError("expected shared coordinate inputs")
    if hi["call"] - (60 if base else 16) != lo["store"] + 4:
        raise ValueError("non-contiguous caller pair")

    def coords(grid):
        return (data[grid[3] : grid[3] + 16], data[grid[5] : grid[5] + 6])

    lo_rows, lo_cols = coords(lo["grid"])
    hi_rows, hi_cols = coords(hi["grid"])
    if lo_cols != hi_cols:
        raise ValueError("different column nodes")
    pairs = 6 * len(set(struct.unpack("<8h", lo_rows)) | set(struct.unpack("<8h", hi_rows)))
    code = (
        b"\x42\xf7"
        + struct.pack("<H", hi["logical_result"])
        + bytes.fromhex("ad03 42f7")
        + struct.pack("<H", lo["logical_result"])
        + bytes.fromhex("dd03 f6f7")
    )
    (operand,) = [m.end() for m in re.finditer(re.escape(code), data) if not m.start() % 2]
    dest = u16(data, operand)
    end = operand + 2
    tail = bytes.fromhex("0d05 f68e") + struct.pack("<H", dest) + bytes.fromhex("0d02")
    if data[end : end + len(tail)] != tail:
        raise ValueError("window consumer destinations")
    return {
        "software": row["software"],
        "sha256": row["sha256"],
        "base": base,
        "startup": base + start,
        "pairs": pairs,
        "calls": uses,
        "compare": base + operand - len(code),
        "destination": ram(dest),
    }


def native(profile, row, image, headless):
    base = profile["base"]
    lo, hi = profile["calls"]
    (w,) = row["signed_word_wrappers"]
    args = [
        base,
        profile["startup"],
        lo["call"],
        hi["call"],
        base + w["entry"],
        *[base + i for i in w["inner"]],
        base + lo["grid"][3],
        base + lo["grid"][5],
        base + lo["grid"][7],
        base + hi["grid"][7],
        lo["row"],
        lo["column"],
        lo["result"],
        hi["result"],
        profile["compare"],
        profile["destination"],
        base + hi["grid"][3],
    ]
    with tempfile.TemporaryDirectory(prefix="797-word-io-") as temp:
        command = [
            str(headless),
            temp,
            "word",
            "-import",
            str(image),
            "-readOnly",
            "-noanalysis",
            "-loader",
            "BinaryLoader",
            "-loader-baseAddr",
            hex(base),
            "-processor",
            "C166:LE:16:default",
            "-scriptPath",
            str(SCRIPTS),
            "-postScript",
            PROBE.name,
            profile["sha256"],
            ",".join(map(str, args)),
        ]
        run = subprocess.run(command, check=False, capture_output=True, text=True, timeout=180)
    log = run.stdout + run.stderr
    if (
        run.returncode
        or "ERROR" in log
        or f"WORD_GATE {profile['sha256']} {profile['pairs']} {9 * profile['pairs']}" not in log
    ):
        lines = [s for s in log.splitlines() if "ERROR" in s or "Exception" in s]
        raise ValueError(profile["software"] + " native result differs\n" + "\n".join(lines[-6:]))
    print(profile["software"], profile["pairs"], 9 * profile["pairs"], flush=True)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--images", type=Path, default=ROOT / "images/stock_public_797")
    p.add_argument("--headless", type=Path)
    p.add_argument("--jobs", type=int, default=3)
    p.add_argument("--write", action="store_true")
    p.add_argument("--software")
    args = p.parse_args()
    rows = json.loads((FOLDER / "relatives.json").read_bytes())["matches"]
    if args.software:
        if args.write:
            p.error("--write requires the full corpus")
        rows = [r for r in rows if r["software"] == args.software]
        if not rows:
            p.error("unknown software")
    images = [(args.images / (r["software"] + ".bin")).resolve() for r in rows]
    profiles = [analyze(r, i.read_bytes()) for r, i in zip(rows, images, strict=True)]
    report = {"profiles": profiles}
    path = FOLDER / "word_consumers.json"
    if args.headless:
        with ThreadPoolExecutor(max_workers=args.jobs) as pool:
            list(
                pool.map(
                    lambda a: native(*a, args.headless), zip(profiles, rows, images, strict=True)
                )
            )
        (sla,) = (args.headless.resolve().parent.parent / "Ghidra").rglob("c166.sla")
        report = {
            "decoder": digest(sla.read_bytes()),
            "scripts": {
                n: digest((SCRIPTS / n).read_bytes())
                for n in (PROBE.name, "Probe797ExternalMixedGrid.java", "Probe797Maps2d.java")
            },
            "profiles": [
                {
                    "sha256": r["sha256"],
                    "software": r["software"],
                    "paired_nodes": r["pairs"],
                    "signed_gate": 9 * r["pairs"],
                }
                for r in profiles
            ],
        }
        path = FOLDER / "word_consumers_native.json"
    if args.write:
        path.write_text(json.dumps(report, separators=(",", ":")) + "\n")
    else:
        expected = json.loads(path.read_bytes())
        if args.software:
            expected["profiles"] = [
                r for r in expected["profiles"] if r["software"] == args.software
            ]
        if expected != report:
            raise SystemExit("consumer report differs")
    print("profiles", len(profiles))


if __name__ == "__main__":
    main()
