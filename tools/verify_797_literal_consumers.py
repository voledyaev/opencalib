"""Replay lookup operands, stack coordinates and interpolation for each direct grid site."""

import argparse
import json
import re
import struct
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from audit_797_grid_axes import EXT, HELPERS, literal_arguments, q8_stack_arg
from audit_797_grid_ranges import ROOT, profiles
from audit_797_indirect_map_sites import digest

EVIDENCE = ROOT / "data/re/797_grid_axes"
SCRIPTS = ROOT / "tools/ghidra"
PROBE = "Probe797LiteralConsumers.java"


def stock_axis_cases(rom, reference, groups):
    helpers = {}
    for offset, (end, far, width, cached) in HELPERS.items():
        body = reference[offset:end]
        target = rom.index(body, 0, 0xB0000)
        if rom.find(body, target + 1, 0xB0000) >= 0:
            raise ValueError("ambiguous axis helper")
        helpers[target] = far, width, cached
    writers = {}
    expected = {}
    for _, rows, cols, y, yw, x, xw, sites in groups:
        for _, yram, xram, ysites, xsites in sites:
            for ram, header, width, count, producers in (
                (yram, y, yw, rows, ysites),
                (xram, x, xw, cols, xsites),
            ):
                points = struct.unpack_from(
                    f"<{count}{'B' if width == 1 else 'H'}", rom, header + width
                )
                inputs = {0, (1 << (width * 8)) - 1, *points}
                inputs.update((a + b) // 2 for a, b in zip(points, points[1:]))
                for call, target in producers:
                    far, helper_width, cached = helpers[target]
                    end = call + (12 if rom[call + 4 : call + 8] == EXT else 8)
                    args = (call, target, end, ram, header, width, count, int(far), int(cached))
                    if width != helper_width or writers.setdefault(call, args) != args:
                        raise ValueError(f"inconsistent producer at {call:#x}")
                    expected[call] = len(inputs) * (2 if cached else 1)
    return [",".join(map(str, args)) for args in writers.values()], list(expected.items())


def verify(row, lookup, images, headless, reference):
    sw = row["software"]
    path = images / (sw + ".bin")
    rom = path.read_bytes()
    if digest(rom) != row["sha256"]:
        raise ValueError(f"{sw}: image differs")
    arguments, expected = [], []
    for values, rows, cols, _y, _yw, stride, _xw, sites in row["groups"]:
        for call, row_ram, col_ram, *_ in sites:
            before_row, y = q8_stack_arg(rom, call - 16)
            start, x = q8_stack_arg(rom, before_row)
            if (y, x) != (row_ram, col_ram) or literal_arguments(rom, call) != (values, stride):
                raise ValueError(f"{sw}: operands differ at {call:#x}")
            args = (start, call, lookup, values, stride, rows, cols, y, x)
            arguments.append(",".join(map(str, args)))
            expected.append((call, rows * cols, (rows - 1) * (cols - 1)))
    axis_args, axis_expected = stock_axis_cases(rom, reference, row["groups"])
    with tempfile.TemporaryDirectory(prefix="797-direct-grids-") as tmp:
        cmd = [
            str(headless),
            tmp,
            "grid",
            "-import",
            str(path.resolve()),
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
            str(len(rom)),
            row["sha256"],
            "-postScript",
            PROBE,
            *arguments,
            "-postScript",
            "Probe797StockAxes.java",
            *axis_args,
        ]
        run = subprocess.run(cmd, check=False, capture_output=True, text=True, timeout=360)
    log = run.stdout + run.stderr
    hits = [tuple(map(int, m)) for m in re.findall(r"LITERAL_GRID (\d+) (\d+) (\d+) PASS", log)]
    axis_hits = [tuple(map(int, m)) for m in re.findall(r"STOCK_AXIS (\d+) (\d+) PASS", log)]
    if (
        run.returncode
        or axis_hits != axis_expected
        or "ERROR" in log
        or hits != expected
        or f"IMAGE {len(rom)} {row['sha256']} PASS" not in log
    ):
        raise ValueError(f"{sw}: {len(hits)}/{len(expected)} consumers passed\n{log[-2800:]}")
    print(sw, len(hits), flush=True)
    return {
        "software": sw,
        "sha256": row["sha256"],
        "sites": len(hits),
        "writers": len(axis_hits),
        "axis_cases": sum(n for _, n in axis_hits),
        "nodes": sum(n for _, n, _ in hits),
        "interiors": sum(n for _, _, n in hits),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--headless", required=True, type=Path)
    parser.add_argument("--images", type=Path, default=ROOT / "images/stock_public_797")
    parser.add_argument("--jobs", type=int, default=1)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--software")
    args = parser.parse_args()
    evidence = EVIDENCE / "bindings.json"
    rows = json.loads(evidence.read_bytes())
    manifest = profiles("797_maps_2d/layout_manifest.json", "source_sha256")
    if args.software:
        rows = [r for r in rows if r["software"] == args.software]
        if not rows or args.write:
            parser.error("a subset requires a known profile and cannot replace the corpus report")
    headless = args.headless.resolve()

    reference = (args.images / "B120EQ16.bin").read_bytes()
    if manifest[digest(reference)]["software"] != "B120EQ16":
        raise ValueError("reference image differs")

    def run(row):
        return verify(
            row, manifest[row["sha256"]]["lookup_helper"], args.images, headless, reference
        )

    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        results = list(pool.map(run, rows))
    (decoder,) = (headless.parent.parent / "Ghidra").rglob("c166.sla")
    report = {
        "bindings_sha256": digest(evidence.read_bytes()),
        "sla_sha256": digest(decoder.read_bytes()),
        "scripts": {
            s: digest((SCRIPTS / s).read_bytes())
            for s in (PROBE, "Probe797StockAxes.java", "Probe797Maps2d.java", "VerifyImage.java")
        },
        "profiles": results,
    }
    output = EVIDENCE / "literal_consumers.json"
    if args.write:
        output.write_text(json.dumps(report, indent=2) + "\n")
    else:
        saved = json.loads(output.read_bytes())
        if args.software:
            saved["profiles"] = [p for p in saved["profiles"] if p["software"] == args.software]
        if saved != report:
            raise ValueError("recorded results differ")


if __name__ == "__main__":
    main()
