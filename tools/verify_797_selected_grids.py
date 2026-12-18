"""Verify axes and dimensions of conditional 797 grids against their own ROMs."""

import argparse
import json
import re
import subprocess
import tempfile
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from audit_797_grid_axes import EXT, HELPERS, allowed, direct_stores, q8_stack_arg, writers
from audit_797_indirect_map_sites import ROOT, digest, inventory
from verify_797_grid_selector import OUT, SCRIPTS, survey


def representable_midpoints(data, axis):
    header = axis["header"]
    points = data[header + 1 : header + 1 + axis["count"]]
    return sum(right - left > 1 for left, right in zip(points, points[1:]))


def bindings(profile, data, ref):
    sources = writers(data, ref)
    layouts = {}
    for origin, (end, far, width, cached) in HELPERS.items():
        body = ref[origin:end]
        address = data.index(body, 0, 0xB0000)
        layouts[address] = (far, width, cached)
    selector = survey(profile, data)
    entries = []
    cache_groups = defaultdict(list)
    for site_info in profile["indexed"]:
        call = site_info["call"]
        row_start, row_ram = q8_stack_arg(data, call - 22)
        arg_start, col_ram = q8_stack_arg(data, row_start)
        axes = []
        for ram in (row_ram, col_ram):
            ((axis, producers),) = sources[ram].items()
            header, width, n = axis
            if width != 1:
                raise ValueError("unsupported grid axis width")
            helpers = []
            for site, target in producers:
                far, helper_width, cached = layouts[target]
                if helper_width != width:
                    raise ValueError("axis helper width differs")
                end = site + (12 if data[site + 4 : site + 8] == EXT else 8)
                helpers.append([site, target, int(far), int(cached), end])
            axes.append(
                {
                    "ram": ram,
                    "header": header,
                    "count": n,
                    "producers": helpers,
                    "axis_sha256": digest(data[header : header + n + 1]),
                }
            )
        y, x = axes
        cells = y["count"] * x["count"]
        values = site_info["data_if_selector_0_or_1"]
        if x["header"] != site_info["stride_pointer"] or x["count"] != site_info["stride"]:
            raise ValueError("stride differs from bound axis")
        if any(not allowed(v, cells) for v in values):
            raise ValueError("selected array outside calibration window")
        entries.append(
            {
                "call": call,
                "arg_start": arg_start,
                "axes": axes,
                "data": values,
                "matrix_sha256": [digest(data[v : v + cells]) for v in values],
                "node_cases": 2 * cells,
                "interior_cases": 2
                * representable_midpoints(data, y)
                * representable_midpoints(data, x),
                "edge_cases": 8,
            }
        )
        cache_groups[tuple(values)].append(
            [
                call,
                row_ram,
                col_ram,
                [(a[0], a[1]) for a in y["producers"]],
                [(a[0], a[1]) for a in x["producers"]],
            ]
        )
    stores, extra = direct_stores(data, cache_groups)
    return {
        "software": profile["software"],
        "sha256": profile["sha256"],
        "lookup": profile["lookup"],
        "producer": [selector["entry"], selector["store"] + 4, selector["source_physical"]],
        "selector": selector["selector"],
        "grids": entries,
        "direct_cache_stores": stores,
        "other_possible_stores": extra,
    }


def verify(row, folder, headless):
    args = []
    expected = []
    for grid in row["grids"]:
        arguments = [
            grid["call"],
            row["lookup"],
            grid["arg_start"],
            *grid["data"],
            row["selector"],
            *row["producer"],
        ]
        for axis in grid["axes"]:
            arguments.extend([axis["ram"], axis["header"], axis["count"], *axis["producers"][0]])
        args.append(",".join(map(str, arguments)))
        count = grid["node_cases"] + grid["interior_cases"] + grid["edge_cases"]
        expected.append((grid["call"], count))
    image = folder / (row["software"] + ".bin")
    with tempfile.TemporaryDirectory(prefix="opencalib-797-selected-") as temp:
        cmd = [
            str(headless),
            temp,
            "grids",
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
            "Probe797SelectedGrids.java",
            *args,
        ]
        run = subprocess.run(cmd, check=False, capture_output=True, text=True, timeout=240)
    log = run.stdout + run.stderr
    passed = [tuple(map(int, k)) for k in re.findall(r"SELECTED_GRID (\d+) (\d+) PASS", log)]
    if (
        run.returncode
        or "ERROR" in log
        or f"IMAGE 851968 {row['sha256']} PASS" not in log
        or "RESULT 42/42 move/PSW cases passed" not in log
        or passed != expected
    ):
        raise ValueError(
            row["software"]
            + "\n"
            + "\n".join(
                line
                for line in log.splitlines()
                if "ERROR" in line or "Exception" in line or "SELECTED_GRID" in line
            )[-2000:]
        )
    print(row["software"], sum(n for _, n in passed), flush=True)
    return dict(**row, move_psw_cases=42)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--images", type=Path, default=ROOT / "images/stock_public_797")
    parser.add_argument("--headless", type=Path)
    parser.add_argument("--jobs", type=int, default=1)
    parser.add_argument("--out", type=Path, default=OUT / "grids.json")
    parser.add_argument("software", nargs="*")
    args = parser.parse_args()
    profiles = [r for r in inventory(args.images)["profiles"] if r["indexed"]]
    if args.software:
        ids = set(args.software)
        profiles = [p for p in profiles if p["software"] in ids]
        if len(profiles) != len(ids) or args.out.resolve() == (OUT / "grids.json").resolve():
            parser.error("subset requires known indexed software IDs and separate --out")
    ref = (args.images / "B120EQ16.bin").read_bytes()
    rows = []
    for profile in profiles:
        image = args.images / (profile["software"] + ".bin")
        rows.append(bindings(profile, image.read_bytes(), ref))
    if not args.headless:
        saved = json.loads(args.out.read_text())["profiles"]
        if len(saved) != len(rows):
            raise ValueError("archived profile count differs")
        for current, archived in zip(rows, saved):
            if any(archived[key] != value for key, value in current.items()):
                raise ValueError(f"{current['software']}: archived binding differs")
        print(len(rows), "factory grid profiles match archive")
        return
    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        evidence = list(pool.map(lambda r: verify(r, args.images, args.headless), rows))
    (sla,) = (args.headless.resolve().parent.parent / "Ghidra").rglob("c166.sla")
    names = (
        "Probe797SelectedGrids.java",
        "Probe797Maps2d.java",
        "ProbeMoveFlags.java",
        "VerifyImage.java",
    )
    result = {
        "sla_sha256": digest(sla.read_bytes()),
        "java_sha256": {n: digest((SCRIPTS / n).read_bytes()) for n in names},
        "profiles": evidence,
    }
    args.out.write_text(json.dumps(result, indent=1) + "\n")


if __name__ == "__main__":
    main()
