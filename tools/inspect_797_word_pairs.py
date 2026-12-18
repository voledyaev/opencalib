"""Compare the two verified signed-word grids in stock 797 ROMs, or print one pair."""

import argparse
import json
import struct
from collections import defaultdict
from pathlib import Path

from audit_797_indirect_map_sites import ROOT, digest
from audit_797_wrapper_axes import FOLDER


def read_grid(data, grid):
    desc, rows, cols, row_at, row_width, col_at, col_width, cells = grid
    if (rows, cols, row_width, col_width) != (8, 6, 2, 1):
        raise ValueError(f"unexpected geometry at {desc:#x}")
    row_axis = struct.unpack_from(f"<{rows}h", data, row_at)
    col_axis = struct.unpack_from(f"<{cols}B", data, col_at)
    values = struct.unpack_from(f"<{rows * cols}h", data, cells)
    return row_axis, col_axis, values


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--images", type=Path, default=ROOT / "images/stock_public_797")
    parser.add_argument("--software", help="print raw signed words for one stock software ID")
    args = parser.parse_args()
    profiles = json.loads((FOLDER / "relatives.json").read_bytes())["matches"]
    if args.software:
        profiles = [r for r in profiles if r["software"] == args.software]
        if not profiles:
            parser.error("unknown software ID")
    groups = defaultdict(list)
    for row in profiles:
        software = row["software"]
        data = (args.images / f"{software}.bin").read_bytes()
        if digest(data) != row["sha256"]:
            raise ValueError(f"{software}: stock SHA-256 differs")
        (wrapper,) = row["signed_word_wrappers"]
        first, second = sorted(wrapper["callers"], key=lambda caller: caller["call"])
        pair = []
        for caller in (first, second):
            (grid,) = caller["grids"]
            y, x, values = read_grid(data, grid)
            pair.append((y, x, values))
            if args.software:
                print(
                    f"{software}  call={row['base'] + caller['call']:#x}  descriptor={row['base'] + grid[0]:#x}"
                )
                print("row/col", *x, sep="\t")
                for i, point in enumerate(y):
                    print(point, *values[i * len(x) : (i + 1) * len(x)], sep="\t")
        groups[tuple(pair)].append(software)
    if args.software:
        return
    print("| Образы с одинаковой парой | Оси строк совпадают | Первая, min…max | Вторая, min…max |")
    print("|---|---|---:|---:|")
    for (lower, upper), ids in sorted(groups.items(), key=lambda item: min(item[1])):
        if lower[1] != tuple(range(6)) or upper[1] != lower[1]:
            raise ValueError(f"{ids}: column axis differs")
        equal = "да" if lower[0] == upper[0] else "нет"
        print(
            f"| {', '.join(sorted(ids))} | {equal} | {min(lower[2])}…{max(lower[2])} | {min(upper[2])}…{max(upper[2])} |"
        )


if __name__ == "__main__":
    main()
