"""Cross-check the five unclassified segment words against local paths and homologous code or data."""

import argparse
import json
import re
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from audit_797_wrapper_relatives import transfers
from verify_797_segment_boundaries import FOLDER, ROOT, indexed, trace


def motif(*groups):
    return re.compile(b"..".join(re.escape(bytes.fromhex(p)) for p in groups), re.DOTALL)


COMPARE = motif("8890 0ef9 c2f4", "6842 2d0c f3f8", "43f8", "8d0d")
BRANCH = motif("9d07 07f2 0800 f7f2", "2941 f7f4", "43f4", "ea90", "c2f1", "5c32 0012")


def profile(row, inventory, sources, images, headless):
    data = (images / (row["software"] + ".bin")).read_bytes()
    segment = row["entry"] & ~65535
    (cmp,) = [
        m.start() for m in COMPARE.finditer(data, segment, segment + 65536) if not m.start() % 2
    ]
    branches = [
        m.start() for m in BRANCH.finditer(data, segment, segment + 65536) if not m.start() % 2
    ]
    if len(branches) != 4 or data[cmp - 8 : cmp] != bytes.fromhex("9860 9870 9890 db00"):
        raise ValueError("different local prologue/control boundary")
    targets = {cmp + 18: cmp, **{b + 22: b for b in branches}}
    unresolved = [p[0] for p in inventory["points"] if p[2] == "unknown"]
    pair = data[0x2000C:0x20014]
    if int.from_bytes(pair[:4], "little") ^ int.from_bytes(pair[4:], "little") != 0xFFFFFFFF:
        raise ValueError("prefix words are not complements")
    after = [a for a in transfers(data, 0x20014, 0, 0xB0000) if data[a] == 0xDA]
    if not after:
        raise ValueError("no far call immediately beyond prefix")
    if any(at not in targets and at != 0x20012 for at in unresolved):
        raise ValueError("new unexplained location")
    points = trace(row, sources, images, headless, targets)["points"]
    direct = [[p[0], p[2], next((v[1] for v in p[4:] if v[1] >= 0), None)] for p in points]
    result = {
        "software": row["software"],
        "sha256": row["sha256"],
        "prefix_pair": pair.hex(),
        "call_past_prefix": after,
        "compare": cmp,
        "branches": branches,
        "rooted_operands": direct,
    }
    local = {a: targets[a] for a in unresolved if a in targets}
    if local:
        points = trace(row, sources, images, headless, local, local.values())["points"]
        if any(p[2] != "operand" or p[4][1] != local[p[0]] for p in points):
            raise ValueError("not an operand on the local normal path")
        result["local_operands"] = [[p[0], local[p[0]]] for p in points]
    if 0x20012 in unresolved:
        result["prefix_inbound"] = transfers(data, 0x20012, 0, 0xB0000)
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--headless", type=Path, required=True)
    p.add_argument("--images", type=Path, default=ROOT / "images/stock_public_797")
    p.add_argument("--jobs", type=int, default=3)
    p.add_argument("--write", action="store_true")
    args = p.parse_args()
    roots = indexed("previous_grid")
    inventory = indexed("segment_boundaries")
    sources = [indexed(n) for n in ("layouts", "references", "inline_slots", "word_consumers")]
    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        rows = list(
            pool.map(
                lambda r: profile(r, inventory[r["sha256"]], sources, args.images, args.headless),
                roots.values(),
            )
        )
    path = FOLDER / "residual_context.json"
    if args.write:
        path.write_text(json.dumps(rows, separators=(",", ":")) + "\n")
    elif rows != json.loads(path.read_bytes()):
        raise SystemExit("residual context differs")
    print("resolved local contexts", sum(len(r.get("local_operands", [])) for r in rows))


if __name__ == "__main__":
    main()
