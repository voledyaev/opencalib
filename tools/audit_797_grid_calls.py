"""Enumerate aligned direct lookup patterns and classify evidence for additional 797 grids."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import struct

ROOT = Path(__file__).resolve().parents[1]
FOLDER = ROOT / "data/re/797_maps_2d"


def sha(b):
    return hashlib.sha256(b).hexdigest()


def far(data, at):
    offset, page = struct.unpack_from("<H2xH", data, at)
    if offset < 0x4000 and 0x2c <= page <= 0x2f:
        return (page << 14) + offset


def audit(data, ref):
    if len(data) != 0xd0000 or sha(data) != ref["source_sha256"]:
        raise ValueError("factory image differs")
    target = ref["lookup_helper"]
    if sha(data[target:target + 116]) != ref["lookup_helper_sha256"]:
        raise ValueError("lookup helper differs")
    pattern = struct.pack("<BBH", 0xda, target >> 16, target & 65535)
    base = ref["consumer"]
    original = data[base:base + 40]
    totals = Counter()
    literal_values = set()
    shared = []
    pos = data.find(pattern, 0, 0xb0000)
    while pos >= 0:
        call = pos
        pos = data.find(pattern, pos + 1, 0xb0000)
        if call & 1:
            continue
        totals["aligned_calls"] += 1
        start = call - 36
        c = data[start:call + 4]
        if len(c) != 40 or any(c[n:n + 2] != op for n, op in
                zip((20, 24, 28, 32), (b"\xe6\xfc", b"\xe6\xfd", b"\xe6\xfe", b"\xe6\xff"))):
            continue
        values, stride = far(c, 22), far(c, 30)
        if values is None or stride is None:
            continue
        totals["literal_pairs"] += 1
        literal_values.add(values)
        if c[:22] == original[:22] and c[24:26] == original[24:26] and c[28:] == original[28:]:
            shared.append((start, values))
    stock = ref["values"]
    if len(shared) != 2 or (base, stock) not in shared:
        raise ValueError("expected the known consumer and one shared-axis consumer")
    (start, values), = [item for item in shared if item != (base, stock)]
    if not (0xb0000 <= values and values + 192 == stock <= 0xb7800
            and (values & 0x3fff) + 192 <= 0x4000 and data[values:stock] != data[stock:stock + 192]):
        raise ValueError("second array bounds, independence or contents differ")
    return dict(software=ref["software"], image_sha256=sha(data), **totals,
                distinct_literal_values=len(literal_values), consumer=start, values=values,
                consumer_sha256=sha(data[start:start + 40]), values_sha256=sha(data[values:stock]))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--images", type=Path, default=ROOT / "images/stock_public_797")
    parser.add_argument("--write", action="store_true", help="write the reviewed sibling inventory")
    args = parser.parse_args()
    refs = json.loads((FOLDER / "layout_manifest.json").read_bytes())["profiles"]
    result = [audit((args.images / (r["software"] + ".bin")).read_bytes(), r) for r in refs]
    text = json.dumps(result, indent=1) + "\n"
    path = FOLDER / "shared_axes.json"
    if args.write:
        path.write_text(text)
    elif path.read_text() != text:
        raise SystemExit("reviewed inventory differs")
    for k in ("aligned_calls", "literal_pairs", "distinct_literal_values"):
        print(k, sum(r[k] for r in result))
    print("additional distinct matrices", len(result))


if __name__ == "__main__":
    main()
