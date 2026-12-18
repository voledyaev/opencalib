"""Check constant ROM producers for word pairs reloaded before register-based far transfers."""

import argparse
import json
import re
import struct
from collections import Counter
from pathlib import Path

from audit_797_grid_axes import STARTUP, sha
from audit_797_wrapper_axes import FOLDER, ROOT

# PUSH R5; PUSH R4; RETS. A direct caller of this exact body supplies segment and IP.
RETURN_PAIR = bytes.fromhex("ecf5 ecf4 db00")
LOAD_PAIR = re.compile(rb"\xf2\xf4(..)\xf2\xf5(..)", re.DOTALL)
# MOV rX,#IP; MOV rY,#segment; MOV slot,rX; MOV slot+2,rY.
STORE_PAIR = re.compile(
    rb"\xe6([\xf0-\xff])(..)\xe6([\xf0-\xff])(..)\xf6\1(..)\xf6\3(..)", re.DOTALL
)


def inspect(profile, images):
    data = (images / (profile["software"] + ".bin")).read_bytes()
    if sha(data) != profile["sha256"] or data[0x258:0x268] != STARTUP:
        raise ValueError("stock SHA or startup differs")
    code = data[:0xB0000]
    (entry,) = [w["entry"] for w in profile["wrappers"] if not w["cases"]]
    producers = {}
    for m in STORE_PAIR.finditer(code):
        ip, segment, low, high = (int.from_bytes(m[i], "little") for i in (2, 4, 5, 6))
        if m.start() % 2 or m[1] == m[3] or high != low + 2 or segment > 255:
            continue
        producers.setdefault((low, high), set()).add(segment << 16 | ip)
    callers = paired = known = matches = 0
    segments = Counter()
    for body in re.finditer(RETURN_PAIR, code):
        at = body.start()
        if at % 2:
            continue
        direct = b"\xda" + bytes([at >> 16]) + struct.pack("<H", at & 65535)
        for call in re.finditer(re.escape(direct), code):
            site = call.start()
            if site % 2:
                continue
            callers += 1
            loads = LOAD_PAIR.fullmatch(code[site - 8 : site])
            if not loads:
                continue
            a, b = (int.from_bytes(x, "little") for x in loads.groups())
            if b != a + 2:
                continue
            paired += 1
            values = producers.get((a, b), set())
            known += bool(values)
            matches += entry in values
            segments.update(target >> 16 for target in values)
    return {
        "software": profile["software"],
        "sha256": profile["sha256"],
        "callers": callers,
        "adjacent_loads": paired,
        "with_literal_producer": known,
        "matching_entry": matches,
        "producer_segments": dict(sorted(segments.items())),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--images", type=Path, default=ROOT / "images/stock_public_797")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    profiles = json.loads((FOLDER / "layouts.json").read_bytes())
    results = [inspect(p, args.images) for p in profiles]
    encoded = json.dumps(results, indent=2) + "\n"
    output = FOLDER / "stored_targets.json"
    if args.write:
        output.write_text(encoded)
    elif output.read_text() != encoded:
        raise SystemExit("stored target report differs")
    for field in ("callers", "adjacent_loads", "with_literal_producer", "matching_entry"):
        print(field, sum(r[field] for r in results))


if __name__ == "__main__":
    main()
