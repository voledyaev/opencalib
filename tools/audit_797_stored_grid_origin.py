"""Check the factory representation of the far grid entry against the remaining adjacent read."""

import argparse
import json
import re
import struct
from collections import Counter
from pathlib import Path

from audit_797_grid_axes import STARTUP, near, sha
from audit_797_stored_targets import FOLDER, LOAD_PAIR, RETURN_PAIR, ROOT, STORE_PAIR


def remaining_pair(code):
    known = set()
    for m in STORE_PAIR.finditer(code):
        segment, low, high = (int.from_bytes(m[i], "little") for i in (4, 5, 6))
        if not m.start() % 2 and m[1] != m[3] and high == low + 2 and segment <= 255:
            known.add((low, high))
    residual = []
    for m in re.finditer(RETURN_PAIR, code):
        if m.start() % 2:
            continue
        call = bytes((0xDA, m.start() >> 16)) + struct.pack("<H", m.start() & 65535)
        for use in re.finditer(re.escape(call), code):
            if use.start() % 2:
                continue
            load = LOAD_PAIR.fullmatch(code[use.start() - 8 : use.start()])
            if load:
                low, high = (int.from_bytes(word, "little") for word in load.groups())
                if high == low + 2 and (low, high) not in known:
                    residual.append((low, high))
    (pair,) = residual
    return pair


def local_sources(code, low, high):
    kinds = Counter()
    for m in re.finditer(rb"\xf6[\x00-\xff]" + re.escape(struct.pack("<H", low)), code):
        pos = m.start()
        if pos % 2:
            continue
        for distance in range(4, 18, 2):
            end = pos + distance
            if code[end] != 0xF6 or code[end + 2 : end + 4] != struct.pack("<H", high):
                continue
            left, right = code[pos + 1], code[end + 1]
            if (
                distance == 4
                and left >= 0xF0
                and right >= 0xF0
                and code[pos - 4 : pos] == bytes((0xE0, left & 15, 0xE0, right & 15))
            ):
                kinds["both_zero"] += 1
                continue
            # Indexed word loads with the same EXTP page register and index
            # register consume two contiguous fields of a single record.
            if distance == 10 and left >= 0xF0 and right >= 0xF0:
                a, b = code[pos - 6 : pos], code[end - 6 : end]
                if (
                    a[:1] == b[:1] == b"\xdc"
                    and a[:3] == b[:3]
                    and a[2] == 0xD4
                    and (a[3] & 15) == (b[3] & 15)
                    and a[3] >> 4 == (left & 15)
                    and b[3] >> 4 == (right & 15)
                    and int.from_bytes(b[4:6], "little") == int.from_bytes(a[4:6], "little") + 2
                ):
                    kinds["adjacent_fields_register_page"] += 1
                    continue
            if (
                distance == 4
                and code[pos - 8 : pos] == bytes.fromhex("0844 dc55 98a4 a8b4")
                and (left, right) == (0xFA, 0xFB)
            ):
                kinds["adjacent_fields_postincrement"] += 1
                continue
            kinds["separate_construction"] += 1
    return dict(sorted(kinds.items()))


def profile(row, images, control):
    data = (images / (row["software"] + ".bin")).read_bytes()
    if sha(data) != row["sha256"] or data[0x258:0x268] != STARTUP:
        raise ValueError("factory image or original DPP setup differs")
    (entry,) = [w["entry"] for w in row["wrappers"] if not w["cases"]]
    low, high = remaining_pair(data[:0xB0000])
    factory = data[0xB0000:0xC0000]
    control_addr, control_slot = control
    if data[control_slot : control_slot + 4] != control_addr.to_bytes(4, "little"):
        raise ValueError("independent full pointer control differs")
    control_target = control_addr.to_bytes(3, "little")
    if not factory.count(control_target) or not data.count(control_target):
        raise ValueError("independent three-byte pointer control was missed")
    target = entry.to_bytes(3, "little")
    # Ignore the fourth byte entirely. This also tests encodings with a
    # nonzero padding/high segment byte, at even and odd file offsets.
    return {
        "software": row["software"],
        "sha256": row["sha256"],
        "entry": entry,
        "initial_page_selector": low >> 14,
        "initial_data_in_calibration": 0xB0000 <= near(low) < 0xC0000,
        "contiguous_target_rom": data.count(target),
        "contiguous_target_calibration": factory.count(target),
        "positive_control": [control_addr, control_slot],
        "local_source_classes": local_sources(data[:0xB0000], low, high),
    }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--images", type=Path, default=ROOT / "images/stock_public_797")
    p.add_argument("--write", action="store_true")
    args = p.parse_args()
    rows = json.loads((FOLDER / "layouts.json").read_bytes())
    bounds = json.loads((FOLDER / "segment_boundaries.json").read_bytes())["profiles"]
    controls = {r["sha256"]: r["pointer_entries"][0] for r in bounds}
    result = [profile(r, args.images, controls[r["sha256"]]) for r in rows]
    path = FOLDER / "stored_grid_origin.json"
    if args.write:
        path.write_text(json.dumps(result, separators=(",", ":")) + "\n")
    elif result != json.loads(path.read_bytes()):
        raise SystemExit("factory origin evidence differs")
    print(
        "factory profiles",
        len(result),
        "images with contiguous target",
        sum(bool(r["contiguous_target_rom"]) for r in result),
    )


if __name__ == "__main__":
    main()
