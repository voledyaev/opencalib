"""Search preceding code for uses of already measured calibration slots in register/stack transfers."""

import argparse
import json
import re
import struct
from collections import Counter
from pathlib import Path

from audit_797_known_vector_routes import (
    FOLDER,
    LOAD_PAIR,
    RETURN_PAIR,
    ROOT,
    STARTUP,
    load,
    near,
    ordinary_slots,
    pair_source,
    sha,
)

WINDOW = 128


def classes(data, slots):
    for body in re.finditer(RETURN_PAIR, data):
        if body.start() % 2:
            continue
        call = struct.pack("<BBH", 0xDA, body.start() >> 16, body.start() & 65535)
        for m in re.finditer(re.escape(call), data):
            pc = m.start()
            if pc % 2:
                continue
            paired = LOAD_PAIR.fullmatch(data[pc - 8 : pc])
            if (
                paired
                and int.from_bytes(paired[2], "little") == int.from_bytes(paired[1], "little") + 2
            ):
                continue
            kind = pair_source(data, pc, slots)
            if kind in {"register_moves", "stack_words"}:
                yield pc, kind


def operands(data, call):
    # Use every aligned start, including offcuts: an empty result is conservative.
    for pc in range(max(0, call - WINDOW), call - 3, 2):
        op, reg, operand = struct.unpack_from("<BBH", data, pc)
        if (op in (0xE6, 0xF2) and reg >> 4 == 15) or op == 0xD4:
            yield pc, op, reg, operand


def inspect(layout, direct, unsigned, previous, args):
    image = (args.images / (layout["software"] + ".bin")).read_bytes()
    if sha(image) != layout["sha256"] or image[0x258:0x268] != STARTUP:
        raise ValueError("factory image or startup DPP differs")
    calls, slots, _ = ordinary_slots(image, layout, direct, unsigned)
    code = image[:0xB0000]
    halves = {slot + offset for slot in slots for offset in (0, 2)}
    offsets = {a & 0x3FFF for a in halves}
    pages = {a >> 14 for a in halves}
    counts = Counter()
    witnesses = {}
    control_slots = set()
    for call in calls:
        valid = False
        matches = {pc: (o, r, v) for pc, o, r, v in operands(code, call)}
        for pc, (op, reg, value) in matches.items():
            nextop, nextreg, nextvalue = matches.get(pc + 4, (0, 0, 0))
            if (
                op != 0xD4
                or nextop != 0xD4
                or (reg & 15) != (nextreg & 15)
                or nextvalue != value + 2
            ):
                continue
            addr = near(value)
            if addr in slots and addr + 4 in slots:
                valid = True
                control_slots.update([addr, addr + 4])
        if not valid:
            raise ValueError("known indexed vector window missed")
    for pc, kind in classes(code, slots):
        counts[kind] += 1
        word_inputs = list(operands(code, pc))
        page_literals = {v for _, op, _, v in word_inputs if op == 0xE6 and v in pages}
        for start in range(max(0, pc - WINDOW), pc - 3, 2):
            op, spec, value = struct.unpack_from("<BBH", code, start)
            if op == 0xD7 and (spec & 0xC0) == 0x40:
                page_literals.add(value & 0x3FF)
        for at, op, reg, value in word_inputs:
            if (value & 0x3FFF) not in offsets:
                continue
            if near(value) in halves:
                raise ValueError("new near calibration slot reference")
            key = (at, op, reg, value)
            if key not in witnesses:
                selected_pages = sorted({a >> 14 for a in halves if a & 0x3FFF == value & 0x3FFF})
                witnesses[key] = [at, code[at : at + 20].hex(), selected_pages, 0, 0]
            witnesses[key][3] += 1
            witnesses[key][4] += int(bool(page_literals.intersection(witnesses[key][2])))
    if any(counts[k] != previous["sources"][k] for k in ("register_moves", "stack_words")):
        raise ValueError("register/stack inventory differs")
    if control_slots != set(slots):
        raise ValueError("positive controls missed a known slot")
    return {
        "software": layout["software"],
        "sha256": layout["sha256"],
        "windows": dict(counts),
        "positive_calls": len(calls),
        "positive_slots": len(control_slots),
        "offset_only": list(witnesses.values()),
    }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--images", type=Path, default=ROOT / "images/stock_public_797")
    p.add_argument("--write", action="store_true")
    args = p.parse_args()
    rows = load(FOLDER / "layouts.json")
    indexes = [
        {r["sha256"]: r for r in records}
        for records in (
            load(FOLDER.parent / "797_indirect_map_sites/sites.json")["profiles"],
            load(FOLDER / "unsigned_vectors.json"),
            load(FOLDER / "known_vector_routes.json"),
        )
    ]
    results = [inspect(row, *(i[row["sha256"]] for i in indexes), args) for row in rows]
    path = FOLDER / "prior_vector_loads.json"
    if args.write:
        path.write_text(json.dumps(results, separators=(",", ":")) + "\n")
    elif load(path) != results:
        raise SystemExit("reviewed prior slot source inventory differs")
    print(
        "controls",
        sum(r["positive_calls"] for r in results),
        sum(r["positive_slots"] for r in results),
        "offset-only window matches",
        sum(w[3] for r in results for w in r["offset_only"]),
    )


if __name__ == "__main__":
    main()
