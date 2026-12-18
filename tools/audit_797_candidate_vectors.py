"""Connect ROM pointer slots for s8/u8 descriptor candidates to normal indexed grid callers."""

import argparse
import json
import re
import struct
from pathlib import Path

from audit_797_candidate_calls import callee
from audit_797_grid_axes import STARTUP, near
from audit_797_indirect_map_sites import digest
from audit_797_s8_u8_overlaps import locations, transfer
from audit_797_wrapper_axes import FOLDER, INDEXED, ROOT, word

# Match from the index load to the next CALLS, with only reviewed coordinate loads in between.
SETUP = re.compile(INDEXED.pattern.removesuffix(b"$") + rb"\xda...", re.DOTALL)


def candidate_slots(profile, data):
    slots = {}
    for desc, *_ in profile["candidates"]:
        stored = struct.pack("<HH", desc & 0x3FFF, desc >> 14)
        for slot in locations(data, stored):
            slots[slot] = desc
    candidates = {c[0] for c in profile["candidates"]}
    reverse = []
    tagged = 0
    for page_match in re.finditer(rb"(?=([\x2c-\x2f]\x00))", data):
        at = page_match.start()
        page = data[at] << 14
        for offset in (at - 2, at + 2):
            if not 0 <= offset <= len(data) - 2:
                continue
            raw = struct.unpack_from("<H", data, offset)[0]
            dest = page + (raw & 0x3FFF)
            if dest not in candidates:
                continue
            if raw >= 0x4000:
                tagged += 1
            elif offset > at:
                reverse.append([at, dest, slots.get(offset) == dest])
    return slots, reverse, tagged


def inspect(profile, archive, reference, all_unsigned):
    data = (archive / (profile["software"] + ".bin")).read_bytes()
    if digest(data) != profile["sha256"] or data[0x258:0x268] != STARTUP:
        raise ValueError("image or DPP setup differs")
    slots, reverse, tagged = ({}, [], 0) if all_unsigned else candidate_slots(profile, data)
    controls = set()
    sites = []
    for m in SETUP.finditer(data, 0, 0xB0000):
        if m.start() % 2:
            continue
        selector, lo, hi = map(word, m.groups())
        if lo + 2 != hi:
            continue
        call = m.end() - 4
        target = transfer(data, call)
        kind, _ = callee(data, target, reference)
        grids = []
        for index in (0, 1):
            slot = near((lo + index * 4) & 0xFFFF)
            if near((hi + index * 4) & 0xFFFF) != slot + 2:
                continue
            off, page = struct.unpack_from("<HH", data, slot)
            controls.add((call, index, slot, page * 16384 + off))
            if all_unsigned and kind == "inline_unsigned_search":
                if off >= 0x4000 or not 0x2C <= page <= 0x2F:
                    raise ValueError("unexpected unsigned grid pointer")
                slots[slot] = page * 16384 + off
            if slot in slots and (not all_unsigned or kind == "inline_unsigned_search"):
                grids.append([index, slot, slots[slot]])
        if grids:
            sites.append(
                {
                    "setup": m.start(),
                    "call": call,
                    "target": target,
                    "kind": kind,
                    "selector_operand": selector,
                    "grids": grids,
                }
            )
    expected = set(map(tuple, profile["indexed_pointer_controls"]))
    if not expected <= controls:
        raise ValueError("failed to recover reviewed indexed calls")
    result = {
        "software": profile["software"],
        "sha256": profile["sha256"],
        "slots": sorted(slots.items()),
    }
    if not all_unsigned:
        result.update(reverse=reverse, tagged_matches=tagged)
    result.update(sites=sites, controls=len(expected))
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--images", type=Path, default=ROOT / "images/stock_public_797")
    parser.add_argument("--write", action="store_true")
    parser.add_argument(
        "--all-unsigned",
        action="store_true",
        help="start from every matching unsigned callee without a descriptor-shape filter",
    )
    args = parser.parse_args()
    profiles = json.loads((FOLDER / "s8_u8_overlaps.json").read_bytes())
    reference = (args.images / "B120EQ16.bin").read_bytes()
    results = [inspect(p, args.images, reference, args.all_unsigned) for p in profiles]
    payload = json.dumps(results, separators=(",", ":")) + "\n"
    output = FOLDER / ("unsigned_vectors.json" if args.all_unsigned else "candidate_vectors.json")
    if args.write:
        output.write_text(payload)
    elif output.read_text() != payload:
        raise ValueError("indexed candidate report differs")
    print("slots", sum(len(r["slots"]) for r in results))
    print(
        "bound slots", sum(len({s for t in r["sites"] for _, s, _ in t["grids"]}) for r in results)
    )
    print("calls", sum(len(r["sites"]) for r in results))


if __name__ == "__main__":
    main()
