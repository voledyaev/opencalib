"""Check known calibration ROM vector slots against non-adjacent register-pair sources."""

import argparse
import json
import re
import struct
from collections import Counter
from pathlib import Path

from audit_797_grid_axes import STARTUP, near, sha
from audit_797_s8_u8_overlaps import load
from audit_797_stored_targets import LOAD_PAIR, RETURN_PAIR
from audit_797_wrapper_axes import FOLDER, ROOT


def ordinary_slots(data, wrapper_row, indirect_row, unsigned):
    calls = set()
    slots = {}
    target_counts = Counter()

    def add(call, address, target, kind):
        pointer = struct.unpack_from("<HH", data, address)
        if pointer != (target & 0x3FFF, target >> 14):
            raise ValueError("stock calibration pointer differs")
        if address in slots and slots[address] != target:
            raise ValueError("competing calibration pointers")
        slots[address] = target
        calls.add(call)
        target_counts[kind] += 1

    for site in indirect_row["indexed"]:
        for i, target in enumerate(site["data_if_selector_0_or_1"]):
            add(site["call"], site["first_slot"] + 4 * i, target, "direct_grid")
    for wrapper in wrapper_row["wrappers"]:
        for site in wrapper["cases"]:
            if site["kind"] != "indexed":
                continue
            for i, grid in enumerate(site["grids"]):
                add(site["call"], near(site["slot_operand"] + 4 * i), grid[0], "mixed_grid")
    for site in unsigned["sites"]:
        for _, address, target in site["grids"]:
            add(site["call"], address, target, "inline_unsigned_search")
    return calls, slots, target_counts


def pair_source(code, site, slots):
    previous = code[site - 12 : site]
    tail = previous[-4:]
    if tail[0] == 0x98 and tail[2] == 0xA8 and tail[1] - 0x40 == tail[3] - 0x50:
        return "register_indirect_words"
    if tail[0] == tail[2] == 0xF0:
        return "register_moves"
    if previous.endswith(bytes.fromhex("d4500200 9840 0802")):
        return "stack_words"
    if previous[4] != 0xD4 or previous[8] != 0xD4 or previous[5] - 0x40 != previous[9] - 0x50:
        raise ValueError("unclassified pair source")
    lo, hi = (int.from_bytes(previous[k : k + 2], "little") for k in (6, 10))
    if hi != lo + 2:
        raise ValueError("indexed words are not adjacent")
    register = previous[5] & 15
    if register == 0:
        if lo != 4:
            raise ValueError("different stack layout")
        return "stack_words"
    if register != 12:
        raise ValueError("unexpected index register")
    if previous[:4] == bytes.fromhex("c0cc 5c2c"):
        # MOVBZ R12,RL6; SHL R12,#2. Exhaust the full byte domain, independent
        # of prior loop iterations. Both source words must reside in RAM.
        for i in range(256):
            for offset in (lo, hi):
                logical = (offset + (i << 2)) & 65535
                physical = near(logical)
                if logical >> 14 != 2 or not 0xF0000 <= physical <= 0xF3FFE or physical in slots:
                    raise ValueError("bounded source unexpectedly overlaps program ROM")
        return "indexed_ram_256"
    return "indexed_register_without_local_bound"


def inspect(row, indirect, unsigned, previous, images):
    data = (images / (row["software"] + ".bin")).read_bytes()
    if sha(data) != row["sha256"] or data[0x258:0x268] != STARTUP:
        raise ValueError("exact image or DPP initialization differs")
    ordinary, slots, counts = ordinary_slots(data, row, indirect, unsigned)
    (entry,) = (w["entry"] for w in row["wrappers"] if not w["cases"])
    code = data[:0xB0000]
    residual = set()
    classes = Counter()
    total = paired = 0
    for body in re.finditer(RETURN_PAIR, code):
        if body.start() % 2:
            continue
        call = struct.pack("<BBH", 0xDA, body.start() >> 16, body.start() & 0xFFFF)
        for match in re.finditer(re.escape(call), code):
            site = match.start()
            if site % 2:
                continue
            total += 1
            loads = LOAD_PAIR.fullmatch(code[site - 8 : site])
            if (
                loads
                and int.from_bytes(loads[2], "little") == int.from_bytes(loads[1], "little") + 2
            ):
                paired += 1
                continue
            residual.add(site)
            classes[pair_source(code, site, slots)] += 1
    if (total, paired, len(residual)) != (previous["callers"], previous["adjacent_loads"], 35):
        raise ValueError("original transfer inventory differs")
    if ordinary & residual:
        raise ValueError("ordinary calibration load reaches a residual site")
    pages = Counter()
    same_entry = 0
    for address in slots:
        offset, page = struct.unpack_from("<HH", data, address)
        pages[page] += 1
        same_entry += ((page << 16) | offset) == entry
    if same_entry:
        raise ValueError("data pointer words also denote the selected code entry")
    return {
        "software": row["software"],
        "sha256": row["sha256"],
        "sources": dict(sorted(classes.items())),
        "unique_ordinary_calls": len(ordinary),
        "unique_rom_slots": len(slots),
        "ordinary_slot_observations": dict(sorted(counts.items())),
        "stored_page_words": dict(sorted(pages.items())),
        "matching_calls": 0,
        "matching_code_pairs": same_entry,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--images", type=Path, default=ROOT / "images/stock_public_797")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    direct = load(FOLDER.parent / "797_indirect_map_sites/sites.json")["profiles"]
    profiles = load(FOLDER / "layouts.json")
    sources = [
        direct,
        load(FOLDER / "unsigned_vectors.json"),
        load(FOLDER / "stored_targets.json"),
    ]
    by_sha = [{r["sha256"]: r for r in rows} for rows in sources]
    expected_shas = {row["sha256"] for row in profiles}
    if any(set(index) != expected_shas for index in by_sha):
        raise ValueError("input tables cover different images")
    results = [
        inspect(row, *(rows[row["sha256"]] for rows in by_sha), args.images) for row in profiles
    ]
    output = FOLDER / "known_vector_routes.json"
    encoded = json.dumps(results, indent=2) + "\n"
    if args.write:
        output.write_text(encoded)
    elif output.read_text() != encoded:
        raise ValueError("archived inventory differs")
    print(
        "images",
        len(results),
        "classified sites",
        sum(sum(r["sources"].values()) for r in results),
        "known ROM slots",
        sum(r["unique_rom_slots"] for r in results),
    )


if __name__ == "__main__":
    main()
