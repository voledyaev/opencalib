"""Classify immediate base producers at the audited postincrement calibration-pointer controls."""

import argparse
import json
import re
import struct
from collections import Counter
from pathlib import Path

from audit_797_grid_axes import STARTUP, near, sha
from audit_797_known_vector_routes import ordinary_slots
from audit_797_s8_u8_overlaps import load
from audit_797_stored_targets import RETURN_PAIR, STORE_PAIR
from audit_797_wrapper_axes import FOLDER, ROOT


def suffix(pattern):
    # Uppercase words name the RAM operands; all other words match literal ROM
    # instructions. Only aligned windows ending at the two reviewed loads qualify.
    chunks = []
    names = set()
    for token in pattern.split():
        if token in {"BASE", "PAGE", "OTHER", "INDEX"}:
            chunks.append(
                b"(?P=" + token.encode() + b")"
                if token in names
                else b"(?P<" + token.encode() + b">..)"
            )
            names.add(token)
        else:
            chunks.append(re.escape(bytes.fromhex(token)))
    return re.compile(b"".join(chunks) + b"$", re.DOTALL)


NEAR = [
    suffix("f2f4 BASE e045 04f5 BASE f0a4 984a a85a"),
    suffix("f2f5 BASE e042 04f2 BASE f6f5 OTHER 6688ff0f f0a5 984a a85a"),
    suffix("f2f4 BASE d4540400 04f5 OTHER e065 04f5 BASE f0a4 984a a85a"),
]
INDEXED = [
    suffix("f2f4 INDEX 5c24 f2f5 OTHER f025 5c32 0025 5c12 0042 f2f2 BASE 0822 0024 9842 a852"),
    suffix("f048 5c24 f059 5c35 0059 5c15 0045 f2f5 BASE 0852 0054 f0a5 984a a85a"),
]
FAR = [
    suffix("f2fc BASE f2fd PAGE 06fc1a00 c2fe INDEX f0fe 5c4f 20fe 5c1f 00cf dc5d 984c a85c"),
    suffix("f2fd BASE f2fe PAGE 08d4 c2f3 INDEX 5c33 00d3 dc5e 984d a85d"),
    suffix("f2fd BASE f2ff PAGE 00d7 dc5f 984d a85d"),
    suffix("f2f7 BASE f2fd PAGE dc5d 9847 a857"),
]


def register_loads(code):
    for body in re.finditer(RETURN_PAIR, code):
        if body.start() % 2:
            continue
        call = struct.pack("<BBH", 0xDA, body.start() >> 16, body.start() & 65535)
        for match in re.finditer(re.escape(call), code):
            site = match.start()
            tail = code[site - 4 : site]
            if (
                site % 2 == 0
                and tail[::2] == bytes.fromhex("98a8")
                and tail[1] - 0x40 == tail[3] - 0x50
            ):
                yield site


def memory_operand(match, key):
    word = int.from_bytes(match[key], "little")
    physical = near(word)
    if not (0xE000 <= physical < 0xF000 or 0xF0000 <= physical <= 0xF3FFE):
        raise ValueError("source moved outside the reviewed data ranges")
    return word


def classify(row, indirect, unsigned, images):
    data = (images / (row["software"] + ".bin")).read_bytes()
    if sha(data) != row["sha256"] or data[0x258:0x268] != STARTUP:
        raise ValueError("image SHA or startup DPP changed")
    _, slots, _ = ordinary_slots(data, row, indirect, unsigned)
    code = data[:0xB0000]
    groups = Counter()
    near_bases = set()
    far_pairs = Counter()
    for site in register_loads(code):
        window = code[site - 40 : site]
        matches = [
            (kind, m)
            for kind, patterns in (("near", NEAR), ("near_index", INDEXED), ("far", FAR))
            for pattern in patterns
            if (m := pattern.search(window)) and m.start() % 2 == 0
        ]
        if len(matches) != 1:
            raise ValueError(f"{row['software']}: unclassified local base")
        kind, m = matches[0]
        base = memory_operand(m, "BASE")
        if kind == "near_index":
            near_bases.add(base)
        if kind == "far":
            page = memory_operand(m, "PAGE")
            if page != base + 2:
                raise ValueError("source offset/page operands no longer adjacent")
            far_pairs[base, page] += 1
        groups[kind] += 1
    if groups != {"near": 5, "near_index": 9, "far": 5} or len(near_bases) != 1:
        raise ValueError("postincrement population changed")

    # The nine related near sites perform indexed lookup from the same RAM word.
    # Match adjacent MOV-immediate / MOV-to-that-word with the same register.
    (base,) = near_bases
    immediate = re.compile(
        rb"\xe6([\xf0-\xff])(..)\xf6\1" + re.escape(struct.pack("<H", base)), re.DOTALL
    )
    near_literals = {
        near(int.from_bytes(m[2], "little")) for m in immediate.finditer(code) if m.start() % 2 == 0
    }
    if not near_literals or not all(0xB0000 <= x < 0xC0000 for x in near_literals):
        raise ValueError("indexed base has another literal source")
    # Test offset/page stores only for pairs actually reloaded by the five far
    # slices. These are candidate definitions, not a proof of reaching values.
    possible_pages = {pair: set() for pair in far_pairs}
    far_literals = set()
    for m in STORE_PAIR.finditer(code):
        offset, page, lo, hi = (int.from_bytes(m[k], "little") for k in (2, 4, 5, 6))
        if m.start() % 2 == 0 and m[1] != m[3] and (lo, hi) in possible_pages:
            possible_pages[lo, hi].add(page)
            far_literals.add(((page & 0x3ff) << 14) | (offset & 0x3fff))
    if not all(possible_pages.values()):
        raise ValueError("unclassified far pointer definition")
    overlap = {address for address in near_literals | far_literals if address in slots}
    first_slot = {address + 2 for address in near_literals if address + 2 in slots}
    return {
        "software": row["software"],
        "sha256": row["sha256"],
        "local_sources": dict(groups),
        "known_calibration_slots": len(slots),
        "near_literal_bases": len(near_literals),
        "far_sites_with_calibration_page_store": sum(
            n for pair, n in far_pairs.items() if possible_pages[pair] & set(range(0x2C, 0x30))
        ),
        "far_sites_with_only_other_page_stores": sum(
            n for pair, n in far_pairs.items() if not possible_pages[pair] & set(range(0x2C, 0x30))
        ),
        "literal_base_matches_slot": len(overlap),
        "near_zero_index_matches_slot": len(first_slot),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--images", type=Path, default=ROOT / "images/stock_public_797")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    direct = {
        r["sha256"]: r
        for r in load(FOLDER.parent / "797_indirect_map_sites/sites.json")["profiles"]
    }
    unsigned = {r["sha256"]: r for r in load(FOLDER / "unsigned_vectors.json")}
    records = [
        classify(r, direct[r["sha256"]], unsigned[r["sha256"]], args.images)
        for r in load(FOLDER / "layouts.json")
    ]
    output = FOLDER / "indirect_grid_bases.json"
    encoded = json.dumps(records, indent=2) + "\n"
    if args.write:
        output.write_text(encoded)
    elif output.read_text() != encoded:
        raise ValueError("indirect base evidence differs")
    for key in (
        "far_sites_with_calibration_page_store",
        "literal_base_matches_slot",
        "near_zero_index_matches_slot",
    ):
        print(key, sum(r[key] for r in records))


if __name__ == "__main__":
    main()
