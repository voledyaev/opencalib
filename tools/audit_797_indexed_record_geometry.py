"""Check only the normal record-index producer and its data geometry on the 42 factory images."""

import argparse
import json
import re
from pathlib import Path

from audit_797_grid_axes import STARTUP, near, sha
from audit_797_known_vector_routes import RETURN_PAIR, ordinary_slots, pair_source
from audit_797_s8_u8_overlaps import load
from audit_797_wrapper_axes import FOLDER, ROOT

# MOVBZ R12,RL6; MOV R14,R12; SHL R12,#2; ADD R12,R14; SHL R12,#1.
STRIDE = bytes.fromhex("c0cc f0ec 5c2c 00ce 5c1c")


def word(data, at):
    return int.from_bytes(data[at : at + 2], "little")


def profile(row, indirect, unsigned, former, images):
    data = (images / (row["software"] + ".bin")).read_bytes()
    if sha(data) != row["sha256"] or data[0x258:0x268] != STARTUP:
        raise ValueError("factory image or DPP differs")
    code = data[:0xB0000]
    _, slots, _ = ordinary_slots(data, row, indirect, unsigned)
    producers = []
    for m in re.finditer(re.escape(STRIDE), code):
        at = m.start()
        call = at + 76
        if at % 2 or code[call] != 0xDA:
            continue
        dest = code[call + 1] << 16 | word(code, call + 2)
        if code[dest : dest + len(RETURN_PAIR)] != RETURN_PAIR:
            continue
        if pair_source(code, call, slots) == "indexed_register_without_local_bound":
            producers.append(at)
    (producer,) = producers
    if former["sources"]["indexed_register_without_local_bound"] != 1:
        raise ValueError("known inventory changed")
    call = producer + 76
    # Test of the loop index, followed by the zero-flag test and the direct
    # back-edge into this exact multiplication block.
    if code[producer - 8 : producer - 2] != bytes.fromhex("e00d e10c ea00"):
        raise ValueError("unexpected loop initialization")
    guard = (producer & ~65535) + word(code, producer - 2)
    if (
        code[guard : guard + 2] != bytes.fromhex("43fc")
        or code[guard + 4 : guard + 10] != bytes.fromhex("9d03 48d0 ea20")
        or word(code, guard + 10) != (producer & 65535)
    ):
        raise ValueError("normal record-index guard differs")
    count = word(code, guard + 2)
    first = word(code, call - 6)
    if (
        code[producer + 10 : producer + 12] != bytes.fromhex("f42c")
        or code[producer + 22 : producer + 24] != bytes.fromhex("f42c")
        or [word(code, a) - first for a in (producer + 12, producer + 24, call - 6, call - 2)]
        != [7, 4, 0, 2]
        or count != first - 6
        or code[call - 26 : call - 24] != bytes.fromhex("9c0e")
    ):
        raise ValueError("record byte/word geometry differs")
    allowed = {i for n in range(256) for i in range(n)}
    if (min(allowed), max(allowed), len(allowed)) != (0, 254, 255):
        raise ValueError("incorrect unsigned-byte domain")
    all_bytes = set()
    for i in allowed:
        scaled = (((i << 2) + i) << 1) & 65535
        if scaled != 10 * i:
            raise ValueError("stride wraps")
        for field in (0, 1, 2, 3, 4, 7):
            logical = first + scaled + field
            if logical > 65535 or logical >> 14 != 2:
                raise ValueError("record leaves startup RAM DPP")
            all_bytes.add(near(logical))
    rom_bytes = {a + j for a in slots for j in range(4)}
    if rom_bytes & all_bytes or near(count) in rom_bytes:
        raise ValueError("normal producer overlaps reviewed ROM slots")
    return {
        "software": row["software"],
        "sha256": row["sha256"],
        "stride": 10,
        "word_fields": [0, 2],
        "byte_fields": [4, 7],
        "count_delta": -6,
        "max_index_from_guard": max(allowed),
        "tested_field_bytes": len(all_bytes),
        "data_page": near(first) >> 14,
        "known_slots": len(slots),
        "shared_bytes": 0,
        "intervening_indirect_branch": True,
    }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--images", type=Path, default=ROOT / "images/stock_public_797")
    p.add_argument("--write", action="store_true")
    args = p.parse_args()
    profiles = load(FOLDER / "layouts.json")
    inputs = [
        load(FOLDER.parent / "797_indirect_map_sites/sites.json")["profiles"],
        load(FOLDER / "unsigned_vectors.json"),
        load(FOLDER / "known_vector_routes.json"),
    ]
    indexes = [{r["sha256"]: r for r in rows} for rows in inputs]
    rows = [profile(r, *(ix[r["sha256"]] for ix in indexes), args.images) for r in profiles]
    path = FOLDER / "indexed_record_geometry.json"
    if args.write:
        path.write_text(json.dumps(rows, separators=(",", ":")) + "\n")
    elif rows != load(path):
        raise SystemExit("record geometry differs")
    print(
        "factory profiles",
        len(rows),
        "reference ROM slots",
        sum(r["known_slots"] for r in rows),
        "overlapping bytes",
        sum(r["shared_bytes"] for r in rows),
    )


if __name__ == "__main__":
    main()
