"""Check the two candidate ROM bases against stock record boundaries and calibration slots."""

import argparse
import json
import re
import struct

from audit_797_grid_axes import STARTUP, near, sha
from audit_797_indirect_grid_bases import INDEXED, register_loads
from audit_797_known_vector_routes import ordinary_slots
from audit_797_s8_u8_overlaps import load
from audit_797_wrapper_axes import FOLDER, ROOT

RECORD = struct.Struct("<9H")


def inspect(row, direct, unsigned):
    sw = row["software"]
    data = (ROOT / "images/stock_public_797" / (sw + ".bin")).read_bytes()
    if sha(data) != row["sha256"] or data[0x258:0x268] != STARTUP:
        raise ValueError(f"{sw}: stock identity or DPP changed")
    code = data[:0xB0000]
    cells = []
    for site in register_loads(code):
        for pattern in INDEXED:
            match = pattern.search(code[site - 40 : site])
            if match and match.start() % 2 == 0:
                cells.append(match["BASE"])
    if len(cells) != 9 or len(set(cells)) != 1:
        raise ValueError(f"{sw}: indexed sites differ")
    stores = re.compile(rb"\xe6([\xf0-\xff])(..)\xf6\1" + re.escape(cells[0]), re.DOTALL)
    bases = sorted(
        {near(int.from_bytes(m[2], "little")) for m in stores.finditer(code) if m.start() % 2 == 0}
    )
    if len(bases) != 2 or bases[1] - bases[0] != 5 * RECORD.size:
        raise ValueError(f"{sw}: candidate base distance differs")
    _, slots, _ = ordinary_slots(data, row, direct, unsigned)
    known = set(slots) | set(slots.values())
    offsets = set()
    blocks = []
    for base in bases:
        records = []
        for i, tag in enumerate((2, 2, 2, 2, 3)):
            address = base + i * RECORD.size
            words = RECORD.unpack_from(data, address)
            if words[0] != tag or words[2::2] != (10,) * 4:
                raise ValueError(f"{sw}: record differs at {address:X}")
            records.append(list(zip(words[1::2], words[2::2])))
            for j, offset in enumerate(words[1::2]):
                slot = address + 2 + 4 * j
                if slot in known or offset % 2 or offset <= 0x3FFF:
                    raise ValueError(f"{sw}: slot overlaps or offset encoding differs")
                if (10 << 16 | offset) in known:
                    raise ValueError(f"{sw}: segment/offset matches calibration data")
                offsets.add(offset)
        blocks.append(records)
    for address in (bases[0] - RECORD.size, bases[1] + 5 * RECORD.size):
        words = RECORD.unpack_from(data, address)
        if words[0] in (2, 3) and words[2::2] == (10,) * 4:
            raise ValueError(f"{sw}: adjoining record also matches")
    print(f"{sw} {bases[0]:05X} {bases[1]:05X} offsets {min(offsets):04X}..{max(offsets):04X}")
    # Compare the actual two-word values for the same row and column in both blocks.
    # A choice of base can change the address even where both words are identical.
    first, second = blocks
    different = [[i, j] for i in range(5) for j in range(4) if first[i][j] != second[i][j]]
    return {
        "software": sw,
        "sha256": row["sha256"],
        "bases": bases,
        "equal": 20 - len(different),
        "different": different,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="record the stock block comparison")
    args = parser.parse_args()
    direct = {
        r["sha256"]: r
        for r in load(FOLDER.parent / "797_indirect_map_sites/sites.json")["profiles"]
    }
    unsigned = {r["sha256"]: r for r in load(FOLDER / "unsigned_vectors.json")}
    rows = load(FOLDER / "layouts.json")
    comparisons = []
    for row in rows:
        digest = row["sha256"]
        comparisons.append(inspect(row, direct[digest], unsigned[digest]))
    output = FOLDER / "record_pair_comparison.json"
    if args.write:
        output.write_text(json.dumps(comparisons, separators=(",", ":")) + "\n")
    elif load(output) != comparisons:
        raise ValueError("paired factory values differ from the reviewed comparison")
    print(f"{len(rows)} images, {len(rows) * 10} records, {len(rows) * 40} pairs")


if __name__ == "__main__":
    main()
