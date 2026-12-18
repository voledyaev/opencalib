"""Check the factory phase-grid selection against all local flag combinations."""

import argparse
import hashlib
import itertools
import json
import re
import struct
from collections import Counter
from pathlib import Path

from audit_i444gi04_four_grids import CALL, FACTORY, FLASH, INPUTS, ROOT, derive_four_grids, offset

FLAGS = (0xFD12E, 0xFD5EA, 0xFD081, 0xFD5C3, 0xFD30D, 0xFD56C)
# Start of first conditional, common correction, bypass destination, auxiliary descriptors.
SELECTORS = (
    (0x144AE, 0x1453E, 0x14586, 0x81CDC, 0x81D0E),
    (0x1587A, 0x158EA, 0x15932, 0x81DB4, 0x81DDC),
)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def route(rom, cfg, flags, descriptors):
    pc, join, clamp, _, _ = cfg
    results = []
    for _ in range(24):
        if pc in (join, clamp):
            return results, pc
        opcode, operand = rom[pc : pc + 2]
        if opcode in (0x8A, 0x9A):
            rel, bit = struct.unpack_from("<bB", rom, pc + 2)
            key = (0xFD00 + operand * 2) * 16 + (bit >> 4)
            require(bit & 15 == 0 and key in flags, "unexpected bit address")
            pc += 4
            if flags[key] == (opcode == 0x8A):
                pc += 2 * rel
        elif opcode == 0x0D:
            pc += 2 + 2 * struct.unpack_from("<b", rom, pc + 1)[0]
        elif rom[pc : pc + 8] == bytes.fromhex("d7408003 f3fc3a13"):
            results.append("previous")
            pc += 8
        elif (opcode, operand) == (0xE6, 0xFC):
            desc = offset(struct.unpack_from("<H", rom, pc + 2)[0])
            require(
                rom[pc + 4 : pc + 26] == INPUTS + CALL + bytes.fromhex("f1c8"),
                "grid inputs, helper or result changed",
            )
            results.append(descriptors[desc])
            pc += 26
        else:
            raise ValueError(f"unrecognized instruction at {FLASH + pc:#x}")
    raise ValueError("route did not rejoin")


def expected(first, bits):
    hold, priority_a, priority_b, special, active, allowed = bits
    if hold:
        return "previous"
    if priority_a or priority_b:
        return 0x849FA
    if first and special:
        return 0x84772
    if active and allowed:
        return 0x848B6
    return 0x84C82


def all_routes(rom, descriptors):
    counts = Counter()
    for cfg in SELECTORS:
        for bits in itertools.product((False, True), repeat=len(FLAGS)):
            choice = expected(cfg == SELECTORS[0], bits)
            results, endpoint = route(rom, cfg, dict(zip(FLAGS, bits)), descriptors)
            require(results == [choice], "selector disagrees with truth table")
            require(endpoint == cfg[2 if choice == "previous" else 1], "unexpected join")
            counts[cfg[0], choice] += 1
    return counts


def check_corrections(rom):
    for _, start, end, factor, term in SELECTORS:
        block = rom[start:end]
        for index, address in ((0, factor), (28, term)):
            require(block[index : index + 2] == bytes.fromhex("e6fc"), "descriptor load")
            require(
                offset(struct.unpack_from("<H", block, index + 2)[0]) == address,
                "auxiliary descriptor changed",
            )
        require(block[4:28] == INPUTS + bytes.fromhex("dac1 2c64 c08c 88c0"), "factor")
        require(
            block[32:]
            == bytes.fromhex(
                "d7408003 c2fd0014 d7408003 c2fe1421 dac1ce62 d08c 98d0 0bdc "
                "f2f10efe bc81 d02c d0c1 001c f1c2"
            ),
            "signed correction or addition",
        )
        for addr, values in ((factor, 0x8A370), (term, 0x8A3C2)):
            nx, _, ny, _, ptr = struct.unpack_from("<BxHBxHH", rom, addr)
            require((nx, ny, offset(ptr)) == (8, 8, values), "auxiliary cells")


def derive_correction_grids(data):
    """Resolve both auxiliary tables, including duplicated descriptors in the second selector."""
    require(hashlib.sha256(data).hexdigest() == FACTORY, "requires stock I444GI04")
    check_corrections(data)
    rows = []
    helpers = (
        (
            0x1642C,
            0x16552,
            "1d8eb613f52ba5251c0c91e7eb338ac5ea1b86d4294f40f585ae770b4a041fb0",
            0x8A370,
            "u8",
            "u16",
            (0x14552, 0x158FE),
        ),
        (
            0x162CE,
            0x1642C,
            "3c73cfc44dc3fb31fb34900b97d73da36ddedb02fdc28763e91d667ba7891fef",
            0x8A3C2,
            "s8",
            "u8",
            (0x1456E, 0x1591A),
        ),
    )
    for start, end, digest, values, dtype, axis_type, callers in helpers:
        require(hashlib.sha256(data[start:end]).hexdigest() == digest, "interpolator changed")
        fields = []
        sites = []
        for call in callers:
            load = call - 20
            desc = offset(struct.unpack_from("<H", data, load + 2)[0])
            pattern = data[load : load + 4]
            occurrences = [
                m.start()
                for m in re.finditer(re.escape(pattern), data[:0x80000])
                if m.start() % 2 == 0
            ]
            require(occurrences == [load], "descriptor has another direct R12 load")
            nx, px, ny, py, pv = struct.unpack_from("<BxHBxHH", data, desc)
            require((nx, ny, offset(pv)) == (8, 8, values), "shape or cells")
            fields.append((offset(px), offset(py)))
            sites.append({"call": call + FLASH, "descriptor": desc})
        require(fields[0] == fields[1], "aliases use different axes")
        form = "H" if axis_type == "u16" else "B"
        axes = []
        for addr in fields[0]:
            nodes = list(struct.unpack_from("<8" + form, data, addr))
            require(sorted(set(nodes)) == nodes, "axis must strictly increase")
            axes.append({"addr": addr, "stock": nodes, "dtype": axis_type, "unit": ""})
        if values == 0x8A370:
            axes[1]["unit"] = "об/мин"
        cells = list(struct.unpack_from("<64" + ("b" if dtype == "s8" else "B"), data, values))
        rows.append(
            {
                "data": values,
                "shape": [8, 8],
                "dtype": dtype,
                "x": axes[0],
                "y": axes[1],
                "stock": cells,
                "sites": sites,
            }
        )
    return rows


def check_catalog_overlaps(rows, catalogue):
    for row in rows:
        for entry in catalogue["maps"] + catalogue.get("factory_maps", []):
            if entry["data"] == row["data"]:
                continue
            for new in (row["x"], row["y"], dict(row, addr=row["data"])):
                for old in [dict(entry, addr=entry["data"])] + [
                    entry[k] for k in ("x", "y") if entry.get(k)
                ]:
                    new_end = new["addr"] + len(new["stock"]) * (2 if "16" in new["dtype"] else 1)
                    old_end = old["addr"] + len(old["stock"]) * (2 if "16" in old["dtype"] else 1)
                    require(
                        max(old["addr"], new["addr"]) >= min(old_end, new_end),
                        "another catalogue entry overlaps auxiliary table",
                    )


def check_dispatch(rom):
    # Mode writers in the common dispatcher. Each store branches straight to a wrapper.
    targets = {
        0: 0x15E3C,
        1: 0x15DE8,
        2: 0x15E10,
        3: 0x15E10,
        4: 0x15E3C,
        5: 0x15DE8,
        6: 0x15E10,
        7: 0x15DE8,
        8: 0x15E10,
        9: 0x15E10,
        10: 0x15E3C,
        11: 0x15E3C,
    }
    starts = (
        0x15D20,
        0x15D46,
        0x15D64,
        0x15D70,
        0x15D8A,
        0x15DAC,
        0x15DB8,
        0x15DDE,
        0x15DFA,
        0x15E06,
        0x15E26,
        0x15E32,
    )
    page = bytes.fromhex("d7408003")
    for mode, start in enumerate(starts):
        pc = start
        if mode == 0:
            reg = 0x8E  # ZEROS
        else:
            require(rom[pc] == 0xE1 and rom[pc + 1] >> 4 == mode, "mode immediate")
            reg = 0xF0 + (rom[pc + 1] & 15)
            pc += 2
        store = page + bytes([0xF7, reg, 0xC6, 0x1C])
        require(rom[pc : pc + 8] == store, "mode byte destination")
        pc += 8
        if rom[pc] == 0x0D:
            pc += 2 + 2 * struct.unpack_from("<b", rom, pc + 1)[0]
        elif rom[pc : pc + 2] == bytes.fromhex("ea00"):
            pc = 0x10000 + struct.unpack_from("<H", rom, pc + 2)[0]
        require(pc == targets[mode], "mode route")
    for where, callee in (
        (0x15E3C, 0x1442C),
        (0x14450, 0x144AA),
        (0x15DE8, 0x157D4),
        (0x157F0, 0x15876),
        (0x15E10, 0x1416E),
    ):
        require(
            rom[where : where + 4] == bytes.fromhex("dac1") + struct.pack("<H", callee & 0xFFFF),
            "mode wrapper call",
        )


def check_x(rom):
    direct = re.compile(bytes.fromhex("d7408003 f6") + b"." + bytes.fromhex("681d"), re.DOTALL)
    sites = [m.start() + 4 for m in direct.finditer(rom[:0x80000]) if m.start() % 2 == 0]
    require(sites == [0x37F4, 0x1572C, 0x1727A, 0x3CCB4], "direct paged X stores")
    require(
        rom[0x37E4:0x37E8] == bytes.fromhex("f2f9 2c40")
        and rom[0x15724:0x15728] == bytes.fromhex("f2fd 2c40")
        and struct.unpack_from("<H", rom, 0x8002C)[0] == 2700,
        "initial X",
    )
    require(
        rom[0x1724C:0x1727E]
        == bytes.fromhex(
            "d7408003 f2f93c13 46f9ffff 3d06 f3f2fa43 4921 8d09 9a2a0530 "
            "d7408003 f2fe3c13 0d03 f0ed 0d01 f0ec d7408003 f6fe681d"
        ),
        "working X choice",
    )
    require(
        rom[0x3CCA2:0x3CCC0]
        == bytes.fromhex("f6fcc21e 9af802e0 f06c 0d01 f06e d7408003 f6f6681d d7408003 f6f6a61a"),
        "alternative X choice",
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rom", type=Path, nargs="?", default=ROOT / "images/I444GI04_stock.bin")
    rom = parser.parse_args().rom.read_bytes()
    grids = derive_four_grids(rom)
    descriptors = {site["descriptor"]: grid["data"] for grid in grids for site in grid["sites"]}
    counts = all_routes(rom, descriptors)
    auxiliaries = derive_correction_grids(rom)
    check_catalog_overlaps(auxiliaries, json.loads((ROOT / "data/maps/I444GI04.json").read_text()))
    check_dispatch(rom)
    check_x(rom)
    flipped = bytearray(rom)
    flipped[0x144E0] = 0x9A  # JB -> JNB on the first procedure's unique branch.
    try:
        all_routes(flipped, descriptors)
    except ValueError as error:
        require(str(error) == "selector disagrees with truth table", "wrong negative control")
    else:
        raise ValueError("polarity control passed")
    for (start, choice), n in counts.items():
        print(f"{start + FLASH:06X} {choice if isinstance(choice, str) else hex(choice)} {n}")
    print("128 choices, two correction paths, reversed-branch control passed")


if __name__ == "__main__":
    main()
