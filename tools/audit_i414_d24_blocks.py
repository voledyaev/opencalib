"""Compare the startup word-block loops with the actual shared-grid result on 120 ROMs."""
import argparse
import csv
from collections import Counter
from pathlib import Path

from audit_m74_seventh import BODY_SHA256, GRID, ROOT, digest, grid_store, shared_grids
from derive_misfire_params import Img


def u16(data, at):
    return int.from_bytes(data[at:at + 2], "little")


def require(condition, hint):
    if not condition:
        raise ValueError(hint)


def unique(data, sequence):
    start = data.find(sequence, 0, 0x80000)
    require(start >= 0 and start % 2 == 0 and data.find(sequence, start + 1, 0x80000) < 0,
            "missing or ambiguous loop")
    return start


def check_window(page, offset, words, result):
    begin = (page << 14) | offset
    end = begin + 2 * words
    require(offset + 2 * words <= 0x4000, "word copy wraps page")
    require(not begin <= result < end, "block intersects grid result")
    return begin, end


def prototype(rom):
    require(digest(rom[0x85d4c:0x85e4c]) == GRID, "prototype matrix")
    require(rom[0xd19e:0xd1aa] == bytes.fromhex("dac4c874 d7408003 f7f4240d"), "prototype output")
    source = 0xe00d24
    # Each CMPI1 compares the old word, then increments it.
    prefix = bytes.fromhex("e6fb0030 5e7d d7500200 f6077a3a f6067c3a e6fc8003 e004 "
                           "dc4c a8db fefd dc4c b8db 08b2 86f4")
    mask = unique(rom, prefix) + len(prefix)
    copy = unique(rom, bytes.fromhex("e6fb0030 e6fc8003 e6fd381f e6fe0300 e004 "
                                     "dc4c 985b dc4e b85d 08d2 86f4")) + 28
    require(rom[mask+2:mask+4] == bytes.fromhex("8df7"), "mask backedge")
    require(rom[copy:copy+2] == bytes.fromhex("86f4") and rom[copy+4:copy+6] == bytes.fromhex("8df8"),
            "copy backedge")
    words = u16(rom, mask) + 1
    require(words == u16(rom, copy + 2) + 1 == 63, "prototype word count")
    check_window(0x380, 0x3000, words, source)
    check_window(3, 0x1f38, words, source)
    return 0xd24


def serial(rom, result):
    mask = bytes.fromhex("e10c e6fc0030 c0c8 5c18 00c8 e6fd8003 "
                         "dc4d a88c fef8 dc4d b88c 09c1 47fc")
    limit = unique(rom, mask) + len(mask)
    words = u16(rom, limit)
    require(rom[limit + 2:limit + 4] == bytes.fromhex("8df0"), "mask backedge")
    # The index uses the old counter; the CMPB compares the incremented one.
    load = bytes.fromhex("e10c c0cc 5c1c 09c1 d7408003 d48c0030 d740")
    field = unique(rom, load) + len(load)
    require(0 < field - limit < 0x180 and rom[field+2:field+4] == bytes.fromhex("c48c"),
            "copy operand")
    require(rom[field+6:field+8] == bytes.fromhex("47fc") and u16(rom, field+8) == words
            and rom[field+10:field+12] == bytes.fromhex("8df2"), "copy counter/backedge")
    check_window(0x380, 0x3000, words, result)
    destination, _ = check_window(u16(rom, field), u16(rom, field+4), words, result)
    return words, destination


def controls():
    for result, overlaps in [(0xe02fff, False), (0xe03000, True), (0xe0307d, True), (0xe0307e, False)]:
        try:
            check_window(0x380, 0x3000, 63, result)
        except ValueError:
            require(overlaps, "false overlap")
        else:
            require(not overlaps, "missed overlap")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", nargs="?", type=Path, default=ROOT / "images/stock_public")
    folder = parser.parse_args().folder
    helper = (folder / "I444GI04.bin").read_bytes()[0x1642c:0x16552]
    require(digest(helper) == BODY_SHA256, "serial interpolator")
    counts, destinations, hashes = Counter(), [], set()
    with (folder / "inventory.csv").open() as stream:
        for row in csv.DictReader(stream):
            path = folder / row["file"]
            img = Img(str(path))
            sha = digest(img.d)
            require(sha == row["sha256"] and sha not in hashes, str(path))
            hashes.add(sha)
            if path.stem == "I414DA01":
                require(sha == "dcbe56fe371c777fb6523274244d5a3bb5badddaf471cde6fab28d13dbfe90ce", str(path))
                prototype(img.d)
            else:
                _, dest = grid_store(img.d, shared_grids(img, helper))
                dest |= 0xe00000
                destinations.append(dest)
                counts[serial(img.d, dest)] += 1
    controls()
    require(len(hashes) == 120 and sum(counts.values()) == 119, "coverage")
    for (words, destination), total in sorted(counts.items()):
        print(f"{total} serial images: {words} words E03000 -> {destination:06X}")
    print(f"RAM results {min(destinations):06X}..{max(destinations):06X}, {len(set(destinations))} distinct")
    print("I414_D24_BLOCKS_OK images=120 loops=240 overlapping=0 boundary_controls=4")


if __name__ == "__main__":
    main()
