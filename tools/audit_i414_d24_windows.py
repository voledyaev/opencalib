"""Conservative literal search in all four slots of immediate EXTP/EXTPR windows."""
import csv
from collections import Counter

from audit_i414_d24_blocks import BODY_SHA256, ROOT, Img, digest, grid_store, require, shared_grids


def occurrences(rom, literal):
    at = rom.find(literal)
    while at >= 0:
        yield at
        at = rom.find(literal, at + 1)


def windows(rom, target):
    # Each earlier instruction occupies two or four bytes. Keep every partition
    # even when it crosses a branch or an opcode is invalid.
    hits = set()
    for offset in (target - 1, target):
        for selector in range(4):
            literal = (offset | selector << 14).to_bytes(2, "little")
            for operand in occurrences(rom, literal):
                if operand % 2:
                    continue
                for preceding in range(4):
                    for gap in range(2 * preceding, 4 * preceding + 1, 2):
                        prefix = operand - 6 - gap
                        if prefix < 0 or rom[prefix] != 0xd7:
                            continue
                        mode = rom[prefix + 1]
                        address = int.from_bytes(rom[prefix + 2:prefix + 4], "little")
                        paged = mode & 0x4f == 0x40 and address & 0x3ff == 0x380
                        segmented = (mode & 0x4f == 0 and address & 0xff == 0xe0
                                     and selector == 0)
                        if not (paged or segmented):
                            continue
                        if preceding <= (mode >> 4 & 3):
                            hits.add((prefix, preceding + 1, operand))
    return hits


def controls():
    for slot in range(1, 5):
        for prior in (b"\xcc\x00", bytes.fromhex("e6f10000")):
            prefix = bytes((0xd7, 0x40 + (slot - 1) * 16, 0x80, 3))
            sample = prefix + prior * (slot - 1) + bytes.fromhex("f2f123cd")
            require((0, slot, len(sample)-2) in windows(sample, 0xd24), "missing control")
            require(not windows(sample.replace(prefix, prefix[:2]+b"\x81\x03"), 0xd24), "wrong page")
    require((0, 2, 8) in windows(bytes.fromhex("d790e000 cc00 f3f1240d"), 0xd24), "segment")
    require((0, 1, 6) in windows(bytes.fromhex("d7c080ff f3f1240d"), 0xd24), "page bits")
    require((0, 1, 6) in windows(bytes.fromhex("d700e0ff f3f1240d"), 0xd24), "segment bits")
    require(not windows(bytes.fromhex("d7408003 cc00 f3f1240d"), 0xd24), "expired window")


def main():
    controls()
    folder = ROOT / "images/stock_public"
    helper = (folder / "I444GI04.bin").read_bytes()[0x1642c:0x16552]
    require(digest(helper) == BODY_SHA256, "reference interpolator")
    counts = Counter()
    seen = set()
    with (folder / "inventory.csv").open() as stream:
        for row in csv.DictReader(stream):
            image = Img(str(folder / row["file"]))
            require(digest(image.d) == row["sha256"] and row["sha256"] not in seen, "stock SHA")
            seen.add(row["sha256"])
            if row["file"] == "I414DA01.bin":
                prefix, target = 0xd1a2, 0xd24
            else:
                pc, target = grid_store(image.d, shared_grids(image, helper))
                prefix = pc + 4
            hits = windows(image.d, target)
            require((prefix, 1, prefix + 6) in hits, "missing known writer")
            other = hits - {(prefix, 1, prefix + 6)}
            if row["file"] == "I414DA01.bin":
                require(other == {(0x308a4, 1, 0x308aa)}, "prototype neighbour")
                require(image.d[0x308a8:0x308ac] == bytes.fromhex("f7f8230d"), "byte store")
            else:
                require(not other, f"additional candidates in {row['file']}: {other}")
            counts.update(slot for _, slot, _ in hits)
    print("images", len(seen), "slots", sorted(counts.items()))
    require(len(seen) == 120 and counts == {1: 121}, "review extra candidates")


if __name__ == "__main__":
    main()
