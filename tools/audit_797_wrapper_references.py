"""Survey concrete target representations and descriptor lookalikes for the unbound 797 wrapper."""
import argparse
from collections import Counter
import json
from pathlib import Path
import re
import struct

from audit_797_grid_axes import CAL, ROOT, STARTUP, near, sha, u16
from audit_797_wrapper_axes import FOLDER


def aligned(data, pattern):
    return [m.start() for m in re.finditer(re.escape(pattern), data) if m.start() % 2 == 0]


def bounded_switch(data, jump):
    op, arg = data[jump:jump + 2]
    if op != 0x9c or arg > 15:
        return None
    reg = arg
    if (data[jump-8:jump-4] != bytes((0x5c, 0x10 | reg, 6, 0xf0 | reg))
            or data[jump-2:jump] != bytes((0xa8, 0x11 * reg))):
        return None
    before = jump - 8
    byte_input = data[before-2] == 0xc0 and data[before-1] & 15 == reg
    if byte_input:
        source = data[before-1] >> 4
        before -= 2
    else:
        source = reg
    if data[before-2] == 0xed:
        skip = before + 2 * int.from_bytes(data[before-1:before], "little", signed=True)
        before -= 2
    elif data[before-4:before-2] == bytes.fromhex("eae0"):
        skip = (before & 0xff0000) | u16(data[before-2:before])
        before -= 4
    else:
        raise ValueError("unrecognized switch bound")
    if skip <= jump:
        raise ValueError("comparison does not skip indexed jump")
    short = 0x49 if byte_input else 0x48
    long = 0x47 if byte_input else 0x46
    if data[before-2] == short and data[before-1] >> 4 == source and data[before-1] & 15 < 8:
        limit = data[before-1] & 7
    elif data[before-4:before-2] == bytes((long, 0xf0 | source)):
        limit = u16(data[before-2:before])
    else:
        raise ValueError("unrecognized comparison for bounded switch")
    base = u16(data[jump-4:jump-2])
    if limit >= 64 or (base & 0x3fff) + 2*(limit+1) > 0x4000:
        raise ValueError("unrecognized switch vector span")
    physical = near(base)
    if not 0xb0000 <= physical < 0xc0000:
        raise ValueError("expected near ROM switch vector")
    targets = [(jump & 0xff0000) | u16(data[a:a+2]) for a in range(physical, physical+2*(limit+1), 2)]
    return physical, targets


def second_object(data, address):
    # Direct pointer to a separate byte-counted calibration helper. Its first
    # byte is the dimension. The call is independent of the preceding word.
    offset = struct.pack("<H", address & 0x3fff)
    pattern = re.compile(rb"\xe6\xfc" + re.escape(offset)
                         + rb"\xd7\x40\x3d\x00\xc2\xfd..\xda(...)", re.S)
    hits = [m for m in pattern.finditer(data[:0xb0000]) if m.start() % 2 == 0]
    if len(hits) != 1:
        raise ValueError("separate calibration reader is not unique")
    hit = hits[0]
    helper = (hit[1][0] << 16) | u16(hit[1][1:])
    if data[helper:helper+6] != bytes.fromhex("f03dc063994c"):
        raise ValueError("separate helper does not read its byte count")
    return [hit.start(), helper, data[address]]


def descriptor_survey(data):
    # A valid shape without any pointer or caller is only a format lookalike.
    # Scan byte offsets, including odd ones since both axes and cells are bytes.
    immediate = set()
    for match in re.finditer(rb"\xe6\xfc(..)\xe6\xfd(..)", data[:0xb0000], re.S):
        offset, page = map(u16, match.groups())
        if not match.start() % 2 and offset < 0x4000 and 0x2c <= page <= 0x2f:
            immediate.add((page << 14) + offset)
    all_shapes = with_pointer = 0
    crossing = []
    for lo, hi in CAL:
        for desc in range(lo, hi - 2):
            nr, nc = data[desc:desc + 2]
            end = desc + 2 + nr + nc + nr*nc
            if min(nr, nc) < 2 or end > hi or (desc >> 14) != ((end-1) >> 14):
                continue
            row = data[desc+2:desc+2+nr]
            if any((a ^ 128) >= (b ^ 128) for a, b in zip(row, row[1:])):
                continue
            col = data[desc+2+nr:desc+2+nr+nc]
            if any(a >= b for a, b in zip(col, col[1:])):
                continue
            all_shapes += 1
            with_pointer += int(desc in immediate)
            if row[0] >= 128 and row[-1] < 128:
                crossing.append(desc)
    return {"all_shapes": all_shapes, "with_immediate_far_pointer": with_pointer,
            "sign_crossing": crossing, "sign_crossing_with_pointer": sorted(immediate.intersection(crossing))}


def snapshot(profile, folder):
    sw = profile["software"]
    data = (folder / (sw + ".bin")).read_bytes()
    if sha(data) != profile["sha256"] or data[0x258:0x268] != STARTUP:
        raise ValueError("factory snapshot differs")
    obj, = [w for w in profile["wrappers"] if not w["cases"]]
    entry = obj["entry"]
    ip, seg = entry & 65535, entry >> 16
    patterns = {"offset_segment": struct.pack("<HH", ip, seg),
                "segment_offset": struct.pack("<HH", seg, ip),
                "packed_offset_segment": struct.pack("<HB", ip, seg),
                "packed_segment_offset": struct.pack("<BH", seg, ip),
                "offset_page": struct.pack("<HH", entry & 0x3fff, entry >> 14),
                "page_offset": struct.pack("<HH", entry >> 14, entry & 0x3fff)}
    pointers = {name: [m.start() for m in re.finditer(re.escape(pattern), data)]
                for name, pattern in patterns.items()}
    shorts = aligned(data, struct.pack("<H", ip))
    addresses = set(shorts)
    tables, pairs = [], []
    for jump in range(0, 0xb0000 - 1, 2):
        if data[jump] != 0x9c or data[jump+1] > 15:
            continue
        if jump >> 16 != seg:
            possible_base = near(u16(data[jump-4:jump-2]))
            if not any(0 <= slot - possible_base < 128 for slot in pointers["offset_page"]):
                continue
        decoded = bounded_switch(data, jump)
        if not decoded:
            continue
        base, targets = decoded
        relevant = [a for a in range(base, base + 2*len(targets), 2) if a in addresses]
        if jump >> 16 == seg:
            tables.append([jump, base, len(targets), [i for i,t in enumerate(targets) if t == entry]])
        for slot in relevant:
            if slot in pointers["offset_page"]:
                pairs.append([slot, jump, base, targets[(slot-base)//2], *second_object(data,slot+2)])
    return {"software": sw, "sha256": profile["sha256"], "entry": entry, "short_words": shorts,
            "word_pairs": pointers, "segment_switches": tables, "cross_object_pairs": pairs,
            "descriptor_lookalikes": descriptor_survey(data)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--images", type=Path, default=ROOT / "images/stock_public_797")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    profiles = json.loads((FOLDER / "layouts.json").read_bytes())
    report = [snapshot(r, args.images) for r in profiles]
    stats = Counter()
    for r in report:
        shapes = r["descriptor_lookalikes"]
        stats.update(short_words=len(r["short_words"]), pairs=len(r["cross_object_pairs"]),
                     vectors=len(r["segment_switches"]), slots=sum(s[2] for s in r["segment_switches"]),
                     target_slots=sum(len(s[3]) for s in r["segment_switches"]),
                     shapes=shapes["all_shapes"], sign_crossing=len(shapes["sign_crossing"]),
                     with_immediate_pointer=shapes["with_immediate_far_pointer"],
                     crossing_with_pointer=len(shapes["sign_crossing_with_pointer"]))
    encoded = json.dumps(report, separators=(",", ":")) + "\n"
    path = FOLDER / "references.json"
    if args.write:
        path.write_text(encoded)
    elif path.read_text() != encoded:
        raise SystemExit("reviewed wrapper reference inventory differs")
    print(dict(stats))


if __name__ == "__main__":
    main()
