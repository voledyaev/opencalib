"""Recognize two M74 16x16 map roles from their actual consumers in each factory image."""

import argparse
import csv
import hashlib
import struct
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PAGE = bytes.fromhex("d7408003")
CODE_END = 0x80000
SCALE_FACTOR = bytes.fromhex("c0c6 1b86 f2f80efe f2f60cfe 7c88 5c86 7086")
THRESHOLD_PRODUCT = bytes.fromhex("c0c8 1b8c f2f80efe f2f70cfe 7c88 5c87 7087")
THRESHOLD_STORE = PAGE + bytes.fromhex("f6f8")
DECISION = bytes.fromhex("403e 38d0 cd02 e01c 0d01 e00c")


def aligned(rom, pattern, start=0, stop=CODE_END):
    at = rom.find(pattern, start, stop)
    while at >= 0:
        if not at % 2:
            yield at
        at = rom.find(pattern, at + 1, stop)


def branch_target(rom, pc, length):
    displacement = int.from_bytes(
        rom[pc + length // 2 : pc + length // 2 + 1], "little", signed=True
    )
    return pc + length + 2 * displacement


def cylinder_gates(rom, sites, join):
    first = sites[0]
    if (
        rom[first - 28 : first - 22] != PAGE + b"\xf7\xfc"
        or rom[first - 20] != 0x2D
        or branch_target(rom, first - 20, 2) != join
        or rom[first - 18 : first - 12] != PAGE + b"\xf3\xfe"
    ):
        return False
    event_mask = rom[first - 22 : first - 20]
    cylinder = rom[first - 12 : first - 10]
    if not rom.startswith(PAGE + b"\xf3\xfc", first - 48):
        return False
    if (
        rom[first - 40 : first - 34] != PAGE + b"\x73\xfc"
        or rom[first - 32 : first - 30] != b"\x63\xfc"
    ):
        return False
    for index, at in enumerate(sites):
        start = first - 18 if index == 0 else sites[index - 1] + 18
        next_arm = at + (18 if index < 3 else 20)
        if index:
            previous_jump = start - 2
            if rom[previous_jump] != 0x0D or branch_target(rom, previous_jump, 2) != join:
                return False
            if rom[start : start + 10] != PAGE + b"\xf3\xfc" + cylinder + bytes(
                [0x49, 0xC0 + index]
            ):
                return False
            cmp_jump = start + 10
            mask_load = rom[at - 16 : at - 8]
            if (
                mask_load[:4] != PAGE
                or mask_load[4:6] not in (b"\xf3\xfc", b"\xf3\xfe")
                or mask_load[6:] != event_mask
            ):
                return False
            mask_register = 0xF6 if mask_load[5] == 0xFC else 0xF7
        else:
            cmp_jump = start + 8
            mask_register = 0xF6
        if rom[cmp_jump] != 0x3D or branch_target(rom, cmp_jump, 2) != next_arm:
            return False
        if (
            rom[at - 8 : at - 6] != bytes([0x9A, mask_register])
            or rom[at - 5] != index * 16
            or branch_target(rom, at - 8, 4) != join
        ):
            return False
    return True


def weight(rom, pc):
    if rom[pc + 4 : pc + 10] != PAGE + b"\xf7\xf8":
        return False
    read = PAGE + b"\xc2\xf8" + rom[pc + 10 : pc + 12]
    sites = list(aligned(rom, read))
    if len(sites) != 4 or sites[-1] - sites[0] > 256:
        return False
    add = PAGE + b"\x04\xf8"
    if any(rom[at + 8 : at + 14] != add for at in sites):
        return False
    words = [bytes(rom[at + 14 : at + 16]) for at in sites]
    if len(set(words)) != 4 or any(int.from_bytes(w, "little") % 2 for w in words):
        return False
    call = sites[-1] + 16
    if not cylinder_gates(rom, sites, call) or rom[call : call + 2] != b"\xda\xc2":
        return False
    target = 0x20000 + int.from_bytes(rom[call + 2 : call + 4], "little")
    sum_words = b"".join(PAGE + op + w for op, w in zip([b"\xf2\xfc"] + [b"\x02\xfc"] * 3, words))
    return rom[target : target + len(sum_words)] == sum_words


def scale(rom, pc, producer):
    if (
        rom[pc + 4 : pc + 12] != b"\xf1\xc8" + PAGE + b"\xf2\xf8"
        or rom[pc + 14 : pc + 14 + len(SCALE_FACTOR)] != SCALE_FACTOR
    ):
        return False
    threshold = rom[pc + 12 : pc + 14]
    if len(threshold) != 2 or threshold[0] & 1:
        return False
    positions = list(
        aligned(rom, THRESHOLD_PRODUCT + THRESHOLD_STORE, producer + 4, producer + 1450)
    )
    if len(positions) != 1:
        return False
    tail = positions[0] + len(THRESHOLD_PRODUCT) + len(THRESHOLD_STORE) + 2
    if not rom.startswith(b"\x7c\x18" + THRESHOLD_STORE + threshold, tail):
        return False
    state = rom[pc + 38 : pc + 40]
    step = rom[pc + 52 : pc + 54]
    update = (
        PAGE
        + b"\x42\xf8"
        + state
        + b"\x9d\x10"
        + PAGE
        + b"\xf2\xf8"
        + state
        + b"\x42\xf8"
        + step
        + bytes.fromhex("9d02 e00d 0d08")
        + PAGE
        + b"\xf2\xfd"
        + state
        + b"\x22\xfd"
        + step
        + bytes.fromhex("0d01 f0d8")
        + PAGE
        + b"\xf6\xfd"
        + state
    )
    if state == threshold or not rom.startswith(update, pc + 32):
        return False
    decision = PAGE + b"\xf2\xfe" + threshold + DECISION
    return len(list(aligned(rom, decision))) == 1


def roles(rom: bytes, shared: list[tuple[int, int]]) -> dict[int, str]:
    """Use seven sorted (cell file offset, CALLS file offset) bindings already verified by the caller."""
    if (
        len(shared) != 7
        or sorted(shared) != list(shared)
        or len({a for a, _ in shared}) != 7
        or any(not 0 <= pc < min(len(rom) - 40, CODE_END) or pc % 2 for _, pc in shared)
    ):
        return {}
    result = {}
    if weight(rom, shared[-1][1]):
        result[shared[-1][0]] = "weight"
    if scale(rom, shared[2][1], shared[0][1]):
        result[shared[2][0]] = "scale"
    return result


def shared_grids(image, helper):
    """Independent CLI fixture discovery, grouped by both descriptor axis addresses."""
    rom = image.d
    groups = defaultdict(list)
    for target in aligned(rom, helper):
        call = bytes((0xDA, 0xC0 + (target >> 16), target & 255, (target >> 8) & 255))
        for pc in aligned(rom, call):
            starts = [pc - d for d in (14, 20, 24) if rom[pc - d : pc - d + 2] == b"\xe6\xfc"]
            if len(starts) != 1:
                continue
            ptr = struct.unpack_from("<H", rom, starts[0] + 2)[0]
            desc = image.cal(ptr)
            if desc is None or not 0 <= desc <= len(rom) - 10:
                continue
            nx, x, ny, y, cells = struct.unpack_from("<5H", rom, desc)
            if (nx, ny) == (16, 16):
                groups[x, y].append((image.cal(cells), pc))
    matches = [sorted(group) for group in groups.values() if len(group) == 7]
    return matches[0] if len(matches) == 1 else []


def negative_controls(rom, shared):
    baseline = roles(rom, shared)
    if set(baseline.values()) != {"weight", "scale"}:
        raise ValueError("I444GI04 baseline")
    # Independent changes to instruction operands or links in the factory fixture.
    controls = {
        "weight": (
            0x23A22,
            0x28CFE + 2,
            0x28D06 + 2,
            0x28D16,
            0x28D2C + 3,
            0x28DA4 + 2,
            0x28840,
            0x28854,
        ),
        "scale": (
            0x2917C + 12,
            0x2917C + 26,
            0x2917C + 82,
            0x241E2,
            0x241FA,
            0x24200 + 2,
            0x27CA0 + 2,
        ),
    }
    for name, addresses in controls.items():
        expected = {addr: role for addr, role in baseline.items() if role != name}
        for addr in addresses:
            changed = bytearray(rom)
            changed[addr] ^= 1
            if roles(changed, shared) != expected:
                raise ValueError(f"{name} negative control {addr:#x}")
    return sum(map(len, controls.values()))


def main():
    from audit_m74_u8_grid_calls import BODY_SHA256
    from derive_misfire_params import Img

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path, nargs="?", default=ROOT / "images/stock_public")
    folder = parser.parse_args().folder
    helper = (folder / "I444GI04.bin").read_bytes()[0x1642C:0x16552]
    if hashlib.sha256(helper).hexdigest() != BODY_SHA256:
        raise ValueError("stock helper required")
    counts = Counter()
    seen_hashes = set()
    with (folder / "inventory.csv").open() as stream:
        for row in csv.DictReader(stream):
            path = folder / row["file"]
            image = Img(str(path))
            if hashlib.sha256(image.d).hexdigest() != row["sha256"] or row["sha256"] in seen_hashes:
                raise ValueError(path)
            seen_hashes.add(row["sha256"])
            shared = shared_grids(image, helper)
            found = roles(image.d, shared)
            counts["images"] += 1
            counts["seven"] += bool(shared)
            counts.update(found.values())
            if path.stem == "I444GI04":
                counts["negative_controls"] = negative_controls(image.d, shared)
            print(path.stem, " ".join(f"{role}={addr:#x}" for addr, role in found.items()))
    print(dict(counts))
    if counts != {
        "images": 120,
        "seven": 119,
        "weight": 119,
        "scale": 119,
        "negative_controls": 15,
    }:
        raise ValueError("factory corpus coverage changed")


if __name__ == "__main__":
    main()
