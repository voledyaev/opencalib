"""Verify M74 grid contributions to the stored misfire decision threshold."""

import argparse
import csv
import hashlib
from collections import Counter
from pathlib import Path

from audit_m74_grid_roles import (
    CODE_END,
    DECISION,
    PAGE,
    ROOT,
    THRESHOLD_PRODUCT,
    THRESHOLD_STORE,
    aligned,
)

# Normalized straight-line instruction listings from C23E4E..C241DC on I444GI04
# and C21DC0..C22102 on I414DB02. Both span every arm from frame write to frame read.
FRAME_HASH = {
    842: "d5df90032761d81718d32814f2ba78510b2015d57406c308138a6ab27e7df567",
    918: "6a7979ea46b16d443f49be504b7c1b0e9c657241176aa122bf0b4dd97a4afe40",
}
FOUR = bytes.fromhex("03 22 42 43 46 47 66 8a 9a c2 d4 d7 da e6 e7 f2 f3 f4 f6 f7")
TWO = bytes.fromhex("00 01 0d 18 1b 2d 3d 40 41 49 5c 7c 7d 8d 9d a9 b9 bc bd c0 e0 f0 f1 fd")
GRID_HASH = "1d8eb613f52ba5251c0c91e7eb338ac5ea1b86d4294f40f585ae770b4a041fb0"
BYTE_AXIS_HASH = "e31d49c3f7193f48cecf833869d7dae213273f9ccc0af5af1c016cf91532b6d6"
MUL_HASH = "547c7b1bebf1e4b56049eef135d2189e97d36efc1dc4ac35e5be7950098ead5d"
WORD_AXIS_HASH = "1e24a68883dea883bf7dc49d1120df29cb5be39f445f433f7175940f8ac1ebe9"
DIV_HASH = "b4b0f13df1aba311abd2dc2416eaf22961f34277d827c2d6a25373c61871eac8"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def call_target(rom, pc):
    if not 0 <= pc <= len(rom) - 4 or rom[pc] != 0xDA:
        return -1
    return ((rom[pc + 1] - 0xC0) << 16) | int.from_bytes(rom[pc + 2 : pc + 4], "little")


def safe_helper(rom, target):
    """Identify helpers with no writes into the caller's live frame, including nested division."""
    if not 0 <= target < CODE_END:
        return False
    if (
        digest(rom[target : target + 0x126]) == GRID_HASH
        or digest(rom[target : target + 0x72]) == BYTE_AXIS_HASH
        or digest(rom[target : target + 0x18]) == MUL_HASH
    ):
        return True
    word_curve = bytearray(rom[target : target + 0x72])
    divide = call_target(rom, target + 0x6C)
    word_curve[-6:-2] = bytes(4)
    return (
        digest(word_curve) == WORD_AXIS_HASH
        and 0 <= divide < CODE_END
        and digest(rom[divide : divide + 0x84]) == DIV_HASH
    )


def frame_intact(rom, pc, last):
    """Check instruction boundaries, stack operands, direct branches and every called body."""
    start = pc + 4
    expected = FRAME_HASH.get(last - pc)
    if not expected:
        return False
    skeleton = bytearray()
    calls = set()
    at = start
    while at < last - 4:
        op, reg = rom[at : at + 2]
        if op in FOUR:
            encoded = rom[at : at + 4]
            if op in (0x8A, 0x9A):  # Different flag locations, identical conditional branches.
                skeleton.extend((op, 0, encoded[2], 0))
            elif op == 0xDA:
                calls.add(call_target(rom, at))
                skeleton.extend(b"\xda\0\0\0")
            elif op in (0xD7, 0xD4, 0xF4):
                skeleton.extend(encoded)  # Preserve page prefix and all indexed stack offsets.
            else:
                if op in (0xF6, 0xF7) and (rom[at - 4 : at] != PAGE or encoded[3] >= 0x40):
                    return False
                skeleton.extend((op, reg, 0, 0))
            at += 4
        elif op & 15 in (14, 15):  # Single bit on FDxx, not a CPU or stack register.
            if reg >= 128:
                return False
            skeleton.extend(b"\xef\0")
            at += 2
        elif op in TWO:
            skeleton.extend(rom[at : at + 2])
            at += 2
        else:
            return False
    return (
        at == last - 4 and digest(skeleton) == expected and all(safe_helper(rom, t) for t in calls)
    )


def factor(rom, pc, product):
    if rom[pc + 4 : pc + 14] != bytes.fromhex("b980 a9c0 d7408003 f7fc"):
        return False
    # Compare high bytes. Otherwise use either constant 255 or the alternate calibrated byte.
    if (
        rom[pc - 56] != 0x9A
        or rom[pc - 54] != 3
        or rom[pc - 46 : pc - 40] != bytes.fromhex("7c8c f06c d740")
        or rom[pc - 40 : pc - 37] != bytes.fromhex("8003 f2")
        or rom[pc - 30 : pc - 20] != bytes.fromhex("8d04 e7fc ff00 b9c0 0d0d")
        or rom[pc - 52 : pc - 50] != bytes.fromhex("a400")
        or rom[pc - 49] >> 6 != 1
        or rom[pc - 48 : pc - 46] != bytes.fromhex("0d1a")
    ):
        return False
    reg = rom[pc - 37] & 15
    if rom[pc - 37] not in (0xF1, 0xF7) or rom[pc - 34 : pc - 30] != bytes(
        (0x7C, 0x80 + reg, 0x41, 0xC0 + 2 * reg)
    ):
        return False
    return frame_intact(rom, pc, product)


def addition(rom, pc, product):
    # Old implementation directly uses the table byte; the other introduces a saturating Q7 product.
    scaled = product - pc == 202
    if scaled:
        if rom[pc - 42 : pc - 40] != bytes.fromhex("0d2b"):
            return False
        prefix = bytes.fromhex("c087 f019 c029 1b79 4607807f fd03 e6f1ff00 0d03 f2f10efe 7c71 f1e2")
        if rom[pc - 32 : pc - 24] != bytes.fromhex("e7f28000 0d02 f3f2") or rom[
            pc - 22 : pc - 20
        ] != bytes.fromhex("f091"):
            return False
        # The two JNB targets are the calibrated K load.
        if not all(
            rom[pc + d] == 0x9A and pc + d + 4 + 2 * rom[pc + d + 2] == pc - 26 for d in (-40, -36)
        ):
            return False
        base = prefix + bytes.fromhex("f12c 012e 412c 9d02 e7f2ff00 f1c2 d7408003 f7fc")
        extra = bytes.fromhex("f12c 0128 412c 9d02 e7f2ff00 f1c2 c0cc")
    elif product - pc == 174:
        if rom[pc - 22 : pc - 20] != bytes.fromhex("0d14"):
            return False
        base = bytes.fromhex("f1c8 f12c 012e 412c 9d02 e7f2ff00 f1e2 d7408003 f7fe")
        extra = bytes.fromhex("f1c8 f12e 012c 412e 9d02 e7f2ff00 c02c")
    else:
        return False
    if not rom.startswith(base, pc + 4):
        return False
    branch = pc + 4 + len(base) + 2
    if rom[branch] != 0x9A:
        return False
    follow = branch + 4 + 2 * rom[branch + 2]
    if (
        rom[follow : follow + 2] != b"\xe6\xfc"
        or rom[follow + 4 : follow + 10] != PAGE + b"\xc2\xfd"
    ):
        return False
    helper = call_target(rom, follow + 12)
    if helper < 0 or digest(rom[helper : helper + 0x72]) != BYTE_AXIS_HASH:
        return False
    if not rom.startswith(extra, follow + 16):
        return False
    shl = follow + 16 + len(extra)
    state = rom[shl + 8 : shl + 10]
    step = rom[shl + 22 : shl + 24]
    update = (
        bytes.fromhex("5c8c")
        + PAGE
        + b"\x42\xfc"
        + state
        + bytes.fromhex("9d0f")
        + PAGE
        + b"\xf2\xf8"
        + state
        + b"\x42\xf8"
        + step
        + bytes.fromhex("9d02 e00c 0d06")
        + PAGE
        + b"\xf2\xfc"
        + state
        + b"\x22\xfc"
        + step
        + PAGE
        + b"\xf6\xfc"
        + state
    )
    return shl + len(update) == product - 4 and rom.startswith(update, shl)


def roles(rom: bytes, shared: list[tuple[int, int]]) -> dict[int, str]:
    """Return proven roles for exact, caller-verified grid bindings (file offsets)."""
    if (
        len(shared) != 7
        or list(shared) != sorted(shared)
        or len({a for a, _ in shared}) != 7
        or any(pc % 2 or not 64 <= pc < min(len(rom) - 256, CODE_END) for _, pc in shared)
    ):
        return {}
    first, sixth = shared[0][1], shared[5][1]
    matches = list(
        aligned(
            rom,
            bytes.fromhex("a9c0 0806") + THRESHOLD_PRODUCT + THRESHOLD_STORE,
            first + 4,
            first + 1450,
        )
    )
    if len(matches) != 1:
        return {}
    product = matches[0] + 4
    dst = product + len(THRESHOLD_PRODUCT) + len(THRESHOLD_STORE) + 2
    if not rom.startswith(b"\x7c\x18" + THRESHOLD_STORE, dst):
        return {}
    threshold = rom[dst + 8 : dst + 10]
    reads = list(aligned(rom, PAGE + b"\xf2\xfe" + threshold + DECISION))
    if len(reads) != 1:
        return {}
    result = {}
    grid = call_target(rom, first)
    if grid < 0 or call_target(rom, sixth) != grid or digest(rom[grid : grid + 0x126]) != GRID_HASH:
        return {}
    if factor(rom, first, product):
        result[shared[0][0]] = "factor"
    if addition(rom, sixth, product):
        result[shared[5][0]] = "addition"
    return result


def controls(rom, shared):
    first, sixth = shared[0][1], shared[5][1]
    product = rom.index(THRESHOLD_PRODUCT + THRESHOLD_STORE, sixth, sixth + 240)
    scaled = product - sixth == 202
    threshold = rom[product + 34 : product + 36]
    decision = next(aligned(rom, PAGE + b"\xf2\xfe" + threshold + DECISION))
    points = {
        "factor": (first - 26, first + 4, first + 5, first + 6),
        "addition": (sixth + 14, sixth + (136 if scaled else 110), product - 10),
        "both": (product - 4, product - 2, product + 2, product + 16, product + 34, decision + 6),
    }
    count = 0
    for role, offsets in points.items():
        for offset in offsets:
            changed = bytearray(rom)
            changed[offset] ^= 1
            surviving = roles(changed, shared)
            if (
                (role == "both" and surviving)
                or role in surviving.values()
                or (role == "factor" and "addition" not in surviving.values())
            ):
                raise ValueError(f"{role} negative control {offset:#x}")
            count += 1
    return count


def main():
    from audit_m74_grid_roles import shared_grids
    from derive_misfire_params import Img

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", nargs="?", type=Path, default=ROOT / "images/stock_public")
    folder = parser.parse_args().folder
    helper = (folder / "I444GI04.bin").read_bytes()[0x1642C:0x16552]
    if digest(helper) != GRID_HASH:
        raise ValueError("reference helper")
    seen = set()
    counts = Counter()
    gains = Counter()
    fallback = Counter()
    with (folder / "inventory.csv").open() as stream:
        for row in csv.DictReader(stream):
            path = folder / row["file"]
            image = Img(str(path))
            if digest(image.d) != row["sha256"] or row["sha256"] in seen:
                raise ValueError(path)
            seen.add(row["sha256"])
            shared = shared_grids(image, helper)
            results = roles(image.d, shared)
            counts.update(results.values())
            if shared:
                product = image.d.index(
                    THRESHOLD_PRODUCT + THRESHOLD_STORE, shared[5][1], shared[5][1] + 240
                )
                if image.d[shared[0][0] : shared[0][0] + 256] != bytes([51]) * 256:
                    raise ValueError(f"{path}: stock factor changed")
                first, sixth = shared[0][1], shared[5][1]
                scaled = product - sixth == 202
                counts["Q7" if scaled else "direct"] += 1
                address = image.cal(int.from_bytes(image.d[first - 50 : first - 48], "little"))
                fallback[image.d[address]] += 1
                if scaled:
                    address = image.cal(int.from_bytes(image.d[sixth - 24 : sixth - 22], "little"))
                    gains[image.d[address]] += 1
            if path.stem in ("I444GI04", "I414DB02"):
                counts["controls"] += controls(image.d, shared)
            print(path.stem, " ".join(f"{v}={k:#x}" for k, v in results.items()))
    print("ROM gains", dict(gains), "fallback", dict(fallback))
    if gains != {128: 73, 141: 16, 147: 8} or fallback != {230: 119}:
        raise ValueError("factory constants changed")
    print(len(seen), dict(counts))
    if len(seen) != 120 or counts != {
        "addition": 119,
        "factor": 119,
        "direct": 22,
        "Q7": 97,
        "controls": 26,
    }:
        raise ValueError("coverage changed")


if __name__ == "__main__":
    main()
