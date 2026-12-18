"""Trace the second shared M74 grid through the word selecting the first grid's factor."""
import argparse
import csv
import hashlib
import re
from collections import Counter
from pathlib import Path

from audit_m74_grid_roles import (
    CODE_END,
    THRESHOLD_PRODUCT,
    THRESHOLD_STORE,
    aligned,
    scale,
    shared_grids,
)
from audit_m74_u8_grid_calls import BODY_SHA256
from derive_misfire_params import Img

ROOT = Path(__file__).resolve().parents[1]
# Captures are instruction operands. Repeated names must have identical bytes
# (threshold word, downward step, both grid inputs, both grid callees).
SETUP = "e6fc desc d7408003 f2fd x d7408003 f2fe rpm da grid"
EARLY = """
 f1c8 9a mode 02 bit e102 0d09 e6fc curve1 d7408003 f2fd rpm da wordcurve
 f128 f14c 0142 f124 412c 9d02 e7f2ff00 f061 f12c f081
 e6fc curve2 d7408003 c2fd temp da bytecurve f1c8 f018 f14c 0142 f124 412c
 9d02 e7f2ff00
"""
LATE = """
 c087 f016 c026 1b76 4607807f fd03 e6f6ff00 0d03 f2f60efe 7c76 f1ec
 9a mode 02 bit e10c 0d09 e6fc curve1 d7408003 f2fd rpm da wordcurve
 f1c8 f12e 012c 412e 9d02 e7f2ff00 f1c2
 e6fc curve2 d7408003 c2fd temp da bytecurve f1e8 f12e 012c 412e 9d02 e7f2ff00
"""
UPDATE = """
 c02c 5c8c d7408003 42fc state fd01 0d0f d7408003 f2f8 state
 42f8 step 9d02 e00c 0d06 d7408003 f2fc state 22fc step d7408003 f6fc state
 9a mode2 03 bit2 a400 constant 0d1a 7c8c f06c d7408003
"""
FIRST = """
 8d04 e7fcff00 b9c0 0d0d e6fc primary d7408003 f2fd x d7408003 f2fe rpm
 da grid b980 a9c0
"""
NAMES = {
    **dict.fromkeys(["desc", "x", "rpm", "curve1", "curve2", "temp", "state", "step", "constant", "reference", "primary"], 2),
    **dict.fromkeys(["grid", "wordcurve", "bytecurve"], 3),
    **dict.fromkeys(["mode", "bit", "mode2", "bit2"], 1),
}


def compile_path(source):
    chunks = []
    seen = set()
    for word in source.split():
        if word not in NAMES:
            chunks.append(re.escape(bytes.fromhex(word)))
        elif word in seen:
            chunks.append(f"(?P={word})".encode())
        else:
            chunks.append(f"(?P<{word}>.{{{NAMES[word]}}})".encode())
            seen.add(word)
    return re.compile(b"".join(chunks), re.DOTALL)


PATHS = {
    196: compile_path(SETUP + EARLY + UPDATE + " f2f1 reference 7c81 41c2 " + FIRST),
    212: compile_path(SETUP + LATE + UPDATE + " f2f7 reference 7c87 41ce " + FIRST),
}
WORD_CURVE = "0b81fd36a1f3566aaa5a4cd84c383fdf8fc43b77b5aed0fcb17003428a21a038"
DIVISION = "dbc760e8a762b16f9b20a2eb67fc12d40fa26afb29d1fdc3707e10a0a961c85a"
BYTE_CURVE = "e31d49c3f7193f48cecf833869d7dae213273f9ccc0af5af1c016cf91532b6d6"


LATE_INPUT = re.compile(
    rb"\x9a.\x05.\x9a.\x03." + bytes.fromhex("e7f28000 0d02 f3f2") + b".."
    + bytes.fromhex("f061"), re.DOTALL,
)


def word(rom, offset):
    return int.from_bytes(rom[offset:offset+2], "little")


def target(payload):
    if len(payload) != 3 or not 0xc0 <= payload[0] <= 0xc7:
        return CODE_END
    return (payload[0] - 0xc0) * 65536 + int.from_bytes(payload[1:], "little")


def helpers_match(rom, match):
    grid = target(match["grid"])
    word = target(match["wordcurve"])
    byte = target(match["bytecurve"])
    if rom[word+108:word+109] != b"\xda":
        return False
    divide = target(rom[word+109:word+112])
    # The only relocation in the word-axis curve is the division call. Its R11
    # argument is zero, so PRIOR sets Z and the first RETS closes that branch.
    return all(hashlib.sha256(block).hexdigest() == expected for block, expected in (
        (rom[grid:grid+294], BODY_SHA256), (rom[byte:byte+114], BYTE_CURVE),
        (rom[word:word+108] + rom[word+112:word+114], WORD_CURVE),
        (rom[divide:divide+38], DIVISION),
    ))


def roles(rom: bytes, shared: list[tuple[int, int]]) -> dict[int, str]:
    """The caller supplies seven verified (cell file offset, CALLS file offset) pairs."""
    if (len(shared) != 7 or list(shared) != sorted(shared) or len({c for c, _ in shared}) != 7
            or any(pc % 2 or not 20 <= pc < min(CODE_END, len(rom) - 40) for _, pc in shared)):
        return {}
    factor, base = shared[0][1], shared[1][1]
    path = PATHS.get(factor - base)
    if not path:
        return {}
    if factor - base == 212 and (base < 40 or not LATE_INPUT.match(rom, base - 40)
                                 or rom[base-37] & 15 or rom[base-33] & 15):
        return {}
    match = path.match(rom, base-20)
    if not match or match.end() != factor+8:
        return {}
    def val(name):
        return int.from_bytes(match[name], "little")

    if (val("bit") & 15 or val("bit2") & 15 or val("state") & 1
            or val("reference") & 1 or val("state") == val("reference")
            or [val(n) - val("desc") for n in ("curve1", "curve2", "primary")] != [-6, -12, -28]
            or not helpers_match(rom, match)):
        return {}
    # Link the stack load immediately before frame release to the threshold
    # multiplication, and its RAM word to the independently verified decision.
    load_product = bytes.fromhex("a9c0 0806") + THRESHOLD_PRODUCT + THRESHOLD_STORE
    if (len(list(aligned(rom, load_product, factor + 4, factor + 1450))) != 1
            or not scale(rom, shared[2][1], factor)):
        return {}
    return {shared[1][0]: "selection"}


def negative_controls(rom, shared):
    f, b = shared[0][1], shared[1][1]
    distance = f - b
    match = PATHS[distance].match(rom, b - 20)
    word = target(match["wordcurve"])
    product, = aligned(rom, THRESHOLD_PRODUCT + THRESHOLD_STORE, f + 4, f + 1450)
    # All positives come from stock bytes; test each rejection without a
    # whole-file SHA gate, and both a late and an early caller layout.
    offsets = [
        b + 4, match.start("curve1"), match.start("wordcurve"), match.start("bytecurve"),
        match.start("state") + 12, match.end("bit2") - 2, f - 30, f + 4,
        word + 3, target(match["bytecurve"]) + 8, target(rom[word+109:word+112]) + 4,
        product - 4, product + 2,
    ]
    if distance == 212:
        offsets.append(b - 30)
    for offset in offsets:
        broken = bytearray(rom)
        broken[offset] ^= 1
        if roles(broken, shared):
            raise ValueError(f"accepted altered operand/instruction at {offset:#x}")
    return len(offsets)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path, nargs="?", default=ROOT / "images/stock_public")
    folder = parser.parse_args().folder
    helper = (folder / "I444GI04.bin").read_bytes()[0x1642c:0x16552]
    counts = Counter()
    controls = 0
    multipliers = Counter()
    with (folder / "inventory.csv").open() as listing:
        rows = list(csv.DictReader(listing))
    assert len(rows) == len({r["sha256"] for r in rows}) == 120
    for row in rows:
        path = folder / row["file"]
        image = Img(str(path))
        assert hashlib.sha256(image.d).hexdigest() == row["sha256"]
        shared = shared_grids(image, helper)
        found = roles(image.d, shared)
        if path.stem == "I414DA01":
            assert not found
            continue
        assert found == {shared[1][0]: "selection"}, path.name
        counts[shared[0][1] - shared[1][1]] += 1
        f, b = shared[0][1], shared[1][1]
        assert word(image.d, image.cal(word(image.d, f-84))) == 126
        assert image.d[image.cal(word(image.d, f-50))] == 230
        if f-b == 212:
            multipliers[image.d[image.cal(word(image.d, b-24))]] += 1
        if path.stem in ("I444GI04", "I414DB02"):
            controls += negative_controls(image.d, shared)
    assert counts == {196: 22, 212: 97} and controls == 27 and multipliers == {128: 73, 141: 24}
    print("Verified 119 selection paths:", sorted(counts.items()), "negative controls:", controls)


if __name__ == "__main__":
    main()
