"""Trace both M74 RPM selectors and direct mode-byte writers in the factory inventory."""
import csv
import hashlib
import re
import struct
import sys
from collections import Counter
from pathlib import Path

from derive_misfire_params import Img, cal_ops, derive_fuel_off

ROOT = Path(__file__).resolve().parents[1]
# From the soft join to JNB R8.15. Only the source-bit number in four tests and
# low bytes of direct RAM/ROM addresses vary. No CALL or write to R8.15.
MIDDLE = """
9a 28 05 ?? 9a 0d 01 ?? 0d 02 6f 88 0d 01 6e 88 4a 88 f8 6d
7d 06 42 f4 ?? 49 fd 03 f2 fc ?? 49 0d 01 f0 c4 f0 9c 02 f9 ?? 49
40 9c 9d 02 e6 f9 ff ff d7 40 80 03 f6 f9 ?? 1b d7 40 02 00 f2 f7 e4 34
42 f7 ?? 4a 9d 02 e0 07 0d 06 d7 40 02 00 f2 f7 e4 34 22 f7 ?? 4a
f2 fe ?? 4b f0 fe bc ff f2 fc ?? 49 e0 0d 00 ce 10 df f0 fd 46 fc ff ff
38 f0 bd 03 e6 fe ff ff 0d 05 48 d0 7d 02 e0 0e 0d 01 f0 ec d7 40 80 03
42 fe ?? 1d 9d 09 8a 28 03 ?? 8a 28 01 ?? 0d 04 9a 08 02 c0 6f 88 0d 01
6e 88 4a 88 f8 6e
"""


def matches(data, at, pattern):
    tokens = pattern.split()
    return len(data[at:at + len(tokens)]) == len(tokens) and all(
        token == "??" or data[at + i] == int(token, 16) for i, token in enumerate(tokens))


def selector(image, fuel):
    data = image.d
    end = fuel["writer"] - 0xC00000
    alts = [o for o, op, _, f in cal_ops(image, end - 0x200, end)
            if op == 0xF2 and f == fuel["soft"][1]]
    soft, = alts
    assert matches(data, soft - 22, """
        9a 3b 05 40 f3 fc ?? ?? 2d 02 6f 88 0d 01 6e 88 4a 88 f8 6f 7d 03
        f2 f6 ?? ?? 0d 02 f2 f6 ?? ??""")
    hard = soft + 0xb4
    assert matches(data, soft + 10, MIDDLE)
    assert matches(data, hard - 4, "9a f8 03 f0 f2 fe ?? ?? 0d 02 f2 fe ?? ??")
    def field(offset):
        return image.cal(struct.unpack_from("<H", data, offset)[0])

    assert [field(pos + 2) for pos in (soft, soft + 6, hard, hard + 6)] == [
        fuel["soft"][1], fuel["soft"][0], *fuel["hard_alt"], fuel["hard"]]
    gate = field(soft - 16)
    assert gate is not None
    return soft, hard, gate


def check(image, fuel):
    soft, hard, gate = selector(image, fuel)
    data = image.d
    # Prove local control-flow for every aligned BSET FD76.4 in application.
    setters = [m.start() for m in re.finditer(bytes.fromhex("4f 3b"), image.c) if not m.start() % 2]
    assert len(setters) == 2
    writers = []
    for pos in setters:
        reg = data[pos - 25]
        assert reg in (0xf2, 0xfc)
        assert matches(data, pos - 30, f"""
            d7 40 80 03 f3 {reg:02x} ?? ?? 47 {reg:02x} 09 00 2d 04
            47 {reg:02x} 0a 00 2d 08 0d 0d
            d7 40 80 03 f7 8e ?? ?? 4f 3b ?? 2a 0d 06
            d7 40 80 03 f7 8e ?? ?? 4e 3b""")
        writers.append((pos, 0xe00000 + struct.unpack_from("<H", data, pos - 24)[0]))
    return soft, hard, gate, data[gate], writers


def main(folder):
    counts = Counter()
    with (folder / "inventory.csv").open() as source:
        rows = list(csv.DictReader(source))
    assert len({row["sha256"] for row in rows}) == len(rows) == 120
    for row in rows:
        image = Img(str(folder / row["file"]))
        assert hashlib.sha256(image.d).hexdigest() == row["sha256"]
        candidates = [r for r in derive_fuel_off(image) if r["hard_alt"]]
        if not candidates:
            continue
        fuel, = candidates
        soft, hard, gate, value, writers = check(image, fuel)
        if row["file"] == "I474DD05.bin":
            # Negative controls on private copies: condition polarity, saved bit,
            # and writer comparison must each invalidate the derivation.
            original = image.d
            for offset in (soft - 22, hard - 1, writers[0][0] - 20):
                changed = bytearray(original)
                changed[offset] ^= 1
                image.d = bytes(changed)
                image.c = image.d[:len(image.c)]
                try:
                    check(image, fuel)
                except AssertionError:
                    pass
                else:
                    raise ValueError(f"altered instruction accepted at {offset:#x}")
            image.d = original
            image.c = original[:len(image.c)]
        counts[value] += 1
        sources = " ".join(f"{pos:#x}<-{addr:#x}" for pos, addr in writers)
        print(f"{row['file']:18} soft={soft:#x} hard={hard:#x} gate[{gate:#x}]={value} {sources}")
    assert counts == {0: 16, 1: 13}
    print(f"{len(rows)} images, 29 double selectors, factory gates {dict(sorted(counts.items()))}")


if __name__ == "__main__":
    main(Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "images/stock_public")
