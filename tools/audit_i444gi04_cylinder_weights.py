"""Check the per-cylinder use of 0x887F4 and the ROM/RAM ambiguity of 0x1797."""
import argparse
import hashlib
import struct
from pathlib import Path

from derive_misfire_params import Img

ROOT = Path(__file__).resolve().parents[1]
STOCK = "166bbdd475930e5fc2f15035435505fc999e07d8a2d915595246f45fe0bff59b"
SPANS = {
    (0x23A04, 0x23A24): "d4bd548d1726a25c31202851355f560087a65d1f52ac9e91ea3f08b29f345aab",
    (0x26CE0, 0x26D00): "5bd3e9beca89e860f02eee8bffb067911a344ee4daf13f75134380b76064c3c8",
    (0x28CCA, 0x28DA8): "5b94d8ceef898b94cf0d8cbc422518f6df1cc953c6fb0dd1bf591e1a8d0ab099",
    (0x2883A, 0x28882): "42113a404097986399bcaa59e961fcd35700884d62583c3c9f8e3d4b3d1de32a",
    (0x2C3AC, 0x2C3BA): "04ba7347f16e7ee59bbd19aa34a20b325a090e75e13289edd779dfe95f4ca32f",
    (0x35794, 0x35806): "e31d49c3f7193f48cecf833869d7dae213273f9ccc0af5af1c016cf91532b6d6",
    (0x1724C, 0x1727E): "e8a660c3acce0764562c2dc3b0f99c0dd403f693491e738bbaa28106e80dba75",
    (0x3CC64, 0x3CCC0): "ee25a81834dbf1eeeda24cd190334a200a0015f706636da2857234d568bc22f7",
}


def aligned_words(data, value):
    needle = struct.pack("<H", value)
    pos = data.find(needle)
    hits = set()
    while pos >= 0:
        if pos % 2 == 0:
            hits.add(pos)
        pos = data.find(needle, pos + 1)
    return hits


def nearby_bases(data):
    # Common C166 direct-index and immediate base setup forms. An unknown
    # run-time register can also reach this address from outside the window.
    out = []
    for at in range(0, 0x70000, 2):
        if data[at] in (0xD4, 0xC4, 0xE4, 0xF4, 0xE6):
            offset = struct.unpack_from("<H", data, at+2)[0] & 0x3fff
            if 0x1780 <= offset <= 0x1797:
                out.append(at)
    return out


def check(image, data):
    def word(at):
        return struct.unpack_from("<H", data, at)[0]

    for call, cells in ((0x23A18, 0x887F4), (0x26CF4, 0x87446)):
        desc = image.cal(word(call - 18))
        nx, x, ny, y, ptr = struct.unpack_from("<5H", data, desc)
        assert (nx, image.cal(x), ny, image.cal(y), image.cal(ptr)) == (
            16, 0x84752, 16, 0x84730, cells)
    # RAM cylinder selection and 16-bit destinations; MOVBZ reads one byte in all arms.
    for i, (at, acc) in enumerate(((0x28CFA, 0x1584), (0x28D34, 0x1A5E),
                                  (0x28D62, 0x1D56), (0x28D94, 0x2118))):
        assert data[at:at+14] == bytes.fromhex("d7408003 c2f89914 d7408003 04f8")
        assert word(at+14) == word(0x28840 + 8*i) == acc
    for (start, end), digest in SPANS.items():
        assert hashlib.sha256(data[start:end]).hexdigest() == digest, f"code {start:#x}"
    # Include the preceding word address: a word load there could consume its high byte.
    for base, expected in [(0x1797, {0x26CFE, 0x82386}), (0x1796, {0x155D6, 0x8A186})]:
        hits = set().union(*(aligned_words(data, base + page) for page in (0, 0x4000, 0x8000, 0xC000)))
        assert hits == expected, f"aligned aliases of {base:#x}"
    assert data[0x155D4:0x155D8] == bytes.fromhex("dac19657")
    desc = image.cal(word(0x2C3AE))
    assert desc == 0x82384 and (word(desc), image.cal(word(desc+2)), image.cal(word(desc+4))) == (
        6, 0x85797, 0x8579D)
    assert data[0x85797:0x8579D] == bytes([20, 70, 80, 90, 95, 100])
    assert data[0x803FA] == 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", nargs="?", type=Path, default=ROOT / "images/stock_public/I444GI04.bin")
    image = Img(str(parser.parse_args().file))
    assert hashlib.sha256(image.d).hexdigest() == STOCK
    check(image, image.d)
    for pos in (0x821D6 + 8, 0x23A22, 0x28CD8, 0x28D16, 0x28D40, 0x28850, 0x26CFE,
                0x82386, 0x2C3AE, 0x17260, 0x3CC96, 0x803FA, 0x30000):
        changed = bytearray(image.d)
        if pos == 0x30000:
            changed[pos:pos+2] = bytes.fromhex("9757")
        else:
            changed[pos] ^= 1
        try:
            check(image, changed)
        except AssertionError:
            continue
        raise ValueError(f"accepted modified evidence at {pos:#x}")
    assert nearby_bases(image.d) == []
    planted = bytearray(image.d)
    planted[0x30000:0x30004] = bytes.fromhex("f4 62 90 57")
    assert nearby_bases(planted) == [0x30000]
    print("I444GI04: 4 cylinder accumulators, 8 code spans, 8 word aliases, "
          "13 negative controls and an indexed-base positive control")


if __name__ == "__main__":
    main()
