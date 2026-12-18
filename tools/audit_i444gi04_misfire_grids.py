"""Verify factory I444GI04 grid operands and their decoded paths into misfire calculations."""
import argparse
import hashlib
import struct
from pathlib import Path

from derive_misfire_params import Img

ROOT = Path(__file__).resolve().parents[1]
STOCK = "166bbdd475930e5fc2f15035435505fc999e07d8a2d915595246f45fe0bff59b"
# Reviewed contiguous code ranges include both sides of each relevant branch.
SPANS = {
    (0x1642C, 0x16552): "1d8eb613f52ba5251c0c91e7eb338ac5ea1b86d4294f40f585ae770b4a041fb0",
    (0x35794, 0x35806): "e31d49c3f7193f48cecf833869d7dae213273f9ccc0af5af1c016cf91532b6d6",
    (0x240EE, 0x2414C): "4d52d44468a0b8f6632da41e26a4984f945f919eb821a40dda260cd07692448e",
    (0x2414C, 0x241A8): "0f004802b7ec683590bdb5c26b3d78e5641e9daf53dbea29c8f21de2dca56031",
    (0x241A8, 0x24204): "47068d75b3f9aaaf891a092ebd974bfa249527b4093d2cb800648c9d91e7b880",
    (0x27C92, 0x27CB2): "6827600dec10fa6c6f25e56a291e50701121d1b20953751328a7ec64a2bb9bf0",
    (0x2915E, 0x291D0): "9681d38444a9c8dfc897e00e5326f7404592b54034604fb42cae1d288ae6a2ee",
    (0x26CE0, 0x26D00): "5bd3e9beca89e860f02eee8bffb067911a344ee4daf13f75134380b76064c3c8",
}
SITES = {0x24116: 0x87546, 0x2917C: 0x87226, 0x26CF4: 0x87446}


def check(image, data):
    def word(at):
        return struct.unpack_from("<H", data, at)[0]

    for site, cells in SITES.items():
        desc = image.cal(word(site - 18))
        assert data[site - 20:site - 18] == bytes.fromhex("e6 fc")
        assert data[site - 16:site + 4] == bytes.fromhex(
            "d7 40 80 03 f2 fd 68 1d d7 40 80 03 f2 fe 34 1c da c1 2c 64")
        nx, x, ny, y, z = struct.unpack_from("<5H", data, desc)
        assert (nx, ny, image.cal(x), image.cal(y), image.cal(z)) == (
            16, 16, 0x84752, 0x84730, cells)

    # Check the actual factory multiplier and downward step as well as their MOV/CMP operands.
    assert data[image.cal(word(0x240FE))] == 128
    assert word(image.cal(word(0x291B0))) == word(image.cal(word(0x291C2))) == 26
    for (start, end), expected in SPANS.items():
        assert hashlib.sha256(data[start:end]).hexdigest() == expected, f"consumer {start:#x}"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", nargs="?", type=Path, default=ROOT / "images/stock_public/I444GI04.bin")
    image = Img(str(parser.parse_args().image))
    assert hashlib.sha256(image.d).hexdigest() == STOCK
    check(image, image.d)
    # Bypass the full-file identity check here, exercising the individual structural checks.
    for off in (0x821F8 + 8, 0x822B6 + 2, 0x24132, 0x2414C, 0x24202, 0x27CA4,
                0x2918C, 0x291C2, 0x81265, 0x80682, 0x26CFE):
        changed = bytearray(image.d)
        changed[off] ^= 1
        try:
            check(image, changed)
        except AssertionError:
            continue
        raise RuntimeError(f"accepted altered field or instruction at {off:#x}")
    print("I444GI04: 3 grid descriptors, 8 decoded code ranges, 11 negative controls")


if __name__ == "__main__":
    main()
