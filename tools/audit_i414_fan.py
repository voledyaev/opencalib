"""Offline proof of I414DA01 temperature conversion and two fan request thresholds."""
import argparse
import struct
from pathlib import Path

from audit_i414_weights import ROM_SHA, ROOT, digest, expect

GUARDS = {
    (0x2c8ac, 0x2c960): "bf0a2f1c365c1a2ec872bbda1b8f3d0750f294e89b3e1fba4ae039dda8b8b0a1",
    (0x2c5f8, 0x2c616): "611d98cb1868a210d7163860405f0bf6caad0689d9174a58bc805a763059ebfb",
    (0x52768, 0x527a4): "0d9cf7e6f87709e6c1328915f1f64f65ea7aa7a8d094d0f86d452f50642241bc",
    (0x4f3b6, 0x4f42e): "aa09e320ce5f0f7c0ab8dc379747d5dce51e5b9b32b7472917f2e1a97fbf8849",
}
SERIAL_SHA = "166bbdd475930e5fc2f15035435505fc999e07d8a2d915595246f45fe0bff59b"


def resolve(ptr):
    """Saved startup DPP0..2 select C84000, C80000, C88000 in this order."""
    return (0x84000, 0x80000, 0x88000)[ptr >> 14] + (ptr & 0x3fff)


def curve(rom, desc):
    n, xptr, yptr = struct.unpack_from("<3H", rom, desc)
    expect(n == 33 and xptr < 0xc000 and yptr < 0xc000, "ADC descriptor")
    x, y = resolve(xptr), resolve(yptr)
    return x, y, struct.unpack_from("<33H", rom, x), tuple(rom[y:y+n])


def check(rom, serial):
    expect(rom[0x515b0:0x515bc] == bytes.fromhex("e6002103 e6012003 e6022203"), "startup DPP")
    for (start, end), fingerprint in GUARDS.items():
        expect(digest(rom[start:end]) == fingerprint, f"instruction sequence {start:#x}")
    expect(rom[0x290f8:0x29100] == bytes.fromhex("e6f22e72 dac4b6f3")
           and rom[0x8322e:0x83234] == rom[0x8323a:0x83240], "second ADC descriptor")
    expect(rom[0x52782:0x5278a] == bytes.fromhex("e6f23a72 dac4b6f3"), "ADC curve binding")
    expect(rom[0x5279a:0x527a2] == bytes.fromhex("d7408003 f7f41b0c"), "temperature writer")
    expect(rom[0x2c5f8:0x2c600] == bytes.fromhex("d7408003 f3f61b0c"), "channel 2 input")
    expect(rom[0x2c93e:0x2c946] == bytes.fromhex("d7408003 f3f91b0c"), "channel 1 input")
    expect(struct.unpack_from("<HH", rom, 0x80710) == (1000, 20) and rom[0x8024f] == 50,
           "stock ADC bounds and fallback")
    sensor = curve(rom, 0x8323a)
    reference = curve(serial, 0x824c8)
    expect(sensor[:2] == (0x869fe, 0x86f90) and reference[:2] == (0x852ce, 0x85310),
           "two independent sensor descriptors")
    expect(sensor[2:] == reference[2:], "stock coolant ADC knots and output bytes")
    addresses = (0x80741, 0x80740, 0x8000f, 0x8000e, 0x80011)
    expect(tuple(rom[addr] for addr in addresses) == (138, 141, 138, 143, 2), "stock thresholds")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--folder", type=Path, default=ROOT / "images/stock_public")
    args = parser.parse_args()
    rom = (args.folder / "I414DA01.bin").read_bytes()
    serial = (args.folder / "I444GI04.bin").read_bytes()
    expect(digest(rom) == ROM_SHA and digest(serial) == SERIAL_SHA, "factory SHA-256")
    check(rom, serial)
    mutations = (0x290fa, 0x83230, 0x515b4, 0x8323c, 0x869fe, 0x86f90, 0x52782, 0x52786, 0x5279e, 0x80712,
                 0x8024f, 0x2c8ae, 0x2c8c4, 0x2c8d4, 0x2c946, 0x2c956, 0x2c600, 0x2c614,
                 0x80741, 0x80740, 0x8000f, 0x8000e, 0x80011)
    for at in mutations:
        modified = bytearray(rom)
        modified[at] ^= 1
        try:
            check(modified, serial)
        except ValueError:
            continue
        raise ValueError(f"accepted mutation {at:#x}")
    print(f"I414DA01 ADC/u8 33 knots: channel 1 off/on 98/101 C or 96/99 C; "
          f"channel 2 off/on 98/103 C; {len(mutations)} negative controls")


if __name__ == "__main__":
    main()
