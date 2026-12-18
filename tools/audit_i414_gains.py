"""Check I414DA01's base, transition and mode-selected targets for the BC12 follower."""
import argparse
import struct
from pathlib import Path

from audit_i414_weights import ROM_SHA, ROOT, digest, expect

# (descriptor, axes and data in the prototype's near-pointer ABI, call file offset)
BINDINGS = (
    (0x82c92, 0x36ce, 0x369e, 0x2b04, 0x527c8),
    (0x82c9c, 0x36ce, 0x369e, 0x2b04, 0x44b88),
    (0x82ca6, 0x35de, 0x370e, 0x2b44, 0x44ba2),
    (0x82cb0, 0x366e, 0x374e, 0x2c44, 0x44c40),
)
GUARDS = {
    (0x44b1e, 0x44c78): "5c5cdd71c870016522dfdc4d8cb93208e03fd62dcb732b6e5470d8d86fc77800",
    (0x527a4, 0x5281c): "02f100da549ded304a5bf23fc19b5a3482af96b55a427e1b63dc38715c7f50cb",
    (0x2f482, 0x2f498): "c1e74ccaecd1207119c1a467164649081282248de40f1423eaf5ecbee0b5827a",
    (0x474c8, 0x475e0): "07244f67cbb5df7161033ef9372d93fb1ec4a0e3562f430f441cf23863f717e8",
    (0x86b04, 0x86b44): "1df1b7ce1fd8fcbe20cde61646875e54fe38d8945ea7911afd59e025cc520a68",
    (0x86b44, 0x86b84): "acdd29a57a24ded77481f8ffb4d9b5ee61346970f96d0d956a296c36289dec28",
    (0x86c44, 0x86c84): "46e3c0b2e2f37a1f6cdc8acb0fd0ed1c83ea4e57561abaeecab6fc39219468c9",
}


def check(rom):
    expect(rom[0x515b0:0x515bc] == bytes.fromhex("e6002103 e6012003 e6022203"), "startup DPP")
    for desc, x, y, data, pc in BINDINGS:
        expect(struct.unpack_from("<5H", rom, desc) == (8, x, 8, y, data), "descriptor")
        relative = struct.pack("<H", 0x4000 | (desc & 0x3fff))
        args = (bytes.fromhex("e6f2") + relative +
                bytes.fromhex("d7400200 f2f3023c d7400200 f2f4dc3b dac4c874"))
        expect(rom.startswith(args, pc-20), f"argument binding {pc:#x}")
    expect(rom[0x8074f] == rom[0x80718] == 250, "stock follower steps")
    expect(struct.unpack_from("<3H", rom, 0x832f4) == (12, 0x3422, 0x3c7e), "width descriptor")
    expect(struct.unpack_from("<3H", rom, 0x832fa) == (12, 0x340a, 0x3c1e), "start descriptor")
    for (low, high), expected in GUARDS.items():
        expect(digest(rom[low:high]) == expected, f"factory region {low:#x}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", type=Path, nargs="?", default=ROOT / "images/stock_public/I414DA01.bin")
    rom = parser.parse_args().file.read_bytes()
    expect(digest(rom) == ROM_SHA, "I414DA01 SHA-256")
    check(rom)
    changes = (0x82c9a, 0x82ca4, 0x82cae, 0x82cb8, 0x44b88, 0x44ba2, 0x44c40, 0x527c8,
               0x44b72, 0x44bce, 0x44be0, 0x44bec, 0x44c24, 0x527ec, 0x52812, 0x44c6c,
               0x527d8, 0x8074f, 0x80718, 0x2f48a)
    for pc in changes:
        changed = bytearray(rom)
        changed[pc] ^= 1
        try:
            check(changed)
        except ValueError:
            continue
        raise ValueError(f"accepted negative control {pc:#x}")
    print(f"4 call bindings; 3 grids; shared output E00BEC; {len(changes)} negative controls")


if __name__ == "__main__":
    main()
