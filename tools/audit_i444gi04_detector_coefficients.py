"""Verify three stock grids used to construct thresholds in the I444GI04 detector."""

import argparse
import hashlib
import struct
from pathlib import Path

from audit_i444gi04_coolant_axes import FACTORY, ROOT, offset

GRIDS = (
    (0x23E4A, 0x82230, 0x86FD6, 51, 51),
    (0x23D76, 0x8224C, 0x870D6, 34, 254),
    (0x23AB2, 0x82214, 0x87326, 22, 97),
)
INPUTS_CALL = bytes.fromhex("d7408003 f2fd681d d7408003 f2fe341c dac12c64")
# Decoded stock instruction ranges, including the intervening local-frame lifetime.
BLOCKS = {
    (0x1642C, 0x16552): "1d8eb613f52ba5251c0c91e7eb338ac5ea1b86d4294f40f585ae770b4a041fb0",
    (0x16142, 0x161C4): "b9cd64b1914b9a7643ea20dc6f6445d79c732b45626934fb0c3a950dc8404c36",
    (0x35794, 0x35806): "e31d49c3f7193f48cecf833869d7dae213273f9ccc0af5af1c016cf91532b6d6",
    (0x239DE, 0x2420E): "ee44beb4676a4c29f3e062b85de3996ca8c6e2e609e49818cc1b86084da0ef33",
    (0x2798C, 0x279AC): "17fda25b7e7080ce29075069a916ecc1e551a61d5bb4d8b61f68fdec4530f932",
    (0x27C9A, 0x27CB2): "a90d742553f5dd4150057a407efc4bc3f84f24b2f70b43d9e1cf7be6fe6d8e0d",
    (0x27E78, 0x27E94): "77d998293ec3916d0edc785036501fbedce2f605e105280c538262ce4013bce9",
    (0x27F44, 0x27F60): "c9b6f52ef4de1f303520ea60b027019598b731274b773e3c97f33177a68ce126",
    (0x28002, 0x2801E): "b2a6f3acd3de751b6075da7aa949da26548f26ca729a0bc043ce0baf3bdd9941",
    (0x280B6, 0x280FC): "6ca0b5a1912d456f16acbe220e2e882d94f678bd02321ba437731956c20633f7",
    (0x293CC, 0x293DE): "0106f58035f969eb76453aa14de3da18a5b389aa359fe37f06b2d8d2a81098b1",
}


def verify(rom):
    for call, descriptor, cells, minimum, maximum in GRIDS:
        if (
            rom[call - 20 : call - 18] != bytes.fromhex("e6fc")
            or rom[call - 16 : call + 4] != INPUTS_CALL
        ):
            raise ValueError("inputs or callee")
        if offset(struct.unpack_from("<H", rom, call - 18)[0]) != descriptor:
            raise ValueError("caller descriptor")
        nx, px, ny, py, pv = struct.unpack_from("<BxHBxHH", rom, descriptor)
        if (nx, ny, offset(px), offset(py), offset(pv)) != (16, 16, 0x84752, 0x84730, cells):
            raise ValueError("descriptor fields")
        values = rom[cells : cells + 256]
        if (min(values), max(values)) != (minimum, maximum):
            raise ValueError("stock cells")
    for addr, bounds in ((0x84752, (180, 2700)), (0x84730, (600, 7500))):
        nodes = struct.unpack_from("<16H", rom, addr)
        if (nodes[0], nodes[-1]) != bounds or tuple(sorted(set(nodes))) != nodes:
            raise ValueError("axis")
    if (rom[0x81264], rom[0x81266], rom[0x805CE], struct.unpack_from("<H", rom, 0x801F2)[0]) != (
        128,
        128,
        230,
        126,
    ):
        raise ValueError("stock controls")
    for (start, end), digest in BLOCKS.items():
        if hashlib.sha256(rom[start:end]).hexdigest() != digest:
            raise ValueError(f"consumer code at {start:#x}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path, nargs="?", default=ROOT / "images/I444GI04_stock.bin")
    rom = parser.parse_args().image.read_bytes()
    if hashlib.sha256(rom).hexdigest() != FACTORY:
        raise ValueError("requires stock I444GI04")
    verify(rom)
    # Each negative control enters the structural verifier directly, without its full-image gate.
    changes = (
        (0x82230 + 8, "descriptor fields"),
        (0x8224C + 2, "descriptor fields"),
        (0x23AA6 + 2, "inputs or callee"),
        (0x23AD0 + 2, "consumer code"),
        (0x23E2C, "consumer code"),
        (0x24022 + 2, "consumer code"),
        (0x241DC + 1, "consumer code"),
        (0x241FA + 1, "consumer code"),
        (0x27F4C + 2, "consumer code"),
        (0x81266, "stock controls"),
    )
    for addr, reason in changes:
        changed = bytearray(rom)
        changed[addr] ^= 1
        try:
            verify(changed)
        except ValueError as exc:
            if not str(exc).startswith(reason):
                raise
        else:
            raise ValueError(f"unnoticed change at {addr:#x}")
    for call, desc, cells, minimum, maximum in GRIDS:
        print(f"{cells:#x} 16x16 u8 {minimum}..{maximum} desc={desc:#x} call={0xC00000 + call:#x}")
    print(f"Verified {len(BLOCKS)} instruction ranges and {len(changes)} negative controls")


if __name__ == "__main__":
    main()
