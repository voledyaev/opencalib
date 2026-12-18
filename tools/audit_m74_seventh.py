"""Check the shared M74 grid stored in one RAM byte and bounded candidate readers."""
import argparse
import csv
import hashlib
import re
import struct
import subprocess
from collections import Counter
from pathlib import Path
from tempfile import TemporaryDirectory

from audit_m74_grid_roles import CODE_END, PAGE, ROOT, shared_grids
from audit_m74_u8_grid_calls import BODY_SHA256
from derive_misfire_params import Img

GRID = "e1ed73e5f5c192d9a3d0cc67322603fe1671eedfb88d95af2338f5b2f9dbee35"
FOUR_LOOP = "7f7e3163edcd60ceb1e6477ca1168c41d31ddeea4d7803d5bfe225cd5d2c2227"
hx = bytes.fromhex
# Counter zero, MOVBZ, paged indexed byte load, compare with 255, bit set,
# increment the same counter, unsigned compare with 10, branch back to MOVBZ.
TEN_LOOP = re.compile(
    hx("f78e") + b"(?P<counter>..)" + hx("c2fd") + b"(?P=counter)" +
    re.escape(PAGE + hx("f42d")) + b"(?P<base>..)" +
    re.escape(hx("c02d46fdff002d01")) + b"(?:\xcf|\xef)\xfc" +
    hx("258f") + b"(?P=counter)" + hx("f3f2") + b"(?P=counter)" +
    re.escape(hx("47f20a008dee")), re.DOTALL)
PAGE_FIRST = re.compile(b"(?=" + hx("d7") + b"[\x40\x50\x60\x70]" + hx("8003") + b"..(..))", re.DOTALL)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def grid_store(rom, shared):
    if len(shared) != 7:
        raise ValueError("missing group")
    cells, pc = shared[4]
    if (not rom.startswith(hx("e6fc"), pc - 20)
            or not rom.startswith(PAGE + hx("f2fd"), pc - 16)
            or not rom.startswith(PAGE + hx("f2fe"), pc - 8)
            or not rom.startswith(PAGE + hx("f7f8"), pc + 4)
            or digest(rom[cells:cells + 256]) != GRID):
        raise ValueError("unexpected grid or argument/store instructions")
    dest = int.from_bytes(rom[pc + 10:pc + 12], "little")
    if not 0 < dest < 0x4000 or not dest % 2:
        raise ValueError("unexpected RAM byte")
    return pc, dest


def first_paged_operands(rom, dest):
    """Any aligned first 4-byte instruction candidate after immediate EXTP 0x380."""
    aliases = {dest, dest - 1}
    return {m.start() for m in PAGE_FIRST.finditer(rom, 0, CODE_END)
            if not m.start() % 2 and int.from_bytes(m[1], "little") & 0x3fff in aliases}


def literal_candidates(rom, dest, store_operand):
    counts = Counter()
    for low in (dest, dest - 1):
        for selector in range(4):
            literal = (low | selector << 14).to_bytes(2, "little")
            at = rom.find(literal, 0, CODE_END)
            while at >= 0:
                if at % 2 == 0 and at != store_operand:
                    counts["other aligned literals"] += 1
                    if at >= 8 and rom[at - 2] in (0xf2, 0xf3, 0xc2, 0xd2, 0xd4, 0xf4):
                        if rom[at-8:at+4] == hx("5c4c e154 d4dc c270 b8d7 b949"):
                            counts["overlapping operand"] += 1
                        elif rom[at-6:at-2] == hx("d7401303") and rom[at-2:at] == hx("d4cc"):
                            counts["indexed other page"] += 1
                        else:
                            raise ValueError(f"unreviewed literal load candidate {at:#x}")
                at = rom.find(literal, at + 1, CODE_END)
    return counts


def check_rom(rom, shared):
    pc, dest = grid_store(rom, shared)
    if first_paged_operands(rom, dest) != {pc + 4}:
        raise ValueError("unexpected direct paged operand")
    loops = []
    for m in TEN_LOOP.finditer(rom, 0, CODE_END):
        if m.start() % 2:
            continue
        base = int.from_bytes(m["base"], "little")
        if not 0 < base < dest or dest <= base + 9:
            raise ValueError("candidate loop intersects result, or address family changed")
        loops.append((m.start() + 12, base))
    if not loops:
        raise ValueError("bounded reader not found")

    counts = literal_candidates(rom, dest, pc + 10)
    for address in (dest, dest - 1):
        physical = 0xE00000 + address
        for pattern in (physical.to_bytes(4, "little"), physical.to_bytes(4, "big"),
                        address.to_bytes(2, "little") + hx("8003"),
                        hx("8003") + address.to_bytes(2, "little")):
            if pattern in rom:
                raise ValueError("new full pointer candidate")
        for order in ("little", "big"):
            for match in re.finditer(re.escape(physical.to_bytes(3, order)), rom):
                at = match.start()
                if order == "little" and at == pc + 10 and rom[at+2:at+4] == hx("e00e"):
                    counts["store + MOV"] += 1
                elif order == "big" and not at % 2 and rom[at:at+2] == hx("e017") and (
                        rom.startswith(hx("0d01"), at + 2) or rom.startswith(hx("c470"), at + 2)):
                    counts["MOV + following instruction"] += 1
                else:
                    raise ValueError(f"new packed pointer candidate {at:#x}")
    return dest, loops, counts


def controls(rom, shared):
    pc, dest = grid_store(rom, shared)
    for at in (shared[4][0], pc - 16, pc + 4, pc + 8):
        changed = bytearray(rom)
        changed[at] ^= 1
        try:
            grid_store(changed, shared)
        except ValueError:
            continue
        raise ValueError(f"accepted changed grid binding at {at:#x}")
    for represented in (dest, dest - 1, dest | 0xC000):
        changed = bytearray(rom)
        changed[0x30000:0x30008] = PAGE + hx("f2fc") + represented.to_bytes(2, "little")
        if first_paged_operands(changed, dest) != {pc + 4, 0x30000}:
            raise ValueError("missed planted direct operand")
    changed = bytearray(rom)
    changed[0x58ca8:0x58caa] = (dest - 9).to_bytes(2, "little")
    try:
        check_rom(changed, shared)
    except ValueError as exc:
        if "intersects" not in str(exc):
            raise
    else:
        raise ValueError("missed coverage of last indexed byte")
    if digest(rom[0x23644:0x237d4]) != FOUR_LOOP:
        raise ValueError("I444GI04 four-entry Ghidra witness changed")


def verify_registers(headless, segments):
    with TemporaryDirectory() as work:
        packed = Path(work, "r4.bin")
        with packed.open("wb") as stream:
            for start, dest, code in segments:
                if not 4 <= start <= 65536 - 4096 or len(code) != 4096:
                    raise ValueError("R4 window crosses segment")
                segment = bytearray(65536)
                struct.pack_into("<HH", segment, 0, start, dest)
                segment[start:start+4096] = code
                stream.write(segment)
        run = subprocess.run([str(headless), work, "seventh", "-import", str(packed), "-readOnly",
                              "-noanalysis", "-loader", "BinaryLoader", "-loader-baseAddr", "0x100000",
                              "-processor", "C166:LE:16:default", "-scriptPath", str(ROOT / "tools/ghidra"),
                              "-postScript", "VerifyM74Seventh.java"], capture_output=True, text=True, check=True)
        log = run.stdout + run.stderr
        if "VerifyM74Seventh.java> M74_SEVENTH_OK " not in log:
            raise ValueError(log[-3200:])
        print(next(line for line in log.splitlines() if "M74_SEVENTH_OK" in line))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", nargs="?", type=Path, default=ROOT / "images/stock_public")
    parser.add_argument("--headless", type=Path)
    args = parser.parse_args()
    folder = args.folder
    segments = []
    helper = (folder / "I444GI04.bin").read_bytes()[0x1642c:0x16552]
    if digest(helper) != BODY_SHA256:
        raise ValueError("reference interpolator changed")
    seen, addresses, distances = set(), set(), []
    counts = Counter()
    with (folder / "inventory.csv").open() as stream:
        for row in csv.DictReader(stream):
            path = folder / row["file"]
            image = Img(str(path))
            if digest(image.d) != row["sha256"] or row["sha256"] in seen:
                raise ValueError(path)
            seen.add(row["sha256"])
            shared = shared_grids(image, helper)
            if not shared:
                counts["no group"] += 1
                continue
            dest, loops, pointers = check_rom(image.d, shared)
            if args.headless:
                store = shared[4][1] + 8
                segments.append((store & 65535, dest, image.d[store:store+4096]))
            addresses.add(dest)
            counts.update(pointers)
            counts["grids"] += 1
            counts["bounded reads"] += len(loops)
            distances.extend(dest - base for _, base in loops)
            if path.stem == "I444GI04":
                controls(image.d, shared)
            print(f"{path.stem} cells={shared[4][0]:#x} RAM={0xe00000 + dest:#x} loops={len(loops)}")
    print(dict(counts), "destinations", len(addresses), "distances", min(distances), max(distances))
    if (len(seen), len(addresses), min(distances), max(distances)) != (120, 25, 177, 227) or counts != {
            "no group": 1, "grids": 119, "bounded reads": 223,
            "store + MOV": 119, "MOV + following instruction": 22,
            "other aligned literals": 642, "overlapping operand": 4, "indexed other page": 1}:
        raise ValueError("factory coverage changed")
    if args.headless:
        verify_registers(args.headless, segments)


if __name__ == "__main__":
    main()
