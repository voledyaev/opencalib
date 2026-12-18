"""Find the coolant input, local reference term and RPM subtraction on each M74."""

import argparse
import csv
import hashlib
import re
import struct
import sys
from pathlib import Path

from audit_m74_fan_channels import derive_fan_channels
from derive_misfire_params import Img, derive_fuel_off

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from opencalib import m74grids

FIXTURE_SHA = "b8f3bd67f0d6cb74173c5c83f8ed749c2c534925e55b540d7ab9627b1cfc1685"
PAGE = bytes.fromhex("d7408003")
LOAD = rb"\xe6\xfc..\xd7\x40\x80\x03\xc2\xfd..\xda\xc1.."
PAIR = re.compile(rb"\x8a.\x02.\x9a.\x0a." + LOAD + rb"\xf0\x94\x0d\x09" + LOAD + rb"\xf0\x94", re.DOTALL)
SINGLE = re.compile(LOAD + PAGE + rb"\xc2\xf9..\x00\x49\xc4\x40..", re.DOTALL)
DIFF = re.compile(PAGE + rb"\xf2\xfc(..)" + PAGE + rb"\xf2([\xf6\xf9\xfe])(..)(?:\xe0[\x06\x07])?\x20(.)\x38\xd0", re.DOTALL)


def word(data, pos):
    return struct.unpack_from("<H", data, pos)[0]


def recognize(data, temperature, rpm):
    setup = [[m.start()+8, m.start()+28] for m in PAIR.finditer(data) if not m.start() % 2]
    setup += [[m.start()] for m in SINGLE.finditer(data) if not m.start() % 2]
    valid = []
    for sites in setup:
        first, last = sites[0], sites[-1]
        if any(word(data, p+10) != temperature for p in sites):
            continue
        for diff in DIFF.finditer(data, first+70, first+460):
            if (word(data, diff.start()+6) != rpm or diff[2][0]-0x30 != diff[4][0]
                    or diff.start() % 2):
                continue
            dest = diff[3]
            stores = re.finditer(PAGE + rb"\xf6[\xfd\xfe]" + re.escape(dest),
                                 data[first+1600:first+4100])
            for store in stores:
                stop = first+1600+store.end()
                load = next((p for p in range(stop-552, stop-352, 2)
                             if data[p:p+2] == b"\xd4\xc0"), None)
                if load is None:
                    continue
                slot = word(data, load+2)
                # The same stack word must survive until the maximum selection.
                writers = [p for p in range(last+16, load, 2)
                           if data[p] == 0xc4 and not data[p+1] & 15 and word(data, p+2) == slot]
                if len(writers) != 1 or writers[0] > last+96 or slot not in (4, 6, 8, 10, 12, 14):
                    continue
                cut = writers[0]+4
                # Each fixture is a pair of unmodified, PC-relative instruction
                # slices. Keep the final RPM minus reference operation as well.
                header = struct.pack("<7H", int.from_bytes(dest, "little"), slot,
                                     cut-first-16, stop-load, last-first, rpm, len(diff[0]))
                head = header.ljust(32, b"\0") + data[first+16:cut]
                fixture = head.ljust(160, b"\0") + diff[0]
                fixture = fixture.ljust(256, b"\0") + data[load:stop]
                valid.append(([temperature, *sites], fixture.ljust(1024, b"\0")))
    if len(valid) != 1:
        raise ValueError(f"expected one RPM reference path, found {len(valid)}")
    return valid[0]


def check(image, rpm):
    fan = derive_fan_channels(image)
    result, fixture = recognize(image.d, fan["temperature_operand"], rpm)
    m74grids.rpm_curves(image.d, result, hashlib.sha256(image.d).hexdigest())
    return result, fixture


def negative_controls(data, record, rpm):
    temperature, *sites = record
    original = recognize(data, temperature, rpm)
    first, last = sites[0], sites[-1]
    desc = m74grids.offset(word(data, first+2))
    axis = m74grids.offset(word(data, desc+2))
    helper = 0x10000 + word(data, first+14)
    # Exercise the actual binding independently of full-file SHA rejection.
    for pos in (first, last+10, last+12, helper+32, desc, axis+1):
        altered = bytearray(data)
        if pos == axis+1:
            altered[pos] = altered[axis]
        else:
            altered[pos] ^= 1
        try:
            m74grids.rpm_curves(altered, record, "")
        except ValueError:
            continue
        raise ValueError(f"accepted changed descriptor or helper at {pos:#x}")
    # Neither the same-looking axis nor a different use of the same stack
    # offset establishes that the final word is compared with measured RPM.
    diff, = DIFF.finditer(data, first+70, first+460)
    for pos in (last+16, diff.start()+6, diff.start()+14, diff.end()-1):
        changed = bytearray(data)
        changed[pos] ^= 1
        try:
            if recognize(changed, temperature, rpm) != original:
                continue
        except ValueError:
            continue
        raise ValueError(f"accepted changed reference path at {pos:#x}")


def audit(folder):
    fixtures = bytearray()
    curves = 0
    with (folder / "inventory.csv").open(encoding="utf-8") as stream:
        for row in sorted(csv.DictReader(stream), key=lambda r: r["file"]):
            image = Img(str(folder / row["file"]))
            if hashlib.sha256(image.d).hexdigest() != row["sha256"]:
                raise ValueError("inventory mismatch")
            if row["file"] == "I414DA01.bin":
                continue
            fuel, = derive_fuel_off(image)
            record, clip = check(image, fuel["rpm"])
            if row["file"] in ("I444GI04.bin", "I414DB02.bin", "I475MD02.bin"):
                negative_controls(image.d, record, fuel["rpm"])
            fixtures.extend(clip)
            curves += len(record)-1
    if hashlib.sha256(fixtures).hexdigest() != FIXTURE_SHA:
        raise ValueError("native transfer slices changed")
    if len(fixtures) != 119*1024 or curves != 231:
        raise ValueError("unexpected corpus coverage")
    return fixtures


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--folder", type=Path, default=ROOT / "images/stock_public")
    parser.add_argument("--fixtures", type=Path)
    args = parser.parse_args()
    clips = audit(args.folder)
    print("119 files, 231 paths, 30 negative controls", hashlib.sha256(clips).hexdigest())
    if args.fixtures:
        args.fixtures.write_bytes(clips)
