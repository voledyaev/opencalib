"""Inventory all direct calls to the exact I444GI04 C1642C body and batch-decode their setup."""
import argparse
import csv
import hashlib
import os
import struct
import subprocess
import tempfile
from collections import Counter
from pathlib import Path

from derive_misfire_params import Img

ROOT = Path(__file__).resolve().parents[1]
BODY_SHA256 = "1d8eb613f52ba5251c0c91e7eb338ac5ea1b86d4294f40f585ae770b4a041fb0"


def positions(data, pattern):
    start = 0
    while (pos := data.find(pattern, start)) >= 0:
        if pos % 2 == 0:
            yield pos
        start = pos + 1


def inventory(folder):
    body = (folder / "I444GI04.bin").read_bytes()[0x1642c:0x16552]
    assert hashlib.sha256(body).hexdigest() == BODY_SHA256
    with (folder / "inventory.csv").open() as listing:
        rows = list(csv.DictReader(listing))
    assert len(rows) == len({row["sha256"] for row in rows}) == 120
    patterns = {}
    stats, lengths, copies = Counter(), Counter(), Counter()
    for row in rows:
        path = folder / row["file"]
        image = Img(str(path))
        data = image.d
        assert hashlib.sha256(data).hexdigest() == row["sha256"]
        if path.stem == "I414DA01":
            continue
        helpers = list(positions(data, body))
        assert helpers, path.name
        copies[len(helpers)] += 1
        primary_descriptors, primary_arrays = set(), set()
        all_descriptors, all_arrays = {}, {}
        for number, helper in enumerate(helpers):
            target = 0xc00000 + helper
            call = bytes((0xda, target >> 16, target & 255, (target >> 8) & 255))
            for site in positions(data, call):
                assert site < 0x70000
                back, = [n for n in (14, 20, 24)
                         if data[site-n:site-n+2] == bytes.fromhex("e6 fc")]
                payload = data[site-back:site+4]
                operand, = struct.unpack_from("<H", payload, 2)
                patterns[payload] = (operand, target)
                desc = image.cal(operand)
                nx, x, ny, y, z = struct.unpack_from("<5H", data, desc)
                x, y, z = (image.cal(addr) for addr in (x, y, z))
                assert nx and ny and x+2*nx <= len(data) and y+2*ny <= len(data)
                assert z+nx*ny <= len(data)
                for start, count in ((x, nx), (y, ny)):
                    axis = struct.unpack_from(f"<{count}H", data, start)
                    assert all(left < right for left, right in zip(axis, axis[1:]))
                geometry = (nx, x, ny, y)
                assert all_arrays.setdefault(z, geometry) == geometry
                all_descriptors.setdefault(desc, []).append(site)
                lengths[back] += 1
                if number:
                    assert (nx, ny) == (8, 8)
                    stats["secondary sites"] += 1
                    stats["secondary new descriptor"] += desc not in primary_descriptors
                    stats["secondary new cell address"] += z not in primary_arrays
                else:
                    primary_descriptors.add(desc)
                    primary_arrays.add(z)
        for desc, sites in all_descriptors.items():
            if len(sites) > 1:
                print(f"{path.stem}: descriptor {desc:#x} at " + ", ".join(hex(a) for a in sites))
        stats["descriptors by image"] += len(all_descriptors)
        stats["cell addresses by image"] += len(all_arrays)
    print("Helpers per image:", sorted(copies.items()))
    print("Setup distances:", sorted(lengths.items()))
    print("Totals:", sorted(stats.items()))
    return patterns


def native(headless, patterns):
    items = [(data, ptr, target, "ok") for data, (ptr, target) in sorted(patterns.items())]
    source, ptr, target, _ = next(row for row in items if len(row[0]) == 24)
    for at, replacement, reason in ((9, 0xfc, "intervening"), (4, 0x0d, "intervening"),
                                    (len(source)-2, source[-2] ^ 2, "target"),
                                    (1, 0xfd, "setup")):
        changed = bytearray(source)
        changed[at] = replacement
        items.append((bytes(changed), ptr, target, reason))
    with tempfile.TemporaryDirectory() as directory:
        temp = Path(directory)
        fixture, meta = temp / "slots.bin", temp / "slots.txt"
        fixture.write_bytes(b"".join(data.ljust(32, bytes(1)) for data, *_ in items))
        meta.write_text("".join(f"{len(data)} {ptr} {target} {result}\n"
                                for data, ptr, target, result in items))
        cmd = [headless, temp, "audit", "-import", fixture, "-readOnly", "-noanalysis",
               "-loader", "BinaryLoader", "-loader-baseAddr", "0x0",
               "-processor", "C166:LE:16:default", "-scriptPath", ROOT / "tools/ghidra",
               "-postScript", "AuditM74U8GridCalls.java", meta,
               hashlib.sha256(fixture.read_bytes()).hexdigest()]
        result = subprocess.run(cmd, check=False, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        marker = f"M74_U8_CALLS_OK {len(patterns)} 4"
        if result.returncode or marker not in result.stdout:
            raise RuntimeError(result.stdout[-3600:])
        print(marker)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--images", type=Path, default=ROOT / "images/stock_public")
    parser.add_argument("--headless", default=os.environ.get("GHIDRA_HEADLESS"))
    args = parser.parse_args()
    if not args.headless:
        parser.error("provide --headless /path/to/support/analyzeHeadless")
    native(args.headless, inventory(args.images))
