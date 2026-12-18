"""Link a verified shared M74 grid to the word used by four signed comparisons."""

import argparse
import csv
import hashlib
import json
import struct
from collections import Counter
from pathlib import Path

from audit_m74_grid_roles import CODE_END, PAGE, ROOT, aligned, shared_grids

PATHS = json.loads(Path(__file__).with_name("m74_four_comparison_paths.json").read_text())
PRODUCERS = {
    "byte": bytes.fromhex("c086 f019 c029 1b69 4607807f fd03 e6f6ff00 0d03 f2f60efe 7c76 e4c00100"),
    "word": bytes.fromhex("c088 c4800200"),
}
COMPARISONS = (
    ("f079 bcf7", "f2fc", "409c 3870", "fc6d"),
    ("f079 bcf7", "f2fd", "409d 3870", "fc6e"),
    ("f0ed bcfe", "f2ff", "40df 38e0", "fc6f"),
    ("f06f bcf6", "f2f1", "40f1 3860", "fc6c"),
)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def call_target(rom, pc):
    if not 0 <= pc <= len(rom) - 4 or rom[pc] != 0xDA:
        return None
    target = ((rom[pc + 1] - 0xC0) << 16) + int.from_bytes(rom[pc + 2:pc + 4], "little")
    return target if 0 <= target < min(CODE_END, len(rom)) and not target % 2 else None


def helpers_match(rom, pc, family):
    byte = family == "byte"
    expected = PATHS[family]["helpers"]
    calls = [(0, "grid", 294), (708 if byte else 658, "grid", 294),
             (792 if byte else 722, "curve", 114), (1000 if byte else 934, "curve2", 114)]
    if byte:
        calls.append((1432, "multiply", 24))
    for offset, name, size in calls:
        target = call_target(rom, pc + offset)
        if target is None:
            return False
        body = rom[target:target + size]
        if name == "curve2":
            division = call_target(rom, target + 108)
            if division is None or digest(rom[division:division + 132]) != expected["divide"]:
                return False
            body = body[:109] + bytes(3) + body[112:]
        if digest(body) != expected[name]:
            return False
    return True


def threshold_operand(rom, pc, family):
    template = PATHS[family]
    start, end = template["blocks"][-1]
    window = bytearray(rom[pc:pc + end])
    if len(window) != end:
        return None
    # All repeated state and decay-step operands must refer to their original shared words.
    groups = ((92, 102, 120, 132), (106, 124)) if family == "byte" else (
        (70, 80, 98, 110), (84, 102))
    for offsets in groups:
        if len({bytes(window[start + off:start + off + 2]) for off in offsets}) != 1:
            return None
    result = bytes(window[end - 2:end])
    if result[0] % 2:
        return None
    # Masks describe observed relocated operands and bit addresses. Keep branch displacements,
    # stack slot numbers, and comparison register arithmetic byte-exact on the witness path.
    for bits, offsets in template["variable_bits"].items():
        for offset in offsets:
            window[offset] &= 255 ^ int(bits)
    instructions = b"".join(window[first:last] for first, last in template["blocks"])
    return result if digest(instructions) == template["sha256"] else None


def comparison_sites(rom, threshold):
    sites = []
    for extend, load, compare, bit in COMPARISONS:
        pattern = (bytes.fromhex(extend) + PAGE + bytes.fromhex(load) + threshold
                   + bytes.fromhex(compare + " cd02 6f88 0d01 6e88 4a88 " + bit))
        hits = list(aligned(rom, pattern))
        if len(hits) != 1:
            return []
        sites.extend(hits)
    return sites if sites == sorted(sites) else []


def roles(rom: bytes, shared: list[tuple[int, int]]) -> dict[int, str]:
    """Accept the caller's verified seven sorted (cell file offset, CALLS offset) bindings."""
    if len(shared) != 7 or list(shared) != sorted(shared) or len({a for a, _ in shared}) != 7:
        return {}
    cells, pc = shared[3]
    if pc % 2 or not 20 <= pc < min(len(rom) - 34, CODE_END):
        return {}
    if any(not rom.startswith(sig, pc + delta) for delta, sig in (
        (-20, bytes.fromhex("e6fc")), (-16, PAGE + bytes.fromhex("f2fd")),
        (-8, PAGE + bytes.fromhex("f2fe")))):
        return {}
    # This corpus resolves selector 1 into page 0x320 and selector 0 into 0x321.
    # Independent CLI discovery verifies DPP resolution before this additional identity check.
    pointer = int.from_bytes(rom[pc - 18:pc - 16], "little")
    descriptor = 0x80000 + (pointer & 0x3FFF)
    if pointer >> 14 != 1 or descriptor + 10 > len(rom):
        return {}
    nx, _, ny, _, data = struct.unpack_from("<5H", rom, descriptor)
    if (nx, ny) != (16, 16) or data >= 0x4000 or cells != 0x84000 + data:
        return {}
    for family, producer in PRODUCERS.items():
        if rom.startswith(producer, pc + 4) and helpers_match(rom, pc, family):
            threshold = threshold_operand(rom, pc, family)
            if threshold and comparison_sites(rom, threshold):
                return {cells: "four"}
    return {}


def controls(rom, shared, family):
    pc = shared[3][1]
    byte = family == "byte"
    start, end = PATHS[family]["blocks"][-1]
    threshold = threshold_operand(rom, pc, family)
    sites = comparison_sites(rom, threshold)
    changes = [pc - 16, pc, pc + 4, pc + (32 if byte else 8),
               pc + (568 if byte else 802), pc + (708 if byte else 658) + 2,
               pc + start, pc + start + (102 if byte else 80), pc + end - 2]
    descriptor = 0x80000 + (int.from_bytes(rom[pc - 18:pc - 16], "little") & 0x3FFF)
    changes.extend((descriptor, descriptor + 8))
    changes.extend(site + 10 for site in sites)
    changes.extend((sites[2] + 12, sites[3] + 25))
    for address in changes:
        altered = bytearray(rom)
        altered[address] ^= 1
        if roles(altered, shared):
            raise ValueError(f"accepted mutation at {address:#x}")
    return len(changes)


def main():
    from audit_m74_u8_grid_calls import BODY_SHA256
    from derive_misfire_params import Img

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path, nargs="?", default=ROOT / "images/stock_public")
    folder = parser.parse_args().folder
    grid = (folder / "I444GI04.bin").read_bytes()[0x1642C:0x16552]
    if digest(grid) != BODY_SHA256:
        raise ValueError("reference interpolator changed")
    counts = Counter()
    seen = set()
    with (folder / "inventory.csv").open() as inventory:
        for row in csv.DictReader(inventory):
            path = folder / row["file"]
            image = Img(str(path))
            if digest(image.d) != row["sha256"] or row["sha256"] in seen:
                raise ValueError(path)
            seen.add(row["sha256"])
            shared = shared_grids(image, grid)
            found = roles(image.d, shared)
            if not shared:
                counts["no_group"] += 1
                continue
            cells, pc = shared[3]
            if found != {cells: "four"}:
                raise ValueError(f"{path.stem}: unverified consumer")
            family = "byte" if image.d.startswith(PRODUCERS["byte"], pc + 4) else "word"
            counts[family] += 1
            if path.stem in ("I444GI04", "I414DB02"):
                counts["controls"] += controls(image.d, shared, family)
            print(f"{path.stem} {cells:#x} {pc:#x} {family}")
    print(dict(counts))
    if counts != {"byte": 97, "word": 22, "no_group": 1, "controls": 34}:
        raise ValueError("coverage changed")


if __name__ == "__main__":
    main()
