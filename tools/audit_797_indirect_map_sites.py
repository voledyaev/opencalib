"""Read-only survey of nonliteral calls to the measured 797 u8 grid lookup."""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import re
import struct

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "data/re/797_indirect_map_sites/sites.json"
LOOKUP_SHA = "5a0f4658f62c0317268de25ac15135970933b32dcf045b1534cb72305a019d19"
WRAPPER_HEAD = bytes.fromhex("f01c f05f f0fe dc4d a98c c08e 08c2")
WRAPPER_MIDDLE = bytes.fromhex("f0a4 f0f5 f05e 28c1 dc4d 998c c08e 00c5")
WORD_ALIGNMENT = bytes.fromhex("9afc 0100 08c1")
WRAPPER_TAIL = bytes.fromhex("8840 88a0 00ce f0e1 08e1 f0fd")
STARTUP_DPP = bytes.fromhex("e600 2e00 e601 2f00 e602 3c00 e603 0300")


def digest(data):
    return sha256(data).hexdigest()


def word(data, pos):
    return struct.unpack_from("<H", data, pos)[0]


def calls(target):
    return struct.pack("<BBH", 0xda, target >> 16, target & 0xffff)


def call_target(data, at):
    if data[at] != 0xda:
        raise ValueError(f"expected CALLS at {at:#x}")
    return (data[at + 1] << 16) | word(data, at + 2)


def lookup_sites(code, target):
    return [m.start() for m in re.finditer(re.escape(calls(target)), code) if not m.start() % 2]


def cal_pointer(offset, page):
    if offset < 0x4000 and 0x2c <= page <= 0x2f:
        return (page << 14) + offset
    return None


def literal(data, call):
    for register in range(4):
        at = call - 16 + 4 * register
        if data[at:at + 2] != bytes((0xe6, 0xfc + register)):
            return False
    return all(cal_pointer(word(data, at), word(data, at + 4)) is not None
               for at in (call - 14, call - 6))


def indexed(data, call, dpp):
    # movbz r2,mem; shl r2,#2; mov r12,[r2+#off]; mov r13,[r2+#page];
    # mov r14,#stride_offset; mov r15,#stride_page.
    start = call - 22
    if (data[start:start + 2] != bytes.fromhex("c2f2")
            or data[start + 4:start + 8] != bytes.fromhex("5c22 d4c2")
            or data[start + 10:start + 12] != bytes.fromhex("d4d2")
            or data[start + 14:start + 16] != bytes.fromhex("e6fe")
            or data[start + 18:start + 20] != bytes.fromhex("e6ff")):
        return None
    offsets = [word(data, start + n) for n in (8, 12)]
    if offsets[0] + 2 != offsets[1]:
        raise ValueError(f"separate pointer arrays at {call:#x}")
    stride = cal_pointer(word(data, start + 16), word(data, start + 20))
    if stride is None or not data[stride]:
        raise ValueError(f"invalid stride pointer at {call:#x}")

    def physical(logical):
        return (dpp[logical >> 14] << 14) | (logical & 0x3fff)

    values = []
    for selector in (0, 1):
        # Each operand is paged separately, including when the selector crosses DPPs.
        args = [word(data, physical((base + 4 * selector) & 0xffff)) for base in offsets]
        address = cal_pointer(*args)
        if address is None or address >= len(data):
            raise ValueError(f"conditional pointer for selector {selector} at {call:#x}")
        values.append(address)
    if values[0] == values[1]:
        raise ValueError(f"non-discriminating selector at {call:#x}")
    return dict(call=call, slice_sha256=digest(data[start:call + 4]),
                selector_operand=word(data, start + 2), slot_operand=offsets[0],
                first_slot=physical(offsets[0]), data_if_selector_0_or_1=values,
                stride_pointer=stride, stride=data[stride])


def wrapper(data, call):
    for align in (b"", WORD_ALIGNMENT):
        second = call - len(WRAPPER_TAIL) - 4
        first = second - len(align) - len(WRAPPER_MIDDLE) - 4
        start = first - len(WRAPPER_HEAD)
        if (data[start:first] != WRAPPER_HEAD
                or data[first + 4:second] != WRAPPER_MIDDLE + align
                or data[second + 4:call] != WRAPPER_TAIL
                or data[call + 4:call + 8] != bytes.fromhex("0804 db00")):
            continue
        return dict(call=call, entry=start, end=call + 8,
                    slice_sha256=digest(data[start:call + 8]),
                    inner_targets=[call_target(data, first), call_target(data, second)],
                    word_alignment=bool(align),
                    immediate_calls_to_entry=lookup_sites(data[:0xb0000], start))
    raise ValueError(f"unclassified nonliteral lookup call at {call:#x}")


def inventory(folder):
    manifest = ROOT / "data/re/797_maps_2d/layout_manifest.json"
    registry = ROOT / "data/re/797_groups/guardmanifest_all.json"
    originals = {r["software"]: r["source_sha256"] for r in json.loads(registry.read_text())["profiles"]}
    profiles = []
    for ref in json.loads(manifest.read_text())["profiles"]:
        sw = ref["software"]
        data = (folder / (sw + ".bin")).read_bytes()
        lookup = ref["lookup_helper"]
        file_sha = digest(data)
        if (len(data) != 0xd0000 or file_sha != originals[sw] or file_sha != ref["source_sha256"]
                or data[0xb8337:0xb833f].decode("ascii") != sw
                or data[0x258:0x268] != STARTUP_DPP
                or digest(data[lookup:lookup + 116]) != LOOKUP_SHA):
            raise ValueError(f"{sw}: unexpected image, startup pages, identity or complete helper")
        dpp = [word(data, 0x25a + 4 * n) for n in range(4)]
        sites = lookup_sites(data[:0xb0000], lookup)
        dynamic, wrappers = [], []
        for call in sites:
            if literal(data, call):
                continue
            row = indexed(data, call, dpp)
            if row:
                dynamic.append(row)
            else:
                wrappers.append(wrapper(data, call))
        profiles.append(dict(software=sw, sha256=file_sha, lookup=lookup, aligned_calls=len(sites),
                             indexed=dynamic, wrappers=wrappers))
    if len(profiles) != 42 or len({p["sha256"] for p in profiles}) != 42:
        raise ValueError("factory coverage differs")
    return dict(lookup_sha256=LOOKUP_SHA, startup_dpp_sha256=digest(STARTUP_DPP), profiles=profiles)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--images", type=Path, default=ROOT / "images/stock_public_797")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    audit = inventory(args.images)
    encoded = json.dumps(audit, indent=1) + "\n"
    if args.write:
        OUT.write_text(encoded)
    elif OUT.read_text() != encoded:
        raise SystemExit("recorded inventory differs")
    profiles = audit["profiles"]
    print("aligned calls", sum(r["aligned_calls"] for r in profiles))
    print("indexed calls by stride", dict(Counter(s["stride"] for r in profiles for s in r["indexed"])))
    print("wrapper calls", sum(len(r["wrappers"]) for r in profiles))


if __name__ == "__main__":
    main()
