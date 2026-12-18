"""Read-only audit of ST10 markup, monitor meanings and descriptor-backed axes.

Byte-pattern references are candidates, not semantic confirmation. Table layouts
are accepted only for the exact helper prefixes inspected in Ghidra; other
helpers are left unresolved. See docs/re/m74k_sets.md.

python3 -I tools/audit_st10_sets.py images/stock_public_c166/I428RF09.bin
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from opencalib import dtc  # noqa: E402

READ = re.compile(rb"\xd7\x40([\x18-\x1d])\x00([\xf2\xf3\xc2\x42\x43])([\xf0-\xff])(..)", re.S)
CALL = re.compile(rb"\xe6\xfc(..)\xe6\xfd(..)(.{0,24}?)\xda(.)(..)", re.S)
AXIS8_VALUES16 = bytes.fromhex("f03edc5dd4ec0200d4fc0400dc5dd41c0600d42c0800dc4fa98e41868d03dc42a841db00")
AXIS8_VALUES8 = bytes.fromhex("f03edc5dd4ec0200d4fc0400dc5dd41c0600d42c0800dc4fa98e41868d03dc42a981db00")
AXIS16_VALUES16 = bytes.fromhex("dc5dd4fc0200d41c0400dc5dd42c0600d43c0800dc41a84f404e8d03dc43a842")
AXIS16_VALUES8 = bytes.fromhex("dc5dd4fc0200d41c0400dc5dd42c0600d43c0800dc41a84f404e8d03dc43a982")
MAP16_DESCRIPTOR = bytes.fromhex("8890888088708860dc5dd48c0c00d49c0e00dc5dd43c0800d4ac0a00")


def u16(data, address=0):
    return struct.unpack_from("<H", data, address)[0]


def physical(page, operand):
    return (page << 14) | (operand & 0x3FFF)


def far(data, offset):
    operand, page = struct.unpack_from("<HH", data, offset)
    # Only descriptor pointers into the calibration pages covered here.
    return physical(page, operand) if 0x18 <= page <= 0x1D and operand < 0x4000 else None


def tables(data):
    out = []
    for m in CALL.finditer(data[:0x68000]):
        if m.start() % 2:
            continue
        operand, page = u16(m[1]), u16(m[2])
        if operand >= 0x4000 or page > 0x1D:
            continue
        descriptor = physical(page, operand)
        helper = (m[4][0] << 16) | u16(m[5])
        if descriptor + 16 > len(data):
            continue
        spec = next(((aw, vw) for signature, aw, vw in (
            (AXIS8_VALUES16, 1, 2), (AXIS8_VALUES8, 1, 1),
            (AXIS16_VALUES16, 2, 2), (AXIS16_VALUES8, 2, 1)
        ) if data[helper:helper + len(signature)] == signature), None)
        if spec:
            aw, vw = spec
            n = u16(data, descriptor)
            axis, values = far(data, descriptor + 2), far(data, descriptor + 6)
            if not (2 <= n <= 64 and axis is not None and values is not None
                    and axis + aw * n <= len(data) and values + vw * n <= len(data)):
                continue
            out.append({"callsite": m.start(), "descriptor": descriptor, "helper": helper,
                        "kind": f"1D_u{8 * aw}_axis_u{8 * vw}_values", "axis": axis, "count": n,
                        "axis_width": aw, "value_width": vw,
                        "axis_values": vector(data, axis, n, aw), "values": values})
        elif data[helper:helper + len(MAP16_DESCRIPTOR)] == MAP16_DESCRIPTOR:
            nx, ny = u16(data, descriptor), u16(data, descriptor + 6)
            x, y, values = (far(data, descriptor + i) for i in (2, 8, 12))
            if (2 <= nx <= 32 and 2 <= ny <= 32 and None not in (x, y, values)
                    and values + nx * ny <= len(data)):
                out.append({"callsite": m.start(), "descriptor": descriptor, "helper": helper,
                            "kind": "2D_descriptor", "shape": [nx, ny],
                            "x": x, "y": y, "values": values})
    return out


def vector(data, address, count, width):
    return [int.from_bytes(data[a:a + width], "little")
            for a in range(address, address + count * width, width)]


def audit(data, entry):
    if len(data) != 0x90000 or data[:2] != b"\xfa\x00":
        raise ValueError("expected ST10 image, 0x90000 bytes, reset in segment zero")
    layout = dtc.find_layout(data)
    if layout is None:
        raise ValueError("monitor layout not established from code")
    references = {}
    for m in READ.finditer(data[:0x68000]):
        if m.start() % 2:
            continue
        target = physical(m[1][0], u16(m[4]))
        width = 2 if m[2][0] in (0xF2, 0x42) else 1
        for a in range(target, target + width):
            references.setdefault(a, []).append(m.start())
    descriptors = tables(data)
    sets = {}
    for key, function in entry["functions"].items():
        edits = function.get("edits", [])
        proposed = bytearray(data)
        mismatches, monitor_edits, read_candidates = [], [], []
        for e in edits:
            a = e["addr"]
            if not 0 <= a < len(data):
                mismatches.append({"address": a, "reason": "outside image"})
                continue
            if data[a] != e["stock"]:
                mismatches.append({"address": a, "expected": e["stock"], "actual": data[a]})
            proposed[a] = e["off"]
            if layout.mask <= a < layout.mask + layout.count:
                i = a - layout.mask
                codes = sorted({u16(data, t + 2 * i) for t in layout.tables} - {0xFFFF})
                monitor_edits.append({"address": a, "index": i,
                                      "codes": [f"P{c:04X}" for c in codes], "off": e["off"]})
            if a in references:
                read_candidates.append({"address": a, "extp_candidates": references[a]})
        axes, curves = [], []
        edited = {e["addr"] for e in edits}
        for table in descriptors:
            if "axis" not in table:
                continue
            a, n, aw, vw = table["axis"], table["count"], table["axis_width"], table["value_width"]
            if edited.intersection(range(a, a + n * aw)):
                before, after = vector(data, a, n, aw), vector(proposed, a, n, aw)
                axes.append({**table, "before": before, "after": after,
                             "before_increasing": all(x < y for x, y in zip(before, before[1:])),
                             "after_increasing": all(x < y for x, y in zip(after, after[1:]))})
            a = table["values"]
            if edited.intersection(range(a, a + n * vw)):
                curves.append({**table, "before": vector(data, a, n, vw),
                               "after": vector(proposed, a, n, vw),
                               "untouched_nonzero_bytes": [i for i in range(a, a + n * vw)
                                                           if i not in edited and proposed[i]]})
        sets[key] = {"edit_count": len(edits), "stock_mismatches": mismatches,
                     "monitor_edits": monitor_edits, "read_candidates": read_candidates,
                     "edited_axes": axes, "edited_curves": curves}
    return {"sha256": hashlib.sha256(data).hexdigest(), "monitor_mask": layout.mask,
            "monitor_count": layout.count, "descriptor_tables": descriptors, "sets": sets}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    parser.add_argument("--markup", type=Path, default=ROOT / "data/markup.json")
    args = parser.parse_args()
    db = json.loads(args.markup.read_text())
    sw = args.image.stem
    if sw not in db:
        parser.error("no markup entry for " + sw)
    print(json.dumps({"software": sw, **audit(args.image.read_bytes(), db[sw])}, indent=2))


if __name__ == "__main__":
    main()
