"""Trace r12/r13 literal operands of signed-axis lookalikes to the first straight-line CALLS."""

import argparse
import hashlib
import json
import re
from collections import Counter, defaultdict
from pathlib import Path

from audit_797_s8_u8_overlaps import FOLDER, ROOT, load, transfer

LITERAL = re.compile(rb"\xe6\xfc(..)\xe6\xfd(..)", re.DOTALL)
# Ends are exclusive and were measured from the normal entries by Ghidra CFG traversal.
BODIES = {
    "inline_unsigned_search": (0x22C46, 0x22D30),
    "two_unsigned_helpers": (0x231F0, 0x2322A),
    "unsigned_node_search": (0x238C8, 0x23938),
    "high_byte_index": (0x23848, 0x23854),
}
INNER = ((14, 0x21C4A, 0x21C8A), (34, 0x21C4A, 0x21C8A), (50, 0x23590, 0x23604))


def callee(data, entry, reference):
    for label, (lo, hi) in BODIES.items():
        template = reference[lo:hi]
        body = bytearray(data[entry : entry + hi - lo])
        nested = []
        if label == "two_unsigned_helpers":
            for delta, start, end in INNER:
                dst = transfer(data, entry + delta)
                if data[dst : dst + end - start] != reference[start:end]:
                    break
                body[delta + 1 : delta + 4] = template[delta + 1 : delta + 4]
                nested.append(dst)
            if len(nested) != len(INNER):
                continue
        if body == template:
            return label, nested
    return "unclassified_body", []


def trace(data, pc):
    # Only allow moves into r14/r15 and single-instruction EXTP prefixes attached
    # to a direct memory load into one of those registers.
    while True:
        op = data[pc : pc + 2]
        if op == b"\xd7\x40" and data[pc + 4 : pc + 6] in (
            b"\xc2\xfe",
            b"\xc2\xff",
            b"\xf2\xfe",
            b"\xf2\xff",
        ):
            pc += 8
        elif op in (b"\xc2\xfe", b"\xc2\xff", b"\xf2\xfe", b"\xf2\xff"):
            pc += 4
        elif op in (b"\xc0\x8f", b"\xc0\x8e"):
            pc += 2
        else:
            return pc, transfer(data, pc) if data[pc] == 0xDA else None


def audit(profile, previous, data, reference):
    sha = profile["sha256"]
    if hashlib.sha256(data).hexdigest() != sha:
        raise ValueError("factory image mismatch")
    entry = previous["entry"]
    candidates = {r[0] for r in profile["candidates"]}
    sites, targets = [], {}
    for m in LITERAL.finditer(data[:0xB0000]):
        off, page = (int.from_bytes(v, "little") for v in m.groups())
        desc = page * 16384 + off
        if m.start() % 2 or off >= 16384 or desc not in candidates:
            continue
        stop, dest = trace(data, m.end())
        if dest is not None and dest not in targets:
            label, inner = callee(data, dest, reference)
            targets[dest] = {"kind": label, "inner": inner}
        sites.append([desc, m.start(), stop, dest])
    if (
        len({r[0] for r in sites})
        != previous["descriptor_lookalikes"]["with_immediate_far_pointer"]
    ):
        raise ValueError("distinct candidate count differs")
    return {
        "software": profile["software"],
        "sha256": sha,
        "signed_entry": entry,
        "targets": [[k, v] for k, v in sorted(targets.items())],
        "sites": sites,
    }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--images", type=Path, default=ROOT / "images/stock_public_797")
    p.add_argument("--write", action="store_true")
    args = p.parse_args()
    ref = (args.images / "B120EQ16.bin").read_bytes()
    if (
        hashlib.sha256(ref).hexdigest()
        != "ec6ccc8228bce456cba9ba2ff3c2bd916446f40c9b7e838abb57f9d90b9edb7b"
    ):
        raise ValueError("reference ROM differs")
    previous = {r["sha256"]: r for r in load(FOLDER / "references.json")}
    rows = [
        audit(p, previous[p["sha256"]], (args.images / (p["software"] + ".bin")).read_bytes(), ref)
        for p in load(FOLDER / "s8_u8_overlaps.json")
    ]
    path = FOLDER / "candidate_calls.json"
    encoded = json.dumps(rows, separators=(",", ":")) + "\n"
    if args.write:
        path.write_text(encoded)
    elif path.read_text() != encoded:
        raise SystemExit("reviewed candidate CALLS inventory differs")
    counts, unique = Counter(), defaultdict(set)
    for row in rows:
        labels = dict(row["targets"])
        for desc, _, _, dest in row["sites"]:
            kind = labels[dest]["kind"] if dest is not None else "unresolved"
            counts[kind] += 1
            unique[kind].add((row["sha256"], desc))
    print("CALLS / distinct descriptors", {k: [v, len(unique[k])] for k, v in counts.items()})


if __name__ == "__main__":
    main()
