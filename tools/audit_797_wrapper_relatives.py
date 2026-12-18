"""Search local ROMs for related signed-axis code and validate the distinct external mixed-axis ABI."""

import argparse
import json
import re
import struct
from collections import defaultdict
from pathlib import Path

from audit_797_indirect_map_sites import ROOT, WRAPPER_HEAD, WRAPPER_MIDDLE, WRAPPER_TAIL, digest
from audit_797_wrapper_axes import FOLDER

BODIES = {
    "s8": (0x21C8A, 0x21CCA),
    "u8": (0x21C4A, 0x21C8A),
    "u16": (0x21CCA, 0x21D12),
    "lookup": (0x2351C, 0x23590),
}
EXTERNAL = 0x800000
# Position-independent search for the ordered signed byte comparisons. Preserve
# signed cc in three branches, allow a different register pair and branch span.
SIGNED_TESTS = re.compile(rb"\x49.\xbd.{5}\xdc.\x49.\xdd.\xdc.\x49.\xdd.", re.DOTALL)
EXTERNAL_HEAD = bytes.fromhex("66ff ff00 88f0 f04c f0cd f0de c08e")
EXTERNAL_SINGLE = bytes.fromhex("f01c f0cd f0de f0e1 f4a0 0400 c0af")


def u16(data, at):
    return struct.unpack_from("<H", data, at)[0]


def occurrences(data, pattern):
    return [m.start() for m in re.finditer(re.escape(pattern), data) if m.start() % 2 == 0]


def target(data, call, base):
    if data[call] != 0xDA:
        raise ValueError("not a far call")
    return ((data[call + 1] << 16) | u16(data, call + 2)) - base


def transfers(data, address, base, code_end=None):
    # Near and relative forms retain the segment of the source instruction.
    end = min(len(data), code_end or len(data))
    result = []
    ip = address + base
    absword = re.escape(struct.pack("<H", ip & 65535))
    far = re.compile(b"(?=([" + bytes((0xDA, 0xFA)) + b"]" + bytes([ip >> 16]) + absword + b"))")
    for hit in far.finditer(data, 0, end):
        if not hit.start() % 2:
            result.append(hit.start())
    start = max(0, (ip & ~65535) - base)
    for hit in re.finditer(
        rb"(?=([\xca\xea](.)" + absword + rb"))", data[start : min(start + 65536, end)], re.DOTALL
    ):
        if not hit.start() % 2 and not hit[2][0] & 14:
            result.append(start + hit.start())
    for site in range(max(0, address - 260), min(end - 3, address + 258), 2):
        op = data[site]
        if op & 15 == 13 or op == 0xBB:
            dest = site + 2 + 2 * struct.unpack_from("b", data, site + 1)[0]
        elif op in (0x8A, 0x9A, 0xAA, 0xBA) and not data[site + 3] & 15:
            dest = site + 4 + 2 * struct.unpack_from("b", data, site + 2)[0]
        else:
            continue
        if dest == address:
            result.append(site)
    return sorted(set(result))


def file_pointer(word, page, length):
    if word >= 0x4000:
        raise ValueError("noncanonical offset")
    pos = (page << 14) + word - EXTERNAL
    if not 0 <= pos < length:
        raise ValueError("outside external image")
    return pos


def external_grid(data, desc, rw, cw, signed_words=False):
    nr, nc = data[desc : desc + 2]
    ra = desc + 2
    ca = ra + nr * rw
    if cw == 2:
        ca += ca % 2
    cells = ca + nc * cw
    if signed_words:
        cells += cells % 2
    end = cells + nr * nc * (2 if signed_words else 1)
    if min(nr, nc) < 2 or end > len(data) or desc >> 14 != (end - 1) >> 14:
        raise ValueError("external grid bounds")
    for at, n, width in ((ra, nr, rw), (ca, nc, cw)):
        kind = "h" if signed_words and at == ra else ("B" if width == 1 else "H")
        points = struct.unpack_from(f"<{n}{kind}", data, at)
        if signed_words and at == ra and not points[0] < 0 < points[-1]:
            raise ValueError("signed control axis does not cross zero")
        if any(a >= b for a, b in zip(points, points[1:])):
            raise ValueError("external axis is not increasing")
    return [desc, nr, nc, ra, rw, ca, cw, cells]


def external_cases(data, site, rw, cw, dpp, signed_words=False):
    # Both pointer pairs are pushed before the counts and row-axis argument.
    literal = re.compile(
        rb"\xe6\xf4(..)\xe6\xf5(..)\x88\x50\x88\x40"
        rb"\xe6\xf4(..)\xe6\xf5(..)\x88\x50\x88\x40"
        rb"\xd7\x40(..)\xc2\xfc(..)\xe6\xfd(..)\xe6\xfe(..)"
        rb"\xd7\x40(..)\xc2\xff(..)",
        re.DOTALL,
    )
    m = literal.fullmatch(data[site - 48 : site])
    if m:
        values, vp, col, cp, rp, desc_off, row, row_page, cc_page, cc = (
            int.from_bytes(x, "little") for x in m.groups()
        )
        header = file_pointer(desc_off, rp, len(data))
        grid = external_grid(data, header, rw, cw, signed_words)
        for off, pg, expect in (
            (values, vp, grid[7]),
            (col, cp, grid[5]),
            (row, row_page, grid[3]),
            (cc, cc_page, header + 1),
        ):
            if file_pointer(off, pg, len(data)) != expect:
                raise ValueError("independent external operand contradicts layout")
        return "literal", [grid]
    # The two packed alternatives are independent hypotheses about the input
    # selector. Derive both slots through the startup DPP, not from proximity.
    indexed = re.compile(
        rb"\xe6\xf6(..)\xc2\xf5(..)\x5c\x25\x00\x65\xa8\x46\xd4\x56\x02\x00"
        rb"\x06\xf4(..)\x88\x50\x88\x40\xa8\x46\xd4\x56\x02\x00\x06\xf4(..)"
        rb"\x88\x50\x88\x40\xa8\x46\xd4\x56\x02\x00\xdc\x45\xa9\x64\xc0\x6c"
        rb"\xe6\xf6(..)\xc2\xf4(..)\x5c\x24\x00\x64\xa8\xd6\xd4\xe6\x02\x00"
        rb"\x08\xd2\xa8\x46\xd4\x56\x02\x00\xdc\x55\xf4\x64\x01\x00\xcc\x00\xc0\x6f",
        re.DOTALL,
    )
    m = indexed.search(data[site - 96 : site])
    if not m or m.end() != 96:
        raise ValueError("unclassified external caller")
    lo, sel, vals_rel, col_rel, lo2, sel2 = (int.from_bytes(x, "little") for x in m.groups())
    if (lo, sel) != (lo2, sel2):
        raise ValueError("different external selector/base")
    grids = []
    for i in (0, 1):
        addr = (lo + 4 * i) & 65535
        slot = file_pointer(addr & 0x3FFF, dpp[addr >> 14], len(data))
        header = file_pointer(u16(data, slot), u16(data, slot + 2), len(data))
        grid = external_grid(data, header, rw, cw, signed_words)
        if (grid[5] - header, grid[7] - header) != (col_rel, vals_rel):
            raise ValueError("indexed external offsets do not match layout")
        grids.append(grid)
    return "indexed_0_1", grids


def nearby_consumer(data, s8_call, base, end):
    entry = s8_call - (len(EXTERNAL_SINGLE) if base else 10)
    limit = data.index(b"\xdb\x00", s8_call + 4, s8_call + 100) + 2
    hits = {
        a: [s for s in transfers(data, a, base, end) if not entry <= s < limit]
        for a in range(entry, limit, 2)
    }
    return {
        "entry": entry,
        "end": limit,
        "entrances": [[a, sites] for a, sites in hits.items() if sites],
    }


def signed_word_wrappers(data, reference, base, dpp):
    # Require the same three complete helpers and their ordered call spacing.
    (signed,) = occurrences(data, reference[0x21D12:0x21D5A])
    (byte_axis,) = occurrences(data, reference[0x21C4A:0x21C8A])
    (word_grid,) = occurrences(data, reference[0x236A0:0x2373C])
    spacing = (18, 42, 70) if base else (14, 34, 56)
    wrappers = []
    for call in transfers(data, signed, base):
        entry = call - spacing[0]
        inner = [entry + offset for offset in spacing]
        if any(data[pc] != 0xDA for pc in inner):
            continue
        if [target(data, pc, base) for pc in inner] != [signed, byte_axis, word_grid]:
            continue
        callers = []
        for site in transfers(data, entry, base):
            if data[site] != 0xDA:
                raise ValueError("unexpected word-grid caller")
            if base:
                kind, grids = external_cases(data, site, 2, 1, dpp, True)
                if kind != "literal":
                    raise ValueError("expected literal word grid")
            else:
                start = site - 16
                expected = (b"\xe6\xfc", b"\xe6\xfd", b"\xf2\xfe", b"\xc2\xff")
                if any(
                    data[start + 4 * i : start + 4 * i + 2] != op for i, op in enumerate(expected)
                ):
                    raise ValueError("unexpected inline signed-word argument setup")
                desc = (u16(data, start + 6) << 14) + u16(data, start + 2)
                grids = [external_grid(data, desc, 2, 1, True)]
            callers.append({"call": site, "grids": grids})
        wrappers.append(
            {
                "entry": entry,
                "lookup_call": inner[-1],
                "inner": [signed, byte_axis, word_grid],
                "callers": callers,
            }
        )
    if len(wrappers) != 1 or len(wrappers[0]["callers"]) != 2:
        raise ValueError("unexpected signed-word wrapper/caller count")
    return wrappers


def analyze(data, reference, base, bodies):
    end = len(data) if base else 0xB0000
    s8, u8, wide, grid = (bodies[k][0] for k in ("s8", "u8", "u16", "lookup"))
    signed_calls = transfers(data, s8, base, end)
    result = {"base": base, "helpers": {k: v[0] for k, v in bodies.items()}, "signed_consumers": []}
    for site in signed_calls:
        if data[site] != 0xDA:
            raise ValueError("non-far reference to explicit-length signed helper")
        if data[site - len(EXTERNAL_SINGLE) : site] == EXTERNAL_SINGLE:
            item = nearby_consumer(data, site, base, end)
            item["kind"] = "external_1d"
        elif data[site - 10 : site] == bytes.fromhex("f0fe dc4d a98c c08e 08c1"):
            item = nearby_consumer(data, site, base, end)
            item["kind"] = "inline_1d"
        elif data[site - len(WRAPPER_HEAD) : site] == WRAPPER_HEAD:
            item = {"kind": "inline_signed_2d", "entry": site - len(WRAPPER_HEAD)}
            if (target(data, site + 20, base), target(data, site + 36, base)) != (u8, grid):
                raise ValueError("not the signed + unsigned axis / byte grid")
            item["entrances"] = transfers(data, item["entry"], base, end)
        else:
            raise ValueError("unclassified signed helper caller")
        item["axis_call"] = site
        result["signed_consumers"].append(item)
    if not base:
        result["signed_word_wrappers"] = signed_word_wrappers(data, reference, base, [])
        result["other_head_forms"] = len(occurrences(data, WRAPPER_HEAD))
        return result
    startup = list(
        re.finditer(rb"\xe6\x00(..)\xe6\x01(..)\xe6\x02(..)\xe6\x03(..)", data, re.DOTALL)
    )
    if len(startup) != 1:
        raise ValueError("external DPP startup not unique")
    dpp = [int.from_bytes(x, "little") for x in startup[0].groups()]
    wrappers = []
    for entry in occurrences(data, EXTERNAL_HEAD):
        stop = data.index(b"\xdb\x00", entry + len(EXTERNAL_HEAD), entry + 128) + 2
        callee = [
            (pos, target(data, pos, base)) for pos in range(entry, stop - 3, 2) if data[pos] == 0xDA
        ]
        if len(callee) != 3 or callee[-1][1] != grid:
            continue
        pair = [t for _, t in callee[:2]]
        if pair not in ([u8, wide], [wide, u8]):
            raise ValueError("unclassified external grid axis pair")
        rw, cw = (1 if t == u8 else 2 for t in pair)
        callers = []
        for site in transfers(data, entry, base, end):
            kind, grids = external_cases(data, site, rw, cw, dpp)
            callers.append({"call": site, "kind": kind, "grids": grids})
        wrappers.append(
            {
                "entry": entry,
                "lookup_call": callee[-1][0],
                "inner": [t for _, t in callee],
                "callers": callers,
            }
        )
    result["signed_word_wrappers"] = signed_word_wrappers(data, reference, base, dpp)
    result.update(dpp_start=startup[0].start(), dpp=dpp, mixed_wrappers=wrappers)
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--images", type=Path, default=ROOT / "images")
    p.add_argument("--write", action="store_true")
    args = p.parse_args()
    source = args.images / "stock_public_797/B120EQ16.bin"
    reference = source.read_bytes()
    # Exact procedure extent through RETS. Only the three absolute CALL targets
    # vary between linker layouts; check their identities separately in analyze.
    body = reference[0x231B6:0x231F0]
    pieces = [
        re.escape(body[:15]),
        re.escape(body[18:35]),
        re.escape(body[38:51]),
        re.escape(body[54:]),
    ]
    signed_form = re.compile(b"...".join(pieces), re.DOTALL)
    form_hits = {}
    families = defaultdict(set)
    files = {}
    for folder in ("stock_public", "stock_public_c166", "stock_public_797"):
        for path in sorted((args.images / folder).rglob("*")):
            if path.is_file() and path.suffix.lower() == ".bin":
                fingerprint = digest(path.read_bytes())
                families[folder].add(fingerprint)
                files.setdefault(fingerprint, path)
    corpus, results = [], []
    for fingerprint, path in sorted(files.items()):
        data = path.read_bytes()
        bodies = {
            key: occurrences(data, reference[start:end]) for key, (start, end) in BODIES.items()
        }
        motifs = [m.start() for m in SIGNED_TESTS.finditer(data) if not m.start() % 2]
        full_sites = [m.start() for m in signed_form.finditer(data) if not m.start() % 2]
        if full_sites:
            form_hits[fingerprint] = full_sites
        corpus.append(
            [
                fingerprint,
                len(data),
                [len(v) for v in bodies.values()],
                len(motifs),
                *[len(occurrences(data, s)) for s in (WRAPPER_HEAD, WRAPPER_MIDDLE, WRAPPER_TAIL)],
            ]
        )
        if all(len(v) == 1 for v in bodies.values()):
            base = EXTERNAL if len(data) == 0x80000 else 0
            result = analyze(data, reference, base, bodies)
            result.update(software=path.stem, sha256=fingerprint)
            results.append(result)
    report = {
        "family_counts": {k: len(v) for k, v in families.items()},
        "corpus": corpus,
        "relocatable_body": form_hits,
        "matches": results,
    }
    file = FOLDER / "relatives.json"
    encoded = json.dumps(report, separators=(",", ":")) + "\n"
    if args.write:
        file.write_text(encoded)
    elif file.read_text() != encoded:
        raise SystemExit("related-ROM evidence differs")
    print("unique factory inputs", len(corpus), "full helper matches", len(results))


if __name__ == "__main__":
    main()
