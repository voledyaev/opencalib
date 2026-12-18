"""Check the reset-time RAM ranges affecting the 797 selector and its source byte."""

import argparse
import json
import struct
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from pathlib import Path

from audit_797_indirect_map_sites import ROOT
from verify_797_grid_selector import OUT, SCRIPTS

REFERENCE_SHA = "ec6ccc8228bce456cba9ba2ff3c2bd916446f40c9b7e838abb57f9d90b9edb7b"


def require(condition, what):
    if not condition:
        raise ValueError(what)


def word(data, address):
    return struct.unpack_from("<H", data, address)[0]


def target(data, site):
    require(data[site] == 0xDA, "expected direct long call")
    return data[site + 1] << 16 | word(data, site + 2)


def compare(data, at, ref, lo, hi, operands=()):
    """Only explicitly decoded two-byte address operands may move."""
    body = bytearray(data[at : at + hi - lo])
    for offset in operands:
        body[offset : offset + 2] = ref[lo + offset : lo + offset + 2]
    require(body == ref[lo:hi], f"typed instruction block differs at {at:x}")


def unique(data, code):
    address = data.index(code, 0, 0xB0000)
    require(not address % 2 and data.find(code, address + 1, 0xB0000) < 0, "ambiguous code slice")
    return address


def ranges(data, start):
    bounds = []
    for offset in range(0, 40, 8):
        lo, hi = struct.unpack_from("<II", data, start + offset)
        if lo == hi == 0:
            return bounds
        require(0xF0000 <= lo <= hi < 0xF8000 and not (lo | hi) % 2, "word range")
        bounds.append([lo, hi + 2])
    raise ValueError("missing end of ranges")


def profile(row, data, ref):
    source, selector = row["source_physical"], row["selector"]
    require(sha256(data).hexdigest() == row["sha256"], "whole-image SHA mismatch")
    for lo, hi in ((0, 4), (0x200, 0x2EE), (0x2F2, 0x410), (0x522, 0x5AA)):
        compare(data, lo, ref, lo, hi)
    require(0xF600 <= selector < 0xFA00 and source == 0xF29F4, "target storage differs")
    branch = unique(data, ref[0x1DDD6:0x1DDE0])
    slide = branch - 0x1DDD6
    entry = target(data, 0x4F8)
    require(entry == 0x1DBFC + slide, "application entry binding")
    compare(data, entry, ref, 0x1DBFC, 0x1DC0A)
    offsets = (12, 16, 20, 24, 60, 64, 74, 78)
    offsets2 = tuple(i + 88 for i in offsets)
    compare(data, branch, ref, 0x1DDD6, 0x1DE8E, offsets + offsets2)
    tables = []
    for group in (offsets, offsets2):
        base = word(data, branch + group[0])
        for i, delta in zip(group, (0, 2, 4, 6, 0, 2, 0, 2)):
            require(word(data, branch + i) == base + delta, "range table pointer mismatch")
        address = 0xB8000 + base
        tables.append({"table": address, "ranges": ranges(data, address)})
    require(
        tables[0]["ranges"] == [[0xF0000, 0xF7FE0]]
        and tables[1]["ranges"] == [[0xF0000, 0xF2800], [0xF4000, 0xF7FE0]],
        "range membership",
    )
    book = target(data, 0x1DE8E + slide)
    book_operands = (0xE, 0x22, 0x4A, 0x4E, 0x76)
    compare(data, book, ref, 0x95262, 0x952E4, book_operands)
    state_table = word(data, book + 0x22)
    for k in (0xE, 0x76):
        require(word(data, book + k) == state_table + 24, "range of bookkeeping counter")
    for k in (0x4A, 0x4E):
        require(word(data, book + k) == state_table, "range of bookkeeping array")
    require(not (state_table <= (source & 0x3FFF) < state_table + 26), "overlapping state array")

    mode = target(data, 0x1DDBC + slide)
    compare(data, mode, ref, 0x952F2, 0x95366, (0x10, 0x18, 0x26))
    require(data[0xB001C] == 0, "factory flag differs")
    require(target(data, mode + 0x52) == 0x522, "conditional protected RAM-test routine")

    copy = 0x1DE92 + slide
    compare(data, copy, ref, 0x1DE92, 0x1DF70, (0xE,))
    copy_table = 0xBC000 + word(data, copy + 0xE)
    records = []
    at = copy_table
    while word(data, at) == 6:
        dst_off, dst_page, src_off, src_page, length = struct.unpack_from("<5H", data, at + 2)
        require(
            max(dst_off, src_off) < 0x4000
            and dst_off + length <= 0x4000
            and src_off + length <= 0x4000,
            "noncanonical copy descriptor",
        )
        dst, src = (dst_page << 14) + dst_off, (src_page << 14) + src_off
        require(
            src + length <= len(data)
            and all(not dst <= t < dst + length for t in (selector, source)),
            "copy coverage differs",
        )
        records.append([dst, src, length])
        at += 12
    require(len(records) == 5 and word(data, at) == 0, "unexpected ROM copy table")

    alternate = unique(data, ref[0xB78:0xC66])
    for site in (0x506, 0x510):
        require(
            data[site : site + 2] == bytes.fromhex("ca00") and word(data, site + 2) == alternate,
            "alternate reset copy not reached by its callsite",
        )
    # 32-bit segment:offset copy advances both pointers by two bytes until >= the bound.
    copy_start = ((data[alternate + 0x7F] >> 4) << 16) | word(data, alternate + 0x7C)
    require(copy_start == 0xF0030, "alternate destination")
    source_delta = source - copy_start
    alternate_sources = [0x2060 + source_delta, 0x92060 + source_delta]
    return {
        "software": row["software"],
        "sha256": row["sha256"],
        "selector": selector,
        "source": source,
        "application_entry": entry,
        "ram_test": 0x528,
        "initial_clear": [0xF600, 0xFA00],
        "mode": mode,
        "mode_predicates": [target(data, mode + 14), target(data, mode + 22)],
        "flag_operand": 0xB001C,
        "conditional_ram_test_range": [0xF2800, 0xF4000],
        "branch": branch,
        "fill_tables_bit_set_then_clear": tables,
        "pre_copy": 0x1DE8E + slide,
        "bookkeeping": book,
        "copy": copy,
        "copy_end": copy + 0xDE,
        "copy_table": copy_table,
        "copy_records": records,
        "alternate_copy": alternate,
        "alternate_destination": [copy_start, 0xF57E2],
        "alternate_source_candidates": alternate_sources,
        "alternate_source_bytes": [data[a] for a in alternate_sources],
        "fill_code_sha256": sha256(data[branch : branch + 0xB8]).hexdigest(),
        "copy_code_sha256": sha256(data[copy : copy + 0xDE]).hexdigest(),
    }


def native(row, folder, headless):
    image = folder / (row["software"] + ".bin")
    args = [
        row[k]
        for k in (
            "selector",
            "source",
            "branch",
            "pre_copy",
            "copy",
            "copy_end",
            "bookkeeping",
            "mode",
            "alternate_copy",
        )
    ]
    for record in row["copy_records"]:
        args.extend(record)
    with tempfile.TemporaryDirectory(prefix="opencalib-797-init-") as temp:
        cmd = [
            str(headless),
            temp,
            "startup",
            "-import",
            str(image),
            "-readOnly",
            "-loader",
            "BinaryLoader",
            "-loader-baseAddr",
            "0",
            "-processor",
            "C166:LE:16:default",
            "-noanalysis",
            "-scriptPath",
            str(SCRIPTS),
            "-postScript",
            "VerifyImage.java",
            str(image.stat().st_size),
            row["sha256"],
            "-postScript",
            "ProbeMoveFlags.java",
            "-postScript",
            "Probe797SelectorInit.java",
            ",".join(map(str, args)),
        ]
        result = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=300)
    log = result.stdout + result.stderr
    if (
        result.returncode
        or "ERROR" in log
        or f"IMAGE 851968 {row['sha256']} PASS" not in log
        or "RESULT 42/42 move/PSW cases passed" not in log
        or "SELECTOR_INIT 2 10 ALT_WORD 2 PASS" not in log
    ):
        raise ValueError(
            row["software"]
            + "\n"
            + "\n".join(s for s in log.splitlines() if "ERROR" in s or "Exception" in s)[-2500:]
        )
    print(row["software"], "both fill modes and 10 ROM copies passed", flush=True)
    return {
        "software": row["software"],
        "sha256": row["sha256"],
        "modes": 2,
        "copy_checks": 10,
        "alternate_word_checks": 2,
        "psw_controls": 42,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--images", type=Path, default=ROOT / "images/stock_public_797")
    parser.add_argument("--headless", type=Path)
    parser.add_argument("--out", type=Path, default=OUT / "initialization.json")
    parser.add_argument("--jobs", type=int, default=1)
    parser.add_argument("software", nargs="*")
    args = parser.parse_args()
    ref = (args.images / "B120EQ16.bin").read_bytes()
    require(sha256(ref).hexdigest() == REFERENCE_SHA, "B120EQ16 reference SHA")
    rows = []
    for row in json.loads((OUT / "controls.json").read_bytes())["profiles"]:
        rows.append(profile(row, (args.images / (row["software"] + ".bin")).read_bytes(), ref))
    if args.software:
        requested = set(args.software)
        rows = [r for r in rows if r["software"] in requested]
        if (
            len(rows) != len(requested)
            or args.out.resolve() == (OUT / "initialization.json").resolve()
        ):
            parser.error("a subset needs known indexed software IDs and its own --out")
    # One native representative of every distinct set of code and concrete data addresses.
    groups = {}
    for row in rows:
        key = (
            row["selector"],
            row["mode"],
            row["branch"],
            row["bookkeeping"],
            row["fill_code_sha256"],
            row["copy_code_sha256"],
            tuple(tuple(r) for r in row["copy_records"]),
        )
        groups.setdefault(key, row)
    sources = (
        "Probe797SelectorInit.java",
        "Probe797Maps2d.java",
        "ProbeMoveFlags.java",
        "VerifyImage.java",
    )
    source_hashes = {s: sha256((SCRIPTS / s).read_bytes()).hexdigest() for s in sources}
    if not args.headless:
        proof = json.loads(args.out.read_bytes())
        require(rows == proof["profiles"], "archived startup inventory mismatch")
        require(proof["java_sha256"] == source_hashes, "native probe differs from archive")
        require(
            [r["sha256"] for r in proof["native"]] == [r["sha256"] for r in groups.values()],
            "representative SHA list differs",
        )
        print(len(rows), "factory profiles match")
        return
    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        controls = list(pool.map(lambda r: native(r, args.images, args.headless), groups.values()))
    (sla,) = (args.headless.resolve().parent.parent / "Ghidra").rglob("c166.sla")
    report = {
        "profiles": rows,
        "native": controls,
        "sla_sha256": sha256(sla.read_bytes()).hexdigest(),
        "java_sha256": source_hashes,
    }
    args.out.write_text(json.dumps(report, indent=1) + "\n")


if __name__ == "__main__":
    main()
