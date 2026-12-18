"""Verify both conditional ROM-base stores and the first lookup on their direct call paths."""

import re
import struct
from collections import Counter

from audit_797_grid_axes import STARTUP, near, sha
from audit_797_indirect_grid_bases import INDEXED, register_loads
from audit_797_s8_u8_overlaps import load
from audit_797_wrapper_axes import FOLDER, ROOT


def pattern(words):
    return re.compile(
        b"".join(
            b"." if b == ".." else re.escape(bytes.fromhex(b))
            for word in words.split()
            for b in (word[:2], word[2:])
        ),
        re.DOTALL,
    )


FIRST = pattern("""
9aea 1330 e6f4 .... f6f4 .... 9a.. 06.. 8a.. 01.. 0d03 e6f4 .... 0d02
e6f4 .... f6f4 .... f6f4 .... 0d12 e6f4 .... f6f4 .... 9a.. 06.. 8a.. 01..
0d03 e6f4 .... 0d02 e6f4 .... f6f4 .... f6f4 .... e1d8 f7f8 ....
9a.. 12.. 9a.. 10.. c2f4 .... 6842 3d1b da.. ....
""")
SECOND = pattern("""
9aea 0b30 e6f4 .... f6f4 .... e6f5 .... f6f5 .... f6f5 .... 0d0a e6f4 ....
f6f4 .... e6f5 .... f6f5 .... f6f5 .... e1d8 f7f8 .... 7ee7 d180 6ee7
6fe7 d180 5ee7 5fe7 6ee6 5ee6 ..2e .... f78e .... da.. ....
""")
ENTRY = pattern("""
8890 8880 8870 8860 2802 f68e .... e7f8 ff00 f2f5 .... e485 ....
f2f5 .... e485 .... f2f5 .... e485 .... e108 f2f5 .... e485 ....
f2f5 .... e485 .... f2f4 .... 02f4 .... a9a4 f085 47fa 5500 3d02
e6f8 ff00 f68e .... f2f4 .... 5c14 f058 c0a5 c0a5 6c54 69a3 f095
e00c f2f4 .... 5c24 f2f5 .... f025 5c32 0025 5c12 0042 f2f2 ....
0822 0024 9842 a852
""")


def word(data, pos):
    return struct.unpack_from("<H", data, pos)[0]


def choice(row):
    sw = row["software"]
    data = (ROOT / "images/stock_public_797" / (sw + ".bin")).read_bytes()
    if sha(data) != row["sha256"] or data[0x258:0x268] != STARTUP:
        raise ValueError(f"{sw}: image or startup differs")
    code = data[:0xB0000]
    entries = set()
    base_words = set()
    bases = set()
    for template, alternate, writes in (
        (FIRST, 0x2A, (0x22, 0x26, 0x48, 0x4C, 0x52)),
        (SECOND, 0x1A, (0x12, 0x16, 0x28, 0x2C, 0x32, 0x4C)),
    ):
        (match,) = (m for m in template.finditer(code) if m.start() % 2 == 0)
        body = match.group()
        if template is FIRST:
            # Either JNB at +0x54/+0x58 can skip forward to another direct
            # call, bypassing the first call and introducing no write.
            alternative = code[match.start() + 0x7C : match.start() + 0x88]
            if (
                alternative[:2] != bytes.fromhex("c2f4")
                or alternative[2:4] != body[0x5E:0x60]
                or alternative[4:8] != bytes.fromhex("6841 3d0b")
                or alternative[8:] != body[-4:]
            ):
                raise ValueError(f"{sw}: secondary guarded direct path differs")
        # Two single-word bit clears in the ordinary bit-addressable area.
        if template is SECOND and (
            body[0x46] & 0xF != 0xE or body[0x48] & 0xF != 0xE or body[0x49] >= 0x80
        ):
            raise ValueError(f"{sw}: branch join differs")
        base_word = word(body, 10)
        if word(body, alternate + 6) != base_word:
            raise ValueError(f"{sw}: alternate stores to another word")
        if any(abs(word(body, pos) - base_word) < 2 for pos in writes):
            raise ValueError(f"{sw}: another direct store overlaps base")
        base_words.add(base_word)
        bases.add((near(word(body, 6)), near(word(body, alternate + 2))))
        entries.add((body[-3] << 16) | word(body, len(body) - 2))
    (entry,) = entries
    (base_word,) = base_words
    (pair,) = bases
    match = ENTRY.match(code, entry)
    if not match:
        raise ValueError(f"{sw}: direct callee changed")
    body = match.group()
    row_index, column_index = word(body, 0x0C), word(body, 0x54)
    if len({row_index, column_index, base_word}) != 3:
        raise ValueError(f"{sw}: working words alias")
    for pos in (0x14, 0x1C, 0x24, 0x2E, 0x36, 0x42, 0x72):
        if word(body, pos) != row_index:
            raise ValueError(f"{sw}: row index operand differs")
    # The indexed byte writes above run with R5 loaded from the zeroed row.
    for pos in (0x18, 0x20, 0x28, 0x32, 0x3A):
        if any(word(body, pos) in (addr, addr + 1) for addr in (row_index, base_word)):
            raise ValueError(f"{sw}: indexed byte store overlaps live word")
    if any(word(body, pos) != column_index for pos in (0x58, 0x6C)):
        raise ValueError(f"{sw}: column index operand differs")
    if (
        word(body, 0x80) != base_word
        or min(abs(base_word - x) for x in (row_index, column_index)) < 2
    ):
        raise ValueError(f"{sw}: live base differs")
    indexed_sites = {
        site
        for site in register_loads(code)
        if any(p.search(code[site - 40 : site]) for p in INDEXED)
    }
    if len(indexed_sites) != 9 or entry + len(body) not in indexed_sites:
        raise ValueError(f"{sw}: direct callee outside reviewed sites")
    first, second = pair
    if second - first != 90 or data[first + 2 : first + 6] != data[second + 2 : second + 6]:
        raise ValueError(f"{sw}: selected first entries differ")
    signature = bytes((0xDA, entry >> 16)) + struct.pack("<H", entry & 65535)
    direct_calls = sum(m.start() % 2 == 0 for m in re.finditer(re.escape(signature), code))
    return direct_calls


def main():
    counts = Counter(choice(row) for row in load(FOLDER / "layouts.json"))
    print("Number of direct CALLS encodings to the common callee / images:", dict(counts))


if __name__ == "__main__":
    main()
