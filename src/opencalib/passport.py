"""ECU identification data in emulated EEPROM, including VIN and factory fields.

Analysis of I444GI04 traces the VIN sent to the diagnostic scanner to the
rewritable area starting at 0xC0000.

* The $1A 90 reply copies 17 bytes from RAM 0xE01CD3 in FUN_c61d74 at
  0xC61E9E and in K-line handler FUN_c51bca.
* The EEPROM descriptor table at 0x815DC holds (ptr, page, len, off)
  entries. It maps 0x380:0x1CD3 to payload offset zero. The driver uses
  the same table in FUN_c02ee4 and FUN_c459fa.
* The string at 0x70000 is a factory placeholder shared by 90 factory
  images across software versions. Only two ROM checksum routines read
  page 0x31C at offset zero, the startup check FUN_c0cb32 and the
  background scan at 0xC39E40-0xC3A02A. This was checked after disassembling
  uncovered code with FillGaps.java. Changing this string leaves the VIN
  response unchanged.

Across 834 records in four images, each record starts with 5A id id 56,
a u32 sequence number and a u32 checksum followed by the payload.
The 32-bit sum covers all words except the checksum itself. Blocks 0x22
(0xC4000-0xC5FFF) and 0x33 (0xC6000-0xC7FFF) each use two sectors of
0x80-byte records. The driver's record selection rule remains unknown,
so update all records in both blocks to keep their VIN fields consistent.
"""

from __future__ import annotations

import re
import struct
from typing import Dict, List, Tuple

EEP_START = 0xC0000
EEP_END = 0xD0000
SECTOR = 0x1000
RECORD = 0x80
HEADER = 12

# Block ID to sector offsets.
BLOCKS = {0x22: (0xC4000, 0xC5000), 0x33: (0xC6000, 0xC7000)}

# Expected I444GI04 identification descriptors. Check these against
# the actual image before editing because addresses vary by version.
TABLE = 0x815DC
# Each entry gives RAM address, length, offset and field role. For fields
# other than VIN, roles follow the diagnostic IDs used by $1A, $3B and $2E.
FIELDS = [
    (0x1CD3, 17, 0x00, "VIN ($1A 90)"),
    (0x21F0, 7, 0x11, "поле $1A 98"),
    (0x156E, 7, 0x18, "поле $1A A1"),
    (0x1346, 7, 0x1F, "поле $1A A2"),
    (0x16D0, 10, 0x26, "поле $1A A3 (дата)"),
]
# Numeric fields (RAM address, length, offset). Their purpose is unknown.
# The first fields held hundreds on 2012 units, tens of thousands on a
# used 2013 unit and tens on a newly produced unit. Code outside the
# diagnostic handlers also reads them (FUN_c43870, FUN_c497d6,
# FUN_c0502a, FUN_c17570, FUN_c3d220). When the whole identification
# record contains 0xFF at startup, FUN_c1055e (0xC1066E -> 0xC111FA)
# sets flag 0x21BA to 0xFF and calls FUN_c12e00. This initializes the
# variables from ONES (F6 8F / F7 8F). The empty record therefore
# contains 0xFF throughout. The values on a new unit after factory
# programming remain unknown.
COUNTERS = [
    (0x1D34, 4, 0x30), (0x1D5C, 4, 0x34), (0x18D0, 4, 0x38),
    (0x1AD2, 2, 0x3C), (0x166A, 2, 0x3E), (0x1C76, 2, 0x40), (0x1C78, 2, 0x42),
    (0x1972, 2, 0x44), (0x1EF2, 2, 0x46), (0x1C04, 2, 0x48), (0x1EBC, 2, 0x4A),
    (0x2276, 2, 0x4C), (0x1DEA, 2, 0x4E), (0x1C24, 2, 0x50), (0x1E00, 2, 0x52),
    (0x1786, 2, 0x54), (0x11EE, 1, 0x56),
]
# Flag 0x21BA defaults to 0xFF. A value of 1 blocks diagnostic writes
# to text fields (FUN_c66940 at 0xC66A06 returns 0x22).
LOCK = (0x21BA, 1, 0x57)
LOCK_OFF = LOCK[2]
DATE_OFF = 0x26
BODY_OFF = 0x11    # $1A 98, possible body number (docs/I444GI04.md, section 7a)
ENGINE_OFF = 0x1F  # $1A A2, possible engine number
DATE_RE = re.compile(r"(\d\d)-(\d\d)-(\d{4})")

VIN_RE = re.compile(r"[A-HJ-NPR-Z0-9]{17}")


class PassportError(Exception):
    pass


def record_sum(rec: bytes) -> int:
    w = struct.unpack("<%dI" % (len(rec) // 4), rec)
    return (sum(w) - w[2]) & 0xFFFFFFFF


def is_record(data: bytes, off: int, block: int) -> bool:
    return data[off:off + 4] == bytes((0x5A, block, block, 0x56))


def records(data: bytes, block: int) -> List[Tuple[int, int, bool]]:
    """Yield (offset, sequence number, checksum valid) for each block record."""
    out = []
    for sec in BLOCKS[block]:
        for off in range(sec, sec + SECTOR, RECORD):
            if is_record(data, off, block):
                rec = data[off:off + RECORD]
                seq, stored = struct.unpack_from("<II", rec, 4)
                out.append((off, seq, record_sum(rec) == stored))
    return out


def _check_eeprom_size(data: bytes) -> None:
    if len(data) < EEP_END:
        raise PassportError(
            f"нет полной области EEPROM: размер образа {len(data)} байт, требуется {EEP_END}")


def check_layout(data: bytes) -> None:
    """Reject a descriptor table that differs from the one used to map the fields."""
    _check_eeprom_size(data)
    layout = [f[:3] for f in FIELDS] + COUNTERS + [LOCK]
    for i, (ptr, ln, off) in enumerate(layout):
        got = struct.unpack_from("<4H", data, TABLE + 8 * i)
        if got != (ptr, 0x380, ln, off):
            raise PassportError(
                f"таблица дескрипторов по 0x{TABLE + 8 * i:05X} не совпадает с "
                f"разобранной для I444GI04: {got}. Раскладка паспорта для этого ПО "
                f"не установлена.")


def read(data: bytes) -> Dict:
    """Read fields from the highest-numbered valid record and report all record states."""
    check_layout(data)
    out = {}
    for block in BLOCKS:
        recs = records(data, block)
        bad = [hex(o) for o, _, ok in recs if not ok]
        info = {"records": len(recs), "bad": bad}
        out[block] = info
        valid = [(off, seq) for off, seq, ok in recs if ok]
        if not valid:
            continue
        seq = max(n for _, n in valid)
        offsets = [off for off, n in valid if n == seq]
        off = offsets[0]
        pl = data[off + HEADER:off + RECORD]
        info["seq"] = seq
        if any(data[o + HEADER:o + RECORD] != pl for o in offsets[1:]):
            info["conflicting"] = offsets
            continue
        info["latest"] = off
        info["fields"] = [(name, pl[o:o + n]) for _, n, o, name in FIELDS]
        info["lock"] = pl[LOCK_OFF]
        info["counters"] = [(f"0x{ptr:04X}", int.from_bytes(pl[o:o + n], "little"))
                            for ptr, n, o in COUNTERS]
    return out


def set_fields(data: bytearray, values: Dict[int, bytes]) -> int:
    """Write fields by payload offset to all records in blocks 0x22 and 0x33.

    Recalculate their checksums and return the number of records rewritten.
    An invalid record or an empty block leaves the image unchanged.
    """
    check_layout(data)
    known = {o: n for _, n, o, _ in FIELDS}
    known.update({o: n for _, n, o in COUNTERS})
    for off, val in values.items():
        if known.get(off) != len(val):
            raise PassportError(f"нет поля паспорта со смещением 0x{off:02X} и длиной {len(val)}")
    todo = []
    for block in BLOCKS:
        recs = records(data, block)
        if not recs:
            raise PassportError(f"блок 0x{block:02X} пуст — паспорт не размечен драйвером")
        bad = [hex(o) for o, _, ok in recs if not ok]
        if bad:
            raise PassportError(f"блок 0x{block:02X}: неверная сумма записей {', '.join(bad)}")
        todo += [o for o, _, _ in recs]
    for rec in todo:
        for off, val in values.items():
            p = rec + HEADER + off
            data[p:p + len(val)] = val
        struct.pack_into("<I", data, rec + 8, record_sum(bytes(data[rec:rec + RECORD])))
    return len(todo)


def set_vin(data: bytearray, vin: str) -> int:
    vin = vin.strip().upper()
    if not VIN_RE.fullmatch(vin):
        raise PassportError(f"{vin!r} не похож на VIN: 17 знаков, без I, O, Q")
    return set_fields(data, {0x00: vin.encode("ascii")})


def all_records_ok(data: bytes) -> Tuple[int, List[str]]:
    """Return the valid record count and all checksum failures across EEPROM.

    Record length varies by block. Derive it from the distance between
    adjacent headers in the sector.
    """
    _check_eeprom_size(data)
    ok, bad = 0, []
    for sec in range(EEP_START, EEP_END, SECTOR):
        s = data[sec:sec + SECTOR]
        offs = [o for o in range(0, SECTOR, RECORD)
                if s[o] == 0x5A and s[o + 3] == 0x56 and s[o + 1] == s[o + 2]]
        if not offs:
            continue
        ln = min([b - a for a, b in zip(offs, offs[1:])] or [SECTOR])
        for o in offs:
            rec = s[o:o + ln]
            if record_sum(rec) == struct.unpack_from("<I", rec, 8)[0]:
                ok += 1
            else:
                bad.append(hex(sec + o))
    return ok, bad


def set_date(data: bytearray, date: str) -> int:
    """Encode field $1A A3 in the factory DD-MM-YYYY format."""
    m = DATE_RE.fullmatch(date.strip())
    if not m or not (1 <= int(m[1]) <= 31 and 1 <= int(m[2]) <= 12):
        raise PassportError(f"{date!r}: дата нужна в виде ДД-ММ-ГГГГ, как в заводских блоках")
    return set_fields(data, {DATE_OFF: date.strip().encode("ascii")})


def default_counters(data: bytearray) -> int:
    """Set all identification counter bytes to 0xFF, the unwritten state.

    One vehicle operated with every identification byte set to 0xFF
    before any edits.
    """
    return set_fields(data, {o: b"\xff" * n for _, n, o in COUNTERS})


def set_text(data: bytearray, off: int, text: str) -> int:
    """Require exact-width text fields.

    Observed factory records use all seven digits. Only the value '0' on
    later units has space padding, whose meaning is unknown.
    """
    n = {o: ln for _, ln, o, _ in FIELDS}.get(off)
    if not n or off == 0x00:
        raise PassportError(f"нет текстового поля со смещением 0x{off:02X}")
    if len(text) != n or not text.isascii() or not text.isprintable():
        raise PassportError(f"{text!r}: поле 0x{off:02X} -- ровно {n} печатных ASCII-знаков")
    return set_fields(data, {off: text.encode("ascii")})
