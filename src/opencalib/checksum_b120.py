"""Strict audited 48-block profiles derived from the B120EQ16 investigation.

Native helper and independent sums agree; no hardware validation is claimed.
Unknown layouts are rejected. See data/re/797_checksum_native/REPORT.md.
"""
from __future__ import annotations
from dataclasses import dataclass
from hashlib import sha256
import struct
from .word_profiles import ADDITIONAL

SIZE = 0xD0000
TABLE = 0xB7800
COUNT = 48
# The source helper, selector, and callers establish arithmetic, table origin and bounds.
ANCHORS = (
    (0x958F0, 0x9594A, 'c94af13acdb8fd3195af52dfb619404297c29d78d2f4ceb104e8e1b9af1e29b3'),
    (0x9594A, 0x95A38, 'e5e31513fba215b5e8cf1fb4cea0ad0174eba7e0170bd9e2e0d6465ea17fe5e2'),
    (0x954B4, 0x95514, 'd27da04a196284c42513622318794f703ce3fe90333825ed3a08fc37ccc5cf7f'),
    (0x95554, 0x9568A, 'ee81255b1bda488f3ca3d3f73b2eb6cd266e4dad9263692ba6e90e39f8ffc88c'),
)
PROFILES = {"B120EQ16": ANCHORS, **ADDITIONAL}
# Fixed bounds are part of this single audited profile; stored sums remain editable.
BOUNDS = (
    (0, 0x3FFF), (0x4000, 0x7FFF), (0x18000, 0x1BFFF), (0x1C000, 0x1FDFF),
    *((start, start + 0x3FFF) for start in range(0x20000, 0xB4000, 0x4000)),
    (0xB4000, 0xB7F03),
    *((start, start + 0x3FFF) for start in range(0xB8000, 0xD0000, 0x4000)),
)

class UnsupportedProfile(ValueError):
    """Input does not match the audited B120EQ16 code and checksum layout."""

@dataclass(frozen=True)
class Record:
    index: int
    offset: int
    start: int
    end: int
    stored: int
    inverse: int

@dataclass(frozen=True)
class Params:
    records: tuple[Record, ...]
    software: str

@dataclass(frozen=True)
class Mismatch:
    index: int
    stored: int
    calculated: int
    inverse: int


def params(data: bytes | bytearray) -> Params:
    image = bytes(data)
    software = image[0xB8337:0xB833F].decode('ascii', errors='replace')
    if len(image) != SIZE or software not in PROFILES:
        raise UnsupportedProfile('size or software identifier has no audited block profile')
    for start, end, digest in PROFILES[software]:
        if sha256(image[start:end]).hexdigest() != digest:
            raise UnsupportedProfile(f'checksum code anchor differs at 0x{start:X}')
    # A zero first word could activate the alternative table under one flag/index path.
    if struct.unpack_from('<I', image, 0x1E0)[0] == 0:
        raise UnsupportedProfile('alternative checksum table selection is not excluded')
    records = []
    if len(BOUNDS) != COUNT:
        raise AssertionError('profile has wrong record count')
    for index, bounds in enumerate(BOUNDS):
        offset = TABLE + index * 16
        start, end, stored, inverse = struct.unpack_from('<4I', image, offset)
        if (start, end) != bounds or start & 1 or (end + 1 - start) % 4 or end >= SIZE:
            raise UnsupportedProfile(f'checksum descriptor {index} differs from audited bounds')
        records.append(Record(index, offset, start, end, stored, inverse))
    return Params(tuple(records), software)


def _sum(image: bytes | bytearray, record: Record) -> int:
    return sum(word[0] for word in struct.iter_unpack('<H', image[record.start:record.end+1])) & 0xFFFFFFFF


def verify(data: bytes | bytearray) -> tuple[Mismatch, ...]:
    image = bytes(data)
    profile = params(image)
    mismatches = []
    for record in profile.records:
        calculated = _sum(image, record)
        if calculated != record.stored or record.inverse != (record.stored ^ 0xFFFFFFFF):
            mismatches.append(Mismatch(record.index, record.stored, calculated, record.inverse))
    return tuple(mismatches)


def repair(data: bytes | bytearray) -> bytes:
    """Return a repaired copy, changing only checksum pairs after full validation.

    The table lies inside block 41. Normalize every pair before summing so even
    broken inversions contribute the canonical constant 0x1FFFE per record.
    """
    original = bytes(data)
    profile = params(original)
    staged = bytearray(original)
    for record in profile.records:
        struct.pack_into('<II', staged, record.offset + 8, 0, 0xFFFFFFFF)
    values = [_sum(staged, record) for record in profile.records]
    for record, value in zip(profile.records, values):
        struct.pack_into('<II', staged, record.offset + 8, value, value ^ 0xFFFFFFFF)
    result = bytes(staged)
    if verify(result):
        raise AssertionError('candidate repair did not reach a consistent checksum state')
    fields = {record.offset + position for record in profile.records for position in range(8, 16)}
    if any(a != b and index not in fields for index, (a, b) in enumerate(zip(original, result))):
        raise AssertionError('candidate repair changed a non-checksum byte')
    return result
