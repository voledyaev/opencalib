"""Compute ROM checksums using the algorithms found in firmware.

For M74 and M74 CAN (Infineon XC2765X), derive the page layout, summation
limits and checksum address from the machine code. Related ST10F27x units
(M74K and Itelma M73) use page base zero and EXTP addressing. See
find_params, _find_routine_c166 and docs/re/m74k_m73.md for the differences.
The 797 block algorithm in checksum_b120.py requires a verified profile.
Bosch M73 application CRC verification is read-only.

The M74 procedure and the 120-image survey are described in docs/CHECKSUM.md.
Startup MOV DPPn,#page (E6 0n lo hi) sets the data page pointers. Each loop
(E6 FD pp 03 ... 46 FC limit) sums bytes on one of pages 0x300..0x322 up
to its own limit. On page 0x303 the usual limit of 0x2FFF excludes sector
0x0F000. The P0601 check loads the sum under EXTP 0x380 and compares it
with a field addressed through the DPPs. The four field bytes hold the
little-endian sum and the two inverted bytes. A valid field contributes
a total of 510 regardless of the sum, so normalization removes any dependency on
the previous contents.

The production routine occurs in 119 of 120 factory images. Preproduction
I414DA01 has a separate read-only check. With the reserved sector zeroed
as in the published VAZ table, 107 of 109 entries match. The other two
differ by one digit. Ghidra emulation of the routine agrees with the calculation.

Later firmware excludes sector 0x0F000, so a dump can retain its repeated
9B 1E pattern. I414DB02 and I444CB02 use limit 0x3FFF on page 0x303 and
include that sector. Their runtime checksum uses the bytes read by the chip.
"""

from __future__ import annotations

import hashlib
import re
import struct
from dataclasses import dataclass
from typing import List, Tuple, Union

from . import checksum_b120, checksum_m73_crc

CODE_END = 0x80000
PAGE = 0x4000
# The chip reads this reserved sector as repeated 9B 1E regardless of
# the file contents. Early firmware sums it, so only the chip-visible
# pattern gives the value the ECU expects.
RESERVED = (0xF000, 0x10000)
RESERVED_BYTE = (0x9B, 0x1E)

# A page loop starts with mov r13,#0x3pp (E6 FD pp 03) and ends
# a few instructions later with cmp r12,#limit (46 FC lo hi).
_RE_LOOP = re.compile(rb"\xe6\xfd(.)\x03(.{0,12}?)\x46\xfc(..)", re.S)
# The routine call uses calls seg,addr (DA seg lo hi) in code segments 0xC0..0xCC.
_RE_CALL = re.compile(rb"\xda([\xc0-\xcc])(..)", re.S)
# The caller stores the sum in RAM with extp 0x380,#1 then mov [var],r4 (D7 40 .. F6 F4 ..).
_RE_STORE = re.compile(rb"\xd7\x40(..)\xf6\xf4(..)", re.S)

# ST10F27x (Itelma M73 and M74K) flash starts at physical zero. Calibrations
# use EXTP pages (0x1A -> 0x68000, M74K 0x1D -> 0x74000). The 16-bit sum uses
# page base zero and a different encoding. Each loop starts with mov r13,#page
# (short E0 or E6 FD pp 00), runs DC 4D 99 2C C0 2F 00 EF and ends with
# cmp r12,#limit (46 FC lo hi). Expect size 0x90000 and JMPS (0xFA) at zero.
_C166_SHORT = b"".join(re.escape(bytes([(p << 4) | 0xD])) for p in range(16))
_RE_LOOP_C166 = re.compile(
    rb"(?:\xe0([" + _C166_SHORT + rb"])|\xe6\xfd(.)\x00)"
    rb"\xdc\x4d\x99\x2c\xc0\x2f\x00\xef\x46\xfc(..)", re.S)
_RE_CALL_C166 = re.compile(rb"\xda(.)(..)", re.S)
_C166_RAM_PAGES = (0x3C, 0x3D)          # XRAM at 0xF0000-0xF7FFF lies outside flash.


def _is_c166(data: bytes) -> bool:
    return len(data) == 0x90000 and data[:1] == b"\xfa"


class UnsupportedECU(Exception):
    """The checksum algorithm or exact image profile could not be confirmed."""


PROTOTYPE_SHA = "dcbe56fe371c777fb6523274244d5a3bb5badddaf471cde6fab28d13dbfe90ce"


def is_prototype(data):
    return len(data) == 0xd0000 and hashlib.sha256(data).hexdigest() == PROTOTYPE_SHA


@dataclass(frozen=True)
class PrototypeParams:
    """Factory I414DA01 only. The ROM reference is compared with RAM word 0xBC2A."""

    software = "I414DA01"
    field = 0x8BD58
    pos = (field, field + 1)
    read_only = True
    refusal = "I414DA01 — только проверка. Исправление суммы и сохранение недоступны."

    def validate(self, data):
        if not is_prototype(data):
            raise UnsupportedECU("образ отличается от заводского I414DA01")

    def calculate(self, data):
        self.validate(data)
        # C49D44: nine EXTS loops with inclusive limits. The compared word
        # and its distant inverse are both ordinary bytes in the last segment.
        total = 0
        for offset in range(0x49D46, 0x49D46 + 9*26, 26):
            segment, limit = struct.unpack_from("<H2xH", data, offset+4)
            start = (segment - 0xc0) << 16
            total += sum(data[start:start+limit+1])
        return total & 0xffff

    def summary(self, data):
        actual = self.calculate(data)
        reference = struct.unpack_from("<H", data, self.field)[0]
        if actual == reference:
            return f"КС I414DA01 совпадает с расчётом (0x{actual:04X})."
        return (f"КС I414DA01 НЕ СОВПАДАЕТ. В файле 0x{reference:04X}, расчёт 0x{actual:04X}. "
                "Расхождение есть в заводском образе.")


class Params:
    """Checksum parameters derived from the machine code of one image.

    The routine lists (page, limit) pairs for each flash page included.
    The field is the file offset of the four checksum bytes.
    """

    __slots__ = ("routine", "field", "page_base")

    def __init__(self, routine: List[Tuple[int, int]], field: int,
                 page_base: int = 0x300):
        self.routine = routine
        self.field = int(field)
        # M74 pages start at 0x300 (physical 0xC00000), ST10F27x at 0x000.
        self.page_base = page_base

    def validate(self, data: bytes) -> None:
        if not self.routine:
            raise UnsupportedECU("не заданы диапазоны КС")
        if self.field < 0 or self.field + 4 > len(data):
            raise UnsupportedECU(f"поле КС 0x{self.field:X} вне образа")
        ranges = []
        for page, limit in self.routine:
            if not 0 <= limit < PAGE:
                raise UnsupportedECU(f"предел КС 0x{limit:X} вне поддержанной страницы")
            start = (page - self.page_base) * PAGE
            end = start + limit + 1
            if start < 0 or end > len(data):
                raise UnsupportedECU(f"диапазон КС 0x{start:X}..0x{end:X} вне образа размером {len(data)}")
            ranges.append((start, end))
        if any(sum(start <= address < end for start, end in ranges) != 1
               for address in self.pos):
            raise UnsupportedECU("поле КС должно суммироваться ровно один раз целиком")

    @property
    def pos(self) -> Tuple[int, int, int, int]:
        """Return offsets of the low and high checksum bytes and their complements."""
        return (self.field, self.field + 1, self.field + 2, self.field + 3)

    def __repr__(self) -> str:
        pages = f"{self.routine[0][0]:X}-{self.routine[-1][0]:X}"
        return f"Params(field=0x{self.field:05X}, pages={pages})"


class BlockParams:
    """Audited 48-block layout; code, identity and bounds revalidated per operation."""

    def __init__(self, software="B120EQ16"):
        self.software = software

    field = checksum_b120.TABLE + 8
    pos = tuple(checksum_b120.TABLE + i * 16 + j
                for i in range(checksum_b120.COUNT) for j in range(8, 16))


@dataclass(frozen=True)
class BlockResult:
    blocks: int

    @property
    def summary(self):
        return f"{self.blocks} блоков: суммы и инверсии пересчитаны и сверены"


@dataclass(frozen=True)
class ReadOnlyCRCParams:
    """Measured application CRC; no supported write scope is declared."""

    profile: checksum_m73_crc.Profile
    label = "CRC32 приложения"
    read_only = True

    @property
    def software(self):
        return self.profile.software

    @property
    def field(self):
        return self.profile.field

    @property
    def pos(self):
        return tuple(range(self.field, self.field + 4))


def _read_crc(data, p, operation):
    try:
        return getattr(checksum_m73_crc, operation)(data, p.profile)
    except checksum_m73_crc.UnsupportedProfile as error:
        raise UnsupportedECU(f"профиль application CRC32 не подтверждён: {error}") from error


def _block_profile(data, software=None):
    try:
        profile = checksum_b120.params(data)
    except checksum_b120.UnsupportedProfile as error:
        raise UnsupportedECU(f"профиль блочной КС не подтверждён: {error}") from error
    if software is not None and profile.software != software:
        raise UnsupportedECU("профиль КС сменился после опознания образа")
    return profile


def _dpp_layout(d: bytes) -> dict:
    """Extract the active DPP0..2 calibration pages (0x320..0x33F) from code."""
    out: dict = {}
    for n in range(3):
        for m in re.finditer(bytes([0xE6, n]) + rb"(..)", d[:CODE_END], re.S):
            v = struct.unpack("<H", m.group(1))[0]
            if 0x300 <= v <= 0x33F:
                out.setdefault(n, set()).add(v)
    return {n: sorted(v) for n, v in out.items()}


def _find_routine(d: bytes) -> List[Tuple[int, int, int]]:
    """Find the longest chain of checksum loops over consecutive pages."""
    loops = [(m.start(), m.group(1)[0] | 0x300, struct.unpack("<H", m.group(3))[0])
             for m in _RE_LOOP.finditer(d[:CODE_END])]
    best: List = []
    cur: List = []
    for item in loops:
        if cur and (item[0] - cur[-1][0] > 0x40 or item[1] != cur[-1][1] + 1):
            best = max(best, cur, key=len)
            cur = []
        cur.append(item)
    return max(best, cur, key=len)


def _find_field(d: bytes, routine, dpp) -> int:
    """Recover the checksum field offset from the comparison in the P0601 check."""
    first = 0xC00000 + routine[0][0]
    calls = []
    for m in _RE_CALL.finditer(d[:CODE_END]):
        tgt = (m.group(1)[0] << 16) | struct.unpack("<H", m.group(2))[0]
        if 0 <= first - tgt <= 0x20:          # The call targets the start of the routine.
            calls.append(m)
    for c in calls:
        for s in _RE_STORE.finditer(d[c.end():c.end() + 0x30]):
            var = s.group(2)
            # Reading the sum requires the same EXTP 0x380 as storing it.
            # Without that prefix, the DPPs direct the same bytes to different memory.
            for chk in re.finditer(rb"\xd7\x40\x80\x03\xf2([\xf0-\xff])" + re.escape(var)
                                   + rb"\x42(.)(..)", d[:CODE_END], re.S):
                if chk.group(2) != chk.group(1):
                    continue
                a16 = struct.unpack("<H", chk.group(3))[0]
                page = [p for p in dpp.get(a16 >> 14, []) if 0x320 <= p <= 0x323]
                if len(page) == 1:
                    return ((page[0] - 0x300) << 14) | (a16 & 0x3FFF)
    raise UnsupportedECU("поле КС не найдено в коде проверки P0601")


def _find_routine_c166(d: bytes):
    """Find the ST10F27x checksum loops using page base zero and C166 opcodes."""
    loops = []
    for m in _RE_LOOP_C166.finditer(d):
        page = (m.group(1)[0] >> 4) if m.group(1) is not None else m.group(2)[0]
        loops.append((m.start(), page, struct.unpack("<H", m.group(3))[0]))
    best: List = []
    cur: List = []
    for it in loops:
        if cur and (it[0] - cur[-1][0] > 0x20 or it[1] <= cur[-1][1]):
            best = max(best, cur, key=len)
            cur = []
        cur.append(it)
    return max(best, cur, key=len)


def _find_field_c166(d: bytes, routine) -> int:
    """Derive the absolute ST10F27x file offset of the field from the P0601 check."""
    var = None
    first = routine[0][0]
    for m in _RE_CALL_C166.finditer(d):          # Entry point targeted by calls.
        tgt = (m.group(1)[0] << 16) | struct.unpack("<H", m.group(2))[0]
        if 0 <= first - tgt <= 0x10:
            s = re.match(rb"\xe6\x00(.)\x00(?:..)?\xf6\xf4(..)", d[m.end():m.end() + 12], re.S)
            if s:
                var = (s.group(1)[0] << 14) | (struct.unpack("<H", s.group(2))[0] & 0x3FFF)
            break
    end = routine[-1][0] + 18                     # Variant 1 uses cmp r14,[field] after the loop.
    m = re.match(rb"\xd7\x40(.)\x00\x42\xfe(..)", d[end:end + 8], re.S)
    if m:
        return (m.group(1)[0] << 14) | (struct.unpack("<H", m.group(2))[0] & 0x3FFF)
    if var is not None:                           # Variant 2 (I428/I429) performs a separate check.
        pat = (rb"\xd7\x40" + bytes([var >> 14]) + rb"\x00\xf2([\xf0-\xff])"
               + re.escape(struct.pack("<H", var & 0x3FFF)) + rb"\xd7\x40(.)\x00\x42")
        for c in re.finditer(pat, d, re.S):
            reg = c.group(1)
            mm = re.match(rb"\xd7\x40(.)\x00\x42" + re.escape(reg) + rb"(..)",
                          d[c.start() + 8:c.start() + 16], re.S)
            if mm and mm.group(1)[0] not in _C166_RAM_PAGES:
                return (mm.group(1)[0] << 14) | (struct.unpack("<H", mm.group(2))[0] & 0x3FFF)
    raise UnsupportedECU("поле КС (ST10F27x) не найдено в коде проверки P0601")


def find_params(data: bytes):
    """Infer checksum parameters from code or raise UnsupportedECU."""
    if len(data) == checksum_b120.SIZE and data[:2] == b"\xfa\x00":
        profile = _block_profile(data)
        return BlockParams(profile.software)
    if _is_c166(data):
        routine = _find_routine_c166(data)
        if len(routine) < 8:
            try:
                return ReadOnlyCRCParams(checksum_m73_crc.params(data))
            except checksum_m73_crc.UnsupportedProfile as error:
                raise UnsupportedECU("не найден поддержанный профиль КС ST10/application CRC32") from error
        field = _find_field_c166(data, routine)
        r = [(page, limit) for _, page, limit in routine]
        lo = min(page * PAGE for page, _ in r)
        hi = max(page * PAGE + limit for page, limit in r)
        if not lo <= field <= hi - 3:
            raise UnsupportedECU(f"поле КС 0x{field:05X} вне суммируемой области")
        params = Params(r, field, page_base=0x000)
        params.validate(data)
        return params

    routine = _find_routine(data)
    if len(routine) < 8:
        if is_prototype(data):
            return PrototypeParams()
        raise UnsupportedECU("процедура КС не найдена в коде образа")
    field = _find_field(data, routine, _dpp_layout(data))
    r = [(page, limit) for _, page, limit in routine]
    lo = min((page - 0x300) * PAGE for page, _ in r)
    hi = max((page - 0x300) * PAGE + limit for page, limit in r)
    if not lo <= field <= hi - 3:
        raise UnsupportedECU(f"поле КС 0x{field:05X} вне суммируемой области")
    params = Params(r, field)
    params.validate(data)
    return params


def calc(data: bytes, p: Params) -> Tuple[int, int]:
    """Return the 16-bit sum as (low byte, high byte).

    Normalize the field to two zero bytes and two 0xFF bytes. Their total
    of 510 makes the calculation independent of the current field contents.
    """
    if isinstance(p, PrototypeParams):
        total = p.calculate(data)
        return total & 255, total >> 8
    if isinstance(p, (BlockParams, ReadOnlyCRCParams)):
        raise UnsupportedECU("этот профиль не является 16-битной суммой; используйте expected/verify")
    p.validate(data)
    s = 0
    rlo, rhi = RESERVED
    for page, limit in p.routine:
        base = (page - p.page_base) * PAGE
        end = base + limit + 1
        s += sum(data[base:end])
        # Only early M74 images include reserved sector 0x0F000. Sum its
        # chip-visible 9B 1E pattern in those images. ST10F27x (page_base=0)
        # excludes this sector.
        if p.page_base == 0x300:
            a, b = max(base, rlo), min(end, rhi)
            if a < b:
                s -= sum(data[a:b])
                s += sum(RESERVED_BYTE[(a + i) & 1] for i in range(b - a))
    f = p.field
    s -= data[f] + data[f + 1] + data[f + 2] + data[f + 3]
    s += 0xFF + 0xFF
    s &= 0xFFFF
    return s & 0xFF, (s >> 8) & 0xFF


def expected(data: bytes, p: Params) -> bytes:
    """Compute the comparison bytes. I414DA01 compares a single word."""
    if isinstance(p, PrototypeParams):
        return p.calculate(data).to_bytes(2, "little")
    if isinstance(p, ReadOnlyCRCParams):
        return _read_crc(data, p, "expected")
    if isinstance(p, BlockParams):
        _block_profile(data, p.software)
        repaired = checksum_b120.repair(data)
        return bytes(repaired[i] for i in p.pos)
    lo, hi = calc(data, p)
    return bytes([lo, hi, (0xFF - lo) & 0xFF, (0xFF - hi) & 0xFF])


def stored(data: bytes, p: Params) -> bytes:
    if isinstance(p, PrototypeParams):
        p.validate(data)
        return bytes(data[p.field:p.field+2])
    if isinstance(p, ReadOnlyCRCParams):
        return _read_crc(data, p, "stored")
    if isinstance(p, BlockParams):
        _block_profile(data, p.software)
        return bytes(data[i] for i in p.pos)
    p.validate(data)
    return bytes(data[p.field:p.field + 4])


def verify(data: bytes, p: Params) -> bool:
    if isinstance(p, ReadOnlyCRCParams):
        return not _read_crc(data, p, "verify")
    if isinstance(p, BlockParams):
        _block_profile(data, p.software)
        return not checksum_b120.verify(data)
    return stored(data, p) == expected(data, p)


def fix(data: bytearray, p) -> Union[Tuple[int, int], BlockResult]:
    """Update the checksum and return M74/ST10 bytes or a block profile report."""
    if isinstance(p, PrototypeParams):
        p.validate(data)
        raise UnsupportedECU(p.refusal)
    if isinstance(p, ReadOnlyCRCParams):
        _read_crc(data, p, "stored")  # Revalidate identity/guards before reporting scope.
        raise UnsupportedECU("CRC32 приложения: реализована только проверка; сохранение этого профиля не поддержано")
    if isinstance(p, BlockParams):
        _block_profile(data, p.software)
        # Validation and repair finish on a copy before the live image changes.
        repaired = checksum_b120.repair(data)
        data[:] = repaired
        return BlockResult(checksum_b120.COUNT)
    e = expected(data, p)
    data[p.field:p.field + 4] = e
    return e[0], e[1]
