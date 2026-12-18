"""Контрольная сумма ПЗУ -- так, как её считает сама прошивка.

Поддержаны М74 / М74 CAN (Infineon XC2765X) и родственные ST10F27x (М74к,
М73 итэлмовской линии): семейство опознаётся по образу, расчёт для ST10F27x --
в find_params/_find_routine_c166 (база страниц 0, адресация через EXTP). Ниже
описана основная, М74-схема; отличия ST10F27x -- в docs/re/m74k_m73.md.
Для B120EQ16 используется отдельный проверяемый блочный профиль
checksum_b120.py; прочие 797 не принимаются по этому алгоритму.

Всё для расчёта берётся из машинного кода самого образа, а не из таблиц.
Разбор и проверка на 120 заводских образах М74 -- docs/CHECKSUM.md.

    раскладка DPP      из кода инициализации: MOV DPPn,#page (E6 0n lo hi)
    что суммируется    процедура КС -- цепочка циклов по страницам флеша
                       (E6 FD pp 03 ... 46 FC предел): сумма байт страниц
                       0x300..0x322 до своего предела. У всех версий, кроме
                       двух самых ранних, в странице 0x303 предел 0x2FFF --
                       сектор 0x0F000 в сумму НЕ входит
    где поле           проверка P0601: «mov Rn,[сумма]; cmp Rn,[поле]» под
                       EXTP 0x380; адрес поля 16-битный, в файл по DPP
    формат поля        4 байта: слово суммы (младший, старший) и их инверсии.
                       Поле лежит в суммируемой области, но инверсия делает
                       его вклад постоянным (510), поэтому пересчёт не зависит
                       от того, что в поле лежит сейчас

ИЗМЕРЕНО: серийная процедура найдена у 119 из 120 заводских образов.
У досерийного I414DA01 отдельная проверка без исправления. Серийный расчёт = официальная КС ВАЗ у 107 из 109, оба расхождения --
опечатки таблицы на одну цифру. Машинный код процедуры, исполненный в
эмуляторе Ghidra, даёт то же значение.

Так как сектор 0x0F000 в сумму не входит, дамп, снятый с блока (где этот
сектор читается как повтор 9b 1e), у поздних версий проходит проверку как
есть -- занулять его не нужно. Исключение -- две ранние версии (I414DB02,
I444CB02), у которых предел страницы 0x303 равен 0x3FFF и сектор суммируется;
их дамп с блока надо считать с содержимым 9b 1e, иначе сумма не сойдётся.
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
# Зарезервированный сектор: на чипе читается повтором 9b 1e независимо от того,
# что записано в файле. Если процедура его суммирует (ранние версии), сумма
# должна считаться по тому, что видит чип, иначе поле не сойдётся на блоке.
RESERVED = (0xF000, 0x10000)
RESERVED_BYTE = (0x9B, 0x1E)

# Цикл суммирования одной страницы: mov r13,#0x3pp (E6 FD pp 03), дальше
# несколько инструкций тела, затем cmp r12,#предел (46 FC lo hi).
_RE_LOOP = re.compile(rb"\xe6\xfd(.)\x03(.{0,12}?)\x46\xfc(..)", re.S)
# Вызов процедуры: calls seg,addr (DA seg lo hi), сегмент кода 0xC0..0xCC.
_RE_CALL = re.compile(rb"\xda([\xc0-\xcc])(..)", re.S)
# После вызова сумму кладут в RAM: extp 0x380,#1 ; mov [var],r4 (D7 40 .. F6 F4 ..).
_RE_STORE = re.compile(rb"\xd7\x40(..)\xf6\xf4(..)", re.S)

# Семейство ST10F27x (М73 итэлмовской линии, М74К): флеш с физического нуля,
# калибровки адресуются через EXTP-страницы (0x1A->0x68000, М74К 0x1D->0x74000),
# сумма 16-битная. Процедура та же по форме, но база страниц 0 и опкоды иные:
# mov r13,#стр (E0 короткая / E6 FD pp 00), тело DC 4D 99 2C C0 2F 00 EF,
# cmp r12,#предел (46 FC lo hi). Опознаётся по длине 0x90000 и JMPS (0xFA) в 0.
_C166_SHORT = b"".join(re.escape(bytes([(p << 4) | 0xD])) for p in range(16))
_RE_LOOP_C166 = re.compile(
    rb"(?:\xe0([" + _C166_SHORT + rb"])|\xe6\xfd(.)\x00)"
    rb"\xdc\x4d\x99\x2c\xc0\x2f\x00\xef\x46\xfc(..)", re.S)
_RE_CALL_C166 = re.compile(rb"\xda(.)(..)", re.S)
_C166_RAM_PAGES = (0x3C, 0x3D)          # XRAM 0xF0000-0xF7FFF, не флеш


def _is_c166(data: bytes) -> bool:
    return len(data) == 0x90000 and data[:1] == b"\xfa"


class UnsupportedECU(Exception):
    """Схема или точный профиль КС этого образа не подтверждены."""


PROTOTYPE_SHA = "dcbe56fe371c777fb6523274244d5a3bb5badddaf471cde6fab28d13dbfe90ce"


def is_prototype(data):
    return len(data) == 0xd0000 and hashlib.sha256(data).hexdigest() == PROTOTYPE_SHA


@dataclass(frozen=True)
class PrototypeParams:
    """Только заводской I414DA01. ROM сравнивается с одним словом RAM 0xBC2A."""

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
    """Параметры расчёта, выведенные из кода конкретного образа.

    routine -- список (page, limit): какие страницы флеша и до какого
    смещения суммируются. field -- файловый адрес 4-байтного поля КС.
    """

    __slots__ = ("routine", "field", "page_base")

    def __init__(self, routine: List[Tuple[int, int]], field: int,
                 page_base: int = 0x300):
        self.routine = routine
        self.field = int(field)
        # База номеров страниц: 0x300 у М74 (физ. 0xC00000), 0x000 у ST10F27x.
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
        """Четыре адреса байт поля -- сумма (мл., ст.) и их инверсии."""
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
    """Рабочие DPP0..2: номера страниц калибровок (0x320..0x33F) из кода."""
    out: dict = {}
    for n in range(3):
        for m in re.finditer(bytes([0xE6, n]) + rb"(..)", d[:CODE_END], re.S):
            v = struct.unpack("<H", m.group(1))[0]
            if 0x300 <= v <= 0x33F:
                out.setdefault(n, set()).add(v)
    return {n: sorted(v) for n, v in out.items()}


def _find_routine(d: bytes) -> List[Tuple[int, int, int]]:
    """Самая длинная цепочка циклов по подряд идущим страницам -- процедура КС."""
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
    """Файловый адрес поля КС -- из инструкции сравнения в проверке P0601."""
    first = 0xC00000 + routine[0][0]
    calls = []
    for m in _RE_CALL.finditer(d[:CODE_END]):
        tgt = (m.group(1)[0] << 16) | struct.unpack("<H", m.group(2))[0]
        if 0 <= first - tgt <= 0x20:          # вызов ведёт в начало процедуры
            calls.append(m)
    for c in calls:
        for s in _RE_STORE.finditer(d[c.end():c.end() + 0x30]):
            var = s.group(2)
            # Переменная суммы читается под тем же EXTP 0x380, что и пишется;
            # без префикса те же байты -- обращение к другой памяти через DPP.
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
    """Цепочка циклов суммы у ST10F27x (база страниц 0, опкоды иные)."""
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
    """Поле КС (абсолютное смещение в файле) из проверки P0601 у ST10F27x."""
    var = None
    first = routine[0][0]
    for m in _RE_CALL_C166.finditer(d):          # вход процедуры (calls)
        tgt = (m.group(1)[0] << 16) | struct.unpack("<H", m.group(2))[0]
        if 0 <= first - tgt <= 0x10:
            s = re.match(rb"\xe6\x00(.)\x00(?:..)?\xf6\xf4(..)", d[m.end():m.end() + 12], re.S)
            if s:
                var = (s.group(1)[0] << 14) | (struct.unpack("<H", s.group(2))[0] & 0x3FFF)
            break
    end = routine[-1][0] + 18                     # вариант 1: cmp r14,[поле] за циклом
    m = re.match(rb"\xd7\x40(.)\x00\x42\xfe(..)", d[end:end + 8], re.S)
    if m:
        return (m.group(1)[0] << 14) | (struct.unpack("<H", m.group(2))[0] & 0x3FFF)
    if var is not None:                           # вариант 2 (I428/I429): отдельная проверка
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
    """Параметры расчёта КС из кода образа. UnsupportedECU, если не выводится."""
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
    """16-битная сумма как (младший, старший) байт.

    Четыре байта поля нормализуются (сумма -> 0, инверсия -> 0xFF, вместе
    510), поэтому результат не зависит от текущего содержимого поля -- как и
    у самой прошивки.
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
        # Зарезервированный сектор 0x0F000 суммируют только ранние М74; у них
        # его вклад берётся как видит чип (9b 1e), а не из файла. У ST10F27x
        # (page_base=0) этого сектора в сумме нет.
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
    """Расчётные байты для сравнения. У I414DA01 сравнивается одно слово."""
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
    """Пересчитывает КС; результат — байты M74/ST10 либо отчёт блочного профиля."""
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
