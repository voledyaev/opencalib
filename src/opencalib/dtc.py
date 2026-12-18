"""Мониторы диагностики: включение и отключение по коду неисправности.

В прошивке есть маска мониторов -- байтовый массив, где ноль означает «этот
обработчик не вызывать». Рядом лежат четыре параллельные таблицы кодов DTC:
один индекс маски может отвечать за несколько близких кодов (обрыв, замыкание
на массу, замыкание на плюс).

Раскладка выводится из машинного кода самого образа, а не угадывается по виду
байтов (прежний структурный поиск был неверен на всех версиях -- см.
docs/re/monitors.md). Из кода берутся:

    маска и счётчик   из диспетчера мониторов: movb RL1,[cnt]; movb RL1,
                      [r12+#маска]; jmpr cc_EQ (C2 FC cc cc  F4 2C mm mm  2D).
                      Шаблон встречается в образе дважды с одной маской.
    число мониторов   из конца цикла диспетчера (cmp Rn,#N / cmpb RL,#N):
                      счётчик идёт 0..N, мониторов N+1. У поздних версий 81,
                      у ранних 62 -- не 82, как считалось.
    четыре таблицы    из функции трансляции индекс->код (mov r4,[r13+#табл]).
                      Таблицы на одну запись длиннее числа мониторов.

16-битные адреса переводятся в файл по раскладке DPP из кода инициализации:
маска не обязательно в окне DPP2 (у I464GJ06_NFR она в окне DPP1).

ИЗМЕРЕНО на 120 заводских образах: раскладка выводится у 119 (нет у
досерийного I414DA01), индекс P0601 -- 49 на всех. Соответствие idx->DTC на
I444GI04: idx 15 -> P0141, 16 -> P0036/37/38, 19 -> P0422, 31 -> P0136/37/38/40.
Ноль в маске -- штатное значение (в стоке нули на нескольких индексах).
"""

from __future__ import annotations

import re
import struct
from typing import Dict, List, Optional, Tuple

from . import trust

CODE_END = 0x80000
NO_CODE = 0xFFFF
P0601 = 0x0601

# Диспетчер мониторов: movbz r12,[cnt]; ... movb RL1,[r12+#mask]; jmpr cc_EQ.
_RE_DISP = re.compile(rb"\xc2\xfc(..)\xf4\x2c(..)\x2d", re.S)
# Функция трансляции индекс->код: селектор под EXTP, затем четыре таблицы.
_RE_TRANS = re.compile(
    rb"\xf0\x1c\xc0\x2c\xd7\x40(..)\xf4\x4c(..)"
    rb"\x9a\xf2.\x00\xc0\x2d\x5c\x1d\xd4\x4d(..)\x0d."
    rb"\x9a\xf2.\x10\xc0\x2d\x5c\x1d\xd4\x4d(..)\x0d."
    rb"\x9a\xf2.\x20\xc0\x2d\x5c\x1d\xd4\x4d(..)\x0d."
    rb"\xc0\x2d\x5c\x1d\xd4\x4d(..)\xdb\x00", re.S)


class Monitor:
    """Один монитор: позиция в маске, её значение и коды, которые он ловит."""

    __slots__ = ("index", "addr", "value", "codes")

    def __init__(self, index: int, addr: int, value: int, codes: Tuple[int, ...]):
        self.index = index
        self.addr = addr
        self.value = value
        self.codes = codes

    @property
    def enabled(self) -> bool:
        return self.value != 0

    @property
    def names(self) -> List[str]:
        return [f"P{c:04X}" for c in self.codes]

    def __str__(self) -> str:
        state = "вкл" if self.enabled else "ВЫКЛ"
        return f"idx {self.index:>2} 0x{self.addr:05X} {state:<4} {', '.join(self.names)}"


class Layout:
    """Раскладка мониторов в конкретном образе."""

    __slots__ = ("mask", "tables", "count", "trust")

    def __init__(self, mask: int, tables, count: int, trust_level: str):
        self.mask = mask
        self.tables = tuple(tables)
        self.count = count
        self.trust = trust_level

    def problems(self, data: bytes) -> List[str]:
        out = []
        if self.count <= 0 or len(self.tables) != 4:
            return ["не установлены число мониторов и четыре таблицы кодов"]
        if self.mask < 0 or self.mask + self.count > len(data):
            out.append(f"маска 0x{self.mask:X} на {self.count} мониторов вне образа")
        for table in self.tables:
            if table < 0 or table + 2 * self.count > len(data):
                out.append(f"таблица кодов 0x{table:X} на {self.count} мониторов вне образа")
        return out


def _u16(b: bytes) -> int:
    return struct.unpack("<H", b)[0]


def _dpp(data: bytes) -> Dict[int, int]:
    """Рабочие DPP0..2 -- страницы калибровок (0x320..0x33F) из кода."""
    out: Dict[int, set] = {}
    for n in range(3):
        for m in re.finditer(bytes([0xE6, n]) + rb"(..)", data[:CODE_END], re.S):
            v = _u16(m.group(1))
            if 0x320 <= v <= 0x33F:
                out.setdefault(n, set()).add(v)
    return {n: next(iter(v)) for n, v in out.items() if len(v) == 1}


def _to_file(a16: int, dpp: Dict[int, int]) -> Optional[int]:
    page = dpp.get(a16 >> 14)
    if page is None:
        return None
    return ((page - 0x300) << 14) | (a16 & 0x3FFF)


def _count(code: bytes, cnt: bytes, start: int) -> Optional[int]:
    """Число мониторов из конца цикла диспетчера (два варианта компиляции)."""
    c = re.escape(cnt)
    m = re.compile(
        rb"\x25\x8f" + c
        + rb"(?:\xc2[\xf0-\xff]" + c + rb"\x46[\xf0-\xff](..)\xbd"
        + rb"|\xf3[\xf0-\xff]" + c + rb"\x47[\xf0-\xff](.)\x00\xfd)", re.S
    ).search(code, start, start + 0x100)
    if not m:
        return None
    return (_u16(m.group(1)) if m.group(1) else m.group(2)[0]) + 1


# Семейство ST10F27x (М73 итэлмовской линии, М74К): флеш с нуля, калибровки
# через EXTP-страницы. Та же схема мониторов, но с явным EXTP перед каждым
# обращением и адресом страницы в самом коде. Опознание как в checksum.
def _is_c166(data: bytes) -> bool:
    return len(data) == 0x90000 and data[:1] == b"\xfa"


def _phys(page: int, a16: int) -> int:
    return (page << 14) | (a16 & 0x3FFF)


# Диспетчер: extp #0x3C; movbz r12,[cnt]; extp #стр; movb RL1,[r12+#маска]; jmpr.
_RE_DISP_C166 = re.compile(
    rb"\xd7\x40(.)\x00\xc2\xfc(..)\xd7\x40(.)\x00\xf4\x2c(..)\x49\x20", re.S)
# Функция трансляции индекс->код (EXTP #стр перед каждой из четырёх таблиц).
_RE_TRANS_C166 = re.compile(
    rb"\xf0\x1c\xc0\x2c\xd7\x40(.)\x00\xf4\x4c(..)"
    rb"\x9a\xf2.\x00\xc0\x2d\x5c\x1d\xd7\x40(.)\x00\xd4\xcd(..)\x0d."
    rb"\x9a\xf2.\x10\xc0\x2d\x5c\x1d\xd7\x40(.)\x00\xd4\xcd(..)\x0d."
    rb"\x9a\xf2.\x20\xc0\x2d\x5c\x1d\xd7\x40(.)\x00\xd4\xcd(..)\x0d."
    rb"\xc0\x2d\x5c\x1d\xd7\x40(.)\x00\xd4\xcd(..)\xf0\x4c\xdb\x00", re.S)


def _find_layout_c166(data: bytes) -> Optional[Layout]:
    disp = list(_RE_DISP_C166.finditer(data))
    if not disp:
        return None
    masks = {_phys(x.group(3)[0], _u16(x.group(4))) for x in disp}
    if len(masks) != 1:
        return None
    mask = masks.pop()
    cnt = disp[0].group(2)
    e = re.search(rb"\x25\x8f" + re.escape(cnt) + rb"\xd7\x40.\x00\xf3[\xf0-\xff]"
                  + re.escape(cnt) + rb"\x47[\xf0-\xff](.)\x00", data, re.S)
    tr = list(_RE_TRANS_C166.finditer(data))
    if not e or len(tr) != 1:
        return None
    count = e.group(1)[0] + 1
    tables = [_phys(tr[0].group(page)[0], _u16(tr[0].group(address)))
              for page, address in ((3, 4), (5, 6), (7, 8), (9, 10))]
    lay = Layout(mask, tables, count, trust.VERIFIED)
    if lay.problems(data):
        return None
    idx601 = [i for i in range(count) if P0601 in _codes_at(data, lay, i)]
    lay.trust = trust.VERIFIED if len(idx601) == 1 else trust.EXPERIMENTAL
    return lay


def find_layout(data: bytes, sw_id: Optional[str] = None) -> Optional[Layout]:
    """Раскладка мониторов из кода образа, или None, если не выводится.

    sw_id не используется -- оставлен для совместимости вызова. Раскладка
    одинаково выводится из кода у всех версий М74/М74 CAN и ST10F27x.
    """
    if _is_c166(data):
        return _find_layout_c166(data)
    code = data[:CODE_END]
    dpp = _dpp(data)
    disp = list(_RE_DISP.finditer(code))
    if not disp:
        return None
    masks = {_u16(m.group(2)) for m in disp}
    if len(masks) != 1:
        return None
    mask = _to_file(masks.pop(), dpp)
    if mask is None:
        return None
    count = _count(code, disp[0].group(1), disp[0].end())
    tr = list(_RE_TRANS.finditer(code))
    if count is None or len(tr) != 1:
        return None
    tables = [_to_file(_u16(tr[0].group(i)), dpp) for i in range(3, 7)]
    if any(t is None for t in tables):
        return None

    # Независимый якорь: код P0601 обязан встретиться в таблицах, и ровно на
    # одном индексе в пределах числа мониторов. Если да -- раскладка выверена
    # кодом и подтверждена; если структура нашлась, а якоря нет -- гипотеза.
    lay = Layout(mask, tables, count, trust.VERIFIED)
    if lay.problems(data):
        return None
    idx601 = [i for i in range(count) if P0601 in _codes_at(data, lay, i)]
    lay.trust = trust.VERIFIED if len(idx601) == 1 else trust.EXPERIMENTAL
    return lay


def _codes_at(data: bytes, layout: Layout, idx: int) -> Tuple[int, ...]:
    if not 0 <= idx < layout.count:
        raise ValueError(f"индекс монитора {idx} вне 0..{layout.count - 1}")
    out = []
    for t in layout.tables:
        off = t + idx * 2
        if off < 0 or off + 2 > len(data):
            raise ValueError(f"код монитора {idx} по 0x{off:X} вне образа")
        v = _u16(data[off:off + 2])
        if v != NO_CODE and v not in out:
            out.append(v)
    return tuple(out)


def read(data: bytes, layout: Layout) -> List[Monitor]:
    problems = layout.problems(data)
    if problems:
        raise ValueError("неполная раскладка мониторов: " + "; ".join(problems))
    out = []
    for i in range(layout.count):
        codes = _codes_at(data, layout, i)
        if not codes:
            continue
        addr = layout.mask + i
        out.append(Monitor(i, addr, data[addr], codes))
    return out


def by_code(data: bytes, layout: Layout, code: str) -> List[Monitor]:
    """Мониторы, ловящие указанный код ('P0422' или '0422')."""
    want = code.upper().lstrip("P")
    try:
        num = int(want, 16)
    except ValueError:
        return []
    return [m for m in read(data, layout) if num in m.codes]


def index_map(data: bytes, layout: Layout) -> Dict[int, List[str]]:
    return {m.index: m.names for m in read(data, layout)}
