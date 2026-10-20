"""Калибровочные карты: чтение и правка по каталогу data/maps/<ПО>.json.

Каталог собирает tools/build_maps.py из площадок вызова интерполяторов:
адрес, размерность, оси и разрядность каждой карты выведены из кода
(docs/I444GI04.md, §3). Назначение у большинства карт не установлено --
это поле purpose_trust, и по нему решается, нужен ли --force.

Каталог описывает заводской образ. Перед тем как показать или править
карту в другом образе, её дескриптор перечитывается из этого образа и
сверяется с каталогом: если указатели или размерность разошлись, каталог
к образу не относится, и карта закрывается для правки. Без этой проверки
«тот же идентификатор ПО» превращается в «те же адреса» -- а это ровно то
допущение, ради которого правки здесь сверяются с ожидаемым.

Раскладка 2D: значение[ix * nY + iy] -- строка по X, столбец по Y.
"""

from __future__ import annotations

import json
import os
import struct
from typing import Dict, List, Optional

from . import trust

FLASH = 0xC00000

# ИЗМЕРЕНО на каталоге I444GI04: все оси стока строго возрастают, кроме трёх
# у FUN_c1fa64 (0x86222, 0x86748, 0x88D74). Те три при чтении как u8 дают
# бессмыслицу, а как 16-битные слова -- возрастающий ряд: похоже, разрядность
# оси у этих площадок определена неверно. Как интерполятор ведёт себя на
# неупорядоченной оси, не разбиралось, поэтому неупорядоченную ось мы не
# пишем, а карту с такой осью в стоке считаем разобранной под сомнением.
SIGNED_AXIS = {"FUN_c1fa64"}

_CACHE: Dict[str, Optional[dict]] = {}


def _catalog_dirs() -> List[str]:
    here = os.path.dirname(os.path.abspath(__file__))
    return [
        os.path.join(here, "data", "maps"),
        os.path.normpath(os.path.join(here, "..", "..", "data", "maps")),
    ]


def catalog(sw_id: str) -> Optional[dict]:
    """Каталог карт для ПО или None, если его нет."""
    sw_id = sw_id.upper()
    if sw_id not in _CACHE:
        _CACHE[sw_id] = None
        for d in _catalog_dirs():
            p = os.path.join(d, f"{sw_id}.json")
            if os.path.exists(p):
                with open(p, encoding="utf-8") as f:
                    _CACHE[sw_id] = json.load(f)
                break
    return _CACHE[sw_id]


def _limits(dtype: str, signed: bool):
    bits = int(dtype[1:])
    if signed:
        return -(1 << (bits - 1)), (1 << (bits - 1)) - 1
    return 0, (1 << bits) - 1


def _read(data: bytes, addr: int, dtype: str, n: int, signed: bool = False) -> List[int]:
    if dtype == "u8":
        return list(struct.unpack_from("<%d%s" % (n, "b" if signed else "B"), data, addr))
    return list(struct.unpack_from("<%d%s" % (n, "h" if signed else "H"), data, addr))


def _bytes(value: int, dtype: str, signed: bool) -> bytes:
    fmt = {("u8", False): "<B", ("u8", True): "<b",
           ("u16", False): "<H", ("u16", True): "<h"}[(dtype, signed)]
    return struct.pack(fmt, value)


class Axis:
    """Ось карты. Одна ось бывает общей для нескольких карт."""

    __slots__ = ("name", "addr", "n", "dtype", "unit", "stock", "signed")

    def __init__(self, name: str, raw: dict, signed: bool):
        self.name = name
        self.addr = raw["addr"]
        self.n = raw["n"]
        self.dtype = raw["dtype"]
        self.unit = raw.get("unit") or ""
        if not self.unit and raw.get("unit_guess"):
            self.unit = raw["unit_guess"] + "?"
        self.signed = signed
        st = raw["stock"]
        if signed:
            half = 1 << (int(self.dtype[1:]) - 1)
            st = [v - 2 * half if v >= half else v for v in st]
        self.stock = st

    @property
    def width(self) -> int:
        return 1 if self.dtype == "u8" else 2

    @property
    def limits(self):
        return _limits(self.dtype, self.signed)

    def read(self, data: bytes) -> List[int]:
        return _read(data, self.addr, self.dtype, self.n, self.signed)


class Map:
    """Карта 1D или 2D из каталога."""

    def __init__(self, raw: dict):
        self.kind = raw["kind"]
        self.data = raw["data"]
        self.desc = raw["desc"]
        self.dtype = raw["dtype"]
        self.shape = tuple(raw["shape"])
        self.name = raw.get("name")
        self.unit = raw.get("unit") or ""
        self.trust = raw.get("trust", trust.UNVERIFIED)
        self.purpose_trust = raw.get("purpose_trust", trust.UNKNOWN)
        self.interp = raw.get("interp", "")
        self.callers = raw.get("callers", [])
        self.stock = raw["stock"]
        signed = self.interp in SIGNED_AXIS
        self.x = Axis("x", raw["x"], signed)
        self.y = Axis("y", raw["y"], signed) if "y" in raw else None
        # Заполняется каталогом: какие ещё карты делят ось с этой.
        self.shared: Dict[str, List["Map"]] = {"x": [], "y": []}

    @property
    def id(self) -> str:
        return f"0x{self.data:05X}"

    @property
    def title(self) -> str:
        return self.name or f"{self.kind} {'×'.join(map(str, self.shape))} {self.id}"

    @property
    def width(self) -> int:
        return 1 if self.dtype == "u8" else 2

    @property
    def size(self) -> int:
        return self.shape[0] * (self.shape[1] if self.kind == "2D" else 1)

    @property
    def limits(self):
        return _limits(self.dtype, False)

    @property
    def cols(self) -> int:
        return self.shape[1] if self.kind == "2D" else self.shape[0]

    def axis(self, which: str) -> Optional[Axis]:
        return self.x if which == "x" else self.y

    def read(self, data: bytes) -> List[int]:
        """Значения подряд, как лежат в образе."""
        return _read(data, self.data, self.dtype, self.size)

    def grid(self, data: bytes) -> List[List[int]]:
        """2D -- строки по X, столбцы по Y; 1D -- одна строка."""
        v = self.read(data)
        c = self.cols
        return [v[i:i + c] for i in range(0, len(v), c)]

    def diff_stock(self, data: bytes) -> int:
        """Сколько ячеек и точек осей отличается от заводского образа."""
        n = sum(1 for a, b in zip(self.read(data), self.stock) if a != b)
        for ax in (self.x, self.y):
            if ax:
                n += sum(1 for a, b in zip(ax.read(data), ax.stock) if a != b)
        return n

    def problems(self, data: bytes, dpp: Dict[int, int]) -> List[str]:
        """
        Почему эту карту в этом образе править нельзя. Пусто -- можно.

        Сверяется дескриптор, который код передаёт интерполятору: число точек
        и указатели на оси и данные. Расхождение значит, что каталог собран
        не для этого образа, и адреса из него указывают неизвестно куда.
        """
        out = []

        def ptr(off: int) -> int:
            a16 = struct.unpack_from("<H", data, self.desc + off)[0]
            return (dpp[(a16 >> 14) & 3] << 14 | (a16 & 0x3FFF)) - FLASH

        end = self.desc + (10 if self.kind == "2D" else 6)
        if end > len(data):
            return [f"дескриптор 0x{self.desc:05X} за пределами образа"]
        if self.kind == "2D":
            got = (data[self.desc], ptr(2), data[self.desc + 4], ptr(6), ptr(8))
            want = (self.shape[0], self.x.addr, self.shape[1], self.y.addr, self.data)
            names = ("nX", "ось X", "nY", "ось Y", "данные")
        else:
            got = (data[self.desc], ptr(2), ptr(4))
            want = (self.shape[0], self.x.addr, self.data)
            names = ("n", "ось", "данные")
        for nm, g, w in zip(names, got, want):
            if g != w:
                out.append(f"дескриптор 0x{self.desc:05X}: {nm} в образе 0x{g:X}, "
                           f"в каталоге 0x{w:X}")
        for ax in (self.x, self.y):
            if ax and not _increasing(ax.stock):
                out.append(f"ось {ax.name.upper()} 0x{ax.addr:05X} в заводском образе не "
                           "возрастает: разрядность или раскладка оси определены неверно")
        return out


def _increasing(v: List[int]) -> bool:
    return all(a < b for a, b in zip(v, v[1:]))


class Catalog:
    """Карты одного ПО с проверкой против конкретного образа."""

    def __init__(self, sw_id: str, raw: dict):
        self.sw_id = sw_id
        self.meta = raw.get("_meta", {})
        self.dpp = {int(k[3:]): int(v, 16) for k, v in self.meta.get("dpp", {}).items()}
        self.maps = [Map(m) for m in raw["maps"]]
        by_axis: Dict[int, List[Map]] = {}
        for m in self.maps:
            for ax in (m.x, m.y):
                if ax:
                    by_axis.setdefault(ax.addr, []).append(m)
        for m in self.maps:
            for ax in (m.x, m.y):
                if ax:
                    m.shared[ax.name] = [o for o in by_axis[ax.addr] if o is not m]

    def find(self, key: str) -> Optional[Map]:
        """По адресу данных (0x86FD6) или по части названия."""
        try:
            addr = int(key, 0)
        except ValueError:
            addr = None
        for m in self.maps:
            if addr is not None and m.data == addr:
                return m
        k = key.lower()
        for m in self.maps:
            if m.name and k in m.name.lower():
                return m
        return None


def load(sw_id: Optional[str]) -> Optional[Catalog]:
    if not sw_id:
        return None
    raw = catalog(sw_id)
    return Catalog(sw_id.upper(), raw) if raw else None


def plan(m: Map, data: bytes, part: str, values: Dict[int, int],
         expect: Optional[Dict[int, int]] = None):
    """
    Готовит байтовые правки для карты.

    part   -- "data", "x" или "y"
    values -- {индекс: новое значение}; индекс 2D-данных -- ix * nY + iy
    expect -- {индекс: значение, которое видел пользователь}. Если задано,
              расхождение с образом -- ApplyError: правят не то, что видели.

    Возвращает (правки, описания). Ничего не меняет.
    """
    from .core import ApplyError, Edit, Mismatch

    if part == "data":
        addr, dtype, signed, n = m.data, m.dtype, False, m.size
        current = m.read(data)
        label = m.title
    else:
        ax = m.axis(part)
        if ax is None:
            raise ValueError(f"у {m.title} нет оси {part.upper()}")
        addr, dtype, signed, n = ax.addr, ax.dtype, ax.signed, ax.n
        current = ax.read(data)
        label = f"ось {part.upper()} 0x{ax.addr:05X}"
    width = 1 if dtype == "u8" else 2
    lo, hi = _limits(dtype, signed)

    bad = []
    for i, v in (expect or {}).items():
        if current[i] != v:
            # Сверка по значению, а не по байту: для u16 расходится слово целиком.
            a = addr + i * width
            bad.append(Mismatch(Edit(a, v & 0xFF, 0), data[a]))
    if bad:
        raise ApplyError(bad)

    new = list(current)
    for i, v in values.items():
        if not 0 <= i < n:
            raise ValueError(f"{label}: индекс {i} вне 0..{n - 1}")
        v = int(v)
        if not lo <= v <= hi:
            raise ValueError(f"{label}[{i}]: {v} вне разрядности {dtype}"
                             f"{' со знаком' if signed else ''}: допустимо {lo}..{hi}")
        new[i] = v
    if part != "data" and not _increasing(new):
        raise ValueError(f"{label}: ось перестала строго возрастать -- "
                         "интерполятор на такой оси не проверялся")

    edits, notes = [], []
    for i, (old, v) in enumerate(zip(current, new)):
        if old == v:
            continue
        a = addr + i * width
        for k, b in enumerate(_bytes(v, dtype, signed)):
            edits.append(Edit(a + k, data[a + k], b, label))
        notes.append(f"{label}[{_where(m, part, i)}]: {old} -> {v}")
    return edits, notes


def _where(m: Map, part: str, i: int) -> str:
    if part == "data" and m.kind == "2D":
        return f"{i // m.shape[1]},{i % m.shape[1]}"
    return str(i)


def needs_confirm(m: Map) -> bool:
    """Правка карты без установленного назначения -- вслепую."""
    return trust.needs_confirm(m.purpose_trust)
