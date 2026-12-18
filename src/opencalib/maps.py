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

import hashlib
import json
import os
import re
import struct
from bisect import bisect_left
from typing import Dict, List, Optional

from . import grid797, i444, m74grids, trust

FLASH = 0xC00000
M74_SIGNED_GRID = "factory_m74_signed_grid"
M74_AUX_GRID = "factory_m74_aux_grid"
M74_WORD_CURVE = "factory_m74_word_curve"
M74_FACTORY_TABLES = (M74_SIGNED_GRID, M74_AUX_GRID, M74_WORD_CURVE)
_I444_FACTORY = "166bbdd475930e5fc2f15035435505fc999e07d8a2d915595246f45fe0bff59b"
_I444_SIGNED_CALLS = {
    0x84772: (0xC14538,), 0x848B6: (0xC14500, 0xC158C8),
    0x849FA: (0xC144D8, 0xC158A4), 0x84C82: (0xC1451C, 0xC158E4),
}
_I444_AUX_CALLS = {
    0x8A3C2: ("s8", "FUN_c162ce", (0xC1456E, 0xC1591A)),
    0x8A514: ("u8", "FUN_c1e272", (0xC176DA, 0xC3D376)),
}

# Проверены R12 и дескрипторы каждого вызова, включая вторую копию.
_I444_CURVES = {
    0x86742: ("u8", "FUN_c1f9f4", 0x86736, (0xC20A02, 0xC40BB8), (0x82106, 0x8295C)),
    0x86748: ("u8", "FUN_c1f9f4", 0x86736, (0xC20A10, 0xC40BC8), (0x82100, 0x82956)),
    0x88D74: ("s16", "FUN_c1f98c", 0x88D68, (0xC20EEA, 0xC41308), (0x8210C, 0x82962)),
    0x88D80: ("s16", "FUN_c1f98c", 0x88D68, (0xC20ED8, 0xC412FA), (0x82112, 0x82968)),
    0x899DA: ("u16", "FUN_c16552", 0x8994E, (0xC16B04,), (0x81DF8,)),
}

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


_FORMATS = {"u8": "B", "s8": "b", "u16": "H", "s16": "h"}


def file_offset(text: str) -> Optional[int]:
    """Read a hexadecimal file offset from the map search box or maps --at."""
    match = re.fullmatch(r"@?(?:0[xX])?([0-9a-fA-F]{1,8})", text)
    return int(match[1], 16) if match else None


def file_span(text: str) -> tuple[int, int] | None:
    """Inclusive file offsets. An optional @ applies to the whole expression."""
    left, separator, right = text.partition("-")
    start = file_offset(left)
    end = file_offset(right) if separator else start
    if start is None or end is None or right.startswith("@") or end < start:
        return None
    return start, end


def search_maps(tables, text: str) -> dict[str, list[tuple[str, int]]]:
    """Map IDs matching the search, with any fields containing the requested file byte."""
    query = text.strip().casefold()
    offset = file_offset(query)
    strict_offset = query.startswith("@")
    digits = query.removeprefix("0x")
    diagnostic = None
    if re.fullmatch(r"[pр][0-9a-f]{4}", query):
        diagnostic = re.compile(rf"\b[pр]{query[1:]}\b", re.IGNORECASE)
    ram = None
    if re.fullmatch(r"e0[0-9a-f]{4}", digits):
        ram = re.compile(rf"(?<![0-9a-z])(?:0x)?{digits}(?![0-9a-z])", re.IGNORECASE)

    matches = {}
    for m in tables:
        fields = m.fields_at(offset) if offset is not None else []
        if fields or strict_offset:
            matched = bool(fields)
        elif ram:
            matched = ram.search(f"{m.title} {m.name or ''} {m.note} {m.x.unit} {m.y.unit if m.y else ''}")
        elif diagnostic:
            matched = diagnostic.search(f"{m.title} {m.note}")
        else:
            matched = (digits in m.id[2:].lower() or query in m.title.casefold()
                       or query in (m.name or "").casefold()
                       or (m.factory_match and query in m.factory_match.casefold())
                       or (offset is not None and (offset in (m.caller_descriptors or [m.desc])
                           or any(file_offset(pc) == offset for pc in m.callers))))
        if matched:
            matches[m.id] = fields
    return matches


def _format(dtype: str, signed: bool) -> str:
    if dtype not in _FORMATS:
        raise ValueError(f"неподдержанный тип данных карты {dtype!r}")
    fmt = _FORMATS[dtype]
    return fmt.lower() if signed else fmt


def factory_st10_curve_dtype(data: bytes, helper: int, axis_width: int) -> str:
    """Two endpoint loads measured for each factory-only curve implementation."""
    if axis_width == 2:
        if (data[helper + 0x62:helper + 0x64] != bytes.fromhex("c08a")
                or data[helper + 0x68:helper + 0x6a] != bytes.fromhex("c04d")):
            raise ValueError("не опознаны загрузки ячеек ST10 для оси u16")
        return "u8"
    loads = data[helper + 0x5e:helper + 0x60] + data[helper + 0x72:helper + 0x74]
    if loads not in (bytes.fromhex("c08cc02f"), bytes.fromhex("d08cd02f")):
        raise ValueError("не опознаны загрузки ячеек ST10 для оси u8")
    return "s8" if loads == bytes.fromhex("d08cd02f") else "u8"


def _limits(dtype: str, signed: bool):
    bits = int(dtype[1:])
    if signed or dtype.startswith("s"):
        return -(1 << (bits - 1)), (1 << (bits - 1)) - 1
    return 0, (1 << bits) - 1


def _read(data: bytes, addr: int, dtype: str, n: int, signed: bool = False) -> List[int]:
    fmt = _format(dtype, signed)
    width = struct.calcsize("<" + fmt)
    if addr < 0 or n < 0 or addr + width * n > len(data):
        raise ValueError(f"поле карты 0x{addr:X} размером {width * n} вне образа размером {len(data)}")
    return list(struct.unpack_from(f"<{n}{fmt}", data, addr))


def _bytes(value: int, dtype: str, signed: bool) -> bytes:
    return struct.pack("<" + _format(dtype, signed), value)


def pid04_percent(code: int) -> float:
    """Projection of the I414DA01 BC02 word onto the transmitted PID 04 byte."""
    word = ((3 * code) & 0xffff) >> 1
    byte = ((153 * word) // 2560) & 0xff
    return 100 * byte / 255


def pid10_gps(code: int) -> float:
    """C14D04 divides only the low word of the product (VerifyI414AirChannel)."""
    return (((25 * code) & 0xffff) // 9) / 100


_PID_PROJECTIONS = {"код BC02": ("PID 04, %", pid04_percent), "код BC36": ("PID 10, г/с", pid10_gps)}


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
        self.signed = signed = raw.get("signed", signed)
        st = raw["stock"]
        if signed:
            half = 1 << (int(self.dtype[1:]) - 1)
            st = [v - 2 * half if v >= half else v for v in st]
        self.stock = st

    @property
    def pid_label(self):
        return _PID_PROJECTIONS[self.unit][0] if self.unit in _PID_PROJECTIONS else ""

    def pid_display(self, code: int) -> str:
        return f"{_PID_PROJECTIONS[self.unit][1](code):.2f}"

    @property
    def internal_scale_x(self):
        return self.name == "x" and self.unit == "код E00732"

    @property
    def projection_label(self):
        return "% шкалы" if self.internal_scale_x else self.pid_label

    def projection_display(self, code: int) -> str:
        if self.internal_scale_x:
            # One raw count is exactly 0.002 percent of the nominal 50000-count span.
            return f"{100 * code / 50000:.3f}".rstrip("0").rstrip(".")
        return self.pid_display(code)

    @property
    def width(self) -> int:
        return 1 if self.dtype in ("u8", "s8") else 2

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
        self.descriptor_format = raw.get("descriptor_format", "m74_near")
        self.read_only = raw.get("read_only", False)
        self.expected_image_sha256 = raw.get("expected_image_sha256", "")
        self.code_guards = raw.get("code_guards", [])
        self.dtype = raw["dtype"]
        self.shape = tuple(raw["shape"])
        self.name = raw.get("name")
        self.group = ""
        self.note = ""
        self.unit = raw.get("unit") or ""
        self.trust = raw.get("trust", trust.UNVERIFIED)
        self.purpose_trust = raw.get("purpose_trust", trust.UNKNOWN)
        self.interp = raw.get("interp", "")
        self.callers = raw.get("callers", [])
        self.caller_descriptors = list(raw.get("caller_descriptors", ()))
        self.caller_helpers = raw.get("caller_helpers", [])
        self.native_table_base = raw.get("native_table_base")
        self.stock = raw["stock"]
        signed = self.interp in SIGNED_AXIS
        self.x = Axis("x", raw["x"], signed)
        self.factory_match = ""
        self.factory_twins = ()
        self.rpm_selector = raw.get("rpm_selector")
        self.coolant_x = False
        self.coolant_y = False
        self.y = Axis("y", raw["y"], signed) if "y" in raw else None
        # Заполняется каталогом: какие ещё карты делят ось с этой.
        if self.descriptor_format in m74grids.FORMATS:
            self.note = raw.get("note", "")
            if self.descriptor_format == m74grids.RPM_FORMAT:
                self.coolant_x = True
                self.group = "опорные обороты"
            elif self.expected_image_sha256 == m74grids.PROTOTYPE:
                self.group = raw.get("group", "")
                self.coolant_x = self.x.unit in ("°C+40", "ОЖ или впуск °C+40")
                self.coolant_y = bool(self.y and self.y.unit == "°C+40")
            elif self.note:
                self.group = "пропуски"
        self.shared: Dict[str, List["Map"]] = {"x": [], "y": []}

    @property
    def id(self) -> str:
        return f"0x{self.data:05X}"

    @property
    def interp_label(self) -> str:
        return ", ".join(f"FUN_{addr:06x}" for addr in dict.fromkeys(self.caller_helpers)) or self.interp

    @property
    def descriptor_label(self) -> str:
        return ", ".join(f"0x{addr:05X}" for addr in dict.fromkeys(self.caller_descriptors or [self.desc]))

    @property
    def title(self) -> str:
        if self.rpm_peer is not None:
            return f"Базовые обороты по температуре ОЖ · {self.id}"
        if self.group and self.data == 0x898CA:
            return i444.ROLES[self.data][1]
        return self.name or f"{self.kind} {'×'.join(map(str, self.shape))} {self.id}"

    @property
    def traced_role(self):
        """Consumer evidence does not change the confirmation required for writing."""
        return bool(self.name and (self.group or self.rpm_peer
                                   or self.descriptor_format == M74_WORD_CURVE))

    @property
    def coolant_output(self):
        return self.descriptor_format == m74grids.CURVE_FORMAT and self.unit == "°C+40"

    @property
    def intake_x(self):
        return self.x.unit in ("впуск °C+40", "ОЖ или впуск °C+40")

    @property
    def temperature_x(self):
        return self.coolant_x or self.intake_x

    @property
    def temperature_output(self):
        return self.coolant_output or self.unit == "впуск °C+40"

    @property
    def pid04_x(self):
        return self.x.unit == "код BC02"

    @property
    def pid04_y(self):
        return bool(self.y and self.y.unit == "код BC02")

    @property
    def pid10_x(self):
        return self.x.unit == "код BC36"

    @property
    def pid10_y(self):
        return bool(self.y and self.y.unit == "код BC36")

    @property
    def throttle_x(self):
        return self.x.unit == "дроссель"

    @property
    def throttle_y(self):
        return bool(self.y and self.y.unit == "дроссель")

    @property
    def intake_y(self):
        return bool(self.y and self.y.unit == "впуск °C+40")

    @property
    def temperature_y(self):
        return self.coolant_y or self.intake_y

    def coordinate(self, part, value):
        axis = self.axis(part)
        text = f"{value} {axis.unit or 'код'}"
        if (part == "x" and self.temperature_x) or (part == "y" and self.temperature_y):
            text = f"{value - 40} °C (код {value})"
        elif axis.internal_scale_x:
            text += f" ({axis.projection_display(value)} % шкалы)"
        elif axis.pid_label:
            text += f" ({axis.pid_label} {axis.pid_display(value)})"
        elif axis.unit == "дроссель":
            text = f"{value} (дроссель {100 * value / 255:.1f} %)"
        return text

    @property
    def output_scale(self):
        if self.temperature_output:
            return "°C"
        if self.unit == "код дросселя":
            return "%"
        if self.unit == "шаг дросселя":
            return "п.п."
        return ""

    def display_value(self, value):
        if self.temperature_output:
            return value - 40
        if self.output_scale:
            return round(value * 100 / 255, 1)
        return value

    @property
    def curve_peer(self):
        if self.coolant_x and self.group and self.data in (0x898CA, 0x85CE4):
            return next((other for other in self.shared["x"] if other.coolant_x and other.group
                         and {self.data, other.data} == {0x898CA, 0x85CE4}), None)
        return self.rpm_peer

    @property
    def rpm_peer(self):
        # Both consumers select a base term before the same addition. Keep the
        # historical lookup names. See docs/re/i444gi04_idle_pair.md.
        if self.descriptor_format == m74grids.RPM_FORMAT:
            return next((other for other in self.shared["x"]
                         if other.descriptor_format == m74grids.RPM_FORMAT), None)
        if not self.coolant_x or self.data not in (0x8505E, 0x85152):
            return None
        return next((other for other in self.shared["x"] if other.coolant_x
                     and {self.data, other.data} == {0x8505E, 0x85152}), None)

    def rpm_summary(self, data, *, stock=False):
        """Describe the selected branch and compare only the values currently displayed."""
        peer = self.rpm_peer
        rule = self.rpm_selector
        if not peer or not rule or rule != peer.rpm_selector:
            return ""
        a, b = (f"{addr:04X}.{bit}" for addr, bit in rule["flags"])
        first, second = rule["any_set"], rule["both_clear"]
        if {first, second} != {self.data, peer.data}:
            return ""
        values, other = (self.stock, peer.stock) if stock else (self.read(data), peer.read(data))
        temps = self.x.stock if stock else self.x.read(data)
        delta = [abs(x-y) for x, y in zip(values, other)]
        peak = max(delta)
        difference = (f"Максимальная разница {peak} об/мин при {temps[delta.index(peak)]-40} °C."
                      if peak else f"Совпадают все {len(values)} узлов.")
        return (f"{difference} Если установлен хотя бы один флаг ({a} или {b}), "
                f"выбирается 0x{first:05X}, иначе 0x{second:05X}. Смысл флагов неизвестен.")

    @property
    def width(self) -> int:
        return 1 if self.dtype in ("u8", "s8") else 2

    @property
    def size(self) -> int:
        return self.shape[0] * (self.shape[1] if self.kind == "2D" else 1)

    @property
    def limits(self):
        return _limits(self.dtype, False)

    @property
    def cols(self) -> int:
        return self.shape[1] if self.kind == "2D" else self.shape[0]

    def fields_at(self, offset: int) -> list[tuple[str, int]]:
        """All fields containing this file byte, with zero-based cell or axis indices."""
        return [(part, (offset - start) // width) for part, start, width, count in self._field_regions()
                if start <= offset < start + width * count]

    def _field_regions(self):
        yield "data", self.data, self.width, self.size
        for axis in (self.x, self.y):
            if axis:
                yield axis.name, axis.addr, axis.width, axis.n

    def range_hit(self, start: int, end: int):
        """Count logical fields and return first (part, index, intersecting byte) in file order."""
        total = 0
        first = None
        for part, base, width, count in self._field_regions():
            lo = max(start, base)
            hi = min(end, base + width * count - 1)
            if lo <= hi:
                index = (lo - base) // width
                total += (hi - base) // width - index + 1
                if first is None or lo < first[2]:
                    first = part, index, lo
        return (total, first) if first else None

    def axis(self, which: str) -> Optional[Axis]:
        if which not in ("x", "y"):
            raise ValueError(f"неизвестная ось {which!r}")
        return self.x if which == "x" else self.y

    def read(self, data: bytes) -> List[int]:
        """Значения подряд, как лежат в образе."""
        bad = self.read_problems(data)
        if bad:
            raise ValueError("; ".join(bad))
        return _read(data, self.data, self.dtype, self.size)

    def read_problems(self, data: bytes) -> List[str]:
        """Required bytes must exist; factory-only views also require exact inputs."""
        out = []
        if self.descriptor_format == grid797.FORMAT:
            if hashlib.sha256(data).hexdigest() != self.expected_image_sha256:
                return ["образ не совпадает с заводским эталоном 797"]
            return self._grid797_problems(data, factory=True)
        if self.descriptor_format in m74grids.FORMATS:
            return m74grids.problems(self, data)
        if self.descriptor_format in M74_FACTORY_TABLES:
            return self._m74_factory_problems(data)
        factory_st10 = self.read_only and self.descriptor_format in ("st10_far_1d", "st10_far_2d")
        if factory_st10 and len(self.shape) != (1 if self.descriptor_format == "st10_far_1d" else 2):
            return ["неполный контракт заводской таблицы ST10"]
        bosch = self.descriptor_format == "bosch_indexed_readonly"
        if bosch and (self.kind not in ("1D", "2D") or len(self.shape) != int(self.kind[0])
                      or any(type(n) is not int or not 2 <= n <= 256 for n in self.shape)):
            return ["размерность заводской таблицы Bosch не совпадает с каталогом"]
        fields = [(self.data, self.size, self.dtype)] + [
            (axis.addr, axis.n, axis.dtype) for axis in (self.x, self.y) if axis]
        for start, count, dtype in fields:
            width = 1 if dtype in ("u8", "s8") else 2
            if dtype not in _FORMATS or start < 0 or count < 0 or start + width * count > len(data):
                out.append(f"поле карты 0x{start:X} размером {width * count} вне образа или имеет неподдержанный тип")
        if factory_st10:
            return out or self._factory_st10_problems(data)
        if self.descriptor_format != "bosch_indexed_readonly":
            return out
        if not self.read_only or len(self.expected_image_sha256) != 64 or not self.code_guards:
            return out + ["нет полного контракта заводской таблицы только для просмотра"]
        if hashlib.sha256(data).hexdigest() != self.expected_image_sha256:
            out.append("образ не совпадает с заводским эталоном read-only таблицы")
        for guard in self.code_guards:
            start, size = guard["addr"], guard["size"]
            if (start < 0 or size <= 0 or start + size > len(data)
                    or hashlib.sha256(data[start:start + size]).hexdigest() != guard["sha256"]):
                out.append(f"контракт таблицы 0x{start:X} не совпадает с каталогом")
        return out or self._bosch_descriptor_problems(data)

    def _m74_factory_problems(self, data):
        if (self.expected_image_sha256 != _I444_FACTORY
                or hashlib.sha256(data).hexdigest() != _I444_FACTORY):
            return ["образ не совпадает с заводским эталоном I444GI04"]
        bad = ["привязка заводской таблицы I444GI04 не совпадает с каталогом"]
        if self.descriptor_format == M74_WORD_CURVE:
            if self.data not in _I444_CURVES:
                return bad
            dtype, helper, axis, calls, copies = _I444_CURVES[self.data]
            n = 70 if self.data == 0x899DA else 6
            if (not self.read_only or self.kind != "1D" or self.shape != (n,) or self.y
                    or self.dtype != dtype or self.interp != helper or self.desc != copies[0]
                    or self.callers != [f"0x{pc:06X}" for pc in calls]
                    or self.caller_descriptors != list(copies) or self.x.addr != axis
                    or self.x.dtype != "u16" or self.x.n != n or self.x.signed != (n == 6)
                    or self.x.stock != self.x.read(data) or not _increasing(self.x.stock)
                    or self.stock != _read(data, self.data, dtype, n)):
                return bad
            return []
        if self.descriptor_format == M74_SIGNED_GRID:
            n, axis_type, page = 16, "u16", 0
            dtype, helper, calls = "s8", "FUN_c16022", _I444_SIGNED_CALLS.get(self.data, ())
        else:
            n, axis_type, page = 8, "u8", 2
            dtype, helper, calls = _I444_AUX_CALLS.get(self.data, ("", "", ()))
        if (not calls or not self.read_only or self.kind != "2D" or self.shape != (n, n)
                or self.dtype != dtype or self.y is None or self.interp != helper
                or self.callers != [f"0x{pc:06X}" for pc in calls]
                or len(self.caller_descriptors) != len(calls) or self.desc != self.caller_descriptors[0]
                or any(ax.dtype != axis_type or ax.signed or ax.n != n for ax in (self.x, self.y))):
            return bad
        for call, desc in zip(calls, self.caller_descriptors):
            pc = call - FLASH
            operand = struct.unpack_from("<H", data, pc - 18)[0]
            # DPP1 указывает на дескриптор. Поля 16×16 лежат на DPP0, 8×8 на DPP2.
            if not 0x4000 <= operand < 0x8000 or desc != 0x80000 + (operand & 0x3fff):
                return bad
            nx, x, ny, y, values = struct.unpack_from("<BxHBxHH", data, desc)
            base = 0x84000 if page == 0 else 0x88000
            if (nx != n or ny != n or any(p >> 14 != page for p in (x, y, values))
                    or tuple(base + (p & 0x3FFF) for p in (x, y, values))
                    != (self.x.addr, self.y.addr, self.data)):
                return bad
        if (any(ax.stock != ax.read(data) for ax in (self.x, self.y))
                or self.stock != _read(data, self.data, self.dtype, n * n)):
            return bad
        return []

    def _grid797_problems(self, data, factory):
        bad = ["привязка заводской таблицы 797 не совпадает с каталогом"]
        if (not self.read_only or self.kind != "2D" or self.shape != (12, 16)
                or self.dtype != "u8" or self.y is None
                or any(ax.dtype != "u8" or ax.signed or ax.n != n
                       for ax, n in zip((self.x, self.y), self.shape))
                or len(self.callers) != 2 or len(self.code_guards) != 2):
            return bad
        try:
            writer, consumer = (int(c, 16) for c in self.callers)
            row, col, values, lookup = grid797.binding(data, writer, consumer)
            for at, n, guard in zip((writer, consumer), (64, 40), self.code_guards):
                if guard != {"addr": at, "size": n, "sha256": hashlib.sha256(data[at:at + n]).hexdigest()}:
                    return bad
        except (TypeError, ValueError):
            return bad
        if ((self.desc, self.x.addr, self.y.addr, self.data) != (row, row + 1, col + 1, values)
                or self.interp != f"FUN_{lookup:06x}"):
            return bad
        for axis in (self.x, self.y):
            points = axis.read(data)
            if not _increasing(points) or (factory and points != axis.stock):
                return bad
        if factory and list(data[values:values + 192]) != self.stock:
            return bad
        return []

    def _bosch_descriptor_problems(self, data: bytes) -> List[str]:
        """Bind public cell/axis offsets to the indexed ROM descriptor on every read."""
        bad = ["дескриптор заводской таблицы Bosch не совпадает с каталогом"]
        two = self.kind == "2D"
        axes = (self.y, self.x) if two else (self.x,)
        shape = self.shape[::-1] if two else self.shape
        if (self.dtype != "u16" or (self.y is not None) != two
                or self.native_table_base is None or not self.callers
                or len(self.callers) != len(self.caller_descriptors)
                or self.desc not in self.caller_descriptors):
            return bad
        for caller, desc in zip(self.callers, self.caller_descriptors):
            site = int(caller, 16)
            if not 0 <= site <= len(data) - 8 or not 0 <= desc <= len(data) - (40 if two else 30):
                return bad
            index = struct.unpack_from("<H", data, site + 2)[0]
            slot = self.native_table_base + 4 * index
            if (data[site:site + 2] != b"\xe6\xf8" or data[site + 4] != 0xda
                    or not 0 <= slot <= len(data) - 4 or struct.unpack_from("<I", data, slot)[0] != desc
                    or struct.unpack_from("<HH", data, desc + 4) != (2, len(shape))
                    or struct.unpack_from("<" + "H" * len(shape), data, desc + 14) != shape
                    or struct.unpack_from("<I", data, desc + (36 if two else 26))[0] != self.data):
                return bad
            for i, (axis, n) in enumerate(zip(axes, shape)):
                ref = struct.unpack_from("<I", data, desc + (20 + 4 * i if two else 18))[0]
                if (not 0 <= ref <= len(data) - 38 or axis.n != n
                        or axis.dtype != "u16" or not axis.signed
                        or struct.unpack_from("<H", data, ref + 28)[0] + 1 != n
                        or ref + struct.unpack_from("<H", data, ref + 6)[0] != axis.addr
                        or axis.read(data) != axis.stock):
                    return bad
        return [] if _read(data, self.data, self.dtype, self.size) == self.stock else bad

    def _factory_st10_problems(self, data: bytes) -> List[str]:
        if hashlib.sha256(data).hexdigest() != self.expected_image_sha256:
            return ["образ не совпадает с заводским эталоном read-only таблицы"]
        curve = self.descriptor_format == "st10_far_1d"
        axes = [self.x] if curve else [self.x, self.y]
        if (self.kind != ("1D" if curve else "2D") or not self.code_guards
                or (curve and (self.y is not None or self.dtype not in ("u8", "s8")))
                or (not curve and (self.y is None or self.dtype != "u8"))
                or any(not 2 <= n <= (64 if curve else 32) or axis.n != n or axis.signed
                       or axis.dtype not in (("u8", "u16") if curve else ("u16",))
                       for axis, n in zip(axes, self.shape))
                or not self.callers or len(self.caller_descriptors) != len(self.callers)
                or len(self.caller_helpers) != len(self.callers)
                or self.caller_descriptors[0] != self.desc
                or self.interp != f"FUN_{self.caller_helpers[0]:06x}"):
            return ["неполный контракт заводской таблицы ST10"]
        out = self.structure_problems(data, {})
        for caller, desc, helper in zip(self.callers, self.caller_descriptors, self.caller_helpers):
            site = int(caller, 16)
            size = 10 if curve else 16
            if (not 0 <= desc <= len(data) - size or not 0 <= site <= len(data) - 14
                    or not 0 <= helper < len(data)):
                out.append("площадка вызова ST10 за пределами образа")
                continue
            pointer = struct.pack("<2sH2sH", b"\xe6\xfc", desc & 0x3fff, b"\xe6\xfd", desc >> 14)
            if data[desc:desc + size] != data[self.desc:self.desc + size] or data[site:site + 8] != pointer:
                out.append("дескриптор в площадке вызова ST10 не совпадает с каталогом")
            inputs = data[site + 8:site + 24]
            if curve:
                sequences = (("a8e0",) if self.x.dtype == "u16" else
                             ("f4600400c06e", "f4203a00c02e", "f4204c00c02e", "f016c02e", "f019c02e"))
                load = next((bytes.fromhex(seq) for seq in sequences if inputs.startswith(bytes.fromhex(seq))), None)
                if load is None:
                    out.append("аргументы вызова ST10 не совпадают с каталогом")
                    continue
                try:
                    dtype = factory_st10_curve_dtype(data, helper, self.x.width)
                except ValueError as error:
                    out.append(str(error))
                else:
                    if dtype != self.dtype:
                        out.append("тип ячеек ST10 не совпадает с кодом интерполятора")
                instruction = site + 8 + len(load)
            else:
                y_offset = 2 if inputs.startswith(b"\xf0\xe8") else 8
                if ((y_offset == 8 and not inputs.startswith(bytes.fromhex("d7403d00f2fe")))
                        or inputs[y_offset:y_offset + 6] != bytes.fromhex("d7403d00f2ff")):
                    out.append("аргументы вызова ST10 не совпадают с каталогом")
                instruction = site + 16 + y_offset
            call = struct.pack("<BBH", 0xda, helper >> 16, helper & 0xffff)
            if data[instruction:instruction + 4] != call:
                out.append("интерполятор в площадке вызова ST10 не совпадает с каталогом")
        if (_read(data, self.data, self.dtype, self.size) != self.stock
                or any(axis.read(data) != axis.stock for axis in axes)):
            out.append("заводские значения таблицы ST10 не совпадают с каталогом")
        return out

    def structure_spans(self):
        """Bytes whose alteration changes this map's established binding/axes."""
        header = {"compact_u8_1d": 1, "separate_u8_2d": 1, grid797.FORMAT: 1,
                  "st10_far_1d": 10, "st10_far_2d": 16}.get(
                      self.descriptor_format, 10 if self.kind == "2D" else 6)
        spans = [(self.desc, self.desc + header)]
        if self.descriptor_format in (*M74_FACTORY_TABLES, *m74grids.FORMATS, "m74_near"):
            spans.extend((desc, desc + header) for desc in self.caller_descriptors if desc != self.desc)
        if self.descriptor_format in (*M74_FACTORY_TABLES, m74grids.FORMAT):
            spans.append((self.data, self.data + self.width * self.size))
        for axis in (self.x, self.y):
            if axis:
                spans.append((axis.addr, axis.addr + axis.width * axis.n))
        if self.descriptor_format in ("separate_u8_2d", grid797.FORMAT) and self.y:
            spans.append((self.y.addr - 1, self.y.addr))
        spans.extend((g["addr"], g["addr"] + g["size"]) for g in self.code_guards)
        return spans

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
        """Почему эту карту в этом образе править нельзя."""
        if self.descriptor_format == "bosch_indexed_readonly":
            return self.read_problems(data) + ["только просмотр: запись таблиц М73 Bosch не поддержана"]
        if self.read_only:
            return self.read_problems(data) + ["только просмотр: запись этой таблицы не поддержана"]
        return self.structure_problems(data, dpp)

    def structure_problems(self, data: bytes, dpp: Dict[int, int]) -> List[str]:
        """Проверить структуру карты, в том числе после правки связанной оси."""
        out = []

        def ptr(off: int) -> int:
            a16 = struct.unpack_from("<H", data, self.desc + off)[0]
            return (dpp[(a16 >> 14) & 3] << 14 | (a16 & 0x3FFF)) - FLASH

        if self.descriptor_format in m74grids.FORMATS:
            return m74grids.problems(self, data)
        if self.descriptor_format in M74_FACTORY_TABLES:
            return self._m74_factory_problems(data)
        if self.descriptor_format == grid797.FORMAT:
            return self._grid797_problems(data, factory=False)
        if self.descriptor_format == "bosch_indexed_readonly":
            return self.read_problems(data)
        if self.descriptor_format not in ("m74_near", "st10_far_1d", "st10_far_2d", "compact_u8_1d", "separate_u8_2d", "bosch_indexed_readonly"):
            return ["неизвестный формат дескриптора карты"]
        compact = self.descriptor_format == "compact_u8_1d"
        separate = self.descriptor_format == "separate_u8_2d"
        if compact and (self.kind != "1D" or self.dtype != "u8" or self.x.dtype != "u8"):
            return ["compact_u8_1d требует одномерных байтовых оси и данных"]
        if compact and len(self.code_guards) < 2:
            return ["нет сверки интерполятора и площадки вызова compact-карты"]
        if separate and (self.kind != "2D" or self.dtype != "u8" or self.x.dtype != "u8"
                         or self.y is None or self.y.dtype != "u8" or not self.code_guards):
            return ["не подтверждён формат раздельных байтовых осей и кода 2D-карты"]
        for guard in self.code_guards:
            start, size = guard["addr"], guard["size"]
            if (start < 0 or size <= 0 or start + size > len(data)
                    or hashlib.sha256(data[start:start + size]).hexdigest() != guard["sha256"]):
                out.append(f"код потребителя карты 0x{start:X} не совпадает с каталогом")
        far = self.descriptor_format.startswith("st10_far_")
        if far and self.descriptor_format != f"st10_far_{self.kind.lower()}":
            return ["формат far-дескриптора не соответствует размерности карты"]
        end = self.desc + (1 if compact or separate else 16 if far and self.kind == "2D" else
                           10 if far or self.kind == "2D" else 6)
        if self.desc < 0 or end > len(data):
            return [f"дескриптор 0x{self.desc:05X} за пределами образа"]
        if self.descriptor_format == "m74_near" and self.caller_descriptors:
            if len(self.callers) != len(self.caller_descriptors) or self.desc not in self.caller_descriptors:
                return out + ["неполный список дескрипторов карты"]
            for copy in set(self.caller_descriptors) - {self.desc}:
                if copy < 0 or data[copy:copy + end - self.desc] != data[self.desc:end]:
                    out.append(f"копия дескриптора 0x{copy:05X} отличается от 0x{self.desc:05X}")
        if separate:
            # The two count/axis blocks are separate; data address and stride
            # come from the native-tested caller, protected by its code guard.
            y_header = self.y.addr - 1
            if not 0 <= y_header < len(data):
                return out + ["заголовок оси Y за пределами образа"]
            got = (data[self.desc], self.desc + 1, data[y_header])
            want = (self.shape[0], self.x.addr, self.shape[1])
            names = ("nX", "ось X", "nY")
        elif compact:
            got = (data[self.desc], self.desc + 1, self.desc + 1 + data[self.desc])
            want = (self.shape[0], self.x.addr, self.data)
            names = ("n", "ось", "данные")
        elif far:
            def farptr(off):
                operand, page = struct.unpack_from("<HH", data, self.desc + off)
                if operand >= 0x4000 or page > 0x3FF:
                    return -1
                return (page << 14) | operand

            if self.kind == "2D":
                got = (struct.unpack_from("<H", data, self.desc)[0], farptr(2),
                       struct.unpack_from("<H", data, self.desc + 6)[0], farptr(8), farptr(12))
                want = (self.shape[0], self.x.addr, self.shape[1], self.y.addr, self.data)
                names = ("nX", "ось X", "nY", "ось Y", "данные")
            else:
                got = (struct.unpack_from("<H", data, self.desc)[0], farptr(2), farptr(6))
                want = (self.shape[0], self.x.addr, self.data)
                names = ("n", "ось", "данные")
        elif self.kind == "2D":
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
            if ax and (ax.addr < 0 or ax.addr + ax.width * ax.n > len(data)):
                out.append(f"ось {ax.name.upper()} за пределами образа")
                continue
            if ax and not _increasing(ax.stock):
                out.append(f"ось {ax.name.upper()} 0x{ax.addr:05X} в заводском образе не "
                           "возрастает: правильность разрядности и раскладки не установлена")
            elif ax and not _increasing(ax.read(data)):
                out.append(f"ось {ax.name.upper()} 0x{ax.addr:05X} в открытом образе "
                           "не возрастает; интерполяция на такой оси не проверена")
        if self.data < 0 or self.data + self.width * self.size > len(data):
            out.append("данные карты за пределами образа")
        return out


def _increasing(v: List[int]) -> bool:
    return all(a < b for a, b in zip(v, v[1:]))


class Catalog:
    """Карты одного ПО с проверкой против конкретного образа."""

    def __init__(self, sw_id: str, raw: dict, data: Optional[bytes] = None):
        self.sw_id = sw_id
        self.meta = raw.get("_meta", {})
        self.dpp = {int(k[3:]): int(v, 16) for k, v in self.meta.get("dpp", {}).items()}
        hidden = raw.get("factory_maps", [])
        self.factory_only_missing = len(hidden)
        self.maps = [Map(m) for m in raw["maps"]]
        guards = self.meta.get("coolant_guards")
        if sw_id == "I444GI04" and data is not None and guards and all(
                hashlib.sha256(data[g["addr"]:g["addr"] + g["size"]]).hexdigest() == g["sha256"]
                for g in guards):
            for m, source in zip(self.maps, raw["maps"]):
                # Multiple callers can refer to different copies of the same
                # descriptor. Sharing the axis alone does not identify the input.
                copies = source.get("coolant_descriptors", [])
                if (m.desc in copies and len(copies) == len(m.callers)
                        and not m.structure_problems(data, self.dpp)
                        and all(data[d:d + 6] == data[m.desc:m.desc + 6] for d in copies)):
                    m.coolant_x = True
                    m.x.unit = "°C+40"
        if sw_id == "I444GI04" and data is not None:
            i444.annotate(self.maps, data, self.dpp)
        # A non-stock image loses the factory views, but a still-bound
        # descriptor can make a writable map's values another map's axis.
        hidden_maps = [Map(m) for m in hidden]
        self.structure_maps = self.maps + hidden_maps
        hidden_by_axis: Dict[int, List[Map]] = {}
        for m in hidden_maps:
            if (data is not None and m.descriptor_format == grid797.FORMAT
                    and not m.structure_problems(data, self.dpp)):
                for ax in (m.x, m.y):
                    hidden_by_axis.setdefault(ax.addr, []).append(m)
        by_axis: Dict[int, List[Map]] = {}
        for m in self.maps:
            for ax in (m.x, m.y):
                if ax:
                    by_axis.setdefault(ax.addr, []).append(m)
        for m in self.maps:
            has_hidden_axis = any(ax and ax.addr in hidden_by_axis for ax in (m.x, m.y))
            bound = has_hidden_axis and not m.structure_problems(data, self.dpp)
            for ax in (m.x, m.y):
                if ax:
                    m.shared[ax.name] = [o for o in by_axis[ax.addr] if o is not m]
                    if bound:
                        m.shared[ax.name].extend(hidden_by_axis.get(ax.addr, ()))

    def affected_fields(self, addresses, data):
        """Fields containing any listed file byte. A word appears once per logical use."""
        touched = sorted(set(addresses))
        result = {}
        if not touched:
            return result
        for number, m in enumerate(self.structure_maps):
            parts = {}
            for name, start, width, count in m._field_regions():
                left = bisect_left(touched, start)
                right = bisect_left(touched, start + count * width, left)
                if left < right:
                    parts[name] = tuple(sorted({(a - start) // width for a in touched[left:right]}))
            if not parts:
                continue
            # Hidden factory entries can still bind an axis in an edited ROM.
            if number >= len(self.maps) and m.structure_problems(data, self.dpp):
                continue
            result[m.id] = parts
        return result

    def related(self, m: Map):
        """Visible catalogue links. Hidden factory tables cannot be opened."""
        for other in self.maps:
            if other.data == m.data:
                continue
            reasons = []
            if other.id in m.factory_twins:
                reasons.append("одинаковые заводские оси и ячейки")
            if (m.expected_image_sha256 == m74grids.PROTOTYPE
                    and {m.data, other.data} == {0x86FB1, 0x89D70}):
                reasons.append("канал 5 АЦП через E00C1C задаёт X для 0x89D70")
            if (m.expected_image_sha256 == m74grids.PROTOTYPE and
                    {m.data, other.data} == {0x86FB1, 0x8798E}):
                reasons.append("вход по температуре впуска для E00D1D")
            if m.group and m.group == other.group:
                reasons.append(m.group)
            for axis in (m.x, m.y):
                if not axis:
                    continue
                name = axis.name.upper()
                if any(a and a.addr == axis.addr for a in (other.x, other.y)):
                    reasons.append(f"общая ось {name}")
                if axis.addr == other.data:
                    reasons.append(f"ось {name} из значений этой карты")
            for axis in (other.x, other.y):
                if axis and axis.addr == m.data:
                    reasons.append(f"значения служат осью {axis.name.upper()}")
            if reasons:
                yield other, " · ".join(reasons)

    def find(self, key: str) -> Optional[Map]:
        """По адресу данных (0x86FD6) или по части названия."""
        key = key.strip()
        if not key:
            return None
        try:
            addr = int(key, 0)
        except ValueError:
            query = key.casefold()
            matches = [m for m in self.maps if m.name and
                       (query in m.name.casefold() or query in m.title.casefold())]
            exact = [m for m in matches if query in (m.name.casefold(), m.title.casefold())]
            candidates = exact or matches
            if len(candidates) > 1:
                addresses = ", ".join(m.id for m in candidates)
                raise ValueError(f"название {key!r} неоднозначно; укажите адрес карты: {addresses}")
            return candidates[0] if candidates else None
        return next((m for m in self.maps if m.data == addr), None)


def _match_prototype(tables):
    """Only compare complete, typed factory arrays. Never inherit purpose, units or access."""
    groups = {}
    for m in tables:
        axes = tuple((a.dtype, a.signed, a.unit, tuple(a.stock)) for a in (m.x, m.y) if a)
        groups.setdefault((m.shape, m.dtype, m.unit, axes, tuple(m.stock)), []).append(m)
    for group in groups.values():
        if len(group) < 2:
            continue
        for m in group:
            m.factory_twins = tuple(other.id for other in group if other is not m)
            m.note += (f" В заводском образе оси и все ячейки совпадают с {', '.join(m.factory_twins)}."
                       " При одинаковых входах выбор между этими картами результат не меняет.")
    reference = catalog("I444GI04")
    if not reference or reference["_meta"].get("image_sha256") != _I444_FACTORY:
        return
    candidates = [*reference["maps"], *reference.get("factory_maps", [])]
    for m in tables:
        axes = ("x", "y") if m.y else ("x",)
        hits = [r["data"] for r in candidates
                if r["kind"] == m.kind and r["dtype"] == m.dtype and tuple(r["shape"]) == m.shape
                and r["stock"] == m.stock
                and all(r[key]["dtype"] == m.axis(key).dtype and r[key]["stock"] == m.axis(key).stock
                        and r[key].get("signed", r["interp"] in SIGNED_AXIS) == m.axis(key).signed
                        for key in axes)]
        if len(hits) == 1:
            m.factory_match = f"0x{hits[0]:05X}"
            axis_label = "Обе оси" if m.y else "Ось"
            match = f"{axis_label} и все ячейки совпадают с {m.factory_match} в заводской I444GI04."
            m.note = f"{m.note} {match}".strip()


def load(sw_id: Optional[str], image_sha256: Optional[str] = None,
         *, data: Optional[bytes] = None) -> Optional[Catalog]:
    if image_sha256 and (image_sha256 == m74grids.PROTOTYPE or image_sha256 in m74grids.index()):
        factory = m74grids.catalog(data, image_sha256, sw_id) if data is not None else None
        if not factory:
            return None
        result = Catalog(factory["_meta"]["sw"], factory, data)
        if image_sha256 == m74grids.PROTOTYPE:
            _match_prototype(result.maps)
        for m in result.maps:
            m.factory_binding = m74grids.snapshot(m)
        return result
    if not sw_id:
        return None
    raw = catalog(sw_id)
    if not raw:
        return None
    selected_variant = image_sha256 in raw.get("_variants", {})
    if selected_variant:
        raw = raw["_variants"][image_sha256]
    meta = raw.get("_meta", {})
    if selected_variant or "_variants" in raw or meta.get("factory_only") or meta.get("read_only"):
        digest = meta.get("image_sha256")
        if (not meta.get("factory_only") or not meta.get("read_only") or meta.get("sw") != sw_id.upper()
                or not isinstance(digest, str) or len(digest) != 64
                or any(c not in "0123456789abcdef" for c in digest)
                or (selected_variant and digest != image_sha256)):
            raise ValueError("вариант каталога не имеет точного заводского read-only контракта")
        records = raw.get("maps", [])
        if not records or any(not record.get("read_only")
                              or record.get("descriptor_format") != "bosch_indexed_readonly"
                              or record.get("expected_image_sha256") != digest for record in records):
            raise ValueError("каждая таблица варианта должна иметь собственный read-only контракт")
    if raw.get("factory_maps"):
        meta = raw.get("_meta", {})
        digest = meta.get("image_sha256")
        if (meta.get("sw") != sw_id.upper() or not isinstance(digest, str)
                or len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest)):
            raise ValueError("нет заводского контракта каталога")
        extra = raw["factory_maps"]
        if any(not m.get("read_only") or m.get("descriptor_format") not in ("st10_far_1d", "st10_far_2d", grid797.FORMAT, *M74_FACTORY_TABLES)
               or m.get("expected_image_sha256") != digest for m in extra):
            raise ValueError("нет заводского контракта для дополнительных таблиц")
        if image_sha256 == digest and (data is None or hashlib.sha256(data).hexdigest() == digest):
            raw = {**raw, "maps": [*raw["maps"], *extra], "factory_maps": []}
    return Catalog(sw_id.upper(), raw, data)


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

    if part not in ("data", "x", "y"):
        raise ValueError(f"неизвестная часть карты {part!r}")
    if m.read_only or m.descriptor_format in ("bosch_indexed_readonly", grid797.FORMAT, *m74grids.FORMATS, *M74_FACTORY_TABLES):
        raise ValueError("только просмотр: запись этой таблицы не поддержана")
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
    width = 1 if dtype in ("u8", "s8") else 2
    lo, hi = _limits(dtype, signed)

    bad = []
    for i, v in (expect or {}).items():
        if not isinstance(i, int) or not 0 <= i < n:
            raise ValueError(f"{label}: индекс ожидания {i!r} вне 0..{n - 1}")
        if current[i] != v:
            # Сверка по значению, а не по байту: для u16 расходится слово целиком.
            a = addr + i * width
            bad.append(Mismatch(Edit(a, v & 0xFF, 0), data[a]))
    if bad:
        raise ApplyError(bad)

    new = list(current)
    for i, v in values.items():
        if not isinstance(i, int) or not 0 <= i < n:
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


def impact_lines(impact):
    """One line per affected map, with one-based flat cell or axis positions."""
    labels = {"data": "ячейки", "x": "узлы X", "y": "узлы Y"}
    lines = []
    for key, parts in impact.items():
        fields = []
        for part, indexes in parts.items():
            spans = []
            start = previous = indexes[0] + 1
            for index in indexes[1:]:
                value = index + 1
                if value != previous + 1:
                    spans.append(str(start) if start == previous else f"{start}–{previous}")
                    start = value
                previous = value
            spans.append(str(start) if start == previous else f"{start}–{previous}")
            fields.append(f"{labels[part]} " + ", ".join(spans))
        lines.append(key + " · " + " · ".join(fields))
    return lines


def needs_confirm(m: Map) -> bool:
    """Правка карты без установленного назначения -- вслепую."""
    return trust.needs_confirm(m.purpose_trust)
