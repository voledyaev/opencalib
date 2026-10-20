"""Движок: образ прошивки, безопасные правки, пересчёт контрольной суммы.

Два правила, из которых следует остальное.

**Каждая правка сверяется с ожидаемым текущим значением.** Адрес из разметки
чужого ЭБУ формально существует и в этом образе тоже -- и молча испортит
соседнюю карту. Поэтому набор применяется целиком или не применяется вовсе.

**Контрольная сумма пересчитывается всегда.** Штатные средства записи её не
пересчитывают -- это остаётся на том, кто правит образ. ИЗМЕРЕНО: образ с 22
изменёнными байтами и старой КС даёт P0601 через ~3 минуты работы двигателя.
"""

from __future__ import annotations

import hashlib
from typing import Iterable, List, Optional, Sequence

from . import checksum, markup


class Edit:
    """Одна правка: адрес, ожидаемое значение, новое значение."""

    __slots__ = ("addr", "expect", "value", "note")

    def __init__(self, addr: int, expect: int, value: int, note: str = ""):
        self.addr = int(addr)
        self.expect = int(expect)
        self.value = int(value)
        self.note = note

    def __repr__(self) -> str:
        return f"Edit(0x{self.addr:05X}, {self.expect:02X}->{self.value:02X})"


class Mismatch:
    """Правка, не прошедшая проверку."""

    __slots__ = ("edit", "actual")

    def __init__(self, edit: Edit, actual: int):
        self.edit = edit
        self.actual = actual

    def __str__(self) -> str:
        return (
            f"0x{self.edit.addr:05X}: в образе {self.actual:02X}, "
            f"разметка ожидает {self.edit.expect:02X}"
        )


class ApplyError(Exception):
    """Набор не применён. Содержит список расхождений."""

    def __init__(self, mismatches: Sequence[Mismatch]):
        self.mismatches = list(mismatches)
        super().__init__(f"{len(self.mismatches)} правок не прошли проверку")


class Firmware:
    """Образ прошивки в памяти."""

    def __init__(self, data: bytes, path: Optional[str] = None):
        self.data = bytearray(data)
        self.path = path
        self._sw_id: Optional[str] = None
        self._csum: Optional[checksum.Params] = None
        self.log: List[str] = []

    # --- загрузка и сохранение ---

    @classmethod
    def load(cls, path: str) -> "Firmware":
        with open(path, "rb") as f:
            return cls(f.read(), path)

    def save(self, path: str, recalc: bool = True) -> dict:
        """
        Пишет образ. По умолчанию пересчитывает КС.

        recalc=False -- только если вы точно знаете, зачем: без пересчёта
        блок выставит P0601.
        """
        result = {"path": path, "checksum": None}
        if recalc:
            lo, hi = self.fix_checksum()
            result["checksum"] = f"{lo:02X} {hi:02X}"
        with open(path, "wb") as f:
            f.write(self.data)
        result["sha256"] = self.sha256()
        return result

    def sha256(self) -> str:
        return hashlib.sha256(self.data).hexdigest()

    def __len__(self) -> int:
        return len(self.data)

    # --- опознание ---

    @property
    def sw_id(self) -> Optional[str]:
        """Идентификатор ПО, если он есть в базе разметки."""
        if self._sw_id is None:
            found = markup.identify(bytes(self.data))
            self._sw_id = found[0] if found else ""
        return self._sw_id or None

    def candidates(self) -> List[str]:
        """Все опознанные идентификаторы -- на случай неоднозначности."""
        return markup.identify(bytes(self.data))

    # --- контрольная сумма ---

    def _csum_params(self) -> checksum.Params:
        # Параметры КС выводятся из кода самого образа, не из разметки:
        # процедура, границы суммирования и адрес поля -- docs/CHECKSUM.md.
        if self._csum is None:
            self._csum = checksum.find_params(bytes(self.data))
        return self._csum

    def verify_checksum(self) -> bool:
        return checksum.verify(bytes(self.data), self._csum_params())

    def fix_checksum(self):
        lo, hi = checksum.fix(self.data, self._csum_params())
        self.log.append(f"КС пересчитана: {lo:02X} {hi:02X}")
        return lo, hi

    # --- правки ---

    def check(self, edits: Iterable[Edit]) -> List[Mismatch]:
        """Проверяет набор, ничего не меняя. Пустой список = можно применять."""
        out = []
        for e in edits:
            actual = self.data[e.addr]
            if actual != e.expect:
                out.append(Mismatch(e, actual))
        return out

    def apply(self, edits: Iterable[Edit]) -> int:
        """
        Применяет набор целиком. При любом расхождении не меняет ничего
        и бросает ApplyError.

        Возвращает число фактически изменённых байт (правка, где значение
        уже совпадает с целевым, засчитывается, но байт не меняет).
        """
        edits = list(edits)
        bad = self.check(edits)
        if bad:
            raise ApplyError(bad)
        changed = 0
        for e in edits:
            if self.data[e.addr] != e.value:
                self.data[e.addr] = e.value
                changed += 1
        self.log.append(f"применено правок: {len(edits)}, изменено байт: {changed}")
        return changed

    # --- функции из разметки ---

    def plan(self, function: str) -> List[Edit]:
        """Готовит набор правок для функции ('dk2', 'dk1', 'misfire', 'adsorber')."""
        if not self.sw_id:
            raise KeyError("ЭБУ не опознан")
        funcs = markup.functions(self.sw_id)
        f = funcs.get(function)
        if not f:
            raise KeyError(f"для {self.sw_id} нет функции {function!r}")
        if "error" in f:
            raise KeyError(f"разметка {function!r} повреждена: {f['error']}")
        return [
            Edit(e["addr"], e["stock"], e["off"], f["title"])
            for e in f["edits"]
        ]

    # --- скалярные параметры ---

    def params(self):
        """Редактируемые величины (отсечка, вентилятор) с текущими значениями."""
        from . import params as _params

        if not self.sw_id:
            return []
        return _params.for_ecu(self.sw_id)

    def read_param(self, key: str):
        """(Param, [значения]) или KeyError."""
        from . import params as _params

        if not self.sw_id:
            raise KeyError("ЭБУ не опознан")
        p = _params.find(self.sw_id, key)
        if not p:
            raise KeyError(f"для {self.sw_id} нет параметра {key!r}")
        return p, p.read(bytes(self.data))

    def set_param(self, key: str, values) -> List[str]:
        """
        Записывает значения параметра. values -- список по числу слотов;
        None означает «этот слот не трогать».

        Возвращает список описаний изменений. Проверка диапазона -- в слоте:
        параметр, не влезающий в поле, это ошибка ввода, а не повод обрезать.
        """
        from . import params as _params

        p, before = self.read_param(key)
        values = list(values)
        if len(values) != len(p.slots):
            raise ValueError(
                f"{p.title}: ожидалось {len(p.slots)} значений, получено {len(values)}"
            )
        changes = []
        for slot, old, new in zip(p.slots, before, values):
            if new is None or int(new) == old:
                continue
            slot.write(self.data, int(new))
            changes.append(f"{p.title} / {slot.label}: {old} -> {int(new)} {p.unit}")
        self.log.extend(changes)
        return changes

    # --- карты ---

    def map_catalog(self):
        """Каталог карт этого ПО или None, если каталога нет."""
        from . import maps as _maps

        return _maps.load(self.sw_id)

    def find_map(self, key: str):
        """Карта по адресу данных или названию; KeyError, если нет."""
        cat = self.map_catalog()
        if not cat:
            raise KeyError(f"для {self.sw_id or 'неопознанного ЭБУ'} каталога карт нет")
        m = cat.find(key)
        if not m:
            raise KeyError(f"карты {key!r} в каталоге {cat.sw_id} нет")
        return m

    def map_problems(self, m) -> List[str]:
        """Почему карту в этом образе править нельзя; пусто -- можно."""
        return m.problems(bytes(self.data), self.map_catalog().dpp)

    def set_map(self, m, changes: dict, expect: Optional[dict] = None) -> List[str]:
        """
        Записывает ячейки карты и точки её осей одним атомарным набором.

        changes -- {"data"|"x"|"y": {индекс: значение}}, expect -- то же для
        значений, которые видел пользователь. Сначала готовятся все части,
        потом один apply(): ось, не прошедшая проверку, не оставит данные
        записанными наполовину.

        Карта, которая в этом образе не сошлась с каталогом, не правится
        вовсе: адреса из каталога здесь указывают неизвестно куда.
        КС не трогается -- её пересчитает save().
        """
        from . import maps as _maps

        bad = self.map_problems(m)
        if bad:
            raise ValueError(f"{m.title}: правка закрыта -- " + "; ".join(bad))
        edits, notes = [], []
        data = bytes(self.data)
        for part, values in changes.items():
            if not values:
                continue
            e, n = _maps.plan(m, data, part, values, (expect or {}).get(part))
            edits += e
            notes += n
        if not edits:
            return []
        self.apply(edits)
        self.log.extend(notes)
        return notes

    # --- мониторы диагностики ---

    def dtc_layout(self):
        """Раскладка мониторов или None, если найти не удалось."""
        from . import dtc as _dtc

        return _dtc.find_layout(bytes(self.data), self.sw_id)

    def monitors(self):
        """Список мониторов с кодами и состоянием."""
        from . import dtc as _dtc

        lay = self.dtc_layout()
        return (lay, _dtc.read(bytes(self.data), lay)) if lay else (None, [])

    def default_monitor_value(self) -> int:
        """
        Типовое значение включённого монитора в этом образе.

        Нужно для обратного включения: исходное значение позиции после
        обнуления не восстановить, а классы обработки (3/4/5) в пределах
        образа повторяются. Берём самое частое -- это предположение, и
        команда о нём предупреждает.
        """
        _, mons = self.monitors()
        vals = [m.value for m in mons if m.value]
        if not vals:
            return 3
        return max(set(vals), key=vals.count)

    def set_monitor(self, code: str, enable: bool, value: Optional[int] = None):
        """
        Включает или отключает мониторы, ловящие указанный код.

        Возвращает список (Monitor, старое, новое). КС здесь не трогается --
        её пересчитает save().
        """
        from . import dtc as _dtc

        lay = self.dtc_layout()
        if not lay:
            raise KeyError("раскладка мониторов не найдена")
        targets = _dtc.by_code(bytes(self.data), lay, code)
        if not targets:
            raise KeyError(f"монитора для {code} в этом образе нет")
        new = 0 if not enable else (value if value is not None
                                    else self.default_monitor_value())
        out = []
        for m in targets:
            old = self.data[m.addr]
            if old == new:
                continue
            self.data[m.addr] = new
            out.append((m, old, new))
            self.log.append(
                f"монитор {', '.join(m.names)} (idx {m.index}): {old} -> {new}"
            )
        return out

    # --- сырые группы адресов ---

    def raw_groups(self) -> dict:
        """
        Группы адресов с неустановленным назначением.

        Отдаём как есть: адрес и текущее значение. Ни формул, ни пары
        «сток -> отключить» у них нет, поэтому и предложить осмысленную
        правку нельзя -- только показать и дать поменять вручную.
        """
        if not self.sw_id:
            return {}
        entry = markup.get(self.sw_id) or {}
        out = {}
        for key, g in (entry.get("raw") or {}).items():
            out[key] = {
                "title": g["title"],
                "trust": g.get("trust", "unknown"),
                "values": [(a, self.data[a]) for a in g["addr"] if a < len(self.data)],
            }
        return out

    def poke(self, addr: int, value: int, expect: Optional[int] = None) -> int:
        """
        Прямая запись байта. expect обязателен, если вызов не из кода,
        который только что прочитал это место: без него теряется единственная
        защита от правки не того образа.
        """
        if not 0 <= addr < len(self.data):
            raise ValueError(f"адрес 0x{addr:05X} вне образа")
        if not 0 <= value <= 0xFF:
            raise ValueError(f"{value} не байт")
        old = self.data[addr]
        if expect is not None and old != expect:
            raise ApplyError([Mismatch(Edit(addr, expect, value), old)])
        self.data[addr] = value
        self.log.append(f"0x{addr:05X}: {old:02X} -> {value:02X}")
        return old

    def available(self) -> dict:
        """Что доступно для этого ЭБУ."""
        if not self.sw_id:
            return {}
        out = {}
        for key, f in markup.functions(self.sw_id).items():
            out[key] = {
                "title": f["title"],
                "edits": len(f.get("edits", [])),
                "error": f.get("error"),
            }
        return out
