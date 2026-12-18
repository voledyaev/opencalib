"""Движок: образ прошивки, безопасные правки, пересчёт контрольной суммы.

Два правила, из которых следует остальное.

**Каждая правка сверяется с ожидаемым текущим значением.** Адрес из разметки
чужого ЭБУ формально существует и в этом образе тоже -- и молча испортит
соседнюю карту. Поэтому набор применяется целиком или не применяется вовсе.

**Перед сохранением пересчитываем и проверяем КС.** Если для профиля доступна
только проверка, сохранение запрещено. ИЗМЕРЕНО: образ с 22
изменёнными байтами и старой КС даёт P0601 через ~3 минуты работы двигателя.
"""

from __future__ import annotations

import hashlib
import os
import stat
import tempfile
from typing import Iterable, List, Optional, Sequence, Union

from . import checksum, m74, markup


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
        self._csum: Optional[Union[checksum.Params, checksum.BlockParams, checksum.ReadOnlyCRCParams, checksum.PrototypeParams]] = None
        self._scalar_signature = None
        self.log: List[str] = []

    # --- загрузка и сохранение ---

    @classmethod
    def load(cls, path: str) -> "Firmware":
        with open(path, "rb") as f:
            return cls(f.read(), path)

    def copy(self) -> Firmware:
        """Независимый снимок с теми же ограничениями профиля."""
        staged = Firmware(bytes(self.data), self.path)
        staged._csum = self._csum
        staged._scalar_signature = self._scalar_signature
        return staged

    def prepare_save(self, recalc: bool = True) -> tuple[Firmware, str | None]:
        """Одинаковая подготовка для предпросмотра и атомарного сохранения."""
        if not recalc and (isinstance(self._csum, checksum.PrototypeParams) or checksum.is_prototype(self.data)):
            raise checksum.UnsupportedECU(checksum.PrototypeParams.refusal)
        summary = None
        if self._scalar_signature is not None:
            profile, reason = m74.check_scalar_profile(self.data)
            if not profile:
                raise ValueError(f"Образ изменился после проверки профиля параметров М74. {reason}")
            if profile[0] != self._scalar_signature:
                raise ValueError("Образ изменился после проверки профиля параметров М74")
        staged = self.copy()
        if recalc:
            repaired = staged.fix_checksum()
            if isinstance(repaired, checksum.BlockResult):
                summary = repaired.summary
            else:
                lo, hi = repaired
                summary = f"{lo:02X} {hi:02X}"
        return staged, summary

    def save(self, path: str, recalc: bool = True, *, expected: bytes | None = None) -> dict:
        """
        Пишет образ. По умолчанию пересчитывает КС.

        recalc=False -- явный обход пересчёта только из кода. P0601 после
        пропуска пересчёта измерен на проверенной сборке М74; перенос этого
        аппаратного поведения на другие семейства не установлен.
        """
        staged, summary = self.prepare_save(recalc)
        if expected is not None and staged.data != expected:
            raise ValueError("Образ изменился после предпросмотра. Повторите проверку.")
        result = {"path": path, "checksum": summary}
        # A failed write must not truncate an existing firmware or publish a
        # checksum/log update for a file that was never saved. Keep the temp
        # beside the destination so replace stays on the same filesystem.
        target = os.path.realpath(os.fspath(path))
        try:
            mode = os.stat(target).st_mode
        except FileNotFoundError:
            mode = None
        if mode is not None:
            if not stat.S_ISREG(mode):
                raise OSError(f"для сохранения нужен обычный файл: {path}")
            if not os.access(target, os.W_OK):
                raise PermissionError(f"нет доступа к файлу для записи: {path}")
        fd, temporary = tempfile.mkstemp(prefix=".opencalib-", dir=os.path.dirname(target))
        try:
            with os.fdopen(fd, "wb") as f:
                if mode is not None:
                    os.chmod(temporary, stat.S_IMODE(mode))
                if f.write(staged.data) != len(staged.data):
                    raise OSError("неполная запись образа прошивки")
                f.flush()
                os.fsync(f.fileno())
            os.replace(temporary, target)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)
        self.data[:] = staged.data
        self._csum = staged._csum
        self.log.extend(staged.log)
        result["sha256"] = self.sha256()
        return result

    def sha256(self) -> str:
        return hashlib.sha256(self.data).hexdigest()

    def __len__(self) -> int:
        return len(self.data)

    # --- опознание ---

    @property
    def sw_id(self) -> Optional[str]:
        """Опознанный ID ПО; разметка для профиля КС может отсутствовать."""
        # An ID in an ignored/padding window cannot override the primary slot
        # whose code/table profile was actually validated.
        if len(self.data) in (0xD0000, 0x90000) and self.data[:2] == b"\xfa\x00":
            try:
                profile = self._csum_params()
            except checksum.UnsupportedECU:
                pass
            else:
                if isinstance(profile, (checksum.BlockParams, checksum.ReadOnlyCRCParams)):
                    return profile.software
        # data is public and mutable, so neither ID nor ambiguity can be cached.
        found = markup.identify(bytes(self.data))
        # Some M74 files contain the ID of a different calibration as a second
        # string. A code fingerprint can rule it out, never grant new edits.
        if len(found) == 1:
            profile = m74.profile(self.data)
            if profile and (m74.primary_id(self.data, profile) != found[0]
                            or not profile["ids"].get(found[0])):
                return None
        self._sw_id = found[0] if len(found) == 1 else ""
        return self._sw_id or None

    def candidates(self) -> List[str]:
        """Все опознанные идентификаторы -- на случай неоднозначности."""
        return markup.identify(bytes(self.data))

    # --- контрольная сумма ---

    def _csum_params(self) -> Union[checksum.Params, checksum.BlockParams, checksum.ReadOnlyCRCParams, checksum.PrototypeParams]:
        # Параметры КС выводятся из кода самого образа, не из разметки:
        # процедура, границы суммирования и адрес поля -- docs/CHECKSUM.md.
        # A raw edit can change the native summation limits or field address.
        # Reusing Params would validate the old algorithm against itself.
        current = checksum.find_params(bytes(self.data))
        if isinstance(self._csum, (checksum.BlockParams, checksum.ReadOnlyCRCParams, checksum.PrototypeParams)):
            if type(current) is not type(self._csum) or current.software != self._csum.software:
                raise checksum.UnsupportedECU("профиль КС сменился после опознания образа")
        self._csum = current
        return self._csum

    def verify_checksum(self) -> bool:
        return checksum.verify(bytes(self.data), self._csum_params())

    def fix_checksum(self):
        repaired = checksum.fix(self.data, self._csum_params())
        if isinstance(repaired, checksum.BlockResult):
            self.log.append("КС: " + repaired.summary)
            return repaired
        lo, hi = repaired
        self.log.append(f"КС пересчитана: {lo:02X} {hi:02X}")
        return lo, hi

    # --- правки ---

    def check(self, edits: Iterable[Edit]) -> List[Mismatch]:
        """Проверяет набор, ничего не меняя. Пустой список = можно применять."""
        out = []
        targets = {}
        for e in edits:
            if not 0 <= e.addr < len(self.data):
                raise ValueError(f"адрес правки {e.addr} вне образа размером {len(self.data)}")
            if not (0 <= e.expect <= 0xFF and 0 <= e.value <= 0xFF):
                raise ValueError(f"правка 0x{e.addr:05X}: ожидаемое и новое значения должны быть байтами")
            actual = self.data[e.addr]
            if e.addr in targets and targets[e.addr] != e.value:
                raise ValueError(f"конфликт правок 0x{e.addr:X}: цели "
                                 f"0x{targets[e.addr]:02X} и 0x{e.value:02X}; "
                                 f"в образе 0x{actual:02X}")
            targets[e.addr] = e.value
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

    def m74_thresholds(self):
        return m74.inspect(self.data)

    def params(self):
        """Редактируемые величины (отсечка, вентилятор) с текущими значениями."""
        from . import params as _params

        sw_id = self.sw_id
        if sw_id:
            return _params.for_ecu(sw_id)
        profile = m74.scalar_profile(self.data)
        return _params.for_m74_layout(profile[1]) if profile else []

    def read_param(self, key: str):
        """(Param, [значения]) или KeyError."""
        from .params import resolve

        param = resolve(self.params(), key)
        if param is None:
            raise KeyError(f"нет доступного параметра {key!r}")
        return param, param.read(bytes(self.data))

    def set_param(self, key: str, values) -> List[str]:
        """
        Записывает значения параметра. values -- список по числу слотов;
        None означает «этот слот не трогать».

        Возвращает список описаний изменений. Проверка диапазона -- в слоте:
        параметр, не влезающий в поле, это ошибка ввода, а не повод обрезать.
        """
        p, before = self.read_param(key)
        values = list(values)
        if len(values) != len(p.slots):
            raise ValueError(
                f"{p.title}: ожидалось {len(p.slots)} значений, получено {len(values)}"
            )
        # Ошибка следующего слота не должна оставлять первый уже записанным.
        pending = self.data.copy()
        changes = []
        for slot, old, new in zip(p.slots, before, values):
            if new is None or int(new) == old:
                continue
            slot.write(pending, int(new))
            changes.append(f"{p.title} / {slot.label}: {old} -> {int(new)} {p.unit}")
        p.validate(p.read(pending))
        if changes and not self.sw_id:
            profile, reason = m74.check_scalar_profile(self.data)
            if not profile:
                raise ValueError(f"Профиль параметров М74 изменился. {reason}")
            # Keep subsequent edits/reopen subject to the same live checksum test.
            checksum.fix(pending, profile[2])
            self._scalar_signature = profile[0]
        self.data[:] = pending
        self.log.extend(changes)
        return changes

    # --- карты ---

    def map_catalog(self):
        """Каталог карт этого ПО или None, если каталога нет."""
        from . import maps as _maps

        return _maps.load(self.sw_id, image_sha256=self.sha256(), data=self.data)

    def map_notice(self) -> str:
        """Объяснение для файлов без подходящего каталога."""
        from . import m74grids

        primary = m74.inspection_profile(self.data)
        if primary and any(p["sw"] == primary[0] for p in m74grids.index().values()):
            return (f"Карты {primary[0]} доступны только для просмотра в точном заводском файле. "
                    "Этот файл отличается от эталона. Откройте исходный файл, чтобы увидеть карты.")
        return f"Для {self.sw_id} каталога карт нет" if self.sw_id else "ЭБУ не опознан"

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
        catalog = self.map_catalog()
        if catalog is None:
            return ["каталог открытого образа не опознан; привязка карты недоступна"]
        if catalog.meta.get("read_only") and not m.read_only:
            return ["только просмотр: открытый каталог не допускает правок"]
        return m.problems(bytes(self.data), catalog.dpp)

    def set_map(self, m, changes: dict, expect: Optional[dict] = None) -> List[str]:
        """
        Записывает ячейки карты и точки её осей одним атомарным набором.

        changes -- {"data"|"x"|"y": {индекс: значение}}, expect -- то же для
        значений, которые видел пользователь. Сначала готовятся все части,
        затем apply() на копии и проверка затронутых структур каталога:
        данные одной таблицы могут быть осью другой. Ошибка не оставит
        ни частичных данных, ни журнала применения.

        Карта, которая в этом образе не сошлась с каталогом, не правится
        вовсе: адреса из каталога здесь указывают неизвестно куда.
        КС не трогается -- её пересчитает save().
        """
        staged, notes, _, _ = self._prepare_map(m, changes, expect)
        if staged is not None:
            self.data[:] = staged.data
            self.log.extend(staged.log)
            self.log.extend(notes)
        return notes

    def preview_map(self, m, changes: dict, expect: Optional[dict] = None):
        """Проверяет тот же план, возвращает затронутые ячейки и оси по картам."""
        _, _, catalog, touched = self._prepare_map(m, changes, expect)
        return catalog.affected_fields(touched, self.data) if touched else {}

    def _prepare_map(self, m, changes, expect):
        from . import maps as _maps

        unknown = set(changes) - {"data", "x", "y"}
        if unknown:
            raise ValueError(f"неизвестные части карты: {', '.join(sorted(unknown))}")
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
            return None, [], None, set()
        staged = Firmware(data)
        staged.apply(edits)
        catalog = self.map_catalog()
        touched = {edit.addr for edit in edits if edit.expect != edit.value}
        # I303 data68FCC is axis68FCC of the inverse lookup68FF5 (and vice
        # versa). A valid value edit must not invalidate another live axis.
        for related in [m] + catalog.structure_maps:
            if related is not m and not any(start <= address < end
                    for start, end in related.structure_spans() for address in touched):
                continue
            problems = related.structure_problems(staged.data, catalog.dpp)
            if problems:
                raise ValueError(f"связанная карта {related.id} не проходит проверку: "
                                 + "; ".join(problems))
        return staged, notes, catalog, touched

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
                "values": [(a, self.data[a]) for a in g["addr"] if 0 <= a < len(self.data)],
                "unavailable": [a for a in g["addr"] if not 0 <= a < len(self.data)],
            }
        return out

    def inspect_raw(self, addr: int, *, original=None):
        from . import raw_edit

        return raw_edit.inspect(self, addr, original)

    def preview_raw(self, addr: int, value: int, expect: int, *, original=None):
        from . import raw_edit

        return raw_edit.preview(self, addr, value, expect, original)

    def poke(self, addr: int, value: int, expect: Optional[int] = None) -> int:
        return self.preview_raw(addr, value, expect).apply(self)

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
