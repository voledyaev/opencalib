"""Скалярные параметры: чтение и правка величин, которые крутят руками.

В отличие от функций (отключить ДК2 целиком), здесь пользователь задаёт
конкретное число: обороты отсечки, температуру включения вентилятора.
Поэтому нужна формула пересчёта между тем, что вводит человек, и тем, что
лежит в образе.

Формулы:
    raw       значение u16 как есть (обороты пишутся напрямую)
    minus40   байт = °C + 40 (температура со смещением)

Разрядность выводится из формулы, а не задаётся отдельно: minus40 -- всегда
байт, raw -- всегда u16. Если появится параметр с другой комбинацией, это
станет отдельной формулой, а не флагом.
"""

from __future__ import annotations

import hashlib
import struct
from typing import List, Optional

from . import markup

# Эти интервалы нужны для предупреждений при вводе значений с известными
# единицами. Допуск определяют разрядность, профиль и связи между слотами.
SAFE_RANGE = {
    "Ind_Vent": (85, 110),
    "Ind_FuelOff": (3000, 8000),
}

# Подписи по умолчанию для М74. Для остальных семейств ниже учитывается
# разбор потребителей конкретной версии ПО.
NOTES = {
    "Ind_FuelOff": "Первый порог задаёт отсечку впрыска. Второй задаёт предел для регулятора "
                   "оборотов. Если второй порог ниже, регулятор сработает раньше отсечки.",
    "Ind_Vent": "Эти пороги управляют первой ступенью вентилятора. У второй ступени отдельные пороги.",
}


class Slot:
    """Одна редактируемая величина внутри параметра."""

    __slots__ = ("addr", "width", "formula", "label")

    def __init__(self, addr: int, width: int, formula: str, label: str = ""):
        self.addr = addr
        self.width = width
        self.formula = formula
        self.label = label

    def read(self, data: bytes) -> int:
        self._check_bounds(data)
        raw = (
            data[self.addr]
            if self.width == 1
            else struct.unpack_from("<H", data, self.addr)[0]
        )
        return raw - 40 if self.formula == "minus40" else raw

    def limits(self):
        """Технический предел поля в единицах пользователя."""
        top = 0xFF if self.width == 1 else 0xFFFF
        return (-40, top - 40) if self.formula == "minus40" else (0, top)

    def write(self, data: bytearray, value: int) -> None:
        self._check_bounds(data)
        lo, hi = self.limits()
        if not lo <= value <= hi:
            raise ValueError(
                f"{value} вне разрядности поля 0x{self.addr:05X}: допустимо {lo}..{hi}"
            )
        raw = value + 40 if self.formula == "minus40" else value
        if self.width == 1:
            data[self.addr] = raw
        else:
            struct.pack_into("<H", data, self.addr, raw)

    def _check_bounds(self, data):
        if self.width not in (1, 2) or self.addr < 0 or self.addr + self.width > len(data):
            raise ValueError(f"поле 0x{self.addr:X} шириной {self.width} вне образа размером {len(data)}")


class Param:
    """Параметр целиком: заголовок, единицы, набор слотов, коридор значений."""

    __slots__ = ("key", "title", "unit", "slots", "trust", "note", "raw_units", "ordered_pairs", "code_guards")

    def __init__(self, key: str, title: str, unit: str, slots: List[Slot],
                 trust_level: str = "", raw_units: bool = False):
        self.key = key
        self.title = title
        self.unit = unit
        self.slots = slots
        self.trust = trust_level
        self.note = NOTES.get(key, "")
        self.raw_units = raw_units
        self.ordered_pairs = ()
        self.code_guards = ()

    def read(self, data: bytes) -> List[int]:
        # Slot roles derived from native code stop being established when that
        # consumer changes, even if the software ID and checksum still match.
        for guard in self.code_guards:
            start, size = guard["addr"], guard["size"]
            if (start < 0 or size <= 0 or start + size > len(data)
                    or hashlib.sha256(data[start:start + size]).hexdigest() != guard["sha256"]):
                raise ValueError(f"{self.title}: код потребителя 0x{start:X} не совпадает с разбором")
        return [s.read(data) for s in self.slots]

    @property
    def limits(self):
        """Технический предел (общий для слотов параметра)."""
        return self.slots[0].limits() if self.slots else (0, 0)

    @property
    def safe(self):
        """Рекомендуемый коридор или None, если рекомендации нет."""
        return None if self.raw_units else SAFE_RANGE.get(self.key)

    def outside_safe(self, values) -> List[str]:
        """Какие из значений вышли за рекомендуемый коридор."""
        rng = self.safe
        if not rng:
            return []
        lo, hi = rng
        out = []
        for slot, v in zip(self.slots, values):
            if v is None:
                continue
            if not lo <= int(v) <= hi:
                out.append(
                    f"{slot.label}: {v} {self.unit} вне рекомендуемого {lo}..{hi}"
                )
        return out

    def validate(self, values):
        """Only relations established for this parameter, never generic slot order."""
        for low, high in self.ordered_pairs:
            if values[low] > values[high]:
                raise ValueError(f"{self.title}: {self.slots[low].label} не должен быть выше "
                                 f"{self.slots[high].label}")


def _slots_for(formula: str, addrs: List[int]) -> List[Slot]:
    """
    Раскладывает список адресов байтов в слоты значений.

    minus40 / u8 -- по байту на значение, порядок адресов сохраняется;
                   u8 не вводит неподтверждённого физического масштаба.
    raw     -- u16, два байта на значение. В разметке адреса идут по
               убыванию (старший первым), поэтому берём минимальный адрес
               каждой пары как начало little-endian слова.
    """
    if formula not in ("raw", "minus40", "u8"):
        raise ValueError(f"неподдержанная формула параметра {formula!r}")
    if not addrs or any(type(a) is not int for a in addrs):
        raise ValueError("параметр должен содержать непустой список целочисленных адресов")
    if len(set(addrs)) != len(addrs):
        raise ValueError("адреса слотов параметра повторяются")
    if formula in ("minus40", "u8"):
        return [Slot(a, 1, formula) for a in addrs]

    ordered = sorted(addrs)
    if len(ordered) % 2 or any(ordered[i + 1] != ordered[i] + 1
                            for i in range(0, len(ordered) - 1, 2)):
        raise ValueError("raw-параметр требует полных пар соседних байтов u16 LE")
    slots = []
    for i in range(0, len(ordered) - 1, 2):
        slots.append(Slot(ordered[i], 2, formula))
    return slots


def for_m74_layout(fields):
    fuel = Param("Ind_FuelOff", "Отсечка топливоподачи", "об/мин",
                 [Slot(a, 2, "raw", label) for a, label in
                  zip(fields["rpm"][:2], ("отсечка впрыска", "регулятор оборотов"))], "verified")
    fan = Param("Ind_Vent", "Вентилятор охлаждения", "°C",
                [Slot(a, 1, "minus40", label) for a, label in
                 zip(fields["fan"], ("отключение", "включение"))], "checked")
    return [fuel, fan]


def for_ecu(sw_id: str) -> List[Param]:
    """Список редактируемых параметров ЭБУ."""
    out = []
    m73 = sw_id in {p + "303" + s for p in "IA" for s in ("CD04", "CE05", "CF06")}
    for key, meta in markup.params(sw_id).items():
        addrs = meta["addr"]
        addrs = addrs if isinstance(addrs, list) else [addrs]
        try:
            slots = _slots_for(meta["formula"], addrs)
        except ValueError as error:
            raise ValueError(f"{sw_id}/{key}: {error}") from error
        if not slots:
            continue
        # Подписи слотов -- по смыслу, установленному разбором кода
        # (docs/re/misfire_params.md), а не «порог 1/2».
        if key == "Ind_Vent" and len(slots) == 2:
            slots[0].label = "отключение"
            slots[1].label = "включение"
        elif key == "Ind_FuelOff" and len(slots) == 2:
            # slots отсортированы по адресу: 0x804CA (отсечка впрыска),
            # затем 0x804CC (уставка регулятора оборотов).
            slots[0].label = "отсечка впрыска"
            slots[1].label = "регулятор оборотов"
            # These two ST10 images set/clear one cutoff bit, rather than
            # controlling the M74 soft limiter (docs/re/m74k_params.md).
            if sw_id in ("I428RF09", "I429RF02"):
                slots[0].label = "включение отсечки"
                slots[1].label = "возобновление подачи"
            elif m73:
                slots[0].label = "верхний порог"
                slots[1].label = "нижний порог"
        else:
            for i, s in enumerate(slots, 1):
                s.label = f"порог {i}"
        param = Param(key, meta["title"], meta["unit"], slots, meta.get("trust", ""),
                      raw_units=meta.get("raw_units", False))
        if sw_id in ("I428RF09", "I429RF02"):
            if key == "Ind_FuelOff":
                param.note = ("два порога одного флага: отсечка выше первого, "
                              "возобновление ниже второго. Второй должен быть ниже первого; "
                              "масштаб об/мин независимо не подтверждён.")
            elif key == "Ind_Vent":
                param.note = ("подтверждён гистерезис запроса: включение при T >= порога, "
                              "отключение при T <= порога. Масштаб °C + 40 взят из разметки.")
        elif m73:
            if key == "Ind_FuelOff":
                param.note = ("два порога одного флага: установка выше верхнего, "
                              "снятие ниже нижнего; на равенстве состояние сохраняется. "
                              "Исполнительный механизм и масштаб об/мин независимо не подтверждены.")
            elif key == "Ind_Vent":
                param.note = ("гистерезис с условным вычитанием коррекции 0 или 2 из обоих "
                              "порогов с насыщением до нуля; есть отдельное условие запрета. "
                              "Масштаб °C + 40 взят из разметки, выход на реле не проверен.")
        elif sw_id == "B120EQ16":
            for i, slot in enumerate(slots, 1):
                slot.label = f"порог {i}"
            param.note = ("адреса, роли и физический масштаб параметра не подтверждены "
                          "разбором этого профиля; подписи и преобразование взяты из разметки.")
        if param.raw_units:
            for i, slot in enumerate(slots, 1):
                slot.label = f"порог {i}"
        if meta.get("slot_labels"):
            if len(meta["slot_labels"]) != len(slots):
                raise ValueError(f"{sw_id}/{key}: число подписей не соответствует слотам")
            for slot, label in zip(slots, meta["slot_labels"]):
                slot.label = label
        param.note = meta.get("note", param.note)
        param.ordered_pairs = tuple(tuple(pair) for pair in meta.get("ordered_pairs", ()))
        if sw_id == "I444GI04" and key == "Ind_Vent":
            # C1D776/C1D784 compare the on/off slots (docs/re/misfire_params.md).
            # Equal thresholds leave no interval between them.
            param.ordered_pairs = ((0, 1),)
        param.code_guards = tuple(meta.get("code_guards", ()))
        out.append(param)
    return out


def resolve(parameters, key: str) -> Optional[Param]:
    """Точный ключ имеет приоритет. Часть названия должна определять одно поле."""
    query = key.strip().casefold()
    if not query:
        return None
    matches = []
    for param in parameters:
        if query == param.key.casefold():
            return param
        if query in param.title.casefold():
            matches.append(param)
    if len(matches) > 1:
        keys = ", ".join(p.key for p in matches)
        raise KeyError(f"неоднозначное название {key!r}. Укажите ключ параметра из списка {keys}")
    return matches[0] if matches else None


def find(sw_id: str, key: str) -> Optional[Param]:
    return resolve(for_ecu(sw_id), key)
