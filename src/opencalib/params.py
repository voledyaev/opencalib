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

import struct
from typing import List, Optional

from . import markup

# Рекомендуемые коридоры значений.
#
# Это ИНЖЕНЕРНАЯ РЕКОМЕНДАЦИЯ, а не ограничение прошивки: поле примет любое
# число, влезающее в разрядность. Коридор нужен, чтобы CLI предупредил, а GUI
# показал шкалу с осмысленными краями, а не от нуля до 65535.
#
# Выход за коридор разрешён с --force: бывают задачи, где это осмысленно.
SAFE_RANGE = {
    # Ниже ~85 °C держать бессмысленно: термостат открывается около 85-87,
    # мотор просто не остынет, а вентилятор будет молотить постоянно.
    # Выше ~110 -- запас до закипания под давлением становится тонким.
    "Ind_Vent": (85, 110),
    # Ниже 3000 отсечка мешает ездить, выше 8000 для этих моторов -- вопрос
    # к железу, а не к калибровке.
    "Ind_FuelOff": (3000, 8000),
}

# Примечания к параметрам -- выводятся рядом со значениями. ПОДТВЕРЖДЕНО кодом
# (docs/re/misfire_params.md): у отсечки два поля -- не «порог 1/порог 2», а
# разные подсистемы, и поднимать надо оба; вентилятор правит только первую
# ступень.
NOTES = {
    "Ind_FuelOff": "это разные подсистемы: «отсечка впрыска» режет подачу, "
                   "«регулятор оборотов» прикрывает мотор раньше. Поднимать "
                   "лимит -- оба значения вместе, иначе мотор упрётся в регулятор.",
    "Ind_Vent": "вторая ступень (около 104/99 °C) этим параметром не меняется.",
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


class Param:
    """Параметр целиком: заголовок, единицы, набор слотов, коридор значений."""

    __slots__ = ("key", "title", "unit", "slots", "trust", "note")

    def __init__(self, key: str, title: str, unit: str, slots: List[Slot],
                 trust_level: str = ""):
        self.key = key
        self.title = title
        self.unit = unit
        self.slots = slots
        self.trust = trust_level
        self.note = NOTES.get(key, "")

    def read(self, data: bytes) -> List[int]:
        return [s.read(data) for s in self.slots]

    @property
    def limits(self):
        """Технический предел (общий для слотов параметра)."""
        return self.slots[0].limits() if self.slots else (0, 0)

    @property
    def safe(self):
        """Рекомендуемый коридор или None, если рекомендации нет."""
        return SAFE_RANGE.get(self.key)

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


def _slots_for(formula: str, addrs: List[int]) -> List[Slot]:
    """
    Раскладывает список адресов байтов в слоты значений.

    minus40 -- по байту на значение, порядок адресов сохраняется.
    raw     -- u16, два байта на значение. В разметке адреса идут по
               убыванию (старший первым), поэтому берём минимальный адрес
               каждой пары как начало little-endian слова.
    """
    if formula == "minus40":
        return [Slot(a, 1, formula) for a in addrs]

    ordered = sorted(addrs)
    slots = []
    for i in range(0, len(ordered) - 1, 2):
        slots.append(Slot(ordered[i], 2, formula))
    return slots


def for_ecu(sw_id: str) -> List[Param]:
    """Список редактируемых параметров ЭБУ."""
    out = []
    for key, meta in markup.params(sw_id).items():
        addrs = meta["addr"]
        addrs = addrs if isinstance(addrs, list) else [addrs]
        slots = _slots_for(meta["formula"], addrs)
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
        else:
            for i, s in enumerate(slots, 1):
                s.label = f"порог {i}"
        out.append(Param(key, meta["title"], meta["unit"], slots,
                         meta.get("trust", "")))
    return out


def find(sw_id: str, key: str) -> Optional[Param]:
    for p in for_ecu(sw_id):
        if p.key.lower() == key.lower() or key.lower() in p.title.lower():
            return p
    return None
