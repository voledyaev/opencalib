"""Identify M74 thresholds by code and ID. Editing requires a separate image check."""

from __future__ import annotations

import hashlib
import json
import struct
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from . import checksum

_PROTOTYPE_RPM = 0x808D8
_PROTOTYPE_FAN = (0x80740, 0x80741, 0x8000E, 0x8000F)
_PROTOTYPE_CORRECTION = 0x80011


def prototype_field(data, addr):
    if not checksum.is_prototype(data):
        return None
    if _PROTOTYPE_RPM <= addr < _PROTOTYPE_RPM + 4:
        return "Предел уставки регулятора" if addr < _PROTOTYPE_RPM + 2 else "Верхний порог отсечки"
    if addr in _PROTOTYPE_FAN:
        return "Порог запроса вентилятора"
    if addr == _PROTOTYPE_CORRECTION:
        return "Поправка первого запроса вентилятора"
    return None


def _prototype_rpm_words(data):
    return struct.unpack_from("<HH", data, _PROTOTYPE_RPM)


def prototype_rpm_summary(data) -> str:
    """No production ID or write permission. See docs/re/i414_rpm.md."""
    if not checksum.is_prototype(data):
        return ""
    target, limit = _prototype_rpm_words(data)
    return (f"Предел уставки регулятора · {target} об/мин (0x808D8).\n"
            f"Верхний порог отсечки · {limit} об/мин (0x808DA).\n"
            "Отсечка срабатывает при превышении порога. В зависимости от режима программа "
            "может выбрать более низкий порог по кривой 0x8B4CA. Шкала определена по коду, на машине не проверена.")


def prototype_fan_summary(data) -> str:
    """Temperature requests on the measured branches only. See docs/re/i414_fan.md."""
    if not checksum.is_prototype(data):
        return ""
    on, off, on2, off2 = (data[p] - 40 for p in _PROTOTYPE_FAN)
    delta = data[_PROTOTYPE_CORRECTION]
    return (f"Первый запрос · включение при {on} °C, отключение при {off} °C (0x80740, 0x80741).\n"
            f"С поправкой −{delta} °C · включение при {on-delta} °C, отключение при {off-delta} °C.\n"
            f"Второй запрос · включение при {on2} °C, отключение при {off2} °C (0x8000E, 0x8000F).\n"
            "Между порогами сохраняется прежнее состояние. Первый запрос может быть заблокирован. "
            "Какие реле и скорости соответствуют запросам, не установлено.")


def size_notice(data) -> str:
    if len(data) == 0xC0000 and profile(data):
        return ("Файл М74 размером 768 КиБ. Для записи полного образа 832 КиБ "
                "он не подходит. Редактор сохраняет исходный размер.")
    return ""


@lru_cache(maxsize=1)
def _index():
    path = Path(__file__).with_name("data") / "m74_thresholds.json"
    return json.loads(path.read_text(encoding="utf-8"))


@dataclass(frozen=True)
class Thresholds:
    software: str
    rpm: tuple[int, ...]
    fan: tuple[int, int]
    second: tuple[int, int]
    correction: int
    corrects_off: bool
    rpm_gate: int | None

    def fan_note(self, off: int, on: int) -> str:
        # SUBB is preceded by an unsigned comparison and saturation at zero.
        lower = max(-40, off - self.correction)
        upper = max(-40, on - self.correction)
        if self.corrects_off:
            effect = f"отключение {lower} °C, включение {upper} °C"
        else:
            effect = f"включение {upper} °C. Поправка отключения рассчитывается отдельно"
        return (f"При действии поправки −{self.correction} °C у первого канала {effect}.\n"
                f"Второй канал · отключение {self.second[0]} °C, включение {self.second[1]} °C. "
                "Его пороги здесь доступны для просмотра.")

    def rpm_note(self) -> str:
        if len(self.rpm) == 2:
            return ""
        condition = ("При этом значении всегда выбирается основная пара."
                     if self.rpm_gate == 0 else
                     "При установленном флаге FD76.4 выбирается вторая пара, "
                     "при сброшенном — основная. Текущее состояние флага по файлу неизвестно.")
        return (f"Вторая пара · отсечка {self.rpm[2]} об/мин, регулятор {self.rpm[3]} об/мин. "
                f"Байт выбора в файле: {self.rpm_gate}. {condition} "
                "Правка основной пары вторую не меняет.")

    def detail(self, key: str, values) -> str:
        if key == "Ind_Vent":
            return self.fan_note(*values)
        return self.rpm_note() if key == "Ind_FuelOff" else ""

    def summary(self, key: str) -> str:
        if key == "Ind_Vent":
            off, on = self.fan
            return (f"Вентилятор · первый канал · отключение {off} °C, включение {on} °C.\n"
                    + self.fan_note(off, on))
        if key == "Ind_FuelOff":
            return (f"Отсечка впрыска {self.rpm[0]} об/мин, регулятор {self.rpm[1]} об/мин.\n"
                    + self.rpm_note()).rstrip()
        raise KeyError(key)


def profile(data: bytes):
    if len(data) not in (0xC0000, 0xD0000):
        return None
    key = hashlib.sha256(memoryview(data)[:0x70000]).hexdigest()
    return _index()["profiles"].get(key)


def primary_id(data: bytes, record: dict) -> str:
    start = record["offset"]
    return data[start:start + 8].decode("ascii", errors="replace")


def inspection_profile(data: bytes):
    """Return fields for inspection. Writing requires a separate scalar_profile check."""
    record = profile(data)
    if not record:
        return None
    software = primary_id(data, record)
    if software not in record["ids"]:
        return None
    return software, _index()["layouts"][record["layout"]]


def inspect(data: bytes) -> Thresholds | None:
    binding = inspection_profile(data)
    if not binding:
        return None
    return _inspect_fields(data, *binding)


def _inspect_fields(data, software, fields):
    return Thresholds(
        software,
        tuple(struct.unpack_from("<H", data, addr)[0] for addr in fields["rpm"]),
        tuple(data[addr] - 40 for addr in fields["fan"]),
        tuple(data[addr] - 40 for addr in fields["second"]),
        data[fields["correction"]], fields["corrects_off"],
        data[fields["rpm_gate"]] if "rpm_gate" in fields else None,
    )


def _rpm_order(cutoff, regulator):
    if cutoff == regulator:
        return "Предел регулятора и порог отсечки равны."
    lower = "Предел регулятора" if regulator < cutoff else "Порог отсечки впрыска"
    return f"{lower} ниже на {abs(cutoff - regulator)} об/мин."


def rpm_inspection(data) -> str | None:
    """Decode the current words only after confirming the inspection profile."""
    prototype = prototype_rpm_summary(data)
    if prototype:
        regulator, cutoff = _prototype_rpm_words(data)
        return (f"I414DA01 · заводской образ по SHA-256\n\n{prototype}\n"
                f"{_rpm_order(cutoff, regulator)} Это порядок двух верхних пределов. "
                "Состояние флагов выбора режима в файле не хранится.")
    binding = inspection_profile(data)
    if not binding:
        return None
    software, fields = binding
    thresholds = _inspect_fields(data, software, fields)
    cutoff, regulator = thresholds.rpm[:2]
    addresses = fields["rpm"]
    lines = [f"{software} · совпали код программы и первичный ID", "",
             f"Основная пара · порог отсечки впрыска {cutoff} об/мин (0x{addresses[0]:05X}).",
             f"Предел регулятора оборотов {regulator} об/мин (0x{addresses[1]:05X}).",
             _rpm_order(cutoff, regulator)]
    if len(thresholds.rpm) == 4:
        lines.extend(["", thresholds.rpm_note(),
                      f"Поля второй пары: отсечка 0x{addresses[2]:05X}, регулятор 0x{addresses[3]:05X}.",
                      _rpm_order(*thresholds.rpm[2:])])
    if software == "I444GI04":
        # The alternate calculation is traced for this software in docs/re/misfire_params.md.
        lines.extend(["", ("В отдельной ветви уставка берётся из таблицы 0x82600, "
                      "а порог отсечки рассчитывается прибавлением поправки к уставке. "
                      "Состояние этой ветви во время работы по файлу неизвестно.")])
    lines.extend(["", ("Порог отсечки участвует в решении о прекращении впрыска. "
                  "Второе поле ограничивает уставку регулятора. "
                  "Значения из файла показывают порядок порогов выбранной пары. "
                  "Фактические обороты и работу двигателя по ним определить нельзя.")])
    return "\n".join(lines)


def scalar_signature(data, fields, check_field):
    """Only the proven primary thresholds and their checksum may vary on reopen."""
    normalized = bytearray(data)
    for addr in fields["rpm"][:2]:
        normalized[addr:addr + 2] = bytes(2)
    for addr in fields["fan"]:
        normalized[addr] = 0
    normalized[check_field:check_field + 4] = bytes(4)
    return hashlib.sha256(normalized).hexdigest()


def check_scalar_profile(data):
    """Return the limited two-parameter profile or its first failed check."""
    if len(data) not in (0xC0000, 0xD0000):
        return None, "Размер файла не соответствует профилям М74 на 768 или 832 КиБ."
    record = profile(data)
    if not record:
        return None, "Код программы не совпадает ни с одним проверенным профилем М74."
    ident = primary_id(data, record)
    if ident not in record["ids"]:
        return None, "Первичный ID прошивки не подтверждён для этого кода программы."
    expected = record.get("scalar_profiles", {}).get(ident)
    if not expected:
        return None, f"Для ID {ident} и этого кода нет отдельного профиля записи двух параметров."
    fields = _index()["layouts"][record["layout"]]
    signature = scalar_signature(data, fields, expected["check_field"])
    if signature != expected["signature"]:
        return None, ("За пределами основных порогов и поля контрольной суммы "
                      "байты файла отличаются от проверенного образа.")
    try:
        check = checksum.find_params(bytes(data))
        if not isinstance(check, checksum.Params) or check.field != expected["check_field"]:
            return None, "Расположение поля контрольной суммы не совпадает с проверенным профилем."
        if not checksum.verify(data, check):
            return None, "Контрольная сумма файла не совпадает с расчётом."
    except checksum.UnsupportedECU as error:
        return None, f"Не удалось проверить контрольную сумму файла: {error}"
    return (signature, fields, check), None


def scalar_profile(data):
    return check_scalar_profile(data)[0]
