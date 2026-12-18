"""Паспорт блока: VIN и заводские поля в области эмуляции EEPROM.

VIN, который ЭБУ отдаёт сканеру, лежит не в коде, а в области `0xC0000+`,
которую ЭБУ переписывает сам. ПОДТВЕРЖДЕНО разбором `I444GI04`:

- ответ на `$1A 90` (VIN) собирается из RAM `0xE01CD3`, 17 байт
  (`FUN_c61d74` @ `0xC61E9E`, то же в K-line-обработчике `FUN_c51bca`);
- таблица дескрипторов EEPROM по `0x815DC` (записи `ptr, page, len, off`)
  связывает `0x380:0x1CD3` со смещением 0 полезной нагрузки блока; ей же
  пользуется драйвер (`FUN_c02ee4`, `FUN_c459fa`);
- строка по `0x70000` в VIN не попадает: страницу `0x31C` со смещением 0
  читают только две процедуры КС ПЗУ (`FUN_c0cb32` при старте и фоновый
  побайтный обход `0xC39E40–0xC3A02A`). Проверено после принудительного
  дизассемблирования всех непокрытых участков кода (`FillGaps.java`). Это заводская заглушка,
  ИЗМЕРЕНО одинаковая у 90 заводских образов разных
  версий. Править её для смены VIN бесполезно.

Запись блока (ИЗМЕРЕНО на 834 записях четырёх образов): `5A id id 56`,
номер записи (u32), сумма (u32), полезная нагрузка. Сумма — 32-битная сумма
всех слов записи, кроме самого поля суммы. Паспорт хранится в двух блоках,
`0x22` (`0xC4000–0xC5FFF`) и `0x33` (`0xC6000–0xC7FFF`), по два сектора на
блок, запись 0x80 байт. Какую запись драйвер считает текущей, НЕ УСТАНОВЛЕНО,
поэтому VIN меняется во всех записях обоих блоков: при любом правиле выбора
ЭБУ прочитает один и тот же VIN.
"""

from __future__ import annotations

import re
import struct
from typing import Dict, List, Tuple

EEP_START = 0xC0000
EEP_END = 0xD0000
SECTOR = 0x1000
RECORD = 0x80
HEADER = 12

# блок -> его сектора
BLOCKS = {0x22: (0xC4000, 0xC5000), 0x33: (0xC6000, 0xC7000)}

# Таблица дескрипторов паспорта в I444GI04 и то, что в ней ожидается.
# Сверяется с образом перед любой правкой: другая версия ПО — другие адреса.
TABLE = 0x815DC
# (RAM, длина, смещение, что это). Назначение полей, кроме VIN, — по номеру
# идентификатора, которым код их отдаёт и пишет ($1A / $3B / $2E).
FIELDS = [
    (0x1CD3, 17, 0x00, "VIN ($1A 90)"),
    (0x21F0, 7, 0x11, "поле $1A 98"),
    (0x156E, 7, 0x18, "поле $1A A1"),
    (0x1346, 7, 0x1F, "поле $1A A2"),
    (0x16D0, 10, 0x26, "поле $1A A3 (дата)"),
]
# Числовые поля паспорта (RAM, длина, смещение). Назначение НЕ УСТАНОВЛЕНО;
# ИЗМЕРЕНО: первые растут с возрастом блока (у блоков 2012 года сотни, у
# блока 2013 года с пробегом -- десятки тысяч, у только что с конвейера --
# десятки). Их читает и код вне диагностики (FUN_c43870, FUN_c497d6,
# FUN_c0502a, FUN_c17570, FUN_c3d220). ПОДТВЕРЖДЕНО: если при загрузке все
# байты паспорта 0xFF (паспорт ни разу не записан), загрузчик FUN_c1055e
# (@ 0xC1066E -> 0xC111FA) ставит флаг 0x21BA = 0xFF и вызывает FUN_c12e00,
# которая заливает эти переменные из ONES (`F6 8F`/`F7 8F`). То есть 0xFF --
# состояние пустого паспорта. Каково значение у нового блока после конвейера,
# НЕ УСТАНОВЛЕНО.
COUNTERS = [
    (0x1D34, 4, 0x30), (0x1D5C, 4, 0x34), (0x18D0, 4, 0x38),
    (0x1AD2, 2, 0x3C), (0x166A, 2, 0x3E), (0x1C76, 2, 0x40), (0x1C78, 2, 0x42),
    (0x1972, 2, 0x44), (0x1EF2, 2, 0x46), (0x1C04, 2, 0x48), (0x1EBC, 2, 0x4A),
    (0x2276, 2, 0x4C), (0x1DEA, 2, 0x4E), (0x1C24, 2, 0x50), (0x1E00, 2, 0x52),
    (0x1786, 2, 0x54), (0x11EE, 1, 0x56),
]
# Флаг 0x21BA: при значении 1 запись текстовых полей через диагностику
# отклоняется (FUN_c66940 @ 0xC66A06 -> ответ 0x22). По умолчанию 0xFF.
LOCK = (0x21BA, 1, 0x57)
LOCK_OFF = LOCK[2]
DATE_OFF = 0x26
BODY_OFF = 0x11    # $1A 98, ГИПОТЕЗА: номер кузова (docs/I444GI04.md §7а)
ENGINE_OFF = 0x1F  # $1A A2, ГИПОТЕЗА: номер двигателя
DATE_RE = re.compile(r"(\d\d)-(\d\d)-(\d{4})")

VIN_RE = re.compile(r"[A-HJ-NPR-Z0-9]{17}")


class PassportError(Exception):
    pass


def record_sum(rec: bytes) -> int:
    w = struct.unpack("<%dI" % (len(rec) // 4), rec)
    return (sum(w) - w[2]) & 0xFFFFFFFF


def is_record(data: bytes, off: int, block: int) -> bool:
    return data[off:off + 4] == bytes((0x5A, block, block, 0x56))


def records(data: bytes, block: int) -> List[Tuple[int, int, bool]]:
    """(смещение, номер записи, сумма верна) для всех записей блока."""
    out = []
    for sec in BLOCKS[block]:
        for off in range(sec, sec + SECTOR, RECORD):
            if is_record(data, off, block):
                rec = data[off:off + RECORD]
                seq, stored = struct.unpack_from("<II", rec, 4)
                out.append((off, seq, record_sum(rec) == stored))
    return out


def _check_eeprom_size(data: bytes) -> None:
    if len(data) < EEP_END:
        raise PassportError(
            f"нет полной области EEPROM: размер образа {len(data)} байт, требуется {EEP_END}")


def check_layout(data: bytes) -> None:
    """Отказ, если таблица дескрипторов не та, по которой разобран паспорт."""
    _check_eeprom_size(data)
    layout = [f[:3] for f in FIELDS] + COUNTERS + [LOCK]
    for i, (ptr, ln, off) in enumerate(layout):
        got = struct.unpack_from("<4H", data, TABLE + 8 * i)
        if got != (ptr, 0x380, ln, off):
            raise PassportError(
                f"таблица дескрипторов по 0x{TABLE + 8 * i:05X} не совпадает с "
                f"разобранной для I444GI04: {got}. Раскладка паспорта для этого ПО "
                f"не установлена.")


def read(data: bytes) -> Dict:
    """Поля из проверенной записи с наибольшим номером и состояние всех записей."""
    check_layout(data)
    out = {}
    for block in BLOCKS:
        recs = records(data, block)
        bad = [hex(o) for o, _, ok in recs if not ok]
        info = {"records": len(recs), "bad": bad}
        out[block] = info
        valid = [(off, seq) for off, seq, ok in recs if ok]
        if not valid:
            continue
        seq = max(n for _, n in valid)
        offsets = [off for off, n in valid if n == seq]
        off = offsets[0]
        pl = data[off + HEADER:off + RECORD]
        info["seq"] = seq
        if any(data[o + HEADER:o + RECORD] != pl for o in offsets[1:]):
            info["conflicting"] = offsets
            continue
        info["latest"] = off
        info["fields"] = [(name, pl[o:o + n]) for _, n, o, name in FIELDS]
        info["lock"] = pl[LOCK_OFF]
        info["counters"] = [(f"0x{ptr:04X}", int.from_bytes(pl[o:o + n], "little"))
                            for ptr, n, o in COUNTERS]
    return out


def set_fields(data: bytearray, values: Dict[int, bytes]) -> int:
    """
    Пишет поля паспорта ({смещение: байты}) во все записи блоков 0x22 и 0x33
    и пересчитывает их суммы. Ничего не меняет, если хоть одна запись битая
    или блок пуст. Возвращает число переписанных записей.
    """
    check_layout(data)
    known = {o: n for _, n, o, _ in FIELDS}
    known.update({o: n for _, n, o in COUNTERS})
    for off, val in values.items():
        if known.get(off) != len(val):
            raise PassportError(f"нет поля паспорта со смещением 0x{off:02X} и длиной {len(val)}")
    todo = []
    for block in BLOCKS:
        recs = records(data, block)
        if not recs:
            raise PassportError(f"блок 0x{block:02X} пуст — паспорт не размечен драйвером")
        bad = [hex(o) for o, _, ok in recs if not ok]
        if bad:
            raise PassportError(f"блок 0x{block:02X}: неверная сумма записей {', '.join(bad)}")
        todo += [o for o, _, _ in recs]
    for rec in todo:
        for off, val in values.items():
            p = rec + HEADER + off
            data[p:p + len(val)] = val
        struct.pack_into("<I", data, rec + 8, record_sum(bytes(data[rec:rec + RECORD])))
    return len(todo)


def set_vin(data: bytearray, vin: str) -> int:
    vin = vin.strip().upper()
    if not VIN_RE.fullmatch(vin):
        raise PassportError(f"{vin!r} не похож на VIN: 17 знаков, без I, O, Q")
    return set_fields(data, {0x00: vin.encode("ascii")})


def all_records_ok(data: bytes) -> Tuple[int, List[str]]:
    """Проверка сумм всех записей области EEPROM: (сколько верных, список неверных).

    Длина записи у разных блоков разная; берётся расстояние между соседними
    заголовками в секторе.
    """
    _check_eeprom_size(data)
    ok, bad = 0, []
    for sec in range(EEP_START, EEP_END, SECTOR):
        s = data[sec:sec + SECTOR]
        offs = [o for o in range(0, SECTOR, RECORD)
                if s[o] == 0x5A and s[o + 3] == 0x56 and s[o + 1] == s[o + 2]]
        if not offs:
            continue
        ln = min([b - a for a, b in zip(offs, offs[1:])] or [SECTOR])
        for o in offs:
            rec = s[o:o + ln]
            if record_sum(rec) == struct.unpack_from("<I", rec, 8)[0]:
                ok += 1
            else:
                bad.append(hex(sec + o))
    return ok, bad


def set_date(data: bytearray, date: str) -> int:
    """Поле $1A A3 в том виде, в каком его пишет завод: ДД-ММ-ГГГГ."""
    m = DATE_RE.fullmatch(date.strip())
    if not m or not (1 <= int(m[1]) <= 31 and 1 <= int(m[2]) <= 12):
        raise PassportError(f"{date!r}: дата нужна в виде ДД-ММ-ГГГГ, как в заводских блоках")
    return set_fields(data, {DATE_OFF: date.strip().encode("ascii")})


def default_counters(data: bytearray) -> int:
    """Счётчики паспорта -- как у незаписанного паспорта: 0xFF во всех байтах.

    ИЗМЕРЕНО: наш блок до наших правок (`m74_fc9531f8`, живая машина) работал
    с паспортом, целиком залитым 0xFF.
    """
    return set_fields(data, {o: b"\xff" * n for _, n, o in COUNTERS})


def set_text(data: bytearray, off: int, text: str) -> int:
    """Текстовое поле паспорта ровно своей длины: в заводских паспортах поля
    заполнены целиком (7 цифр), дополнение пробелами есть только у `0`
    поздних блоков, и его смысл не установлен."""
    n = {o: ln for _, ln, o, _ in FIELDS}.get(off)
    if not n or off == 0x00:
        raise PassportError(f"нет текстового поля со смещением 0x{off:02X}")
    if len(text) != n or not text.isascii() or not text.isprintable():
        raise PassportError(f"{text!r}: поле 0x{off:02X} -- ровно {n} печатных ASCII-знаков")
    return set_fields(data, {off: text.encode("ascii")})
