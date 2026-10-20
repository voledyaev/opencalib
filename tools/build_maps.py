"""Каталог калибровочных карт из площадок вызова интерполяторов.

Собирает data/maps/<ПО>.json: адрес, размерность, оси и разрядность каждой
карты, которую код прошивки передаёт в функцию интерполяции. Ничего не
угадывается по виду байтов -- всё выводится из кода:

  - раскладка DPP найдена в коде инициализации (0xC0221E-0xC02398),
    шаблон MOV DPPn,#data16 = E6 0n lo hi;
  - функции интерполяции и разрядность их данных -- по дизассемблеру
    (movb -> u8, mov -> u16);
  - площадки вызова (какой дескриптор куда передаётся) -- выгрузка Ghidra,
    data/re/<ПО>/callsites.csv, скрипт tools/ghidra/FindInterpolator.java.

Метод самопроверяющийся: при неверной раскладке DPP указатели дескрипторов
уходили бы за калибровочную зону и не проходили бы проверку. Проходят.

Чего каталог НЕ даёт: назначения карт. Структура (адрес, оси, размерность,
тип) подтверждена кодом; что именно карта значит -- в большинстве случаев не
установлено, и в JSON это отражено полем purpose_trust. Каталог неполон:
карты, которые читает неразобранный код или интерполятор, не попавший в
INTERP, сюда не попадают.

    uv run python tools/build_maps.py [образ.bin] [callsites.csv] [выход.json]

По умолчанию: images/I444GI04_stock.bin, data/re/I444GI04/callsites.csv,
data/maps/I444GI04.json.
"""

from __future__ import annotations

import csv
import hashlib
import json
import os
import struct
import sys

FLASH = 0xC00000
CAL_LO, CAL_HI = 0xC80000, 0xC8C000

# 16-битный адрес данных -> страница. Рабочая конфигурация из кода
# инициализации. Есть и загрузочная (DPP0=0x300, DPP1=1, DPP2=2), но карты
# читаются в рабочей.
DPP = {0: 0x321, 1: 0x320, 2: 0x322, 3: 0x003}

# Функция -> (вид, байт на точку оси, байт на значение, примечание).
INTERP = {
    "FUN_c16142": ("1D", 2, 1, "ось u16, данные u8"),
    "FUN_c16552": ("1D", 2, 2, "ось u16, данные u16"),
    "FUN_c35794": ("1D", 1, 1, "ось u8, данные u8"),
    "FUN_c165c4": ("1D", 1, 2, "ось u8, данные u16"),
    "FUN_c1fa64": ("1D", 1, 1, "ось u8, данные u8, сравнение знаковое"),
    "FUN_c1642c": ("2D", 2, 1, "оси u16, данные u8"),
}

# Значения, которые выглядят как указатель, но являются пределами насыщения
# int16 или нулём. ИЗМЕРЕНО: единственный отказ при разборе 1D-дескрипторов
# (15 из 16) -- константа 0x4000.
BOGUS = {0x7FFF, 0x8000, 0x4000, 0xBFFF, 0x0000}

# Назначения, которые удалось обосновать. Только то, что записано в
# docs/I444GI04.md с доводами; всё остальное остаётся без имени. Ключ --
# файловый адрес данных.
#
# Уровни -- из src/opencalib/trust.py: experimental = форма и единицы
# говорят в пользу назначения, но код потребителя не разобран и с логом
# не сопоставлено.
PURPOSE = {
    "I444GI04": {
        0x8505E: ("Целевые обороты ХХ от температуры ОЖ, вариант 1", "об/мин", "experimental"),
        0x85152: ("Целевые обороты ХХ от температуры ОЖ, вариант 2", "об/мин", "experimental"),
        0x898CA: ("Обогащение на прогреве (предположительно)", "", "experimental"),
    },
}

# Оси, единицы которых установлены. Обороты узнаются по виду ряда надёжно;
# температура -- по смещению -40, совпавшему с формулой вентилятора из
# разметки (байт = °C + 40).
AXIS_UNIT = {
    "I444GI04": {
        0x84730: "об/мин",
        0x85142: "°C+40",
    },
}


def m16(a16: int) -> int:
    """16-битный адрес из кода -> физический."""
    return (DPP[(a16 >> 14) & 3] << 14) | (a16 & 0x3FFF)


def fo(phys: int) -> int:
    return phys - FLASH


def inzone(phys: int) -> bool:
    return CAL_LO <= phys < CAL_HI


def rd(d: bytes, phys: int, width: int, n: int):
    o = fo(phys)
    if o < 0 or o + width * n > len(d):
        return None
    if width == 1:
        return list(d[o:o + n])
    return list(struct.unpack_from("<%dH" % n, d, o))


def looks_rpm(v) -> bool:
    """
    Ось похожа на обороты: монотонна, начинается не выше ХХ, доходит до
    рабочих оборотов. Это подсказка, а не вывод: ось нагрузки 180..2700
    проходила более мягкий вариант этой проверки и подписывалась оборотами.
    """
    return (bool(v) and len(v) >= 5 and v == sorted(v)
            and min(v) <= 1000 and 4500 <= max(v) <= 8500)


def axis(d, phys, width, n, units):
    v = rd(d, phys, width, n)
    out = {"addr": fo(phys), "n": n, "dtype": f"u{width * 8}",
           "unit": units.get(fo(phys), ""), "stock": v}
    if not out["unit"] and looks_rpm(v):
        out["unit_guess"] = "об/мин"
    return out


def parse(d, desc_phys, kind, aw, dw, units):
    o = fo(desc_phys)
    if kind == "1D":
        # +0 u8 число точек | +2 u16 указатель оси | +4 u16 указатель данных
        if o < 0 or o + 6 > len(d):
            return None
        n = d[o]
        ax = m16(struct.unpack_from("<H", d, o + 2)[0])
        da = m16(struct.unpack_from("<H", d, o + 4)[0])
        if not (2 <= n <= 48 and inzone(ax) and inzone(da)):
            return None
        return {"kind": "1D", "desc": o, "data": fo(da), "dtype": f"u{dw * 8}",
                "shape": [n], "x": axis(d, ax, aw, n, units),
                "stock": rd(d, da, dw, n)}
    # 2D: +0 u8 nX | +2 u16 ось X | +4 u8 шаг строки = nY | +6 u16 ось Y | +8 u16 данные
    if o < 0 or o + 10 > len(d):
        return None
    nx, ny = d[o], d[o + 4]
    ax = m16(struct.unpack_from("<H", d, o + 2)[0])
    ay = m16(struct.unpack_from("<H", d, o + 6)[0])
    da = m16(struct.unpack_from("<H", d, o + 8)[0])
    if not (2 <= nx <= 32 and 2 <= ny <= 32 and inzone(ax) and inzone(ay) and inzone(da)):
        return None
    return {"kind": "2D", "desc": o, "data": fo(da), "dtype": f"u{dw * 8}",
            "shape": [nx, ny], "x": axis(d, ax, aw, nx, units),
            "y": axis(d, ay, aw, ny, units), "stock": rd(d, da, dw, nx * ny)}


def main() -> int:
    if "-h" in sys.argv or "--help" in sys.argv:
        print(__doc__)
        return 1
    img = sys.argv[1] if len(sys.argv) > 1 else "images/I444GI04_stock.bin"
    sites_path = sys.argv[2] if len(sys.argv) > 2 else "data/re/I444GI04/callsites.csv"
    dst = sys.argv[3] if len(sys.argv) > 3 else "data/maps/I444GI04.json"
    sw = "I444GI04"

    with open(img, "rb") as f:
        d = f.read()
    units = AXIS_UNIT.get(sw, {})
    names = PURPOSE.get(sw, {})

    maps = {}
    calls = {}
    with open(sites_path, encoding="utf-8") as f:
        sites = list(csv.DictReader(f))
    for r in sites:
        callee = r["callee"]
        if callee not in INTERP:
            continue
        a16 = int(r["ptr_a16"], 16)
        if a16 in BOGUS:
            continue
        kind, aw, dw, note = INTERP[callee]
        m = parse(d, m16(a16), kind, aw, dw, units)
        if not m:
            continue
        key = (m["kind"], m["data"], tuple(m["shape"]))
        calls.setdefault(key, set()).add(r["from"])
        if key in maps:
            continue
        m["interp"] = callee
        m["interp_note"] = note
        name, unit, ptrust = names.get(m["data"], (None, "", "unknown"))
        m["name"] = name
        m["unit"] = unit
        # Структура -- из дескриптора, на который ссылается код, и сверена с
        # заводским образом: это уровень verified. Назначение -- отдельно.
        m["trust"] = "verified"
        m["purpose_trust"] = ptrust
        maps[key] = m

    for key, m in maps.items():
        m["callers"] = sorted(calls[key])

    def size(m):
        return m["shape"][0] * (m["shape"][1] if m["kind"] == "2D" else 1)

    out = sorted(maps.values(), key=lambda m: (m["kind"] != "2D", -size(m), m["data"]))
    meta = {
        "sw": sw,
        "image_sha256": hashlib.sha256(d).hexdigest(),
        "source": "площадки вызова интерполяторов, " + os.path.basename(sites_path),
        "index": "2D: значение[ix * nY + iy] -- строка по X, столбец по Y; "
                 "края зажимаются, экстраполяции нет",
        "dpp": {f"DPP{k}": hex(v) for k, v in DPP.items()},
        "count_2d": sum(1 for m in out if m["kind"] == "2D"),
        "count_1d": sum(1 for m in out if m["kind"] == "1D"),
        "complete": False,
        "note": "структура подтверждена кодом; назначение -- purpose_trust",
    }
    os.makedirs(os.path.dirname(dst) or ".", exist_ok=True)
    with open(dst, "w", encoding="utf-8") as f:
        json.dump({"_meta": meta, "maps": out}, f, ensure_ascii=False, indent=1)
    print(f"2D: {meta['count_2d']}   1D: {meta['count_1d']}   с назначением: "
          f"{sum(1 for m in out if m['name'])}")
    print(f"записано: {dst}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
