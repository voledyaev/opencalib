"""Каталог калибровочных карт из площадок вызова интерполяторов.

Собирает data/maps/<ПО>.json: адрес, размерность, оси и разрядность каждой
карты, которую код прошивки передаёт в функцию интерполяции. Ничего не
угадывается по виду байтов -- всё выводится из кода:

  - раскладка DPP найдена в коде инициализации (0xC0221E-0xC02398),
    шаблон MOV DPPn,#data16 = E6 0n lo hi;
  - функции интерполяции и разрядность их данных -- по дизассемблеру
    (movb -> u8, mov -> u16);
  - передача R12 проверена на заводском образе и в Ghidra
    (tools/ghidra/AuditI444InterpolatorCalls.java). Выгрузка
    data/re/<ПО>/callsites.csv содержит и лишние указатели.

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
import re
import struct
import sys

import audit_i444gi04_coolant_axes as coolant
import audit_i444gi04_signed_curves as signed
from audit_i444gi04_four_grids import derive_four_grids
from audit_i444gi04_grid_selection import check_catalog_overlaps, derive_correction_grids
from audit_i444gi04_warm_gains import warm_grid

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

# Температурный вход определяется ниже по всем вызовам каждой карты.
AXIS_UNIT = {
    "I444GI04": {
        0x84730: "об/мин",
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
    return list(struct.unpack_from(f"<{n}H", d, o))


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
        if not (2 <= n <= 70 and inzone(ax) and inzone(da)):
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


def call_guard(d, start, pc):
    return {"addr": start, "size": pc + 4 - start,
            "sha256": hashlib.sha256(d[start:pc + 4]).hexdigest()}


def binding(d, pc, op, callee):
    if d[op:op + 2] != b"\xe6\xfc":
        raise ValueError(f"нет загрузки R12 для {FLASH + pc:#x}")
    desc = fo(m16(struct.unpack_from("<H", d, op + 2)[0]))
    return pc, desc, callee, call_guard(d, op, pc)


def bindings(d, sites):
    # FindInterpolator retains nearby immediates, including arguments of
    # previous calls. Only use decoded R12 loads on the reviewed program.
    if hashlib.sha256(d).hexdigest() != coolant.FACTORY:
        raise ValueError("для привязки вызовов требуется заводской I444GI04")
    exported = {(int(r["from"], 16) - FLASH, r["callee"], fo(m16(int(r["ptr_a16"], 16))))
                for r in sites if r["callee"] in INTERP}
    calls = {}
    for helper in INTERP:
        target = int(helper[4:], 16)
        pattern = bytes((0xda, target >> 16)) + struct.pack("<H", target & 65535)
        for match in re.finditer(re.escape(pattern), d[:0x70000]):
            if not match.start() % 2:
                calls[match.start()] = helper
    if len(calls) != 282:
        raise ValueError("изменился набор прямых вызовов")
    for pc, callee in sorted(calls.items()):
        if pc == 0x34248:  # C010/C01C on DPP3, outside calibration flash.
            continue
        if pc == 0x15526:
            # C1551C forwards R12. Protect both incoming CALLS and the wrapper.
            for caller in (0x1550A, 0x1574C):
                yield binding(d, caller, caller - 4, callee)
            continue
        op = (0x16ADE if pc == 0x16B04 else
              next(o for o in range(pc - 4, pc - 26, -2) if d[o:o + 2] == b"\xe6\xfc"))
        row = binding(d, pc, op, callee)
        if pc not in (0x43B18, 0x16B04) and (pc, callee, row[1]) not in exported:
            raise ValueError(f"в выгрузке нет аргумента R12 для {FLASH + pc:#x}")
        yield row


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
    for pc, desc, callee, guard in bindings(d, sites):
        kind, aw, dw, note = INTERP[callee]
        m = parse(d, FLASH + desc, kind, aw, dw, units)
        if not m:
            raise ValueError(f"не разобран дескриптор {desc:#x}")
        key = m["data"]
        calls.setdefault(key, []).append((pc, desc, guard))
        if key in maps:
            prev = maps[key]
            size = 10 if kind == "2D" else 6
            if prev["interp"] != callee or d[desc:desc + size] != d[prev["desc"]:prev["desc"] + size]:
                raise ValueError(f"разные привязки карты {key:#x}")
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
        m["callers"] = [f"0x{FLASH + pc:06X}" for pc, _, _ in calls[key]]
        m["caller_descriptors"] = [desc for _, desc, _ in calls[key]]
        m["code_guards"] = [guard for _, _, guard in calls[key]]
        if key == 0x851F7:
            m["code_guards"].append(call_guard(d, 0x1551C, 0x15526))

    long_curve = maps.pop(0x899DA)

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
    result = {"_meta": meta, "maps": out}
    if meta["image_sha256"] == coolant.FACTORY:
        curves = coolant.audit(d, {"_meta": meta, "maps": out})
        by_data = {row["data"]: row["descriptors"] for row in curves}
        for m in out:
            if m["data"] in by_data:
                m["coolant_descriptors"] = by_data[m["data"]]
        # Code (including all callers), ADC descriptor, 33 u16 breakpoints and
        # 33 u8 outputs. The vehicle-specific fields at 0x70000 are independent.
        meta["coolant_guards"] = [
            {"addr": start, "size": size, "sha256": hashlib.sha256(d[start:start + size]).hexdigest()}
            for start, size in ((0, 0x70000), (0x824C8, 6), (0x852CE, 99))
        ]
        factory_maps = []
        for row in derive_four_grids(d):
            sites = row.pop("sites")
            for axis_name, count in zip(("x", "y"), row["shape"]):
                row[axis_name]["n"] = count
            factory_maps.append({
                **row, "kind": "2D", "descriptor_format": "factory_m74_signed_grid",
                "read_only": True, "expected_image_sha256": coolant.FACTORY,
                "desc": sites[0]["descriptor"], "interp": "FUN_c16022",
                "callers": [f"0x{site['call']:06X}" for site in sites],
                "caller_descriptors": [site["descriptor"] for site in sites],
                # docs/re/i444gi04_four_grids.md: установлен путь до четырёх
                # аппаратных событий. Привязка к искре остаётся гипотезой.
                "name": f"Расчёт фазы события · 0x{row['data']:05X}",
                "unit": "", "trust": "verified", "purpose_trust": "experimental",
            })
        factor, term = derive_correction_grids(d)
        # Множитель 0x8A370 уже описан основным каталогом. Не создаём второй
        # экземпляр с другим режимом доступа к тем же данным.
        if not any(m["data"] == factor["data"] and m["stock"] == factor["stock"] for m in out):
            raise ValueError("не найден множитель поправки фазы")
        sites = term.pop("sites")
        term["x"]["n"], term["y"]["n"] = term["shape"]
        term.update(kind="2D", desc=sites[0]["descriptor"], interp="FUN_c162ce",
                    callers=[f"0x{site['call']:06X}" for site in sites],
                    caller_descriptors=[site["descriptor"] for site in sites])
        result["factory_maps"] = factory_maps
        for row in (term, warm_grid(d)):
            check_catalog_overlaps([row], result)
            if any(m["data"] == row["data"] for m in out + factory_maps):
                raise ValueError("повторная привязка заводской таблицы")
            factory_maps.append({
                **row, "descriptor_format": "factory_m74_aux_grid",
                "read_only": True, "expected_image_sha256": coolant.FACTORY,
                "name": None, "unit": "", "trust": "verified", "purpose_trust": "experimental",
            })
        meta["count_factory_2d"] = len(factory_maps)
        extra = signed.reviewed_curves(d)
        extra[long_curve["data"]] = long_curve
        signed.check_overlaps(extra, out + factory_maps)
        for _, row in sorted(extra.items()):
            factory_maps.append({
                **row, "descriptor_format": "factory_m74_word_curve",
                "read_only": True, "expected_image_sha256": coolant.FACTORY,
                "name": None, "unit": "", "trust": "verified", "purpose_trust": "unknown",
            })
        meta["count_factory_1d"] = len(extra)
    os.makedirs(os.path.dirname(dst) or ".", exist_ok=True)
    with open(dst, "w", encoding="utf-8") as f:
        json.dump(result, f, ensure_ascii=False, indent=1)
    print(f"2D: {meta['count_2d']}   1D: {meta['count_1d']}   с назначением: "
          f"{sum(1 for m in out if m['name'])}")
    if result.get("factory_maps"):
        print(f"Дополнительно на точном заводском образе: {meta['count_factory_2d']} карт 2D, {meta['count_factory_1d']} кривых")
    print(f"записано: {dst}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
