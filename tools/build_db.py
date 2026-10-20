"""Сборка data/markup.json из сырой выгрузки разметки.

Приводит выгрузку к формату, который читает opencalib: разворачивает пары
["тип", значение], проставляет каждому ЭБУ статус доверия и приводит
функции к единому виду «адрес -> сток -> значение для отключения».

Статус доверия здесь ключевой: он отделяет разметку, сверенную с заводским
образом побайтово, от той, что пока принята на веру.

    uv run python tools/build_db.py [сырая_выгрузка.json] [data/markup.json]

Исходник по умолчанию -- data/source/markup_source.json с результатами
сверки tools/verify_markup.py. Других копий исходника нет, поэтому база
воспроизводится только из него. Пересборка из него даёт
data/markup.json байт в байт.
"""

from __future__ import annotations

import json
import sys

# Функции: как поле называется в выгрузке -> (адреса, сток, отключить, подпись)
FUNCTIONS = {
    "dk2": ("Index_DK2", "DK2_Stok", "DK2_Off", "Задняя лямбда (ДК2) и катализатор"),
    "dk1": ("Index_DK1", "DK1_stok", "DK1_Off", "Передняя лямбда (ДК1)"),
    "misfire": ("Index_MS", "MS_Stok", "MS_Off", "Пропуски воспламенения"),
    "adsorber": ("index_ADS", "ADS_On", "ADS_Off", "Адсорбер"),
}

# Одиночные параметры: поле -> (подпись, единицы, формула)
SCALARS = {
    "Ind_FuelOff": ("Отсечка топливоподачи", "об/мин", "raw"),
    "Ind_Vent": ("Вентилятор охлаждения", "°C", "minus40"),
}

# Что подтверждено НЕЗАВИСИМО -- собственным разбором прошивки, а не только
# сверкой значений с образом. Ключ: (идентификатор ПО, функция или параметр).
#
# Разница существенная. Сверка со стоком говорит «эти байты действительно
# лежат по этим адресам»; независимое подтверждение говорит «мы сами нашли,
# что этот адрес делает». Для I444GI04 разбор прошивки дал те же адреса
# окна оборотов ДК2, маски мониторов и отсечки, что и разметка.
INDEPENDENTLY_CONFIRMED = {
    ("I444GI04", "dk2"),
    ("I444GI04", "Ind_FuelOff"),
}


# Группы адресов, назначение которых мы НЕ установили.
#
# В исходной разметке они привязаны к галочкам чужого интерфейса, но пары
# «сток -> отключить» у них нет, и разбором прошивки мы их не подтверждали.
# Кладём как сырые адреса с уровнем unknown: посмотреть значения можно,
# править -- только осознанно и с --force.
RAW_GROUPS = {
    "immo": ("Index_Immo", "Иммобилайзер"),
    "brake": ("Ind_Break", "Датчик тормоза"),
    "clutch": ("Ind_Clutch", "Датчик сцепления"),
    "throttle": ("Index_DZ", "Дроссельная заслонка"),
    "throttle_adc": ("Index_ADC_DZ", "АЦП дроссельной заслонки"),
    "dnd": ("IndDND", "IndDND"),
    "pressure": ("IndexPres", "IndexPres"),
}


def unwrap(v):
    """Разворачивает ["тип", значение] в значение."""
    if isinstance(v, list) and len(v) == 2 and isinstance(v[0], str):
        return v[1]
    return v


def build_ecu(name: str, src: dict) -> dict:
    out = {"id": name.replace("ECU", "", 1)}


    ecu_type = unwrap(src.get("ECU_Type")) or ""
    out["type"] = ecu_type

    # Параметры КС из исходной разметки не переносим: расчёт выводится из кода
    # образа (opencalib.checksum.find_params), поле больше ничем не читается.

    # 797+ (Bosch ME17.9.7) -- другая платформа (TriCore, не C166); расчёт КС
    # не реализован. Помечаем явно, а не
    # показываем наравне с проверенными.
    if ecu_type == "797+":
        out["unsupported"] = "797+ (ME17.9.7): другая платформа (TriCore), КС не реализована"

    ver = src.get("verified") or {}
    checked = bool(ver.get("markup_full")) and ver.get("checksum") == "ok"
    out["trust"] = {
        "checked": checked,
        "against": ver.get("file"),
        "markup": ver.get("markup"),
        "checksum": ver.get("checksum"),
        "source": "заводской образ" if ver.get("file") else None,
    }

    sw = out["id"]

    def level(name: str) -> str:
        if (sw, name) in INDEPENDENTLY_CONFIRMED:
            return "verified"
        return "checked" if checked else "unverified"

    funcs = {}
    for key, (i_field, s_field, o_field, title) in FUNCTIONS.items():
        idx = unwrap(src.get(i_field))
        stok = unwrap(src.get(s_field))
        offv = unwrap(src.get(o_field))
        if not idx or not stok or not offv:
            continue
        # Длины обязаны совпадать: иначе пара «адрес -> значение» не выстраивается
        # и правку строить нельзя. Молча подрезать нельзя -- это чужой мотор.
        if not (len(idx) == len(stok) == len(offv)):
            funcs[key] = {"title": title, "trust": "unverified",
                          "error": f"длины не совпадают: "
                          f"{len(idx)}/{len(stok)}/{len(offv)}"}
            continue
        funcs[key] = {
            "title": title,
            "trust": level(key),
            "edits": [
                {"addr": a, "stock": s, "off": o}
                for a, s, o in zip(idx, stok, offv)
            ],
        }
    out["functions"] = funcs

    scal = {}
    for field, (title, unit, formula) in SCALARS.items():
        v = unwrap(src.get(field))
        if v:
            scal[field] = {"title": title, "unit": unit, "formula": formula,
                           "addr": v, "trust": level(field)}
    out["params"] = scal

    raw = {}
    for key, (field, title) in RAW_GROUPS.items():
        v = unwrap(src.get(field))
        if not v:
            continue
        addrs = v if isinstance(v, list) else [v]
        addrs = [a for a in addrs if isinstance(a, int)]
        if not addrs:
            continue
        raw[key] = {"title": title, "trust": "unknown", "addr": addrs}
    out["raw"] = raw

    return out


def main() -> int:
    if "-h" in sys.argv or "--help" in sys.argv:
        print(__doc__)
        return 1
    src_path = sys.argv[1] if len(sys.argv) > 1 else "data/source/markup_source.json"
    src = json.load(open(src_path, encoding="utf-8"))
    # Две копии базы: data/ (репозиторий) и src/opencalib/data/ (пакет грузит
    # именно её). Пишем в обе, иначе они расходятся, а пакет читает устаревшую.
    dst = [sys.argv[2]] if len(sys.argv) > 2 else [
        "data/markup.json", "src/opencalib/data/markup.json"]

    db = {}
    for name, raw in src.items():
        if not isinstance(raw, dict) or "_error" in raw:
            continue
        e = build_ecu(name, raw)
        db[e["id"]] = e

    checked = sum(1 for e in db.values() if e["trust"]["checked"])
    meta = {
        "_meta": {
            "source": "реверс-инжиниринг, сверено с заводскими образами",
            "ecu_total": len(db),
            "ecu_checked": checked,
            "note": "checked = разметка сверена с заводским образом и КС сошлась",
        }
    }
    for path in dst:
        with open(path, "w", encoding="utf-8") as f:
            json.dump({**meta, **db}, f, ensure_ascii=False, indent=1)

    print(f"ЭБУ в базе       : {len(db)}")
    print(f"из них проверено : {checked}")
    from collections import Counter
    c = Counter(e["type"] or "(нет)" for e in db.values())
    for t, n in c.most_common():
        print(f"   {t:<10} {n}")
    print("записано: " + ", ".join(dst))
    return 0


if __name__ == "__main__":
    sys.exit(main())
