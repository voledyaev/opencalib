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
from functools import lru_cache
from pathlib import Path
from opencalib.checksum_b120 import PROFILES as WORD_PROFILES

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


ROOT = Path(__file__).resolve().parents[1]


@lru_cache(maxsize=1)
def scalar_contracts():
    """Fail closed on absent/mixed per-profile native proof, not inferred ECU names."""
    folder = ROOT / "data/re/797_scalar_groups"
    manifest = json.loads((folder / "scalar_manifest.json").read_text())
    checksum_manifest = json.loads((ROOT / "data/re/797_groups/guardmanifest_all.json").read_text())
    canonical = {p["software"]: p for p in checksum_manifest["profiles"]}
    profiles = {p["software"]: p for p in manifest["profiles"]}
    def require(condition, why):
        if not condition:
            raise ValueError("797 scalar proof: " + why)
    require(len(profiles) == len(manifest["profiles"]) == 42 and set(profiles) == set(WORD_PROFILES), "canonical scope differs")
    require(len(manifest["groups"]) == 13, "native group scope differs")
    grouped = [sw for group in manifest["groups"] for sw in group["members"]]
    require(len(grouped) == len(set(grouped)) == 42 and set(grouped) == set(profiles), "group ownership differs")
    total = 0
    for group in manifest["groups"]:
        representative = group["representative"]
        require(representative in group["members"], "representative is not its group member")
        rep = profiles[representative]
        native = json.loads((folder / (representative + "_native.json")).read_text())
        counts = native["case_counts"]
        require(counts["counter"] == 48 and counts["aliases"] == 4 and counts["selected"] in (64, 68)
                and counts["hysteresis"] > 0 and counts["total"] == sum(counts[k] for k in ("hysteresis", "counter", "selected", "aliases")), "native case counts differ")
        total += counts["total"]
        result = (f"RESULT cases={counts['total']} fan={counts['hysteresis']} counter={counts['counter']} "
                  f"selected={counts['selected']} aliases={counts['aliases']} PASS")
        require(result in native["observations"] and not native["hardware_verified"]
                and not native["enclosing_caller_executed"] and not native["runtime_DPP_context_verified"], "native evidence scope differs")
        require(native["software"] == representative and native["source_sha256"] == rep["source_sha256"], "native reference identity differs")
        for sw in group["members"]:
            row = profiles[sw]
            require(row["source_sha256"] == canonical[sw]["source_sha256"]
                    and row["stock_checksum_status"] == canonical[sw]["stock_checksum_status"], "factory reference differs: " + sw)
            require(row["native_representative"] == representative and row["native_evidence"] == representative + "_native.json"
                    and row["full_consumer_slice_bytes_equal_native_representative"] and not row["problems"], "unproven own group: " + sw)
            require(row["code_guard"]["start"] == 0 and row["code_guard"]["end_exclusive"] == 0xB0000
                    and len(row["code_guard"]["sha256"]) == 64, "own code guard differs: " + sw)
            blocks = row["blocks"]
            require(set(blocks) == {"hysteresis0", "hysteresis1", "counter", "selected"}, "consumer scope differs: " + sw)
            for role, size in (("hysteresis0", 46), ("hysteresis1", 44), ("counter", 48), ("selected", 58)):
                block, measured = blocks[role], native["measured"][role]
                require(block["end_exclusive"] - block["entry"] == size
                        and block["entry"] == measured["start"] and block["end_exclusive"] == measured["end_exclusive"]
                        and block["sha256"] == measured["sha256"] == rep["blocks"][role]["sha256"]
                        and block["decoded"] == rep["blocks"][role]["decoded"], "own complete consumer differs: " + sw + "/" + role)
            h0, h1, c, selected = (blocks[k] for k in ("hysteresis0", "hysteresis1", "counter", "selected"))
            a, b, cd, sd = (block["decoded"] for block in (h0, h1, c, selected))
            helper = native["measured"]["helper"]
            require(sd["helper"] == helper["start"] and sd["helper_end"] == helper["end_exclusive"]
                    and sd["helper_end"] - sd["helper"] == 14 and sd["helper_sha256"] == helper["sha256"]
                    and helper["returns"] == 2, "full arithmetic helper differs: " + sw)
            invocation = [h0["entry"], h1["entry"], c["entry"], selected["entry"], sd["helper"], sd["mode0"], sd["mode1"], cd["limit"], sd["addend"], sd["source_logical"], a["source_logical"], a["output_logical"], b["output_logical"], cd["counter_logical"], sd["mode_logical"], sd["output_logical"], sd["reset_logical"], sd["flag_word"], sd["request_bit"], sd["also_set_bit"], sd["above_target"], a["off"], a["on"], b["off"], b["on"]]
            require(invocation == native["invocation_parameters"], "native invocation parameters differ: " + sw)
            require(a["source_logical"] == b["source_logical"] and cd["source_logical"] == sd["source_logical"]
                    and cd["flags_logical"] == sd["mode_logical"] and cd["threshold"] == sd["mode1"], "own shared inputs differ: " + sw)
            expected_fuel = [sd["mode0"], sd["mode1"]]
            expected_vent = [a["off"], a["on"], b["off"], b["on"]]
            require(row["fuel_words"] == expected_fuel and row["vent_slots"] == expected_vent, "decoded slot roles differ: " + sw)
            require([r["slot"] for r in row["fuel_slot_roles"]] == [0, 1]
                    and [r["role"] for r in row["fuel_slot_roles"]] == ["mode0", "mode1"]
                    and [r["address"] for r in row["fuel_slot_roles"]] == expected_fuel
                    and all(r["width"] == "u16le" for r in row["fuel_slot_roles"]), "word slot indices differ: " + sw)
            require([r["slot"] for r in row["vent_slot_roles"]] == list(range(4))
                    and [r["role"] for r in row["vent_slot_roles"]] == ["off1", "on1", "off2", "on2"]
                    and [r["address"] for r in row["vent_slot_roles"]] == expected_vent
                    and all(r["width"] == "u8" for r in row["vent_slot_roles"]), "byte slot indices differ: " + sw)
            require(all(0xB0000 <= a < 0xD0000 for a in expected_vent) and all(0xB0000 <= a and a+2 <= 0xD0000 for a in expected_fuel), "scalar overlaps guarded code: " + sw)
            require(row["source_vent_slot_order"] == expected_vent and len(row["source_fuel_byte_order"]) == 4
                    and [min(row["source_fuel_byte_order"][i:i+2]) for i in (0, 2)] == expected_fuel
                    and all(sorted(row["source_fuel_byte_order"][i:i+2]) == [address, address+1] for i, address in zip((0, 2), expected_fuel)), "source slot order differs: " + sw)
            require(row["stock_hysteresis_ordered"] and all(row["vent_values"][i] <= row["vent_values"][i+1] for i in (0, 2)), "stock threshold order differs: " + sw)
    require(total == manifest["native_case_count"] == 6268, "native totals differ")
    return profiles


def scalar_contract(sw, field, addresses):
    row = scalar_contracts()[sw]
    expected = row["source_fuel_byte_order"] if field == "Ind_FuelOff" else row["source_vent_slot_order"]
    if addresses != expected:
        raise ValueError("797 scalar proof: source addresses/order differ: " + sw + "/" + field)
    return row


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

    # The legacy label does not establish ME17.9.7 or a TriCore processor.
    # Several IDs are catalogued as M7.9.7(+); use audited checksum profiles.
    if ecu_type == "797+" and out["id"] not in WORD_PROFILES:
        out["unsupported"] = "797+: профиль КС этой версии не поддержан; точное семейство требует сверки по образу"
    elif out["id"] in WORD_PROFILES:
        out["checksum_profile"] = out["id"] + ": 48 блоков, только при совпадении кода и границ"

    ver = src.get("verified") or {}
    identity = ver.get("identity") or {}
    if identity.get("canonical") and identity.get("canonical") != out["id"]:
        out["alias_of"] = identity["canonical"]
        out["unsupported"] = ("самостоятельный ID не подтверждён; образ опознаётся как "
                              + identity["canonical"])
    coverage = ver.get("coverage")
    legacy = coverage is None
    checksum_ok = ver.get("checksum") == "ok"

    def field_checked(field):
        if legacy:
            return bool(ver.get("markup_full")) and checksum_ok
        proof = coverage.get(field, {}) if isinstance(coverage, dict) else {}
        return (checksum_ok and ver.get("identity", {}).get("matched") is True
                and proof.get("complete") is True)

    exposed = [fields[0] for fields in FUNCTIONS.values() if unwrap(src.get(fields[0]))]
    exposed += [field for field in SCALARS if unwrap(src.get(field))]
    checked = (bool(ver.get("markup_full")) and checksum_ok if legacy else
               bool(exposed) and all(field_checked(field) for field in exposed))
    out["trust"] = {
        "checked": checked,
        "against": ver.get("file"),
        "markup": ver.get("markup"),
        "checksum": ver.get("checksum"),
        "source": "заводской образ" if ver.get("file") else None,
    }

    if not legacy:
        out["trust"]["scope"] = "field_coverage"
        out["trust"]["checked_fields"] = [field for field in exposed if field_checked(field)]
        out["trust"]["partial"] = bool(out["trust"]["checked_fields"]) and not checked
        out["trust"]["identity"] = ver.get("identity")

    sw = out["id"]
    if sw in WORD_PROFILES:
        for field in SCALARS:
            scalar_contract(sw, field, unwrap(src.get(field)))

    def level(name: str) -> str:
        if (sw, name) in INDEPENDENTLY_CONFIRMED:
            return "verified"
        field = FUNCTIONS[name][0] if name in FUNCTIONS else name
        return "checked" if field_checked(field) else "unverified"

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
        if (not legacy and ver.get("identity", {}).get("matched") is True
                and ver.get("checksum") in ("ok", "mismatch")):
            proof = coverage.get(i_field, {})
            if proof.get("bad") or proof.get("oob"):
                details = []
                for mismatch in proof.get("mismatches", [])[:5]:
                    a, expected, actual = mismatch["address"], mismatch["expected"], mismatch["actual"]
                    details.append(f"0x{a:X}: ожидается {expected}, в эталоне {actual}")
                funcs[key]["error"] = (
                    "исходная разметка не сошлась с проверенным эталоном: "
                    + ("; ".join(details) or f"несовпадений {proof.get('bad', 0)}, вне образа {proof.get('oob', 0)}")
                )
        if sw in {p + "303" + s for p in "IA" for s in ("CD04", "CE05", "CF06")} and key == "dk1":
            funcs[key]["note"] = (
                "Полный набор подавляет проверенную функцию разрешения при стабильных "
                "входах. Полное отключение ДК1 на ЭБУ не подтверждено; "
                "побайтовая сверка и исполнение этой функции не заменяют стенд."
            )
        if sw in {p + "303" + s for p in "IA" for s in ("CD04", "CE05", "CF06")} and key == "adsorber":
            funcs[key]["note"] = (
                "Таблица обнулена не полностью: 0x65FBC остаётся 21; "
                "назначение отдельной правки 0x85FBC не установлено. "
                "Найденный общий выключатель действует, полный эффект набора не подтверждён."
            )
        if sw in ("I428RF09", "I429RF02") and key == "dk1":
            # Ghidra proves 0x71971 belongs to an interpolator axis, not its
            # output table. The original recipe makes the axis nonmonotonic.
            # Keep evidence intact, but do not offer a known-invalid recipe.
            funcs[key]["trust"] = "experimental"
            funcs[key]["error"] = (
                "набор нарушает возрастание оси 0x7196F правкой 0x71971: "
                "9,25,41 становится 9,25,0; требуется пересмотр набора"
            )
    out["functions"] = funcs

    scal = {}
    for field, (title, unit, formula) in SCALARS.items():
        v = unwrap(src.get(field))
        if v:
            scal[field] = {"title": title, "unit": unit, "formula": formula,
                           "addr": v, "trust": level(field)}
            if ecu_type == "797+":
                scal[field].update(unit="ед. кода", raw_units=True,
                                   formula="u8" if field == "Ind_Vent" else "raw",
                                   title="Байтовые пороги из разметки" if field == "Ind_Vent" else "Словные пороги из разметки",
                                   note="Физическое назначение и масштаб не установлены; показаны значения кода без преобразования в °C или об/мин.")
                if sw in WORD_PROFILES:
                    measured_scalar = scalar_contract(sw, field, v)
                    scal[field]["code_guards"] = [{"addr": 0, "size": 0xB0000, "sha256": measured_scalar["code_guard"]["sha256"]}]
                    scal[field]["trust"] = "experimental"
                    if field == "Ind_Vent":
                        scal[field].update(
                            title="Два гистерезиса",
                            ordered_pairs=[[0, 1], [2, 3]],
                            slot_labels=["снятие флага 1", "установка флага 1", "снятие флага 2", "установка флага 2"],
                            note="Подтверждены два гистерезиса одного входа: установка строго выше верхнего порога, снятие строго ниже нижнего. Физическое назначение и масштаб не установлены. Runtime-контекст DPP вызывающего кода не доказан; проверены собственные входы и выходы при заданных DPP.")
                    else:
                        scal[field].update(
                            title="Выбираемые пороги",
                            slot_labels=["режим 0", "режим 1"],
                            note="Подтверждён выбор одного из двух порогов битом режима; это не доказанные включение/возобновление подачи. Физическое назначение и масштаб не установлены. Runtime-контекст DPP вызывающего кода не доказан; проверены собственные входы и выходы при заданных DPP.")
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
            "ecu_partial": sum(bool(e["trust"].get("partial")) for e in db.values()),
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
