"""База разметки: какие адреса что означают в конкретном ЭБУ.

Данные получены реверс-инжинирингом и приведены к единому виду
инструментом tools/build_db.py. У каждого ЭБУ есть статус доверия:

    checked = True   разметка сверена с заводским образом побайтово
                     и контрольная сумма сошлась
    checked = False  полной сверки нет; partial и доверие отдельных полей
                     показывают имеющееся частичное покрытие

Различие существенное: без него вся разметка выглядит одинаково
достоверной, и отличить проверенное от взятого на веру невозможно.
"""

from __future__ import annotations

import json
import os
import re
from typing import Dict, List, Optional

# Типовой формат ПО (I444GI04), но не все имена исторической базы ему следуют.
RE_SW_ID = re.compile(rb"[A-Z][0-9]{3}[A-Z]{2}[0-9]{2}")

_DB_CACHE: Optional[dict] = None


def db_path() -> str:
    """Путь к базе: рядом с пакетом, иначе в data/ репозитория."""
    here = os.path.dirname(os.path.abspath(__file__))
    for p in (
        os.path.join(here, "data", "markup.json"),
        os.path.join(here, "..", "..", "data", "markup.json"),
    ):
        p = os.path.normpath(p)
        if os.path.exists(p):
            return p
    raise FileNotFoundError("markup.json не найден")


def load(path: Optional[str] = None) -> dict:
    global _DB_CACHE
    if path is None and _DB_CACHE is not None:
        return _DB_CACHE
    with open(path or db_path(), encoding="utf-8") as stream:
        data = json.load(stream)
    if path is None:
        _DB_CACHE = data
    return data


def meta() -> dict:
    return load().get("_meta", {})


def get(sw_id: str) -> Optional[dict]:
    """Разметка по идентификатору ПО (I444GI04)."""
    return load().get(sw_id.upper())


def identify(data: bytes) -> List[str]:
    """
    Ищет в образе идентификаторы ПО, для которых есть разметка.

    Сканируем весь образ, а не фиксированный адрес: у разных семейств блок
    идентификации лежит по-разному, а промахнуться адресом здесь означает
    предложить пользователю разметку от чужого ЭБУ.
    """
    known = [k for k in load() if not k.startswith("_") and k.isascii()]
    if not known:
        return []
    # B1C02Q05 is a known nonstandard ID. A generic I444GI04-shaped regex
    # would advertise its database entry while never identifying its image.
    pattern = re.compile(b"|".join(re.escape(k.encode("ascii"))
                                  for k in sorted(known, key=lambda s: (-len(s), s))))
    seen = []
    for m in pattern.finditer(data):
        s = m.group().decode("ascii")
        if s not in seen:
            seen.append(s)
    return seen


def trust_description(entry: dict) -> str:
    """Общий статус не заменяет доверие к отдельному набору или параметру."""
    t = entry.get("trust", {})
    if t.get("checked"):
        return f"сверено с {t.get('against')} ({t.get('markup')}, КС {t.get('checksum')})"
    issues = []
    if (t.get("identity") or {}).get("matched") is False:
        issues.append("ID эталона не сопоставлен однозначно")
    if t.get("checksum") == "mismatch":
        issues.append("КС эталона расходится с текущим расчётом")
    if issues:
        return "; ".join(issues) + f" ({t.get('against')}); доверие не повышено"
    if t.get("partial"):
        return (f"ЧАСТИЧНО СВЕРЕНО с {t.get('against')} "
                f"({t.get('markup')}, КС {t.get('checksum')}); "
                "доверие указано у каждого набора и параметра")
    return "НЕ ПРОВЕРЕНО на реальной прошивке"


def describe(sw_id: str) -> str:
    e = get(sw_id)
    if not e:
        return f"{sw_id}: разметки нет"
    status = trust_description(e)
    return f"{sw_id}  тип {e.get('type') or '?'}  -- {status}"


def functions(sw_id: str) -> Dict[str, dict]:
    e = get(sw_id)
    return (e or {}).get("functions", {})


def params(sw_id: str) -> Dict[str, dict]:
    e = get(sw_id)
    return (e or {}).get("params", {})


# Параметры КС в разметке больше не используются: их выводит из кода образа
# opencalib.checksum.find_params (docs/CHECKSUM.md). Поле checksum в базе
# осталось как справочное, но расчёт на него не опирается.
