"""
Проверка разметки на реальных стоковых прошивках.

Два независимых критерия:

1. СВЕРКА СТОКОВЫХ ЗНАЧЕНИЙ. В базе для каждой функции есть пара
   «Index_X» (адреса) и «X_Stok» (что должно там лежать в стоке).
   Если разметка составлена под эту прошивку, значения обязаны совпасть
   с фактическими байтами файла. На I444GI04 это дало 256/256.

2. КОНТРОЛЬНАЯ СУММА. Алгоритм общий (см. tools/checksum.py), но
   параметры cnt и позиции CRC у каждого ЭБУ свои -- берутся из базы.

Сами стоковые образы в репозитории не хранятся. Чтобы повторная сверка была привязана к конкретным
файлам, в результат пишется SHA-256 каждого образа.

Использование:
    uv run python tools/verify_markup.py <папка_с_bin> [--json результат.json]
    uv run python tools/verify_markup.py <папка_с_bin> --merge

--merge записывает результат в поле verified исходника
data/source/markup_source.json; после этого базу пересобирает
tools/build_db.py.
"""

import hashlib
import json
import os
import struct
import sys

from opencalib import checksum

DB = "data/source/markup_source.json"

# Пары «адреса -> ожидаемые стоковые значения».
# stride -- сколько адресов из Index_* приходится на одно значение:
#   1 -- побайтово, адрес к значению один к одному
#   2 -- значение u16 занимает два соседних адреса (младший, старший)
# fmt -- как хранятся ожидаемые значения в самой базе:
#   "raw"    -- как есть (числа)
#   "double" -- массив байт, который надо читать как float64
PAIRS = [
    ("Index_DK1", "DK1_stok", 1, "raw"),
    ("Index_DK2", "DK2_Stok", 1, "raw"),
    ("Index_MS", "MS_Stok", 1, "raw"),
    ("index_ADS", "ADS_On", 1, "raw"),
    ("Index_DZ", "DZ_Stok", 2, "raw"),
    ("Index_ADC_DZ", "ADC_DZ", 2, "double"),
]


def val(entry, field):
    """Достаёт данные из формата ['тип', значение]."""
    v = entry.get(field)
    if not isinstance(v, list) or len(v) != 2:
        return None
    return v[1]


def calc_csum(data, cnt, pos, const=(0, 0)):
    """
    Расчёт из пакета, а не своя копия: сверка обязана проверять ровно тот
    алгоритм, которым инструмент потом пишет сумму в образ.

    const -- версионные добавки к Hi и Lo (поле CRC_offset в базе).
    У I444GI04 они нулевые, поэтому долго были незаметны, но у части
    ЭБУ ненулевые: без них Hi сходится, а Lo расходится ровно на константу.
    """
    return checksum.calc(data, checksum.Params(cnt, pos, const))


def ident(data):
    """ASCII-строки идентификационного блока."""
    out, cur, start = [], bytearray(), None
    lo = 0x8A000 if len(data) > 0x8A100 else max(0, len(data) - 0x6000)
    for i in range(lo, min(lo + 0x400, len(data))):
        b = data[i]
        if 0x20 <= b < 0x7F:
            if start is None:
                start = i
            cur.append(b)
        else:
            if len(cur) >= 5:
                out.append(cur.decode("ascii", "replace"))
            cur, start = bytearray(), None
    return out


def verify_one(path, entry):
    data = open(path, "rb").read()
    res = {"file": os.path.basename(path), "size": len(data),
           "sha256": hashlib.sha256(data).hexdigest(),
           "checks": {}, "total_ok": 0, "total": 0, "oob": 0}

    for idx_f, stok_f, stride, fmt in PAIRS:
        idxs = val(entry, idx_f)
        stok = val(entry, stok_f)
        if not idxs or not stok:
            continue
        if fmt == "double":
            raw = bytes(stok)
            if len(raw) < 8:
                continue
            stok = [int(x) for x in struct.unpack("<%dd" % (len(raw) // 8), raw)]
        ok = bad = oob = 0
        n = len(idxs) // stride
        for j in range(n):
            if j >= len(stok):
                break
            ad = idxs[j * stride]
            if ad + stride > len(data):
                oob += 1
                continue
            actual = data[ad] if stride == 1 else struct.unpack_from("<H", data, ad)[0]
            if actual == stok[j]:
                ok += 1
            else:
                bad += 1
        res["checks"][idx_f] = {"ok": ok, "bad": bad, "oob": oob}
        res["total_ok"] += ok
        res["total"] += ok + bad
        res["oob"] += oob

    # контрольная сумма
    cnt = val(entry, "cnt")
    pos = val(entry, "CRC")
    off = val(entry, "CRC_offset") or [0, 0]
    # в базе константы лежат как беззнаковые i32, приводим к знаковым
    const = tuple(((x - 0x100000000) if x > 0x7FFFFFFF else x) for x in off[:2])
    if isinstance(cnt, int) and isinstance(pos, list) and len(pos) == 4:
        if cnt <= len(data) and max(pos) < len(data):
            hi, lo = calc_csum(data, cnt, pos, const)
            exp = (hi, lo, (0xFF - hi) & 0xFF, (0xFF - lo) & 0xFF)
            cur = tuple(data[p] for p in pos)
            res["csum"] = "ok" if cur == exp else "mismatch"
            res["csum_calc"] = " ".join(f"{v:02X}" for v in exp)
            res["csum_file"] = " ".join(f"{v:02X}" for v in cur)
        else:
            res["csum"] = "параметры вне файла"
    else:
        res["csum"] = "нет параметров"

    res["ident"] = ident(data)
    return res


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 1
    folder = sys.argv[1]
    db = json.load(open(DB, encoding="utf-8"))
    out = {}

    files = sorted(f for f in os.listdir(folder) if f.lower().endswith(".bin"))
    print(f"{'прошивка':<12} {'размер':>8} {'сверка':>12} {'КС':>10}  модель")
    print("-" * 78)

    for fn in files:
        fid = fn[:-4]
        entry = db.get("ECU" + fid)
        if not entry:
            print(f"{fid:<12} {'':>8} {'нет класса':>12}")
            continue
        r = verify_one(os.path.join(folder, fn), entry)
        out[fid] = r
        sv = f"{r['total_ok']}/{r['total']}"
        if r["oob"]:
            sv += f" (+{r['oob']}вне)"
        model = next((s for s in r["ident"] if any(
            c in s for c in ("GRANTA", "KALINA", "SAMARA", "PRIORA", "NIVA", "21214",
                             "DATSUN", "LARGUS", "4X4"))), "")
        print(f"{fid:<12} {r['size']:>8} {sv:>12} {r.get('csum','-'):>10}  {model[:34]}")

    if "--merge" in sys.argv:
        for fid, r in out.items():
            db["ECU" + fid]["verified"] = {
                "file": r["file"], "size": r["size"], "sha256": r["sha256"],
                "markup": f"{r['total_ok']}/{r['total']}",
                "markup_full": bool(r["total"]) and r["total_ok"] == r["total"],
                "checksum": r.get("csum"),
            }
        json.dump(db, open(DB, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
        print(f"\nрезультат записан в {DB}; пересоберите базу: tools/build_db.py")

    if "--json" in sys.argv:
        p = sys.argv[sys.argv.index("--json") + 1]
        json.dump(out, open(p, "w"), ensure_ascii=False, indent=1)
        print(f"\nзаписано: {p}")

    full = sum(1 for r in out.values() if r["total"] and r["total_ok"] == r["total"])
    csok = sum(1 for r in out.values() if r.get("csum") == "ok")
    print()
    print(f"проверено прошивок      : {len(out)}")
    print(f"разметка сошлась полностью: {full}")
    print(f"КС сошлась              : {csok}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
