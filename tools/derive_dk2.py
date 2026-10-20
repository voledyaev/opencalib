"""Адреса набора «ДК2 и катализатор» М74, выведенные из кода каждой прошивки.

Разметка для набора `dk2` даёт адреса без объяснений. Здесь те же
адреса находятся по коду потребителей, разобранных на I444GI04
(docs/re/dk2.md), и сверяются с разметкой.

Почему по коду, а не по значениям: адреса калибровок и RAM от версии к
версии разные, а форма кода потребителя (порядок инструкций, регистры) у
семейства одна. Поэтому сигнатура держит коды операций и регистры, а
16-битные адреса — подстановочные; найденные адреса затем переводятся в
файл по раскладке DPP самого образа.

Что выводится и почему это то самое место:

  gate     байт, бит 0 которого разрешает вызов диагностики сигнала ДК2.
           Сигнатура «movb RL1,cal; bmov r12.15,r1.0; ...; calls f» есть в
           образе дважды (ДК1 и ДК2). Какой из них ДК2, решает не порядок,
           а код: вызывающая обёртка пишет слово неисправности монитора
           (`or W,r13`), индекс монитора = (W - база)/2, и по таблицам кодов
           этого же образа у монитора должны быть P0136/P0137/P0138/P0140.
  win      окно второго контура ДК2 (FUN_c352ee у I444GI04): обороты в
           [lo, hi] и нагрузка между двумя кривыми по оборотам; нижняя
           (по смыслу — верхняя граница нагрузки) — таблица, в разметке
           0x87FDC. Таблица берётся из дескриптора, на который указывает код.
  temp     порог модели температуры (RAM 0x1AB2 у I444GI04) для того же
           контура; ищется в той же функции прямо перед окном.
  temp2    тот же порог для диагностики ДК2 (FUN_c34d02); переменная RAM
           обязана совпасть с найденной в temp — это и есть проверка.
  cat      байт разрешения теста катализатора: «movb Rx,cal; jmpr cc_EQ»
           перед чтением слова неисправности монитора с кодом P0422/P0420.
  mon      байты маски мониторов ДК2 и катализатора: по таблицам кодов
           (разбор маски — отдельный документ, здесь только для сверки).

    uv run python tools/derive_dk2.py images/stock_public [data/markup.json]
"""

from __future__ import annotations

import json
import os
import re
import struct
import sys

CODE_END = 0x80000
X = rb"\xd7\x40.."  # extp #pag,#1 — страница RAM у версий одинаковая не всегда

RE_GATE = re.compile(
    rb"\xf3\xf2(..)\x4a\xf1\xfc\x0f\x4a\xfc..\x9a\xfc..\x88\xc0\xda(.)(..)", re.S)
RE_OR_W = re.compile(rb"\x74\xfd(..)", re.S)
RE_WIN = re.compile(
    X + rb"\xf2\xfc(..)\x42\xfc(..)\xed." + X + rb"\xf2\xfc\1\x42\xfc(..)\x8d."
    rb"\xe6\xfc(..)" + X + rb"\xf2\xfd\1\xda..." + X + rb"\x42\xf4(..)\xed."
    rb"\xe6\xfc(..)" + X + rb"\xf2\xfd\1\xda..." + X + rb"\x42\xf4\5\x8d.", re.S)
RE_TEMP = re.compile(X + rb"\xf2\xfc(..)\x42\xfc(..)\x8d.\x8a", re.S)
# Тест катализатора: «cmpb RL6,cal; jmpr cc_C; movb RL6,РАЗРЕШЕНИЕ; jmpr cc_EQ;
# mov rX,ОБОРОТЫ» — переменная оборотов обязана совпасть с той, что в окне
# второго контура: так отсекаются похожие байтовые проверки в других местах.
RE_CAT = re.compile(rb"\x43([\xf0-\xff])..\x8d.\xf3\1(..)\x2d." + X + rb"\xf2[\xf0-\xff](..)", re.S)
# Счётчики готовности (FUN_c4eb10, есть не во всех версиях): тот же байт перед
# чтением слова неисправности монитора P0422 — независимая перекрёстная проверка.
RE_CAT2 = re.compile(rb"\xf3\xf2(..)\x2d." + X + rb"\xf2[\xf0-\xff](..)\x68", re.S)
RE_TABLES = re.compile(
    rb"\xf4\x4c..(?:.{0,12}?)\xd4\x4d(..).{0,12}?\xd4\x4d(..).{0,12}?\xd4\x4d(..)"
    rb".{0,12}?\xd4\x4d(..)", re.S)
RE_DISPATCH = re.compile(rb"\xd4\x8c(..)" + rb".{0,24}?" + rb"\xf4\x2c(..)", re.S)

DK2_SIGNAL = {0x136, 0x137, 0x138, 0x140}
DK1_SIGNAL = {0x130, 0x131, 0x132, 0x134}
CAT = {0x420, 0x422}
DK2_HEATER = {0x141, 0x36, 0x37, 0x38}


def u16(d, o):
    return struct.unpack_from("<H", d, o)[0]


def le(b):
    return struct.unpack("<H", b)[0]


def dpp_layout(d):
    """Рабочие DPP0..2: MOV DPPn,#page (E6 0n lo hi), страницы калибровок 0x320+.

    Загрузочная раскладка (DPP0=0x300 и т. п.) отбрасывается порогом 0x320:
    калибровки лежат с файла 0x80000 = страница 0x320.
    """
    out = {}
    for n in range(3):
        for m in re.finditer(bytes([0xE6, n]) + rb"(..)", d[:CODE_END], re.S):
            v = le(m.group(1))
            if 0x320 <= v <= 0x33F:
                out.setdefault(n, set()).add(v)
    if any(len(out.get(n, ())) != 1 for n in range(3)):
        return None
    return {n: next(iter(v)) for n, v in out.items()}


def to_file(a16, dpp):
    page = dpp[a16 >> 14]
    return (page - 0x300) * 0x4000 + (a16 & 0x3FFF)


def dtc_layout(d, dpp):
    """Таблицы кодов и база слова неисправности/маски — из кода трансляции
    (FUN_c31b9e) и диспетчера мониторов (FUN_c32918) самого образа."""
    t = RE_TABLES.search(d[:CODE_END])
    m = RE_DISPATCH.search(d[:CODE_END])
    if not t or not m:
        return None
    tables = [to_file(le(g), dpp) for g in t.groups()]
    return {"tables": tables, "fw": le(m.group(1)), "mask": to_file(le(m.group(2)), dpp)}


def codes(d, lay, idx):
    return {u16(d, t + 2 * idx) for t in lay["tables"]} - {0xFFFF}


def derive(d):
    res = {"notes": []}
    dpp = dpp_layout(d)
    if not dpp:
        res["notes"].append("DPP не определена")
        return res
    lay = dtc_layout(d, dpp)
    if not lay:
        res["notes"].append("таблицы кодов не найдены")
        return res
    nmon = 82
    by_idx = {i: codes(d, lay, i) for i in range(nmon)}
    code = d[:CODE_END]

    # gate: из двух обёрток берётся та, чей монитор — сигнал ДК2.
    for m in RE_GATE.finditer(code):
        w = RE_OR_W.search(code, m.end(), m.end() + 0x60)
        if not w:
            continue
        idx = (le(w.group(1)) - lay["fw"]) // 2
        c = by_idx.get(idx, set())
        if c and c <= DK2_SIGNAL:
            res["gate"] = to_file(le(m.group(1)), dpp)
            res["gate_idx"] = idx
        elif c and c <= DK1_SIGNAL:
            res["gate_dk1"] = to_file(le(m.group(1)), dpp)

    wins = list(RE_WIN.finditer(code))
    if len(wins) == 1:
        w = wins[0]
        rpm, hi, lo, d_up, load, d_lo = (le(g) for g in w.groups())
        res["rpm_var"] = rpm
        res["win_lo"] = to_file(lo, dpp)
        res["win_hi"] = to_file(hi, dpp)
        df = to_file(d_lo, dpp)
        n = d[df]
        res["table"] = (to_file(u16(d, df + 4), dpp), n)
        temps = [t for t in RE_TEMP.finditer(code, max(0, w.start() - 0x80), w.start())]
        if len(temps) == 1:
            tvar = le(temps[0].group(1))
            res["temp"] = to_file(le(temps[0].group(2)), dpp)
            # регистр у версий разный (r12/r13) — держим только «тот же в обеих»
            pat = re.compile(X + rb"\xf2([\xf0-\xff])" + re.escape(temps[0].group(1))
                             + rb"\x42\1(..)\x8d.\x9a", re.S)
            t2 = list(pat.finditer(code))
            if len(t2) == 1:
                res["temp2"] = to_file(le(t2[0].group(2)), dpp)
            res["temp_var"] = tvar
    else:
        res["notes"].append(f"окно: {len(wins)} совпадений")

    cats = set()
    if "rpm_var" in res:
        for m in RE_CAT.finditer(code):
            if le(m.group(3)) == res["rpm_var"]:
                cats.add(to_file(le(m.group(2)), dpp))
    if len(cats) == 1:
        res["cat"] = cats.pop()
    elif cats:
        res["notes"].append("cat: несколько кандидатов " + ",".join(hex(c) for c in cats))
    for m in RE_CAT2.finditer(code):
        idx = (le(m.group(2)) - lay["fw"]) // 2
        if 0 <= idx < nmon and 0x422 in by_idx[idx]:
            a = to_file(le(m.group(1)), dpp)
            if "cat" in res and a != res["cat"]:
                res["notes"].append(f"cat: счётчики готовности дают 0x{a:05X}")
            else:
                res["cat_x"] = a

    mon = [lay["mask"] + i for i in range(nmon)
           if by_idx[i] and by_idx[i] <= (DK2_SIGNAL | CAT | DK2_HEATER)]
    res["mon"] = mon
    return res


def address_set(r):
    """Адреса в той форме, в какой их даёт разметка: u16 — двумя байтами."""
    out = {}
    for k in ("win_lo", "win_hi", "temp", "temp2"):
        if k in r:
            out[r[k]] = k
            out[r[k] + 1] = k
    for k in ("gate", "cat"):
        if k in r:
            out[r[k]] = k
    if "table" in r:
        a, n = r["table"]
        for i in range(2 * n):
            out[a + i] = "table"
    for a in r.get("mon", []):
        out[a] = "mon"
    return out


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__)
        return 1
    folder = sys.argv[1]
    markup = {}
    if len(sys.argv) > 2:
        with open(sys.argv[2], encoding="utf-8") as f:
            markup = json.load(f)
    tot = {"img": 0, "full": 0, "in_markup": 0, "exact": 0}
    keys = ("gate", "win_lo", "win_hi", "table", "temp", "temp2", "cat")
    found = {k: 0 for k in keys}
    diffs = []
    for fn in sorted(os.listdir(folder)):
        if not fn.lower().endswith(".bin"):
            continue
        with open(os.path.join(folder, fn), "rb") as f:
            d = f.read()
        sw = fn[:-4]
        tot["img"] += 1
        r = derive(d)
        for k in keys:
            found[k] += k in r
        if all(k in r for k in keys):
            tot["full"] += 1
        parts = []
        for k in keys:
            v = r.get(k)
            if v is None:
                parts.append(f"{k}=-")
            elif k == "table":
                parts.append(f"table=0x{v[0]:05X}[{v[1]}]")
            else:
                parts.append(f"{k}=0x{v:05X}")
        line = f"{sw:<14}" + " ".join(parts)
        mk = markup.get(sw, {}).get("functions", {}).get("dk2")
        if mk:
            tot["in_markup"] += 1
            marked = {e["addr"]: e for e in mk["edits"]}
            mine = address_set(r)
            only_markup = sorted(set(marked) - set(mine))
            only_mine = sorted(set(mine) - set(marked))
            if not only_markup and not only_mine:
                tot["exact"] += 1
                line += "  | разметка: совпало"
            else:
                line += (f"  | разметка: {len(marked)} адр., только в разметке "
                         + (",".join(f"0x{a:05X}" for a in only_markup) or "-")
                         + "; только код "
                         + (",".join(f"0x{a:05X}({mine[a]})" for a in only_mine) or "-"))
                diffs.append(sw)
        if r["notes"]:
            line += "  [" + "; ".join(r["notes"]) + "]"
        print(line)
    print()
    print(f"образов: {tot['img']}, все семь мест найдены: {tot['full']}")
    print("по местам: " + ", ".join(f"{k} {v}" for k, v in found.items()))
    if markup:
        print(f"есть в разметке dk2: {tot['in_markup']}, набор адресов совпал целиком: "
              f"{tot['exact']}, расхождения: {' '.join(diffs) or '-'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
