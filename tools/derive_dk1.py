"""Адреса набора dk1 («Передняя лямбда (ДК1)»), выведенные из кода прошивки.

Разметка даёт для каждого ЭБУ список «адрес -> сток -> отключение»,
происхождение которого неизвестно. Здесь те же адреса выводятся из машинного
кода каждого образа: находится код-потребитель калибровки (байтовая сигнатура
с маской, снятая с I444GI04 скриптом tools/ghidra/DK1Sig.java), из его
операнда берётся 16-битный адрес, через раскладку DPP этого же образа он
переводится в смещение файла. Затем вывод сверяется с разметкой.

Что за потребители и почему именно они -- docs/re/dk1.md. Кратко:

  FUN_c29d0a  условия включения замкнутого контура λ (флаг 0xFD56.12)
  FUN_c2ab6a  условия обучения адаптации смеси (флаг 0xFD3E.8)
  FUN_c2da1e  защита от перегрева (компонентное обогащение)
  FUN_c30808  конфигурация «зонды есть» (бит 0 байта 0x8022C)
  FUN_c2d246  диагностика нагревателей ДК (окна)
  FUN_c24328  монитор катализатора (условие допуска)
  FUN_c3147e/FUN_c31b9e  маска мониторов и таблицы DTC по индексу

Маска мониторов выводится по кодам: индекс монитора -- тот, у которого в
таблицах DTC стоит нужный код, адрес -- база маски + индекс.

Сигнатура должна найтись ровно один раз; иначе -- «не найдено» /
«неоднозначно», а не угадывание.

    python3 -I tools/derive_dk1.py [папка_с_bin] [data/markup.json]
"""

from __future__ import annotations

import json
import os
import re
import struct
import sys

# Сигнатуры: шаблон в hex, '..' -- любой байт, '?' -- любой полубайт.
# Сняты DK1Sig.java с I444GI04 и ослаблены по сверке со 120 образами: в
# других версиях тот же код, но компилятор берёт другие регистры (F2 Fn mem
# = mov Rn,mem -- номер n меняется), поэтому полубайт регистра открыт там,
# где без этого шаблон не находится. Адреса RAM/калибровок/флагов/функций и
# смещения переходов замаскированы, опкоды и литералы оставлены.
W_29D6A = ("9a......d740....f2f6....42f6....fd..d740....f2f6....42f6....ed.."
           "e6fc....d740....c2fd....da......d740....42f4....9d..")
W_29DB2 = ("f3f2....03f2....43f2....9d..e7f2ff00f3fe....03fe....43fe....9d.."
           "e7feff00f3fc....03fc....43fc....9d..e7fcff00d740....f3f4....43f4....fd..9a......")
# FUN_c2ab6a: два порога температуры допуска адаптации, затем окно по оборотам
W_2ABC0 = ("9a......d740....f3f?....43f?....8d..6f..0d..6e..4a......0d..d740....f3f?...."
           "43f?....8d..6f..0d..6e..4a......")
W_2ABF8 = ("9a......8a......8a......8a......0d..e6fc....d740....f2f?....da......"
           "d740....43f?....8d..")
# FUN_c30808: movb RLx,[0x8022C]; bmov rY.f,rX.0 -- выбор «сигнал с АЦП / 0»
W_3095A = "3a......f3f?....4a......9a......9a......"
# FUN_c2d246, участок ДК1: окно температуры для диагностики нагревателя
W_2D5EE = "42f?....ed..42f?....8d..8a......0d..8a......0d.."
W_2D24E = "9a......8a......0d..d740....f2f8....42f8....ed..d740....f2f8....42f8....8d..6f.."
# FUN_c24328: movb RLx,[0x1400]; cmpb RLx,[0x804FE]; jmpr cc_C -> запрет
W_243EC = "d740....f3f?....43f?....8d..f3f?....2d.."
W_MON = "88708860f06cc0cef4ee....d740....f42e....3d.."
W_DTC = ("f01cc02cd740....f44c....9a......c02d5c1dd44d....0d..9a......c02d5c1dd44d....0d.."
         "9a......c02d5c1dd44d....0d..c02d5c1dd44d....db00")
# FUN_c2da1e: четыре компаратора с гистерезисом подряд
#   mov Rx,[T]; cmp Rx,[H]; jmpr cc_NC; mov Rc,#0; jmpr; mov Rc,[T]; sub Rc,[H]
# первый -- 0x80204/0x80206, далее 0x80208, 0x8020C, 0x80202 с общим H=0x8020E.
# Шаблон компаратора по образу встречается ровно 4 раза -- это и есть они.
W_CMPH = "42f?....8d..?f..0d..f2f?....42f?....9d..e0??0d..f2f?....22f?...."

# поле: (сигнатура, смещение цели, вид, размер поля в байтах, что это)
#   вид 'mem'  -- операнд = адрес поля;
#   вид 'desc' -- операнд = адрес дескриптора 1D (u8 n | u16 ось | u16 данные),
#                 поле = данные таблицы, размер = n * (размер элемента)
FIELDS = {
    "rpm_e0":    (W_29D6A, 12, "mem", 2, "порог оборотов ветки 0xFD44.6, контур λ (u16)"),
    "tbl_85978": (W_29D6A, 32, "desc", 2, "потолок нагрузки контура λ по температуре (u16[n])"),
    "thr_e6":    (W_29DB2, 4, "mem", 1, "порог температуры +гистерезис E5 (u8, °C+40)"),
    "thr_e7":    (W_29DB2, 22, "mem", 1, "порог температуры (u8, °C+40)"),
    "thr_e8":    (W_29DB2, 40, "mem", 1, "порог температуры (u8, °C+40)"),
    "thr_ec":    (W_29DB2, 62, "mem", 1, "порог температуры 0x1400 (u8, °C+40)"),
    "tbl_859a8": ("6e..4a......4a......e6fc....d740....f2fd....da......d740....42f4....9d..",
                  10, "desc", 2, "порог нагрузки по оборотам (u16[n])"),
    "ad_8091e":  (W_2ABC0, 12, "mem", 1, "температура допуска адаптации, вариант 0xFD6C.2"),
    "ad_8016e":  (W_2ABC0, 38, "mem", 1, "температура допуска адаптации"),
    "tbl_86914": (W_2ABF8, 18, "desc", 1, "окно допуска адаптации по оборотам (u8[n])"),
    "cfg_8022c": (W_3095A, 4, "mem", 1, "бит 0: сигналы ДК1/ДК2 берутся с АЦП"),
    "h_803ba":   (W_2D5EE, 0, "mem", 2, "верх окна диагностики нагревателя ДК1 (u16)"),
    "v_803c6":   (W_2D24E, 18, "mem", 2, "верх окна 0x1790, диагностика нагревателей (u16)"),
    "v_803c8":   (W_2D24E, 32, "mem", 2, "низ окна 0x1790 (u16)"),
    "cat_804fe": (W_243EC, 8, "mem", 1, "допуск монитора катализатора по 0x1400 (u8)"),
}
CP_NAMES = ["cp_80204", "cp_80206", "cp_80208", "cp_8020c", "cp_8020e"]

# группы DTC, мониторы которых гасит набор dk1 у I444GI04 (индексы 12, 17,
# 18, 27, 32, 46); вывод -- по коду, а не по индексу
MON_CODES = {
    "mon_P0171": 0x0171, "mon_P0135": 0x0135, "mon_P0030": 0x0030,
    "mon_P0133": 0x0133, "mon_P0130": 0x0130, "mon_P2187": 0x2187,
}


def _tok(t: str) -> bytes:
    if t == "..":
        return b"."
    if "?" in t:
        vals = [v for v in range(256)
                if all(c == "?" or int(c, 16) == (v >> 4 if j == 0 else v & 15) for j, c in enumerate(t))]
        return b"[" + b"".join(re.escape(bytes([v])) for v in vals) + b"]"
    return re.escape(bytes.fromhex(t))


def rx(pat: str) -> re.Pattern:
    return re.compile(b"".join(_tok(pat[i:i + 2]) for i in range(0, len(pat), 2)), re.S)


def dpp_layout(d: bytes):
    """DPP0..2 из кода инициализации: MOV DPPn,#page = E6 0n lo hi."""
    out = {}
    for n in range(3):
        for m in re.finditer(bytes([0xE6, n]) + rb"(..)", d[:0x80000], re.S):
            v = struct.unpack("<H", m.group(1))[0]
            if 0x300 <= v <= 0x33F:
                out.setdefault(n, set()).add(v)
    return {n: sorted(v) for n, v in out.items()}


def a16_to_file(a16: int, dpp) -> int | None:
    # загрузочный код ставит DPP0=0x300 -- рабочая страница калибровок 0x320..0x323
    n = a16 >> 14
    pages = [p for p in dpp.get(n, []) if 0x320 <= p <= 0x323] if n <= 2 else []
    if len(pages) != 1:
        return None
    return (pages[0] - 0x300) * 0x4000 + (a16 & 0x3FFF)


def find_one(d: bytes, pat: str):
    hits = [m.start() for m in rx(pat).finditer(d[:0x80000]) if m.start() % 2 == 0]
    return hits


def derive(d: bytes):
    dpp = dpp_layout(d)
    res = {}
    cache = {}
    for name, (pat, off, kind, size, _what) in FIELDS.items():
        hits = cache.setdefault(pat, find_one(d, pat))
        if len(hits) != 1:
            res[name] = ("нет" if not hits else f"неоднозн.{len(hits)}", None)
            continue
        a16 = struct.unpack_from("<H", d, hits[0] + off + 2)[0]
        f = a16_to_file(a16, dpp)
        if f is None:
            res[name] = ("DPP?", None)
            continue
        if kind == "desc":
            n = d[f]
            da = a16_to_file(struct.unpack_from("<H", d, f + 4)[0], dpp)
            res[name] = ("ok", (da, n * size)) if da is not None else ("DPP?", None)
        else:
            res[name] = ("ok", (f, size))
    # компараторы перегрева: ровно четыре, у 2-4 общий гистерезис
    ch = find_one(d, W_CMPH)
    if len(ch) == 4:
        t = [struct.unpack_from("<H", d, h + 2)[0] for h in ch]
        hy = [struct.unpack_from("<H", d, h + 16)[0] for h in ch]
        if hy[1] == hy[2] == hy[3]:
            vals = {"cp_80204": t[0], "cp_80206": hy[0], "cp_80208": t[1], "cp_8020c": t[2],
                    "cp_8020e": hy[1]}
            for k, a in vals.items():
                f = a16_to_file(a, dpp)
                res[k] = ("ok", (f, 2)) if f is not None else ("DPP?", None)
        else:
            for k in CP_NAMES:
                res[k] = ("гист?", None)
    else:
        for k in CP_NAMES:
            res[k] = ("нет" if not ch else f"компар.{len(ch)}", None)
    # маска мониторов и таблицы кодов
    mh, th = find_one(d, W_MON), find_one(d, W_DTC)
    if len(mh) == 1 and len(th) == 1:
        base = a16_to_file(struct.unpack_from("<H", d, mh[0] + 10)[0], dpp)
        tabs = [a16_to_file(struct.unpack_from("<H", d, th[0] + o + 2)[0], dpp) for o in (20, 34, 48, 58)]
        # число мониторов -- шаг между параллельными таблицами кодов
        nmon = (tabs[1] - tabs[0]) // 2 if None not in tabs[:2] else 0
        for name, code in MON_CODES.items():
            idx = sorted({i for i in range(nmon) for t in tabs
                          if t is not None and struct.unpack_from("<H", d, t + 2 * i)[0] == code})
            res[name] = ("ok", (base + idx[0], 1)) if len(idx) == 1 else ("код?", None)
    else:
        for name in MON_CODES:
            res[name] = ("нет", None)
    return res


def main() -> int:
    folder = sys.argv[1] if len(sys.argv) > 1 else "images/stock_public"
    markup = json.load(open(sys.argv[2] if len(sys.argv) > 2 else "data/markup.json"))
    names = list(FIELDS) + CP_NAMES + list(MON_CODES)
    found = {n: 0 for n in names}
    tot_img = with_mk = mk_ok = 0
    mk_addr_total = mk_addr_cov = 0
    problems = []
    partial = {}  # поле -> {(смещения байт поля, не входящие в разметку)} по образам
    for fn in sorted(os.listdir(folder)):
        if not fn.endswith(".bin"):
            continue
        sw = fn[:-4]
        d = open(os.path.join(folder, fn), "rb").read()
        tot_img += 1
        res = derive(d)
        for n in names:
            found[n] += res[n][0] == "ok"
        nok = sum(res[n][0] == "ok" for n in names)
        edits = markup.get(sw, {}).get("functions", {}).get("dk1", {}).get("edits")
        line = f"{sw:10s} выведено {nok:2d}/{len(names)}"
        if edits:
            with_mk += 1
            fields = {n: r[1] for n, r in res.items() if r[0] == "ok"}
            uncovered = []
            for e in edits:
                a = e["addr"]
                mk_addr_total += 1
                hit = [n for n, (f, s) in fields.items() if f <= a < f + s]
                if hit:
                    mk_addr_cov += 1
                    if d[a] != e["stock"]:
                        problems.append(f"{sw}: 0x{a:05X} сток в образе {d[a]} != разметка {e['stock']}")
                else:
                    uncovered.append(a)
            unused = [n for n, (f, s) in fields.items()
                      if not any(f <= e["addr"] < f + s for e in edits)]
            line += f" | разметка {len(edits)} адр., вне выведенного: {len(uncovered)}"
            if uncovered:
                line += " [" + " ".join(f"0x{a:05X}" for a in uncovered) + "]"
            if unused:
                line += " | выведено, но в разметке нет: " + " ".join(
                    f"{n}@0x{fields[n][0]:05X}" for n in unused)
            if not uncovered:
                mk_ok += 1
            mk = {e["addr"] for e in edits}
            for n, (f, sz) in fields.items():
                miss = tuple(k for k in range(sz) if f + k not in mk)
                partial.setdefault(n, {}).setdefault(miss, 0)
                partial[n][miss] += 1
        missing = [n for n in names if res[n][0] != "ok"]
        if missing:
            line += " | не выведено: " + " ".join(f"{n}({res[n][0]})" for n in missing)
        print(line)
    print()
    print(f"образов: {tot_img}; с разметкой dk1: {with_mk}; "
          f"разметка целиком покрыта выведенными полями: {mk_ok}/{with_mk}; "
          f"адресов разметки покрыто: {mk_addr_cov}/{mk_addr_total}")
    print("выведено по полям (из %d образов):" % tot_img)
    for n in names:
        print(f"  {n:10s} {found[n]:3d}")
    print("какие байты выведенного поля разметка НЕ трогает (смещения в поле: число образов):")
    for n, m in partial.items():
        if any(k for k in m):
            print(f"  {n:10s} " + ", ".join(f"{list(k) if k else 'все тронуты'}: {c}" for k, c in m.items()))
    for p in problems:
        print("СТОК:", p)
    return 0


if __name__ == "__main__":
    sys.exit(main())
