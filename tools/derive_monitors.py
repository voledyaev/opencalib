"""Раскладка мониторов диагностики М74 -- из кода каждой прошивки, без разметки.

Для каждого образа из его собственного машинного кода выводится:

  - маска мониторов и счётчик цикла -- из диспетчера мониторов (аналог
    FUN_c32918 у I444GI04):
        movbz r12,[cnt] ; movb RL1,[r12+#маска] ; jmpr cc_EQ мимо вызова
        C2 FC cc cc     F4 2C mm mm              2D ..
    Ноль в маске -- обработчик не вызывается.
  - число мониторов -- из конца того же цикла:
        subb [cnt],ONES ; movbz Rn,[cnt] ; cmp Rn,#N ; jmpr cc_SLE
        25 8F cc cc     C2 Fn cc cc      46 Fn NN 00 BD
    Счётчик растёт от 0 до N включительно, мониторов N+1.
  - четыре таблицы кодов DTC и селектор -- из функции трансляции индекс->код
    (аналог FUN_c31b9e):
        movb RL2,[r12+#сел] под extp ; jnb r2.0 ; mov r4,[r13+#табл0] ;
        jnb r2.1 ; mov r4,[r13+#табл1] ; jnb r2.2 ; mov r4,[r13+#табл2] ;
        mov r4,[r13+#табл3]
    Селектор -- байт в RAM на каждый монитор: бит 0 выбирает первую
    таблицу, бит 1 -- вторую, бит 2 -- третью, иначе четвёртая. Поэтому
    какая таблица сработает, статически не определяется -- только набор
    кодов монитора.
  - таблицы свойств классов -- обращения extp <стр>,#1 ; movb Rb,[Rw+#off]
    из функций обработки неисправностей (offsets 0x28/0x3E/0x54/0x6A/0x80/
    0x96/0xAC у I444GI04), байт маски -- индекс в эти таблицы.

16-битные адреса таблиц и маски переводятся в файл по раскладке DPP из
кода инициализации (tools/verify_checksum.dpp_layout), а не по
предположению DPP2=0x322: у части версий маска лежит в окне DPP1.

Проверка независимым путём: номер монитора P0601 берётся из кода проверки КС
(запись результата or [0x3000+2*idx] в проверке КС, см. p0601_idx),
и в выведенных таблицах на этом индексе должен стоять код 0x0601.

Схема выведена разбором I444GI04 в Ghidra (FuncDump: c32918, c31b9e, c31c10,
c325cc, c327ea). Если в образе шаблон не находится -- это печатается, а не
угадывается.

    python3 -I tools/derive_monitors.py [папка_с_bin] [--markup data/markup.json]
            [--csv data/re/monitors_layout.csv] [-v]
"""

from __future__ import annotations

import collections
import csv
import json
import os
import re
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from verify_checksum import (dpp_layout, find_routine,  # noqa: E402
                             find_store_and_field)

NO_CODE = 0xFFFF
CLASS_OFFS = (0x28, 0x3E, 0x54, 0x6A, 0x80, 0x96, 0xAC)

# Диспетчер: movbz r12,[cnt]; movb RL1,[r12+#mask]; jmpr cc_EQ.
RE_DISP = re.compile(rb"\xc2\xfc(..)\xf4\x2c(..)\x2d", re.S)
# Трансляция индекс->код. Регистры у всех 119 версий одни и те же, поэтому
# шаблон жёсткий: лишняя вольность в нём дала бы ложные совпадения в данных.
RE_TRANS = re.compile(
    rb"\xf0\x1c\xc0\x2c\xd7\x40(..)\xf4\x4c(..)"
    rb"\x9a\xf2.\x00\xc0\x2d\x5c\x1d\xd4\x4d(..)\x0d."
    rb"\x9a\xf2.\x10\xc0\x2d\x5c\x1d\xd4\x4d(..)\x0d."
    rb"\x9a\xf2.\x20\xc0\x2d\x5c\x1d\xd4\x4d(..)\x0d."
    rb"\xc0\x2d\x5c\x1d\xd4\x4d(..)\xdb\x00", re.S)
# Таблицы классов: extp #page,#1 ; movb Rb,[Rw+#off] (off < 0x100).
RE_CLS = re.compile(rb"\xd7\x40(..)\xf4.(.)\x00", re.S)


def u16(b: bytes) -> int:
    return struct.unpack("<H", b)[0]


def to_file(a16: int, dpp) -> int | None:
    """16-битный адрес калибровки -> смещение в файле по рабочей DPP."""
    page = [p for p in dpp.get(a16 >> 14, []) if 0x320 <= p <= 0x323]
    if len(page) != 1:
        return None
    return ((page[0] - 0x300) << 14) | (a16 & 0x3FFF)


def ram(page: int, a16: int) -> int:
    """Адрес под extp page,#1 (page 2 -> 0x8000.., 0x380 -> 0xE00000..)."""
    return (page << 14) | (a16 & 0x3FFF)


def derive(d: bytes) -> dict:
    out: dict = {"err": None}
    code = d[:0x80000]
    dpp = dpp_layout(d)
    disp = list(RE_DISP.finditer(code))
    if not disp:
        out["err"] = "диспетчер не найден"
        return out
    masks = {u16(m.group(2)) for m in disp}
    if len(masks) != 1:
        out["err"] = f"диспетчер: разные маски {sorted(map(hex, masks))}"
        return out
    m0 = disp[0]
    cnt = m0.group(1)
    mask16 = masks.pop()
    mask = to_file(mask16, dpp)
    # Конец цикла: два варианта компиляции. Поздние версии -- слово
    # (movbz; cmp Rw,#N; jmpr cc_SLE), ранние (I414*, I444C*, I484D* ...) --
    # байт (movb RL; cmpb RL,#N; jmpr cc_ULE). Оба сравнения «<= N».
    c = re.escape(cnt)
    end = re.compile(rb"\x25\x8f" + c + rb"(?:\xc2[\xf0-\xff]" + c + rb"\x46[\xf0-\xff](..)\xbd"
                     rb"|\xf3[\xf0-\xff]" + c + rb"\x47[\xf0-\xff](.)\x00\xfd)", re.S
                     ).search(code, m0.end(), m0.end() + 0x100)
    if mask is None:
        out["err"] = f"маска 0x{mask16:04X} не переводится по DPP {dpp}"
        return out
    if not end:
        out["err"] = "конец цикла диспетчера не найден"
        return out
    count = (u16(end.group(1)) if end.group(1) else end.group(2)[0]) + 1
    tr = list(RE_TRANS.finditer(code))
    if len(tr) != 1:
        out["err"] = f"функция трансляции: {len(tr)} совпадений"
        return out
    t = tr[0]
    tables = [to_file(u16(t.group(i)), dpp) for i in range(3, 7)]
    steps = {b - a for a, b in zip(tables, tables[1:])}
    out.update(
        disp=0xC00000 + m0.start(), ndisp=len(disp), cnt16=u16(cnt),
        mask16=mask16, mask=mask, count=count, trans=0xC00000 + t.start(),
        sel=ram(u16(t.group(1)), u16(t.group(2))), tables=tables,
        step=steps.pop() if len(steps) == 1 else None, dpp=dpp)
    # Таблицы кодов на одну запись длиннее, чем мониторов в цикле (82 при
    # N=81, 63 при N=62): последний индекс диспетчер не вызывает.
    out["tlen"] = out["step"] // 2 if out["step"] else None
    # Таблицы классов: страница с обращениями ко всем 7 смещениям.
    pages = collections.defaultdict(set)
    for cm in RE_CLS.finditer(code):
        pages[u16(cm.group(1))].add(cm.group(2)[0])
    cls_page = [p for p, offs in pages.items() if set(CLASS_OFFS) <= offs]
    out["cls_page"] = cls_page[0] if len(cls_page) == 1 else None
    out["cls_base"] = None
    if out["cls_page"] is not None:
        base = (out["cls_page"] - 0x300) << 14
        out["cls_base"] = base + CLASS_OFFS[0]
    else:
        # Ранние версии (таблицы 62 записи, шаг 0x7E) держат те же семь
        # таблиц по 22 байта не на странице 0x31C, а в калибровках рядом с
        # маской и читают их через DPP: movb Rb,[Rw+#a16] (F4 .. lo hi).
        # Ищем семь адресов с шагом 0x16, на которые есть такие обращения.
        tgt = {u16(cm.group(1)) for cm in re.finditer(rb"\xf4.(..)", code, re.S)}
        for b in range(mask16, mask16 + 0x200):
            if all(b + k * 0x16 in tgt for k in range(7)):
                out["cls_base"] = to_file(b, dpp)
                break
    if out["cls_base"] is not None:
        # Восьмая таблица лежит на 0x16 раньше первой (+0x12 на странице
        # 0x31C) и читается через базу в регистре (mov r14,#0x12 ; add ;
        # extp r15) -- шаблоном [Rw+#off] её не видно, поэтому добавляется
        # по смещению. Её использование подтверждено в FUN_c31d86 I444GI04
        # и в mov r14,#0x952E у ранних версий.
        out["cls_base"] -= 0x16
        b = out["cls_base"]
        out["cls_tables"] = tuple(tuple(d[b + k * 0x16: b + k * 0x16 + 0x16]) for k in range(8))
    return out


def codes_at(d: bytes, lay: dict, idx: int):
    res = []
    for t in lay["tables"]:
        v = u16(d[t + 2 * idx: t + 2 * idx + 2])
        res.append(v)
    return res


def fmt_codes(cs) -> str:
    uniq = []
    for c in cs:
        if c != NO_CODE and c not in uniq:
            uniq.append(c)
    return "/".join(f"P{c:04X}" for c in uniq) or "-"


def p0601_idx(d: bytes):
    """
    Номер монитора P0601 из кода проверки КС -- независимый ориентир.

    Берётся из записи результата в самой проверке (or [0x3000+2*idx],Rn под
    extp 0x380), как в verify_checksum.p0601_monitor, но байт маски читается
    по выведенной здесь маске: p0601_monitor признаёт маску только в окне
    0x88000-0x8C000 и на I464GJ06_NFR (маска 0x8135C, окно DPP1) молчит.
    """
    dpp = dpp_layout(d)
    routine = find_routine(d)
    if len(routine) < 8:
        return None
    _, _, chk, _ = find_store_and_field(d, routine, dpp)
    if chk is None:
        return None
    m = re.search(rb"\xd7\x40\x80\x03\x74[\xf0-\xff](..)", d[chk:chk + 0x30], re.S)
    if not m:
        return None
    res = u16(m.group(1))
    return (res - 0x3000) // 2 if 0x3000 <= res < 0x3100 else None


def markup_hits(entry: dict, lay: dict, d: bytes):
    """Все адреса разметки, попадающие в маску: (группа, idx, stock, off, сток_в_образе)."""
    lo, hi = lay["mask"], lay["mask"] + lay["count"]
    hits = []
    for fn, f in (entry.get("functions") or {}).items():
        for e in f.get("edits", []):
            if lo <= e["addr"] < hi:
                hits.append((fn, e["addr"] - lo, e["stock"], e["off"], d[e["addr"]]))
    for rn, r in (entry.get("raw") or {}).items():
        for a in r.get("addr", []):
            if lo <= a < hi:
                hits.append(("raw:" + rn, a - lo, None, None, d[a]))
    for pn, p in (entry.get("params") or {}).items():
        for a in p.get("addr", []):
            if lo <= a < hi:
                hits.append(("param:" + pn, a - lo, None, None, d[a]))
    return hits


def main() -> int:
    args = sys.argv[1:]
    verbose = "-v" in args
    args = [a for a in args if a != "-v"]
    opts = {}
    rest = []
    i = 0
    while i < len(args):
        if args[i].startswith("--"):
            opts[args[i]] = args[i + 1]
            i += 2
        else:
            rest.append(args[i])
            i += 1
    folder = rest[0] if rest else "images/stock_public"
    markup = {}
    mpath = opts.get("--markup", "data/markup.json")
    if os.path.exists(mpath):
        with open(mpath, encoding="utf-8") as f:
            markup = json.load(f)
    csv_path = opts.get("--csv", "data/re/monitors_layout.csv")

    rows = []
    layouts = collections.Counter()
    cls_variants = collections.defaultdict(list)
    p0601_check = collections.Counter()
    p0601_off = []
    fails = []
    images = {}
    print(f"{'ПО':<14}{'диспетч':>8} {'маска':>8} {'N':>3} {'трансл':>8} {'селектор':>8} "
          f"{'таблицы':<34}{'шаг':>5} {'классы':>6}  P0601(код) idx/байт  по таблицам")
    for fn in sorted(os.listdir(folder)):
        if not fn.lower().endswith(".bin"):
            continue
        sw = fn[:-4]
        with open(os.path.join(folder, fn), "rb") as f:
            d = f.read()
        lay = derive(d)
        if lay["err"]:
            print(f"{sw:<14}{lay['err']}")
            fails.append(sw)
            rows.append({"sw_id": sw, "error": lay["err"]})
            continue
        images[sw] = (d, lay)
        layouts[(lay["mask"], lay["count"], tuple(lay["tables"]), lay["step"])] += 1
        if lay.get("cls_tables"):
            cls_variants[lay["cls_tables"]].append(sw)
        # P0601 по таблицам
        idx_tab = [i for i in range(lay["count"]) if 0x0601 in codes_at(d, lay, i)]
        pi = p0601_idx(d)
        mon = (pi, d[lay["mask"] + pi]) if pi is not None else None
        if mon:
            agree = idx_tab == [mon[0]]
            p0601_check["совпал" if agree else "НЕ совпал"] += 1
            if mon[1] == 0:
                p0601_off.append(sw)
            ps = f"{mon[0]}/{mon[1]}"
        else:
            p0601_check["нет проверки КС"] += 1
            ps = "-"
        print(f"{sw:<14}{lay['disp']:>8X} {lay['mask']:>8X} {lay['count']:>3} {lay['trans']:>8X} "
              f"{lay['sel']:>8X} {','.join(f'{t:X}' for t in lay['tables']):<34}{lay['step']:>5X} "
              f"{lay['cls_base'] or 0:>6X}  {ps:<18} {idx_tab}")
        hist = collections.Counter(d[lay["mask"]: lay["mask"] + lay["count"]])
        rows.append({
            "sw_id": sw, "error": "", "dispatcher": f"0x{lay['disp']:06X}",
            "mask": f"0x{lay['mask']:05X}", "mask16": f"0x{lay['mask16']:04X}",
            "count": lay["count"], "translate": f"0x{lay['trans']:06X}",
            "selector_ram": f"0x{lay['sel']:05X}",
            "table0": f"0x{lay['tables'][0]:05X}", "table1": f"0x{lay['tables'][1]:05X}",
            "table2": f"0x{lay['tables'][2]:05X}", "table3": f"0x{lay['tables'][3]:05X}",
            "step": f"0x{lay['step']:X}", "table_len": lay["tlen"],
            "class_tables": f"0x{lay['cls_base']:05X}" if lay.get("cls_base") is not None else "",
            "p0601_idx_code": mon[0] if mon else "", "p0601_mask_byte": mon[1] if mon else "",
            "p0601_idx_tables": ";".join(map(str, idx_tab)),
            "classes": " ".join(f"{k}:{v}" for k, v in sorted(hist.items())),
        })
        if verbose:
            for i in range(lay["count"]):
                print(f"    idx {i:>2} 0x{lay['mask'] + i:05X} кл {d[lay['mask'] + i]} "
                      f"{fmt_codes(codes_at(d, lay, i))}")

    os.makedirs(os.path.dirname(csv_path), exist_ok=True)
    keys = ["sw_id", "error", "dispatcher", "mask", "mask16", "count", "translate", "selector_ram",
            "table0", "table1", "table2", "table3", "step", "table_len", "class_tables", "p0601_idx_code",
            "p0601_mask_byte", "p0601_idx_tables", "classes"]
    with open(csv_path, "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=keys)
        w.writeheader()
        for r in rows:
            w.writerow(r)

    print()
    print(f"раскладка выведена: {len(images)} из {len(images) + len(fails)}; "
          f"не найдена: {', '.join(fails) or 'нет'}")
    print("раскладки (маска, N, таблицы, шаг) -> образов:")
    for (mask, n, tabs, step), k in layouts.most_common():
        print(f"  0x{mask:05X} N={n:<3} {','.join(f'{t:05X}' for t in tabs)} шаг 0x{step:X} : {k}")
    tl = collections.Counter(lay["tlen"] - lay["count"] for _, lay in images.values())
    print(f"длина таблицы кодов - число мониторов в цикле: {dict(tl)}")
    print(f"P0601: индекс из кода проверки КС = индекс кода 0x0601 в таблицах: {dict(p0601_check)}")
    print(f"P0601 в маске = 0 ({len(p0601_off)}): {', '.join(p0601_off)}")
    print(f"варианты таблиц классов: {len(cls_variants)}")
    for k, (tabs, ids) in enumerate(cls_variants.items()):
        print(f"  вариант {k}: {len(ids)} образов ({', '.join(ids[:4])}{'...' if len(ids) > 4 else ''})")
        for k, t in enumerate(tabs):
            print(f"     +0x{k * 0x16:02X} (стр.0x31C: +0x{0x12 + k * 0x16:02X}): "
                  f"{' '.join(f'{v:>3}' for v in t)}")

    # --- Разметка против раскладки из кода ---
    if markup:
        print()
        print("разметка: адреса в маске мониторов -> индекс, коды")
        per_group = collections.defaultdict(lambda: collections.defaultdict(list))
        bad = []
        for sw, (d, lay) in sorted(images.items()):
            e = markup.get(sw)
            if not e:
                continue
            hits = markup_hits(e, lay, d)
            for grp, idx, stock, off, img in hits:
                codes = fmt_codes(codes_at(d, lay, idx))
                per_group[grp][(idx, codes)].append(sw)
                if stock is not None and stock != img:
                    bad.append(f"{sw} {grp} idx {idx}: сток разметки {stock}, в образе {img}")
                if stock is not None and off != 0:
                    bad.append(f"{sw} {grp} idx {idx}: «отключение» = {off}, не 0")
            if verbose:
                print(f"  {sw}: " + "; ".join(f"{g} {i}({fmt_codes(codes_at(d, lay, i))})"
                                               for g, i, *_ in hits))
        n_mk = sum(1 for sw in images if sw in markup)
        print(f"образов с разметкой: {n_mk}")
        for grp, m in sorted(per_group.items()):
            print(f"  {grp}:")
            for (idx, codes), ids in sorted(m.items(), key=lambda kv: (kv[0][1], kv[0][0])):
                print(f"     idx {idx:>2} {codes:<28} : {len(ids):>2} {' '.join(ids) if len(ids) < 8 else ''}")
        print("расхождения стока/отключения:" if bad else "расхождений стока/отключения нет")
        for b in bad:
            print("  " + b)
    return 0


if __name__ == "__main__":
    sys.exit(main())
