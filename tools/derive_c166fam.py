"""КС ПЗУ и раскладка мониторов М73 (итэлмовская линия) и М74К по коду прошивки.

Один инструмент на оба механизма семейства ST10F27x (флеш с физического нуля,
16-битная сумма, адресация калибровок через EXTP со страницей 0x1A/0x1D).
Всё выводится из машинного кода каждого образа, без разметки.
Самодостаточен (никаких импортов): запускается под `python3 -I`.

Разбор и проверка -- docs/re/m74k_m73.md. Шаблоны те же, что в
tools/verify_checksum_c166fam.py (КС) и tools/derive_monitors.py (мониторы
М74), но с адресной моделью ST10: база флеша 0, страницы через EXTP.

Для каждого образа:

  - база флеша по векторам (128 JMPS с 0x000000, сброс в сегмент 0);
  - КС: процедура-цепочка циклов по страницам (откуда страницы, пределы и
    16-битная сумма), переменная результата, проверка P0601 (поле и номер
    монитора, который пишет проверка), сверка расчёт = поле = таблица ВАЗ;
  - мониторы: маска (смещение 0x4EF на странице калибровок), число мониторов,
    четыре таблицы кодов DTC, и полное соответствие idx -> DTC; проверка, что
    индекс кода 0x0601 в таблицах совпадает с индексом, который пишет проверка
    КС (независимый якорь, как в derive_monitors.py).

«Бошевская» линия М73 (строка 0261204999, I308/I317/I373/A308/A317/A373/
A3028) устроена иначе -- для неё эти шаблоны не находятся, что печатается,
а не угадывается.

    python3 -I tools/derive_c166fam.py <папка_с_bin> [official_checksums.csv]
            [-v] [--layout SW1,SW2,...] [--csv ПУТЬ]

    -v              дамп idx -> DTC по каждому разобранному образу
    --layout SW,... дамп idx -> DTC только по этим ПО (по умолчанию -- по
                    первому образу итэлмовской линии и первому М74К)
    --csv ПУТЬ      выгрузить раскладку мониторов в CSV (по умолчанию не пишется)
"""

from __future__ import annotations

import csv
import os
import re
import struct
import sys

# --- КС: шаблоны (как в tools/verify_checksum_c166fam.py) -----------------

# mov r13,#стр: короткая форма E0 (стр<<4 | 0xD) для страниц 0..15, длинная E6 FD pp 00
_SHORT = b"".join(re.escape(bytes([(p << 4) | 0xD])) for p in range(16))
RE_LOOP = re.compile(rb"(?:\xe0([" + _SHORT + rb"])|\xe6\xfd(.)\x00)"
                     rb"\xdc\x4d\x99\x2c\xc0\x2f\x00\xef\x46\xfc(..)", re.S)
RAM_PAGES = (0x3C, 0x3D)  # XRAM 0xF0000-0xF7FFF

# --- Мониторы: шаблоны (адресация EXTP; отличие от derive_monitors -- D7 40 pp) ---

# Диспетчер: extp #0x3C; movbz r12,[cnt]; extp #стр; movb RL1,[r12+#маска]; jmpr.
RE_DISP = re.compile(rb"\xd7\x40(.)\x00\xc2\xfc(..)\xd7\x40(.)\x00\xf4\x2c(..)\x49\x20", re.S)
# Массив состояний мониторов (база), читается рядом с диспетчером.
RE_ARR = re.compile(rb"\x5c\x1c\xd7\x40(.)\x00\xd4\x8c(..)", re.S)
# Функция трансляции индекс -> код: селектор под EXTP, затем четыре таблицы.
RE_TRANS = re.compile(
    rb"\xf0\x1c\xc0\x2c\xd7\x40(.)\x00\xf4\x4c(..)"
    rb"\x9a\xf2.\x00\xc0\x2d\x5c\x1d\xd7\x40(.)\x00\xd4\xcd(..)\x0d."
    rb"\x9a\xf2.\x10\xc0\x2d\x5c\x1d\xd7\x40.\x00\xd4\xcd(..)\x0d."
    rb"\x9a\xf2.\x20\xc0\x2d\x5c\x1d\xd7\x40.\x00\xd4\xcd(..)\x0d."
    rb"\xc0\x2d\x5c\x1d\xd7\x40.\x00\xd4\xcd(..)\xf0\x4c\xdb\x00", re.S)

NO_CODE = 0xFFFF
P0601 = 0x0601


def u16(b: bytes) -> int:
    return struct.unpack("<H", b)[0]


def phys(page: int, a16: int) -> int:
    return (page << 14) | (a16 & 0x3FFF)


def vectors(d: bytes):
    """База флеша по векторам: число JMPS в таблице 0 и цель сброса."""
    n = sum(1 for i in range(0, 0x200, 4) if d[i] == 0xFA)
    if d[0] != 0xFA:
        return n, None, None
    reset = (d[1] << 16) | u16(d[2:4])
    dpp = {}
    for m in re.finditer(rb"\xe6([\x00-\x03])(..)", d[reset:reset + 0x80], re.S):
        dpp.setdefault(m.group(1)[0], u16(m.group(2)))
    return n, reset, dpp


def find_routine(d: bytes):
    """Самая длинная цепочка циклов по возрастающим страницам (дыры допустимы)."""
    loops = []
    for m in RE_LOOP.finditer(d):
        page = (m.group(1)[0] >> 4) if m.group(1) is not None else m.group(2)[0]
        loops.append((m.start(), page, u16(m.group(3))))
    best, cur = [], []
    for it in loops:
        if cur and (it[0] - cur[-1][0] > 0x20 or it[1] <= cur[-1][1]):
            best = max(best, cur, key=len)
            cur = []
        cur.append(it)
    return max(best, cur, key=len)


def find_store(d: bytes, routine):
    """Вход процедуры (calls) и RAM-переменная, куда кладётся r4."""
    first = routine[0][0]
    for m in re.finditer(rb"\xda(.)(..)", d, re.S):
        tgt = (m.group(1)[0] << 16) | u16(m.group(2))
        if 0 <= first - tgt <= 0x10:
            s = re.match(rb"\xe6\x00(.)\x00(?:..)?\xf6\xf4(..)", d[m.end():m.end() + 12], re.S)
            if s:
                return tgt, m.start(), phys(s.group(1)[0], u16(s.group(2)))
            return tgt, m.start(), None
    return None, None, None


def find_check(d: bytes, routine, var):
    """Проверка P0601: cmp Rn,[поле] под EXTP. Возвращает (адрес, поле, res|None).

    Вариант 1 (I303/I327/A303/A327) -- сразу за последним циклом, сравнивается
    r14. Вариант 2 (I428/I429) -- отдельно: mov Rn,[переменная] под EXTP RAM,
    затем cmp Rn,[поле]. res -- адрес слова состояния монитора, куда пишет
    `or [res],#0x203` при несовпадении (номер монитора P0601).
    """
    end = routine[-1][0] + 18  # 16 байт цикла + jmpr cc_ULE назад
    cands = []
    m = re.match(rb"\xd7\x40(.)\x00\x42\xfe(..)", d[end:end + 8], re.S)
    if m:
        cands.append((end, m))
    if var is not None:
        pat = (rb"\xd7\x40" + bytes([var >> 14]) + rb"\x00\xf2([\xf0-\xff])"
               + re.escape(struct.pack("<H", var & 0x3FFF)) + rb"\xd7\x40(.)\x00\x42")
        for c in re.finditer(pat, d, re.S):
            reg = c.group(1)
            mm = re.match(rb"\xd7\x40(.)\x00\x42" + re.escape(reg) + rb"(..)",
                          d[c.start() + 8:c.start() + 16], re.S)
            if mm and mm.group(1)[0] not in RAM_PAGES:
                cands.append((c.start() + 8, mm))
    for at, m in cands:
        field = phys(m.group(1)[0], u16(m.group(2)))
        r = re.search(rb"\xe6[\xf0-\xff]\x03\x02\xd7\x40\x3c\x00\x74[\xf0-\xff](..)",
                      d[at:at + 0x20], re.S)
        return at, field, (u16(r.group(1)) if r else None)
    return None, None, None


def checksum_sum(d: bytes, routine) -> int:
    """16-битная сумма байт страниц процедуры (add без addc)."""
    s = 0
    for _, p, lim in routine:
        s += sum(d[p << 14:(p << 14) + lim + 1])
    return s & 0xFFFF


def monitors(d: bytes):
    """Маска, число мониторов, база массива состояний, таблицы кодов."""
    out = {}
    disp = list(RE_DISP.finditer(d))
    if disp:
        m = disp[0]
        out["mask"] = phys(m.group(3)[0], u16(m.group(4)))
        cnt = m.group(2)
        e = re.search(rb"\x25\x8f" + re.escape(cnt) + rb"\xd7\x40.\x00\xf3[\xf0-\xff]"
                      + re.escape(cnt) + rb"\x47[\xf0-\xff](.)\x00", d, re.S)
        if e:
            out["n"] = e.group(1)[0] + 1
        a = RE_ARR.search(d, max(0, m.start() - 0x30), m.start())
        if a:
            out["arr"] = phys(a.group(1)[0], u16(a.group(2)))
        out["disp"] = m.start()
        out["disp_n"] = len({phys(x.group(3)[0], u16(x.group(4))) for x in disp})
    t = RE_TRANS.search(d)
    if t:
        pg = t.group(3)[0]
        out["trans"] = t.start()
        out["sel"] = phys(t.group(1)[0], u16(t.group(2)))
        out["tables"] = [phys(pg, u16(t.group(i))) for i in (4, 5, 6, 7)]
        steps = {b - a for a, b in zip(out["tables"], out["tables"][1:])}
        out["step"] = steps.pop() if len(steps) == 1 else None
    return out


def codes_at(d: bytes, tables, idx):
    """Сырые 16-битные значения четырёх таблиц на индексе idx."""
    return [u16(d[t + 2 * idx:t + 2 * idx + 2]) for t in tables]


def dtc_at(d: bytes, tables, idx):
    """Уникальные ненулевые коды на индексе idx как строки PXXXX."""
    uniq = []
    for c in codes_at(d, tables, idx):
        if c != NO_CODE and c not in uniq:
            uniq.append(c)
    return [f"P{c:04X}" for c in uniq]


def p0601_idx(mon, res):
    """Индекс монитора P0601 из res (цель записи or [res]) и базы массива."""
    if res is None or "arr" not in mon:
        return None
    return ((res - mon["arr"]) & 0x3FFF) // 2


def dump_layout(d: bytes, sw: str, mon: dict, pi) -> None:
    """Полное соответствие idx -> DTC по образу."""
    print(f"\n  раскладка мониторов {sw}: маска 0x{mon['mask']:05X}, N={mon.get('n', '?')}, "
          f"таблицы {','.join(f'{t:05X}' for t in mon.get('tables', []))}")
    if "tables" not in mon or "n" not in mon:
        print("    (таблицы/N не выведены)")
        return
    for i in range(mon["n"]):
        dtc = dtc_at(d, mon["tables"], i)
        if not dtc and d[mon["mask"] + i] == 0:
            continue
        flag = " <- P0601 (пишет проверка КС)" if i == pi else ""
        print(f"    idx {i:>2} 0x{mon['mask'] + i:05X} кл {d[mon['mask'] + i]:>2} "
              f"{', '.join(dtc) or '-'}{flag}")


def parse_args(argv):
    opts = {"-v": False, "--layout": None, "--csv": None}
    rest = []
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "-v":
            opts["-v"] = True
            i += 1
        elif a in ("--layout", "--csv"):
            opts[a] = argv[i + 1]
            i += 2
        else:
            rest.append(a)
            i += 1
    return opts, rest


def main() -> int:
    opts, rest = parse_args(sys.argv[1:])
    if not rest:
        print(__doc__)
        return 1
    folder = rest[0]
    official = {}
    if len(rest) > 1:
        with open(rest[1], encoding="utf-8") as f:
            for r in csv.DictReader(f):
                official[r["sw_id"]] = int(r["checksum"].strip(), 16)

    want_layout = None
    if opts["--layout"]:
        want_layout = {s.strip() for s in opts["--layout"].split(",")}

    st = {"img": 0, "nocode": 0, "cf": 0, "cfn": 0, "co": 0, "con": 0,
          "p601": 0, "p601n": 0, "lay": 0, "layn": 0}
    nocode, bad, rows = [], [], []
    ns, masks = {}, {}
    to_dump, seen_family = [], set()

    print("== Контрольная сумма ПЗУ ==")
    print(f"{'файл':<14}{'сброс':<7}{'проц.':<7}{'страницы':<10}{'предел':<7}"
          f"{'сумма':<9}{'поле':<8}{'расч':<6}{'образ':<6}{'инв':<4}{'ВАЗ':<6}{'P0601':<6}итог")
    for fn in sorted(os.listdir(folder)):
        if not fn.lower().endswith(".bin"):
            continue
        with open(os.path.join(folder, fn), "rb") as f:
            d = f.read()
        sw = fn[:-4]
        st["img"] += 1
        nv, reset, _dpp = vectors(d)
        routine = find_routine(d)
        if len(routine) < 8 or reset is None:
            print(f"{sw:<14}{reset or 0:06X} процедура КС по шаблону М73/М74К не найдена "
                  f"(JMPS в таблице 0: {nv})")
            st["nocode"] += 1
            nocode.append(sw)
            continue
        entry, _call, var = find_store(d, routine)
        _chk, field, res = find_check(d, routine, var)
        pages = [p for _, p, _ in routine]
        segs, s0 = [], pages[0]
        for a, b in zip(pages, pages[1:] + [None]):
            if b != a + 1:
                segs.append(f"{s0:X}" + (f"-{a:X}" if a != s0 else ""))
                s0 = b
        last_lim = routine[-1][2]
        s = checksum_sum(d, routine)
        if field is None:
            print(f"{sw:<14}{reset:06X} {entry or 0:06X} {','.join(segs):<10}{last_lim:<7X}"
                  f"{s:04X}     проверка P0601 не найдена")
            st["nocode"] += 1
            nocode.append(sw)
            continue
        stored = u16(d[field:field + 2])
        inv = d[field + 2] == 0xFF - d[field] and d[field + 3] == 0xFF - d[field + 1]
        off = official.get(sw)
        st["cfn"] += 1
        st["cf"] += s == stored
        if off is not None:
            st["con"] += 1
            st["co"] += s == off

        mon = monitors(d)
        pi = p0601_idx(mon, res)
        p601_ok = None
        if pi is not None and "tables" in mon and "n" in mon:
            idx_tab = [i for i in range(mon["n"]) if P0601 in codes_at(d, mon["tables"], i)]
            st["p601n"] += 1
            p601_ok = idx_tab == [pi]
            st["p601"] += p601_ok

        ok = s == stored and (off is None or s == off)
        if not ok:
            bad.append(sw)
        p601s = "-" if pi is None else (f"{pi}ok" if p601_ok else f"{pi}!")
        print(f"{sw:<14}{reset:06X} {entry:06X} {','.join(segs):<10}{last_lim:<7X}"
              f"{s:04X}     {field:05X}   {s:04X}  {stored:04X}  {'да' if inv else 'НЕТ':<4}"
              f"{'ok' if off == s else ('-' if off is None else f'{off:04X}'):<6}"
              f"{p601s:<6}{'СХОДИТСЯ' if ok else 'НЕ СХОДИТСЯ'}")

        # учёт раскладки мониторов
        if "mask" in mon and "tables" in mon and "n" in mon:
            st["layn"] += 1
            st["lay"] += 1
            ns.setdefault(mon["n"], []).append(sw)
            masks.setdefault((mon["mask"], tuple(mon["tables"]), mon.get("step")), []).append(sw)
            rows.append({
                "sw_id": sw, "mask": f"0x{mon['mask']:05X}", "count": mon["n"],
                "trans": f"0x{mon.get('trans', 0):06X}",
                "table0": f"0x{mon['tables'][0]:05X}", "table1": f"0x{mon['tables'][1]:05X}",
                "table2": f"0x{mon['tables'][2]:05X}", "table3": f"0x{mon['tables'][3]:05X}",
                "step": f"0x{mon['step']:X}" if mon.get("step") else "",
                "p0601_idx_check": pi if pi is not None else "",
                "p0601_idx_tables": ";".join(
                    str(i) for i in range(mon["n"]) if P0601 in codes_at(d, mon["tables"], i)),
                "p0601_mask_byte": d[mon["mask"] + pi] if pi is not None else "",
            })
        else:
            st["layn"] += 1

        # дамп idx->DTC (после сводки): по -v все; по --layout заданные; иначе
        # по умолчанию -- первый образ каждого семейства (итэлма / М74К).
        family = "m74k" if sw.startswith(("I428", "I429")) else "itelma"
        default_dump = want_layout is None and not opts["-v"] and family not in seen_family
        if "tables" in mon and "n" in mon and (
                opts["-v"] or (want_layout and sw in want_layout) or default_dump):
            to_dump.append((d, sw, mon, pi))
            seen_family.add(family)

    print()
    print(f"образов {st['img']}; разобрано {st['img'] - st['nocode']}; "
          f"без разбора {st['nocode']}: {', '.join(nocode) or 'нет'}")
    print()
    print("== Контрольная сумма: охват ==")
    print(f"расчёт = поле образа : {st['cf']} из {st['cfn']}")
    print(f"расчёт = таблица ВАЗ : {st['co']} из {st['con']}")
    print(f"не сходится          : {', '.join(bad) or 'нет'}")
    print()
    print("== Мониторы: охват ==")
    print(f"раскладка выведена (маска+N+таблицы) : {st['lay']} из {st['layn']}")
    print(f"P0601: idx из проверки КС = idx кода 0x0601 в таблицах : {st['p601']} из {st['p601n']}")
    print("число мониторов N -> образов:")
    for n, ids in sorted(ns.items()):
        print(f"  N={n}: {len(ids)} -- {', '.join(ids)}")
    print("раскладки (маска, таблицы, шаг) -> образов:")
    for (mask, tabs, step), ids in sorted(masks.items(), key=lambda kv: -len(kv[1])):
        print(f"  0x{mask:05X} {','.join(f'{t:05X}' for t in tabs)} "
              f"шаг {('0x%X' % step) if step else '?'} : {len(ids)}")

    if to_dump:
        print()
        print("== Соответствие idx -> DTC ==")
        for d, sw, mon, pi in to_dump:
            dump_layout(d, sw, mon, pi)

    if opts["--csv"] and rows:
        keys = ["sw_id", "mask", "count", "trans", "table0", "table1", "table2",
                "table3", "step", "p0601_idx_check", "p0601_idx_tables", "p0601_mask_byte"]
        os.makedirs(os.path.dirname(os.path.abspath(opts["--csv"])), exist_ok=True)
        with open(opts["--csv"], "w", encoding="utf-8", newline="") as f:
            w = csv.DictWriter(f, fieldnames=keys)
            w.writeheader()
            w.writerows(rows)
        print(f"\nраскладка мониторов выгружена: {opts['--csv']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
