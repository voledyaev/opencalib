"""Проверка КС ПЗУ и раскладки мониторов М73 / М74К (ST10F27x) по коду прошивки.

Отдельно от tools/verify_checksum.py (М74, XC2765X): у этих блоков флеш с
физического нуля, а не с 0xC00000, сумма 16-битная, адресация калибровок
через EXTP со страницей 0x1A/0x1D, а не через DPP. Метод тот же -- всё
выводится из машинного кода каждого образа, разметка не используется.

Для каждого образа:

  - векторы: JMPS (FA seg lo hi) с 0x000000, сброс в сегмент 0 -> база 0;
    DPP загрузчика -- из кода сброса (E6 0n lo hi);
  - процедура КС -- цепочка циклов
        mov r13,#стр ; extp r13,#1 ; movb RL1,[r12+] ; movbz r15,RL1 ;
        add r14,r15 ; cmp r12,#предел
    (E0 nD | E6 FD pp 00, DC 4D 99 2C C0 2F 00 EF 46 FC ll hh);
    отсюда страницы и границы. Сумма 16-битная (add без addc);
  - куда кладётся сумма -- после calls процедуры: mov DPP0,#стр; nop;
    mov [адр],r4 (E6 00 pp 00 CC 00 F6 F4 aa aa);
  - проверка P0601 -- extp #стр_поля,#1; cmp Rn,[поле] (D7 40 pp 00 42 Fn ..);
    при несовпадении or [0x400+2*idx],#0x203 под extp 0x3C -> номер монитора;
  - мониторы -- диспетчер (extp; movbz r12,[счётчик]; extp стр; movb RL1,
    [r12+#маска]; cmpb RL1,#0), конец цикла (subb [счётчик],ONES ...
    cmpb RL1,#N-1) и функция трансляции индекс -> код (4 таблицы).

Схема выведена на I303CE05 (процедура 0x01C3C8, проверка 0x01C632) и
I428RF09 (проверка 0x004138) листингом Ghidra (tools/ghidra/ListAt.java,
проект ghidra_work/C166FAM). «Бошевская» линия М73 (строка 0261204999,
I308/I317/I373/A308/A317/A373/A3028) устроена иначе; если шаблоны не
находятся -- это печатается, а не угадывается.

    python3 -I tools/verify_checksum_c166fam.py <папка_с_bin> [official_checksums.csv]
"""

from __future__ import annotations

import csv
import os
import re
import struct
import sys

# mov r13,#стр: короткая форма E0 (стр<<4 | 0xD) для страниц 0..15, длинная E6 FD pp 00
_SHORT = b"".join(re.escape(bytes([(p << 4) | 0xD])) for p in range(16))
RE_LOOP = re.compile(rb"(?:\xe0([" + _SHORT + rb"])|\xe6\xfd(.)\x00)"
                     rb"\xdc\x4d\x99\x2c\xc0\x2f\x00\xef\x46\xfc(..)", re.S)
RE_DISP = re.compile(rb"\xd7\x40(.)\x00\xc2\xfc(..)\xd7\x40(.)\x00\xf4\x2c(..)\x49\x20", re.S)
RE_ARR = re.compile(rb"\x5c\x1c\xd7\x40(.)\x00\xd4\x8c(..)", re.S)
RE_TRANS = re.compile(
    rb"\xf0\x1c\xc0\x2c\xd7\x40(.)\x00\xf4\x4c(..)"
    rb"\x9a\xf2.\x00\xc0\x2d\x5c\x1d\xd7\x40(.)\x00\xd4\xcd(..)\x0d."
    rb"\x9a\xf2.\x10\xc0\x2d\x5c\x1d\xd7\x40.\x00\xd4\xcd(..)\x0d."
    rb"\x9a\xf2.\x20\xc0\x2d\x5c\x1d\xd7\x40.\x00\xd4\xcd(..)\x0d."
    rb"\xc0\x2d\x5c\x1d\xd7\x40.\x00\xd4\xcd(..)\xf0\x4c\xdb\x00", re.S)
RAM_PAGES = (0x3C, 0x3D)  # XRAM 0xF0000-0xF7FFF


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
    # DPP загрузчика -- первые записи DPP0..3 в коде сброса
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
    """
    Проверка P0601: cmp Rn,[поле] под EXTP страницы калибровок. Вариант 1
    (I303/I327) -- сразу за последним циклом, сравнивается r14. Вариант 2
    (I428/I429) -- отдельный код: mov Rn,[переменная] под EXTP RAM, затем
    cmp Rn,[поле]. Возвращает (адрес, поле, idx монитора | None).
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
            mm = re.match(rb"\xd7\x40(.)\x00\x42" + re.escape(reg) + rb"(..)", d[c.start() + 8:c.start() + 16], re.S)
            if mm and mm.group(1)[0] not in RAM_PAGES:
                cands.append((c.start() + 8, mm))
    for at, m in cands:
        field = phys(m.group(1)[0], u16(m.group(2)))
        r = re.search(rb"\xe6[\xf0-\xff]\x03\x02\xd7\x40\x3c\x00\x74[\xf0-\xff](..)", d[at:at + 0x20], re.S)
        return at, field, (u16(r.group(1)) if r else None)
    return None, None, None


def monitors(d: bytes):
    """Маска, число мониторов, база массива состояний, таблицы кодов."""
    out = {}
    disp = list(RE_DISP.finditer(d))
    if disp:
        m = disp[0]
        out["mask"] = phys(m.group(3)[0], u16(m.group(4)))
        cnt = m.group(2)
        e = re.search(rb"\x25\x8f" + re.escape(cnt) + rb"\xd7\x40.\x00\xf3[\xf0-\xff]" + re.escape(cnt)
                      + rb"\x47[\xf0-\xff](.)\x00", d, re.S)
        if e:
            out["n"] = e.group(1)[0] + 1
        a = RE_ARR.search(d, max(0, m.start() - 0x30), m.start())
        if a:
            out["arr"] = phys(a.group(1)[0], u16(a.group(2)))
        out["disp_n"] = len({phys(x.group(3)[0], u16(x.group(4))) for x in disp})
    t = RE_TRANS.search(d)
    if t:
        pg = t.group(3)[0]
        out["tables"] = [phys(pg, u16(t.group(i))) for i in (4, 5, 6, 7)]
    return out


def codes_at(d: bytes, tables, idx):
    return [u16(d[t + 2 * idx:t + 2 * idx + 2]) for t in tables]


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__)
        return 1
    folder = sys.argv[1]
    official = {}
    if len(sys.argv) > 2:
        with open(sys.argv[2], encoding="utf-8") as f:
            for r in csv.DictReader(f):
                official[r["sw_id"]] = int(r["checksum"].strip(), 16)

    st = {"img": 0, "nocode": 0, "calc_field": 0, "calc_field_n": 0, "calc_off": 0,
          "calc_off_n": 0, "p0601_ok": 0, "p0601_n": 0}
    bad, shapes, nocode = [], {}, []
    print(f"{'файл':<14}{'разм':>7} {'сброс':<7}{'проц.':<7}{'страницы/пределы':<26}{'сумма→':<9}"
          f"{'поле':<8}{'расч':<5} {'образ':<5} {'инв':<4}{'ВАЗ':<5} {'idx':<4}{'маска':<6}{'N':<3}коды[idx] итог")
    for fn in sorted(os.listdir(folder)):
        if not fn.lower().endswith(".bin"):
            continue
        with open(os.path.join(folder, fn), "rb") as f:
            d = f.read()
        sw = fn[:-4]
        st["img"] += 1
        nv, reset, dpp = vectors(d)
        routine = find_routine(d)
        if len(routine) < 8 or reset is None:
            print(f"{fn:<14}{len(d):>7} {reset or 0:06X} процедура КС по шаблону М73/М74К не найдена "
                  f"(JMPS в таблице 0: {nv})")
            st["nocode"] += 1
            nocode.append(sw)
            continue
        entry, call, var = find_store(d, routine)
        chk, field, res = find_check(d, routine, var)
        pages = [p for _, p, _ in routine]
        segs, s0 = [], pages[0]
        for a, b in zip(pages, pages[1:] + [None]):
            if b != a + 1:
                segs.append(f"{s0:X}" + (f"-{a:X}" if a != s0 else ""))
                s0 = b
        short = [f"{p:X}:{lim:X}" for _, p, lim in routine if lim != 0x3FFF]
        shape = (",".join(segs), " ".join(short))
        shapes.setdefault(shape, []).append(sw)
        s = 0
        for _, p, lim in routine:
            s += sum(d[p << 14:(p << 14) + lim + 1])
        s &= 0xFFFF
        if field is None:
            print(f"{fn:<14}{len(d):>7} {reset:06X} {entry or 0:06X} {shape[0]+' '+shape[1]:<26}"
                  f"{'-' if var is None else f'{var:05X}':<9}проверка P0601 не найдена; расчёт {s:04X}")
            st["nocode"] += 1
            nocode.append(sw)
            continue
        stored = u16(d[field:field + 2])
        inv = d[field + 2] == 0xFF - d[field] and d[field + 3] == 0xFF - d[field + 1]
        st["calc_field_n"] += 1
        st["calc_field"] += s == stored
        off = official.get(sw)
        if off is not None:
            st["calc_off_n"] += 1
            st["calc_off"] += s == off
        mon = monitors(d)
        idx = (res - mon["arr"] & 0x3FFF) // 2 if res is not None and "arr" in mon else None
        mk = codes = "-"
        if idx is not None and "tables" in mon:
            codes = "/".join(f"{c:04X}" for c in codes_at(d, mon["tables"], idx))
            st["p0601_n"] += 1
            st["p0601_ok"] += 0x0601 in codes_at(d, mon["tables"], idx)
        if idx is not None and "mask" in mon:
            mk = d[mon["mask"] + idx]
        ok = s == stored and (off is None or s == off)
        if not ok:
            bad.append(sw)
        print(f"{fn:<14}{len(d):>7} {reset:06X} {entry:06X} {shape[0]+' '+shape[1]:<26}"
              f"{'-' if var is None else f'{var:05X}':<9}{field:05X}   {s:04X} {stored:04X}  "
              f"{'да' if inv else 'НЕТ':<4}{'-' if off is None else ('ok' if off == s else f'{off:04X}'):<5} "
              f"{idx if idx is not None else '-':<4}{mk:<6}{mon.get('n', '-'):<3}{codes} "
              f"{'СХОДИТСЯ' if ok else 'НЕ СХОДИТСЯ'}")
        if os.environ.get("C166FAM_VERBOSE"):
            print(f"    векторов JMPS {nv}, DPP загрузчика {dpp}, вызов {call:06X}, проверка {chk:06X}, "
                  f"мониторы {{{', '.join(f'{k}: ' + (str(v) if k == 'n' else hex(v) if isinstance(v, int) else str([hex(x) for x in v])) for k, v in mon.items())}}}")

    print()
    print("формы процедуры (страницы; неполные страницы) -> образов:")
    for (pg, short), ids in sorted(shapes.items(), key=lambda kv: -len(kv[1])):
        print(f"  {pg}; {short or 'все полные'} : {len(ids)} -- {', '.join(ids)}")
    print()
    print(f"образов {st['img']}; разобрано {st['img'] - st['nocode']}; "
          f"без разбора {st['nocode']}: {', '.join(nocode) or 'нет'}")
    print(f"расчёт = поле образа      : {st['calc_field']} из {st['calc_field_n']}")
    print(f"расчёт = таблица ВАЗ      : {st['calc_off']} из {st['calc_off_n']}")
    print(f"P0601 (код 0x0601) на idx монитора, который пишет проверка: {st['p0601_ok']} из {st['p0601_n']}")
    print(f"не сходится: {', '.join(bad) or 'нет'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
