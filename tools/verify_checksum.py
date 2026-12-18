"""Verify M74 ROM checksums directly from firmware code without markup.

Derive these parameters from each production image.
  - Initialization MOV DPPn,#imm = E6 0n lo hi sets the DPP layout.
  - Loops mov r13,#page ... cmp r12,#limit (E6 FD pp 03 ... 46 FC ll hh) establish the
    checksum pages and bounds.
  - The EXTP write of r4 to RAM after the call (DA C0 lo hi ... D7 40 pp pp F6 F4 aa
    aa) locates the result.
  - The P0601 check mov Rn,[variable], cmp Rn,[field] (F2 Fn aa aa 42 Fn ff ff) gives a
    16-bit field address. Translate it through DPP.

Compute the sum as the ECU does and check against the field and the official VAZ
checksum table. Analysis of I444GI04 (routine 0xC0CB32, check 0xC03F82) and machine
code emulation via tools/ghidra/EmuChecksum.java established this layout. Report
missing patterns explicitly.
    uv run python tools/verify_checksum.py <bin_dir> [official_checksums.csv]
"""

from __future__ import annotations

import csv
import os
import re
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from opencalib import checksum  # noqa: E402

RE_SW = re.compile(rb"[A-Z][0-9]{3}[A-Z]{2}[0-9A-Z]{2}")
RE_LOOP = re.compile(rb"\xe6\xfd(.)\x03(.{0,12}?)\x46\xfc(..)", re.S)


def dpp_layout(d: bytes):
    """Extract runtime DPP0..2 values from initialization (pages 0x3xx)."""
    out = {}
    for n in range(3):
        for m in re.finditer(bytes([0xE6, n]) + rb"(..)", d[:0x80000], re.S):
            v = struct.unpack("<H", m.group(1))[0]
            if 0x300 <= v <= 0x33F:
                out.setdefault(n, set()).add(v)
    return {n: sorted(v) for n, v in out.items()}


def find_routine(d: bytes):
    """Find the longest chain of checksum loops over consecutive pages."""
    loops = [(m.start(), m.group(1)[0] | 0x300, struct.unpack("<H", m.group(3))[0])
             for m in RE_LOOP.finditer(d[:0x80000])]
    best, cur = [], []
    for item in loops:
        if cur and (item[0] - cur[-1][0] > 0x40 or item[1] != cur[-1][1] + 1):
            best = max(best, cur, key=len)
            cur = []
        cur.append(item)
    best = max(best, cur, key=len)
    return best


def find_store_and_field(d: bytes, routine, dpp):
    """Locate the sum variable and the flash field used for comparison."""
    first = 0xC00000 + routine[0][0]
    # Use the nearest calls targeting the start of the loop chain. Extract
    # the segment from the call because some versions use 0xC1xxxx.
    calls = []
    for m in re.finditer(rb"\xda([\xc0-\xcc])(..)", d[:0x80000], re.S):
        tgt = (m.group(1)[0] << 16) | struct.unpack("<H", m.group(2))[0]
        if 0 <= first - tgt <= 0x20:
            calls.append((m, tgt))
    if not calls:
        return None, None, None, "вызов процедуры не найден"
    entry = calls[0][1]
    for c, _ in calls:
        tail = d[c.end():c.end() + 0x30]
        for s in re.finditer(rb"\xd7\x40(..)\xf6\xf4(..)", tail, re.S):
            var = s.group(2)
            # RAM reads and writes use the same EXTP 0x380 prefix. Without it,
            # DPP maps the same bytes to a different location.
            for chk in re.finditer(rb"\xd7\x40\x80\x03\xf2([\xf0-\xff])" + re.escape(var)
                                   + rb"\x42(.)(..)", d[:0x80000], re.S):
                if chk.group(2) != chk.group(1):
                    continue
                a16 = struct.unpack("<H", chk.group(3))[0]
                # The code also sets up a boot DPP layout. The checksum field belongs
                # to calibration pages 0x320-0x323.
                page = [p for p in dpp.get(a16 >> 14, []) if 0x320 <= p <= 0x323]
                if len(page) != 1:
                    return entry, var, chk.start(), f"DPP{a16 >> 14} неоднозначен: {page}"
                field = ((page[0] - 0x300) << 14) | (a16 & 0x3FFF)
                return entry, var, chk.start(), field
    return entry, None, None, "запись суммы или проверка P0601 не найдены"


def p0601_monitor(d: bytes, chk: int, dpp):
    """Derive P0601 state from code. Use or [0x3000 + 2*idx],r13 in the check for the
    index and movb RL1,[r12+#mask] in the dispatcher for the mask. Return (idx, mask
    byte) or None.
    """
    m = re.search(rb"\xd7\x40\x80\x03\x74[\xf0-\xff](..)", d[chk:chk + 0x30], re.S)
    if not m:
        return None
    res = struct.unpack("<H", m.group(1))[0]
    if not 0x3000 <= res < 0x3100:
        return None
    idx = (res - 0x3000) // 2
    for md in re.finditer(rb"\xc2\xfc..\xf4\x2c(..)\x2d", d[:0x80000], re.S):
        a16 = struct.unpack("<H", md.group(1))[0]
        page = [p for p in dpp.get(a16 >> 14, []) if 0x320 <= p <= 0x323]
        if len(page) == 1:
            mask = ((page[0] - 0x300) << 14) | (a16 & 0x3FFF)
            # The calibration mask can lie outside DPP2, e.g. I464GJ06_NFR uses
            # 0x8135C (DPP1). The dispatcher pattern occurs twice with the same
            # mask, so the first match suffices.
            if 0x80000 <= mask < 0x8C000:
                return idx, d[mask + idx]
    return None


def ecu_sum(d: bytes, routine, as_on_block: bool = False) -> int:
    """Compute the ECU sum. With as_on_block, sector 0x0F000 contains repeating 9b 1e in
    place of file zeros. Early versions include this sector.
    """
    if as_on_block:
        d = d[:0xF000] + b"\x9b\x1e" * 0x800 + d[0x10000:]
    s = 0
    for _, page, limit in routine:
        base = (page - 0x300) * 0x4000
        s += sum(d[base:base + limit + 1])
    return s & 0xFFFFFFFF


def prototype_words(data):
    """Check the independent BC2A store/compare and the two contiguous file ranges."""
    if (data[0x16dc0:0x16dcc] != bytes.fromhex("dac4449d d7400200 f6f22a3c")
            or data[0x515b8:0x515bc] != bytes.fromhex("e6022203")
            or data[0x4e6ca:0x4e6d8] != bytes.fromhex("f2fd58bd d7400200 42fd2a3c 2d07")):
        raise ValueError("не подтверждены запись или сравнение слова 0xBC2A")
    field = (0x322 << 14) + (0xbd58 & 0x3fff) - 0xc00000
    stored = struct.unpack_from("<H", data, field)[0]
    computed = (sum(data[:0xf000]) + sum(data[0x10000:0x8c000])) & 0xffff
    profile = checksum.find_params(data)
    if (not isinstance(profile, checksum.PrototypeParams) or profile.field != field
            or profile.calculate(data) != computed or (stored, computed) != (0x862b, 0x2af9)):
        raise ValueError("расчёт КС I414DA01 не совпал с независимой проверкой")
    return stored, computed


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__)
        return 1
    folder = sys.argv[1]
    official = {}
    if len(sys.argv) > 2:
        with open(sys.argv[2], encoding="utf-8") as f:
            for r in csv.DictReader(f):
                # Match case-insensitively. The table lists I464GJ06_nfr while the file
                # is I464GJ06_NFR.bin. Case-sensitive matching silently dropped two rows.
                official[r["sw_id"].upper()] = int(r["checksum"], 16)

    stats = {"ok": 0, "bad": 0, "nocode": 0, "off_ok": 0, "off_bad": 0, "off_none": 0}
    prototypes = 0
    shapes = {}
    reasons = {}
    print(f"{'файл':<14}{'разм':>8}  {'процедура':<9}{'страницы':<16}{'поле':<9}"
          f"{'расчёт':<8}{'в образе':<9}{'инв':<4}{'ВАЗ':<6} итог")
    for fn in sorted(os.listdir(folder)):
        if not fn.lower().endswith(".bin"):
            continue
        with open(os.path.join(folder, fn), "rb") as f:
            d = f.read()
        sw = fn[:-4]
        dpp = dpp_layout(d)
        routine = find_routine(d)
        if len(routine) < 8:
            if checksum.is_prototype(d):
                stored, computed = prototype_words(d)
                prototypes += 1
                print(f"{fn:<14}{len(d):>8}  C49D44   {'сегменты C0–C8':<16}0x8BD58 "
                      f"{computed:04X}    {stored:04X}     —   —     РАСХОЖДЕНИЕ В ЗАВОДСКОМ ОБРАЗЕ")
                continue
            print(f"{fn:<14}{len(d):>8}  процедура КС не найдена")
            stats["nocode"] += 1
            continue
        entry, var, chk, field = find_store_and_field(d, routine, dpp)
        pages = f"{routine[0][1]:X}-{routine[-1][1]:X}"
        short = [hex(p) + ":" + hex(lim) for _, p, lim in routine if lim != 0x3FFF]
        shape = (pages, tuple(short))
        shapes.setdefault(shape, []).append(sw)
        if not isinstance(field, int):
            print(f"{fn:<14}{len(d):>8}  0x{entry or 0:06X} {pages:<16}{field}")
            stats["nocode"] += 1
            continue
        s = ecu_sum(d, routine) & 0xFFFF
        stored = struct.unpack_from("<H", d, field)[0]
        inv = d[field + 2] == 0xFF - d[field] and d[field + 3] == 0xFF - d[field + 1]
        ok = s == stored
        why = ""
        if not ok:
            full15 = all(lim == 0x3FFF for _, _, lim in routine)
            mon = p0601_monitor(d, chk, dpp)
            if full15 and (ecu_sum(d, routine, True) & 0xFFFF) == stored:
                why = "ранняя версия: сектор 0x0F000 в сумме, на блоке 9b1e -- сходится"
                ok = True
            elif mon and mon[1] == 0:
                why = f"P0601 выключен в маске (idx {mon[0]}), поле не обновлялось"
            else:
                why = "НЕ ОБЪЯСНЕНО" + (f" (P0601 idx {mon[0]} = {mon[1]})" if mon else "")
        stats["ok" if ok else "bad"] += 1
        if why:
            reasons.setdefault(why.split(" (")[0], []).append(sw)
        off = official.get(sw.upper())
        if off is not None:
            stats["calc_off"] = stats.get("calc_off", 0) + (s == off)
            stats["calc_off_n"] = stats.get("calc_off_n", 0) + 1
            if s != off:
                stats.setdefault("calc_off_bad", []).append(f"{sw} {s:04X}/{off:04X}")
        if off is None:
            stats["off_none"] += 1
            offs = "-"
        else:
            stats["off_ok" if off == stored else "off_bad"] += 1
            offs = "ok" if off == stored else f"{off:04X}"
        print(f"{fn:<14}{len(d):>8}  {entry:06X} {pages:<16}0x{field:05X} "
              f"{s:04X}    {stored:04X}     {'да' if inv else 'НЕТ':<4}{offs:<6}"
              f"{'СХОДИТСЯ' if ok else 'НЕ СХОДИТСЯ'}  {why}")

    print()
    print("формы процедуры (страницы, неполные страницы) -> образов:")
    for (pages, short), ids in sorted(shapes.items(), key=lambda kv: -len(kv[1])):
        print(f"  {pages}  {', '.join(short) or 'все полные'}  : {len(ids)}")
    print()
    for why, ids in reasons.items():
        print(f"{why}: {len(ids)} -- {', '.join(ids)}")
    print()
    print(f"отдельно проверено предсерийных файлов I414DA01: {prototypes}")
    print(f"серийные, сумма ЭБУ = поле образа : {stats['ok']} да, {stats['bad']} нет, "
          f"{stats['nocode']} без разбора")
    print(f"поле образа = таблица ВАЗ: {stats['off_ok']} да, {stats['off_bad']} нет, "
          f"{stats['off_none']} нет строки в таблице")
    print(f"расчёт = таблица ВАЗ     : {stats.get('calc_off', 0)} из {stats.get('calc_off_n', 0)}"
          f"; расходятся: {', '.join(stats.get('calc_off_bad', [])) or 'нет'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
