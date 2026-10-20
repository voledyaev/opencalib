"""Адсорбер и «сырые» группы разметки (иммобилайзер, тормоз, сцепление, дроссель,
давление масла) -- вывод адресов из машинного кода каждого образа и сверка
с разметкой.

Почему так, а не по разметке: разметка даёт для всех 53 ЭБУ М74 почти одни и те
же адреса (0x85FAC..., 0x804B7, 0x89526...), т. е. адреса у него шаблонные.
Совпадение стоковых байт этого не опровергает (байт 0/1/3 совпадёт случайно),
поэтому адрес надо брать из кода-потребителя самого образа.

Сигнатуры сняты с I444GI04 (разбор -- docs/re/adsorber_raw.md); в них
подставлены джокеры там, где от версии к версии меняются RAM, биты флагов и
адреса вызовов. Константа страницы EXTP (0x380) тоже под джокером.
Если сигнатура в образе не найдена или найдена неоднозначно -- так и
печатается, адрес не угадывается.

    uv run python -I tools/derive_adsorber_raw.py images/stock_public [--verbose]
"""

from __future__ import annotations

import json
import os
import re
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from verify_checksum import dpp_layout  # noqa: E402  раскладка DPP из кода инициализации

S = re.S
X = rb"\xd7\x40.."                     # extp #page,#1 -- страница под джокером
RAM_OR_CAL = rb"(..)"


def u16(d, a):
    return struct.unpack_from("<H", d, a)[0]


class Img:
    def __init__(self, d: bytes):
        self.d = d
        lay = dpp_layout(d)
        # В коде есть и загрузочная раскладка DPP (0x300, 0x301, 0x30E);
        # калибровки -- это страницы 0x320-0x323, их и берём (как
        # verify_checksum.py). Неоднозначность -- адреса не переводим.
        self.dpp = {}
        for n, v in lay.items():
            cal = [p for p in v if 0x320 <= p <= 0x323]
            if len(cal) == 1:
                self.dpp[n] = cal[0]
        self.ok = all(n in self.dpp for n in (0, 1, 2))

    def f(self, a16: int) -> int:
        """16-битный адрес данных -> смещение в файле по DPP."""
        page = self.dpp[a16 >> 14]
        return page * 0x4000 + (a16 & 0x3FFF) - 0xC00000

    def is_cal(self, a16: int) -> bool:
        return 0x80000 <= self.f(a16) < 0x8C000

    @staticmethod
    def call_target(seg: int, lohi: bytes) -> int:
        return (seg << 16 | struct.unpack("<H", lohi)[0]) - 0xC00000

    def code(self):
        return self.d[:0x80000]


def uniq(vals):
    s = sorted(set(vals))
    return s[0] if len(s) == 1 else (None if not s else s)


# --- адсорбер -------------------------------------------------------------

# FUN_c1de1c @0xC1DE2C: карта скважности клапана продувки, вход -- нагрузка
# и обороты; дальше результат <<7 (shl r1,#7) идёт в ограничитель скорости.
RE_PURGE_MAP = re.compile(
    rb"\xe6\xfc(..)" + X + rb"\xf2\xfd..\xd7\x40..\xf2\xfe..\xda(.)(..)"
    rb"\xf1\xc8\x0d\x01\xe1\x0c\xc0([\xc0-\xcf])\x5c([\x70-\x7f])", S)
# (регистр под movbz/shl в ранних версиях другой: r9 вместо r1 -- джокер,
#  но один и тот же в обеих инструкциях, это проверяется ниже)
# Там же @0xC1DFC0: movb RL6,[разрешение]; jmpr cc_EQ -> снять разрешение.
RE_PURGE_EN = re.compile(rb"\xf3\xfc(..)\x2d.\x9a", S)
# FUN_c29d0a @0xC29E96: «если X > [EB] и Y > [EA] -- ждать выдержку»
RE_PURGE_EAEB = re.compile(
    X + rb"\xf3[\xf0-\xff]..\x43[\xf0-\xff](..)\xfd." +
    X + rb"\xf3[\xf0-\xff]..\x43[\xf0-\xff](..)\xfd.\x4a", S)


def derive_purge(im: Img):
    out = {}
    m = [x for x in RE_PURGE_MAP.finditer(im.code())
         if x.group(4)[0] & 15 == x.group(5)[0] & 15]
    if len(m) != 1:
        return {"err": f"карта продувки: {len(m)} совпадений"}
    m = m[0]
    desc = im.f(u16(m.group(1), 0))
    d = im.d
    nx, ny = d[desc], d[desc + 4]
    out["desc"] = desc
    out["map"] = im.f(u16(d, desc + 8))
    out["shape"] = (nx, ny)
    out["xaxis"] = im.f(u16(d, desc + 2))
    out["yaxis"] = im.f(u16(d, desc + 6))
    # Разрешение ищем в той же функции, после вызова карты: первое movb из
    # калибровки без EXTP перед ним, за которым jmpr cc_EQ.
    seg = im.code()[m.end(): m.end() + 0x300]
    en = [im.f(u16(x.group(1), 0)) for x in RE_PURGE_EN.finditer(seg)
          if im.is_cal(u16(x.group(1), 0))]
    out["enable"] = en[0] if en else None
    ee = [(im.f(u16(x.group(2), 0)), im.f(u16(x.group(1), 0)))
          for x in RE_PURGE_EAEB.finditer(im.code())
          if im.is_cal(u16(x.group(1), 0)) and im.is_cal(u16(x.group(2), 0))]
    out["eaeb"] = ee[0] if len(ee) == 1 else (ee or None)
    return out


# --- мониторы ---------------------------------------------------------------

# FUN_c31b9e: четыре параллельные таблицы кодов u16 по индексу монитора.
RE_DTC_TABLES = re.compile(
    rb"\xd4\x4d(..)\x0d.\x9a\xf2\x05\x10\xc0\x2d\x5c\x1d\xd4\x4d(..)\x0d."
    rb"\x9a\xf2\x05\x20\xc0\x2d\x5c\x1d\xd4\x4d(..)\x0d.\xc0\x2d\x5c\x1d"
    rb"\xd4\x4d(..)", S)
# FUN_c32918: movbz r12,[номер]; movb RL1,[r12+#маска]; jmpr cc_EQ мимо вызова
RE_MASK = re.compile(rb"\xc2\xfc..\xf4\x2c(..)\x2d", S)


def derive_monitors(im: Img):
    t = list(RE_DTC_TABLES.finditer(im.code()))
    mk = [u16(x.group(1), 0) for x in RE_MASK.finditer(im.code())]
    mk = uniq(mk)
    if len(t) < 1 or not isinstance(mk, int):
        return {"err": f"таблицы {len(t)}, маска {mk}"}
    tabs = [im.f(u16(t[0].group(i), 0)) for i in range(1, 5)]
    n = (tabs[1] - tabs[0]) // 2
    mask = im.f(mk)
    codes = {}
    for i in range(n):
        for tb in tabs:
            c = u16(im.d, tb + 2 * i)
            if c != 0xFFFF:
                codes.setdefault(c, set()).add(i)
    return {"mask": mask, "tables": tabs, "n": n, "codes": codes}


def mask_addr(mon, *pcodes):
    """Адрес байта маски монитора, у которого есть хотя бы один из кодов."""
    idx = set()
    for p in pcodes:
        idx |= mon["codes"].get(p, set())
    if len(idx) != 1:
        return None if not idx else sorted(mon["mask"] + i for i in idx)
    return mon["mask"] + idx.pop()


# --- иммобилайзер -----------------------------------------------------------

# FUN_c4c9ec и ещё 6 мест: «movb RL1,[флаг]; jmpr cc_EQ/NE ...; bset <разрешение>».
# Бит разрешения пуска от версии к версии свой (fd6a.8, fd6a.3, fd78.2 ...):
# bset bitoff.n = <n<<4|0xF> <bitoff>, оба байта под джокером.
BSET = rb"([\x0f\x1f\x2f\x3f\x4f\x5f\x6f\x7f\x8f\x9f\xaf\xbf\xcf\xdf\xef\xff].)"
RE_IMMO_A = re.compile(rb"\xf3\xf2(..)\x2d." + X + rb"\xf3\xf4..\x49\x45\x9d." + BSET, S)
RE_IMMO_B = re.compile(rb"\xf3\xf2(..)\x3d." + BSET, S)
# FUN_c1ac48: movb RL1,[x]; cmpb RL1,#1; jmpr cc_NE; bmovn r8.15,<разрешение>.
# bmovn r8.15,bitoff.n = 3A <bitoff> F8 <n<<4|0xF> -- последние байты те же,
# что у bset того же бита, по ним и привязываемся к флагу разрешения.
RE_IMMO_C = re.compile(rb"\xf3\xf2(..)\x49\x21\x3d\x03\x3a(.)\xf8(.)\x0d\x01\xfe\xf8", S)


def derive_immo(im: Img):
    a = [(u16(x.group(1), 0), x.group(2)) for x in RE_IMMO_A.finditer(im.code())]
    if not a:
        return {"err": "нет шаблона FUN_c4c9ec"}
    bit = uniq(b for _, b in a)
    if not isinstance(bit, bytes):
        return {"err": f"бит разрешения неоднозначен {bit}"}
    flag = uniq(x for x, _ in a)
    b = [u16(x.group(1), 0) for x in RE_IMMO_B.finditer(im.code()) if x.group(2) == bit]
    allreads = a + [(x, bit) for x in b]
    flag_all = uniq(x for x, _ in allreads)
    c = [u16(x.group(1), 0) for x in RE_IMMO_C.finditer(im.code())
         if x.group(2)[0] == bit[1] and x.group(3)[0] == bit[0]]  # тот же бит
    return {"flag": im.f(flag_all) if isinstance(flag_all, int) else flag_all,
            "reads": len(allreads),
            "lamp": im.f(c[0]) if len(c) == 1 else None}


# --- тормоз / сцепление -----------------------------------------------------

# FUN_c3f164 @0xC3FCC0: movb RLn,[x]; cmpb RLn,#0; jmpr cc_ULE; jnb <тормоз>;
# [jnb r8.k;] mov r12,#0 -- обнуление педали при нажатом тормозе. Регистр,
# бит тормоза и проверка r8.k от версии к версии разные (в ранних её нет).
RE_BRAKE = re.compile(rb"\xf3([\xf0-\xff])(..)\x49(.)\xfd.\x9a...(?:\x9a\xf8..)?\xe0\x0c\x0d\x01", S)
# FUN_c3e868 @0xC3E874: первая инструкция после пролога -- bmovn r8.15,..;
# затем movb RLn,[x]; cmpb RLn,#0; jmpr cc_ULE; bset/bclr PSW-копии;
# bmov r8.k -- выбор источника сигнала сцепления. Без bmovn r8.15 впереди
# шаблон «movb; cmpb #0; -> бит r8» в той же функции встречается ещё раз.
# В части версий вместо bmovn перед чтением -- «bmov r6.k,..; movb [r0+#n],RL6».
RE_CLUTCH_SRC = re.compile(rb"(?:\x3a.\xf8[\x0f-\xff]|\x4a.\xf6.\xe4\xc0.\x00)\xf3([\xf0-\xff])(..)\x49(.)\xfd\x02\x6f\x88\x0d\x01\x6e\x88\x4a\x88\xf8.", S)
# там же @0xC3F094: movb RL6,[x]; jmpr cc_EQ -> bclr r12.15 (флаг сцепления = 0)
RE_CLUTCH_EN = re.compile(rb"\xf3\xfc(..)\x2d\x04\xf0\x6c\x4a\xf6\xfc\xff\x0d\x01\xfe\xfc", S)


def reg_ok(m):
    """movb RLn,mem (F3 Fn) и cmpb RLn,#0 (49 n0) -- один и тот же регистр."""
    return m.group(1)[0] & 15 == m.group(3)[0] >> 4 and m.group(3)[0] & 15 == 0


def derive_brake(im: Img):
    v = [u16(m.group(2), 0) for m in RE_BRAKE.finditer(im.code())
         if reg_ok(m) and im.is_cal(u16(m.group(2), 0))]
    v = uniq(v)
    return im.f(v) if isinstance(v, int) else v


def derive_clutch_src(im: Img, en_pos):
    """Чтение источника сцепления -- в той же функции, что и разрешение,
    не далее 0x1000 байт до него (у I444GI04 0x81C)."""
    if en_pos is None:
        return None
    v = [u16(m.group(2), 0) for m in RE_CLUTCH_SRC.finditer(im.code(), max(0, en_pos - 0x1000), en_pos)
         if reg_ok(m) and im.is_cal(u16(m.group(2), 0))]
    v = uniq(v)
    return im.f(v) if isinstance(v, int) else v


def one(rx, im):
    m = [u16(x.group(1), 0) for x in rx.finditer(im.code())]
    m = uniq(m)
    return im.f(m) if isinstance(m, int) else m


# --- дроссель ---------------------------------------------------------------

# FUN_c3879a @0xC389FC..0xC38A3E: ограничитель скорости заданного положения
# дросселя. jmpr cc_N по знаку прироста, затем две одинаковые по форме ветки:
# сохранить r14/r15, mov r12,#дескриптор; mov r13,[X]; mov r14,[обороты];
# calls <2D i16>; mov r7,r4; восстановить. Первая ветка -- прирост >= 0.
RE_LIMITER = re.compile(
    rb"\x6d.\x88.\x88.\xe6\xfc(..)" + X + rb"\xf2\xfd(..)" + X + rb"\xf2\xfe(..)\xda(...)"
    rb"\xf0.\x98.\x98.\x0d.\x88.\x88.\xe6\xfc(..)" + X + rb"\xf2\xfd\2" + X +
    rb"\xf2\xfe\3\xda\4", S)
# Перед ним в той же функции: mov r12,#дескриптор; mov r13,[педаль];
# calls <1D>; mov r9,r4 -- характеристика «педаль -> заданное положение».
RE_CALL1 = re.compile(rb"\xe6\xfc(..)" + X + rb"\xf2\xfd(..)\xda...\xf0[\x04-\xf4]", S)


def derive_throttle(im: Img):
    lim = list(RE_LIMITER.finditer(im.code()))
    if len(lim) != 1:
        return {"err": f"ограничитель: {len(lim)} совпадений"}
    m = lim[0]
    out = {}
    for name, g in (("rise", 1), ("fall", 5)):
        dsc = im.f(u16(m.group(g), 0))
        out[name] = (im.f(u16(im.d, dsc + 8)), im.d[dsc], im.d[dsc + 4])
    # последний 1D-вызов не далее 0x200 байт до ограничителя
    c1 = list(RE_CALL1.finditer(im.code(), m.start() - 0x200, m.start()))
    if c1:
        dsc = im.f(u16(c1[-1].group(1), 0))
        out["pedal"] = (im.f(u16(im.d, dsc + 4)), im.f(u16(im.d, dsc + 2)), im.d[dsc])
    return out


# --- сверка -------------------------------------------------------------------

def main() -> int:
    folder = sys.argv[1]
    verbose = "--verbose" in sys.argv
    root = os.path.dirname(HERE)
    markup = json.load(open(os.path.join(root, "data", "markup.json")))
    files = sorted(f for f in os.listdir(folder) if f.endswith(".bin"))
    tally = {}

    def check(key, sw, derived, claimed):
        st = tally.setdefault(key, {"нашли": 0, "сверено": 0, "совпало": 0, "расхождения": [],
                                    "без_кода": [], "адреса": set()})
        if derived is None or isinstance(derived, (list, str)):
            if claimed is not None:
                # разметка адрес даёт, а потребителя в коде не нашли
                st["без_кода"].append((sw, claimed))
            return "—"
        st["нашли"] += 1
        st["адреса"].add(derived)
        if claimed is None:
            return "+"
        st["сверено"] += 1
        if derived == claimed:
            st["совпало"] += 1
            return "="
        st["расхождения"].append((sw, derived, claimed))
        return "≠"

    for fn in files:
        sw = fn[:-4]
        d = open(os.path.join(folder, fn), "rb").read()
        im = Img(d)
        mk = markup.get(sw)
        row = [sw]
        if not im.ok:
            print(sw, "DPP не выведена", dpp_layout(d))
            continue
        pg = derive_purge(im)
        mon = derive_monitors(im)
        imm = derive_immo(im)
        thr = derive_throttle(im)
        ads = mk["functions"].get("adsorber") if mk else None
        ad = [e["addr"] for e in ads["edits"]] if ads else None
        raw = mk.get("raw", {}) if mk else {}

        # карта: в разметке 56 байт; по коду -- данные 8x8, разметка = строки 1..7
        if "map" in pg:
            nx, ny = pg["shape"]
            der = (pg["map"] + ny, pg["map"] + nx * ny - 1)
            cl = (ad[0], ad[55]) if ad else None
            row.append("карта " + check("ads_map", sw, der, cl))
            row.append("разреш " + check("ads_enable", sw, pg["enable"], ad[56] if ad else None))
            ee = pg["eaeb"] if isinstance(pg["eaeb"], tuple) else None
            row.append("EA/EB " + check("ads_eaeb", sw, ee, (ad[59], ad[60]) if ad else None))
        else:
            row.append("карта ?")
        if "mask" in mon:
            p41 = mask_addr(mon, 0x0441)
            p43 = mask_addr(mon, 0x0443, 0x0444, 0x0458, 0x0459)
            row.append("P0441 " + check("mask_p0441", sw, p41, ad[57] if ad else None))
            row.append("P0443 " + check("mask_p0443", sw, p43, ad[58] if ad else None))
            row.append("P1570 " + check("mask_immo", sw, mask_addr(mon, 0x1570),
                                        raw["immo"]["addr"][2] if "immo" in raw else None))
            row.append("P0504 " + check("mask_brake", sw, mask_addr(mon, 0x0504),
                                        raw["brake"]["addr"][0] if "brake" in raw else None))
            row.append("P0830 " + check("mask_clutch", sw, mask_addr(mon, 0x0830),
                                        raw["clutch"]["addr"][1] if "clutch" in raw else None))
            row.append("P0522 " + check("mask_oil", sw, mask_addr(mon, 0x0522, 0x0523),
                                        raw["pressure"]["addr"][0] if "pressure" in raw else None))
        else:
            row.append("мониторы ?")
        if "flag" in imm:
            row.append("иммо " + check("immo_flag", sw, imm["flag"],
                                       raw["immo"]["addr"][1] if "immo" in raw else None))
            row.append("лампа? " + check("immo_804b6", sw, imm["lamp"],
                                         raw["immo"]["addr"][0] if "immo" in raw else None))
        else:
            row.append("иммо ?")
        row.append("тормоз " + check("brake_flag", sw, derive_brake(im),
                                     raw["brake"]["addr"][1] if "brake" in raw else None))
        enm = list(RE_CLUTCH_EN.finditer(im.code()))
        row.append("сцепл " + check("clutch_src", sw,
                                    derive_clutch_src(im, enm[0].start() if len(enm) == 1 else None),
                                    raw["clutch"]["addr"][0] if "clutch" in raw else None))
        row.append("сцеплEN " + check("clutch_en", sw, one(RE_CLUTCH_EN, im),
                                      raw["clutch"]["addr"][2] if "clutch" in raw else None))
        th = raw.get("throttle", {}).get("addr")
        ta = raw.get("throttle_adc", {}).get("addr")
        th = (th[0], th[-1]) if th and len(th) > 1 else None
        ta = (ta[0], ta[-1]) if ta and len(ta) > 1 else None
        der = None
        if "rise" in thr:
            a, nx, ny = thr["rise"]
            der = (a, a + 2 * nx * ny - 1)
        row.append("ДЗ " + check("thr_rise", sw, der, th))
        der = None
        if "pedal" in thr:
            a, ax, n = thr["pedal"]
            der = (a, a + 2 * n - 1)
        row.append("педаль " + check("pedal_curve", sw, der, ta))
        print("  ".join(row))
        if verbose:
            print("   ", {k: (hex(v) if isinstance(v, int) else v) for k, v in pg.items()},
                  {k: (hex(v) if isinstance(v, int) else v) for k, v in imm.items()}, thr)

    fa = (lambda v: tuple(hex(x) for x in v) if isinstance(v, tuple) else hex(v))
    print("\nИтог (нашли в коде / сверено с разметкой / совпало / в разметке, без потребителя в коде):")
    for k, st in tally.items():
        print(f"  {k:12s} {st['нашли']:3d} / {st['сверено']:3d} / {st['совпало']:3d} / "
              f"{len(st['без_кода']):2d}   разных адресов по коду: "
              + ", ".join(str(fa(a)) for a in sorted(st["адреса"])[:6])
              + (" ..." if len(st["адреса"]) > 6 else ""))
        for sw, a, b in st["расхождения"]:
            print(f"      ≠ {sw}: код {fa(a)}, разметка {fa(b)}")
        if st["без_кода"]:
            print("      без потребителя: " + ", ".join(sw for sw, _ in st["без_кода"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
