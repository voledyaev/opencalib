"""Адреса отсечки, вентилятора и набора «пропуски» -- из кода каждого образа.

Для каждого заводского образа адреса калибровок выводятся из его
собственного машинного кода, без разметки, и затем сверяются с разметкой
(data/markup.json), если ЭБУ в ней есть.

Схемы кода разобраны на I444GI04 (docs/re/misfire_params.md):

  Отсечка (Ind_FuelOff). Четыре обработчика прерываний форсунок перед
  открытием проверяют один и тот же бит «отсечка» (у I444GI04 fd6e.5):
      jb БИТ ; extp 0x380 ; mov r12,[..] ; cmp r12,#20
      8A bb rr q0 D7 40 80 03 F2 FC .. .. 46 FC 14 00
  Бит, общий для всех четырёх, пишет функция ограничителя (FUN_c3976a):
      bmov БИТ, ff10.6        4A 88 bb q6
  Порог ЖЁСТКОЙ отсечки -- калибровка последнего сравнения с оборотами
  перед этим bmov: прямо в операнде (I444GI04: cmp r9,0x44ca) или
  загруженная в регистр, который потом сравнивается с оборотами (I474DD05:
  r14 = 0x82370 | 0x804CA по условию; обе печатаются, основная -- последняя).
  Уставка МЯГКОГО ограничителя -- калибровка-обороты той же функции,
  идущая в min() (cmp rX,[кал] ... mov rY,[кал]) или в выбор из двух.
  Почему по роли, а не по адресу: разметка для всех 52 ЭБУ М74 даёт
  один и тот же адрес 0x804CA, и проверить это можно только по коду.

  Вентилятор (Ind_Vent). FUN_c1d2d8: из двух порогов вычитается поправка
  с насыщением в 0, затем гистерезис по температуре ОЖ:
      cmpb RL1,[ОТКЛ] ; jmpr ule ; movb RLa,#0 ; jmpr ; movb RLa,[ОТКЛ] ; subb RLa,RL1
      cmpb RL1,[ВКЛ]  ; jmpr ule ; movb RL1,#0 ; jmpr ; movb RLb,[ВКЛ]  ; subb RLb,RL1
      ...
      cmpb Rвкл,[T]  ; jmpr ugt|ule  -- включение при T >= ВКЛ
      cmpb Rоткл,[T] ; jmpr c|nc     -- отключение при T <= ОТКЛ
  Роль порога (вкл/откл) берётся из того, каким условием сравнивается с
  температурой регистр, в который попал порог; адреса не угадываются по
  порядку.

  Пропуски. Окно оборотов детектора (FUN_c16792 / FUN_c3b8c6, бит fd46.2
  «детектор приостановлен»):
      extp ; mov rX,[обороты] ; cmp rX,[ВЕРХ] ; jmpr nc ; ... bmov
      extp ; mov rY,[обороты] ; cmp rY,[НИЗ]  ; jmpr ule
  Окна поправок в самом детекторе (FUN_c26c76 / продолжение 0xC26DEC):
      cmp r9,[A] ; jmpr ule ; extp ; mov r9,[обороты] ; cmp r9,[ВЕРХ] ; jmpr nc
      cmp r12,[НИЗ] ; jmpr ule ; cmp r12,[B] ; jmpr nc|c
  При «jmpr c» (поздние версии) за ним второе окно [B2, B3] -- в наборе
  разметки его нет, печатается как B2.
  Байт разрешения поправок: movb RLx,[C] ; jnb rx.1 / jnb rx.0 рядом.
  Маска мониторов -- из диспетчера (как в verify_checksum.py), номера
  мониторов P0300..P0304 -- по таблицам кодов, адрес которых берётся из
  функции трансляции (mov r4,[r13+#T1] ; ... ; mov r4,[r13+#T2], шаг
  T2-T1 = 2 x число мониторов).

Если шаблон в образе не найден -- это печатается, а не угадывается.

    uv run python -I tools/derive_misfire_params.py images/stock_public
"""

from __future__ import annotations

import glob
import json
import os
import re
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from verify_checksum import dpp_layout  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CODE_END = 0x80000

RE_ISR_CUT = re.compile(rb"\x8a(.).([\x00-\xf0])\xd7\x40\x80\x03\xf2\xfc..\x46\xfc\x14\x00", re.S)
RE_CAL_OP = re.compile(rb"([\x42\xf2])([\xf0-\xff])(..)", re.S)
# Между половинами у части версий (I455A*, I465AH06, I475M*) вставлен
# пересчёт поправки для порога ВКЛ -- допускаем до 16 байт.
RE_FAN = re.compile(
    rb"\x43[\xf0-\xff](..)\xfd\x02\xe1.\x0d[\x03\x04]\xf3(.)\1\x21.(\xf1.)?.{0,16}?"
    rb"\x43[\xf0-\xff](..)\xfd\x02\xe1.\x0d[\x03\x04]\xf3(.)\4\x21.(\xf1.)?",
    re.S)
# cmpb Rb,[T] под extp и следующий за ним условный jmpr (cc в старшей тетраде).
RE_CMPB_T = re.compile(rb"\xd7\x40\x80\x03\x43([\xf0-\xff])(..)([\x0d-\xfd])", re.S)
RE_MFWIN = re.compile(
    rb"\xd7\x40\x80\x03\xf2(.)(..)\x42\1(..)\x9d\x02\x6f\x88\x0d\x01\x6e\x88\x4a\x88..\xd7\x40\x80\x03\xf2(.)\2\x42\4(..)\xfd\x02\x6f\x88",
    re.S)


def u16(b: bytes) -> int:
    return struct.unpack("<H", b)[0]


class Img:
    def __init__(self, path: str):
        self.path = path
        self.d = open(path, "rb").read()
        self.c = self.d[:CODE_END]
        self.dpp = dpp_layout(self.d)

    def cal(self, a16: int):
        """16-битный адрес операнда -> файл, если он в калибровках (стр. 0x320-0x323)."""
        page = [p for p in self.dpp.get(a16 >> 14, []) if 0x320 <= p <= 0x323]
        if len(page) != 1:
            return None
        return ((page[0] - 0x300) << 14) | (a16 & 0x3FFF)


# ---------------------------------------------------------------- отсечка

EXTP_RAM = b"\xd7\x40\x80\x03"


def cal_ops(im: Img, lo: int, hi: int):
    """Операнды-калибровки 16 бит в mov/cmp Rw,mem (F2/42) на [lo, hi): (смещение, опкод, рег, файл).

    Операнд под extp 0x380 -- RAM (обороты, переменные), не калибровка."""
    out = []
    for o in RE_CAL_OP.finditer(im.c, lo, hi):
        if im.c[o.start() - 4:o.start()] == EXTP_RAM:
            continue
        f = im.cal(u16(o.group(3)))
        if f is not None and 0x80000 <= f < 0x84000:
            out.append((o.start(), o.group(1)[0], o.group(2)[0], f))
    return out


def plausible_rpm(im: Img, f: int) -> bool:
    # Отсекаем калибровки, которые идут в те же min()/сравнения, но оборотами
    # отсечки не являются (у I444GI04 0x80930 = 2500 -- предел аварийного
    # режима, 0x80AE2 = 300 -- гистерезис). Порог по значению стока -- не
    # доказательство, а фильтр; что поле -- обороты, доказано на I444GI04.
    return 3000 <= u16(im.d[f:f + 2]) <= 9000


def derive_fuel_off(im: Img):
    sites = {}
    for m in RE_ISR_CUT.finditer(im.c):
        key = (m.group(1)[0], m.group(2)[0] >> 4)
        sites.setdefault(key, []).append(m.start())
    # Бит отсечки -- тот, что проверяется во всех обработчиках форсунок
    # (по одному на цилиндр). Общий для них и бит «двигатель не вращается»,
    # поэтому бит отбирается по писателю: bmov БИТ,ff10.6 после сравнения
    # оборотов с порогом.
    cands = [k for k, v in sites.items() if len(v) >= 4]
    out = []
    for bo, bit in cands:
        for w in re.finditer(re.escape(bytes([0x4A, 0x88, bo, 0x60 | bit])), im.c):
            ws = w.start()
            # Последнее сравнение перед записью бита:
            #  а) cmp Rx,[порог] -- порог прямо в операнде (I444GI04: cmp r9,0x44ca);
            #  б) cmp Rx,[обороты] под extp -- порог заранее загружен в Rx,
            #     иногда одним из двух по условию (I474DD05: r14 = 0x82370 | 0x804CA).
            last = None
            for o in re.finditer(rb"(\xd7\x40\x80\x03)?\x42([\xf0-\xff])(..)", im.c[ws - 0x30:ws], re.S):
                last = o
            if not last:
                continue
            reg = last.group(2)[0]
            if last.group(1):
                hard = [f for _, op, r, f in cal_ops(im, ws - 0x100, ws) if op == 0xF2 and r == reg]
            else:
                f = im.cal(u16(last.group(3)))
                hard = [f] if f is not None else []
            hard = [f for f in hard if plausible_rpm(im, f)]
            if not hard:
                continue
            # Уставка мягкого ограничителя: обороты-калибровки той же
            # функции, участвующие в min() (cmp Rx,[кал] ... mov Ry,[кал]) или
            # в выборе «mov Rx,[кал1] / mov Rx,[кал2]», кроме порогов отсечки.
            ops = cal_ops(im, max(0, ws - 0x200), ws)
            soft = []
            for i, (at, op, r, f) in enumerate(ops):
                if f in hard or not plausible_rpm(im, f):
                    continue
                nxt = [x for x in ops[i + 1:] if x[0] - at <= 0x14]
                if op == 0x42 and any(x[1] == 0xF2 and x[3] == f for x in nxt):
                    soft.append(f)
                elif op == 0xF2 and any(x[1] == 0xF2 and x[2] == r and x[3] not in hard for x in nxt + ops[max(0, i - 2):i]):
                    soft.append(f)
            # Свидетельство, что мягкий ограничитель -- регулятор: есть
            # «mov Rx,[уставка] ; sub Rx,[обороты]» (FUN_c4356a у I444GI04).
            rpm = last.group(3) if last.group(1) else None
            if rpm is None:
                mm = re.search(EXTP_RAM + rb"\xf2([\xf0-\xff])(..)$", im.c[ws - 0x30:last.start() + ws - 0x30])
                rpm = mm.group(2) if mm else None
            pi = bool(rpm) and re.search(EXTP_RAM + rb"\xf2(?P<r>[\xf0-\xff])..\xd7\x40\x80\x03\x22(?P=r)" + re.escape(rpm),
                                          im.c, re.S) is not None
            out.append({"bit": f"0x{0xFD00 + 2 * bo:04X}.{bit}", "isr": len(sites[(bo, bit)]),
                        "writer": 0xC00000 + ws, "hard": hard[-1], "hard_alt": hard[:-1],
                        "soft": sorted(set(soft)), "pi": pi,
                        "rpm": u16(rpm) if rpm else None})
    return out


# ------------------------------------------------------------- вентилятор

def derive_fan(im: Img):
    out = []
    for m in RE_FAN.finditer(im.c):
        off, on = im.cal(u16(m.group(1))), im.cal(u16(m.group(4)))

        def moved(reg, mv):
            # movb Rdst,Rsrc (F1 ds) сразу после вычитания: порог уезжает в Rdst.
            if mv and 0xF0 | (mv[1] & 0x0F) == reg:
                return 0xF0 | (mv[1] >> 4)
            return reg
        r_off = moved(m.group(2)[0], m.group(3))
        r_on = moved(m.group(5)[0], m.group(6))
        # Роли порогов -- по тому, как регистр с порогом сравнивается с
        # температурой ОЖ: ВКЛ -- «cmpb Rвкл,[T] ; jmpr ugt/ule» (включение при
        # T >= ВКЛ), ОТКЛ -- «cmpb Rоткл,[T] ; jmpr c/nc» (отключение при
        # T <= ОТКЛ). Так у I444GI04 (0xC1D776) и у I474DD05 (другая форма).
        cmps = [(c.group(1)[0], c.group(2), c.group(3)[0] & 0x0F, c.group(3)[0] >> 4)
                for c in RE_CMPB_T.finditer(im.c, m.end(), m.end() + 0x200)]
        cmps = [x for x in cmps if x[2] == 0x0D]  # только jmpr
        roles = None
        for t in {x[1] for x in cmps}:
            on_cc = {x[3] for x in cmps if x[1] == t and x[0] == r_on}
            off_cc = {x[3] for x in cmps if x[1] == t and x[0] == r_off}
            if on_cc and off_cc:
                if on_cc <= {0xE, 0xF} and off_cc <= {0x8, 0x9}:
                    roles = "ok"
                elif on_cc <= {0x8, 0x9} and off_cc <= {0xE, 0xF}:
                    roles = "swapped"
                else:
                    roles = f"cc on {sorted(on_cc)} off {sorted(off_cc)}"
                break
        out.append({"at": 0xC00000 + m.start(), "off": off, "on": on, "roles": roles})
    return out


# ---------------------------------------------------------------- пропуски

def derive_misfire(im: Img):
    res = {"win": [], "a": [], "b": [], "b2": [], "c": [], "mask": None, "idx": []}
    for m in RE_MFWIN.finditer(im.c):
        hi, lo = im.cal(u16(m.group(3))), im.cal(u16(m.group(5)))
        res["win"].append((0xC00000 + m.start(), hi, lo, u16(m.group(2))))
    rpm_vars = {w[3] for w in res["win"]}
    his = {w[1] for w in res["win"]}
    los = {w[2] for w in res["win"]}
    for rv in rpm_vars:
        r = re.escape(struct.pack("<H", rv))
        # Окно «A < обороты < ВЕРХ»: поправка с адаптацией.
        for m in re.finditer(rb"\xf2(.)" + r + rb"\x42\1(..)\xfd.\xd7\x40\x80\x03\xf2(.)" + r
                             + rb"\x42\3(..)\x9d", im.c, re.S):
            if im.cal(u16(m.group(4))) in his:
                res["a"].append((0xC00000 + m.start(), im.cal(u16(m.group(2)))))
        # Окно «НИЗ < обороты < B»: вторая поправка.
        # Поздние версии: «jmpr c» вместо «jmpr nc» и за ним второе окно
        # [B2, B3] (у I444GL06 0x81300/0x81302, у I464GH04 0x81312/0x81314),
        # которого в наборе разметки нет.
        for m in re.finditer(rb"\xf2(.)" + r + rb"\x42\1(..)\xfd.\x42\1(..)([\x8d\x9d])", im.c, re.S):
            if im.cal(u16(m.group(2))) in los:
                res["b"].append((0xC00000 + m.start(), im.cal(u16(m.group(3)))))
                if m.group(4) == b"\x8d":
                    x = re.match(rb".\xd7\x40\x80\x03\xf2(.)" + r + rb"\x42\1(..)\xfd.\x42\1(..)\x9d",
                                 im.c[m.end():m.end() + 0x20], re.S)
                    if x:
                        res["b2"].append((im.cal(u16(x.group(2))), im.cal(u16(x.group(3)))))
    # Байт разрешения поправок: тестируются биты 1 и 0 одного байта
    # (movb RLx,[C] ; jnb rx.1 / jnb rx.0), рядом с окном B.
    for at, _ in res["b"]:
        o = at - 0xC00000
        win = im.c[max(0, o - 0x400):o]
        bits = {}
        for m in re.finditer(rb"\xf3([\xf0-\xff])(..)\x9a(.)..", win, re.S):
            reg = m.group(1)[0]
            if m.group(3)[0] & 0x0F != (reg & 0x0F) >> 1 or (reg & 1):
                continue
            bit = im.c[max(0, o - 0x400) + m.start() + 7] >> 4
            bits.setdefault(u16(m.group(2)), set()).add(bit)
        for a16, bs in bits.items():
            if {0, 1} <= bs:
                res["c"].append(im.cal(a16))
    # Маска мониторов и номера мониторов P0300..P0304.
    for md in re.finditer(rb"\xc2\xfc..\xf4\x2c(..)\x2d", im.c, re.S):
        mask = im.cal(u16(md.group(1)))
        if mask and 0x80000 <= mask < 0x8C000:
            res["mask"] = mask
            break
    for m in re.finditer(rb"\xd4([\x40-\x4f])(..).{2,24}?\xd4\1(..)", im.c, re.S):
        t1, t2 = u16(m.group(2)), u16(m.group(3))
        # Шаг между параллельными таблицами = 2 * число мониторов (у I444GI04
        # 82 -> 0xA4); у ранних версий мониторов меньше.
        stride = t2 - t1
        if not 0x60 <= stride <= 0xC0:
            continue
        f1, f2 = im.cal(t1), im.cal(t2)
        if f1 is None or f2 is None:
            continue
        found = []
        for i in range(stride // 2):
            codes = {u16(im.d[f1 + 2 * i:f1 + 2 * i + 2]), u16(im.d[f2 + 2 * i:f2 + 2 * i + 2])}
            if codes & {0x300, 0x301, 0x302, 0x303, 0x304}:
                found.append(i)
        if found:
            res["idx"] = found
            break
    return res


# ------------------------------------------------------------------- сверка

def markup_for(sw: str, mk: dict):
    e = mk.get(sw)
    if not e or e.get("type") != "М74":
        return None
    p = e.get("params", {})
    fo = sorted(p.get("Ind_FuelOff", {}).get("addr", []) or [])
    ve = p.get("Ind_Vent", {}).get("addr", []) or []
    mf = [x["addr"] for x in e.get("functions", {}).get("misfire", {}).get("edits", [])]
    return {"fuel": fo[0::2], "vent": ve, "misfire": mf}


def h(x):
    if x is None:
        return "-"
    if isinstance(x, (list, tuple, set)):
        return "[" + ",".join(h(i) for i in x) + "]"
    return f"0x{x:05X}"


def main() -> int:
    folder = sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "images", "stock_public")
    mk = json.load(open(os.path.join(ROOT, "data", "markup.json"), encoding="utf-8"))
    files = sorted(glob.glob(os.path.join(folder, "*.bin")))
    tally = {k: [0, 0, 0, 0] for k in ("fuel", "vent", "misfire")}  # выведено, в разметке, совпало, расходится
    for f in files:
        sw = os.path.basename(f)[:-4]
        im = Img(f)
        mu = markup_for(sw, mk)
        line = [sw]

        fo = derive_fuel_off(im)
        hard = {x["hard"] for x in fo}
        soft = set().union(*[set(x["soft"]) for x in fo]) if fo else set()
        alt = set().union(*[set(x["hard_alt"]) for x in fo]) if fo else set()
        vals = ""
        if len(hard) == 1 and len(soft) >= 1:
            hv = u16(im.d[min(hard):min(hard) + 2])
            sv = [u16(im.d[s:s + 2]) for s in sorted(soft)]
            vals = f"={hv}/{sv}"
        line.append(f"FUEL hard={h(sorted(hard))} soft={h(sorted(soft))}{vals}"
                    + (f" alt={h(sorted(alt))}" if alt else "")
                    + (f" bit={fo[0]['bit']}" if fo else " НЕ НАЙДЕНО"))
        if hard:
            tally["fuel"][0] += 1
        if mu:
            tally["fuel"][1] += 1
            want = set(mu["fuel"])
            got = hard | soft
            if hard and want <= got and min(want) in hard:
                tally["fuel"][2] += 1
                line.append("fuel=MARKUP")
            elif hard:
                tally["fuel"][3] += 1
                line.append(f"fuel!=MARKUP {h(sorted(want))}")

        fa = derive_fan(im)
        ok = [x for x in fa if x["roles"] == "ok"]
        line.append("FAN " + (" ".join(f"off={h(x['off'])}/{im.d[x['off']] - 40}C on={h(x['on'])}/"
                                       f"{im.d[x['on']] - 40}C roles={x['roles']}" for x in fa) or "НЕ НАЙДЕНО"))
        if ok:
            tally["vent"][0] += 1
        if mu:
            tally["vent"][1] += 1
            if ok and [ok[0]["off"], ok[0]["on"]] == list(mu["vent"]):
                tally["vent"][2] += 1
                line.append("vent=MARKUP")
            elif ok:
                tally["vent"][3] += 1
                line.append(f"vent!=MARKUP {h(mu['vent'])}")

        mf = derive_misfire(im)
        his = sorted({w[1] for w in mf["win"]})
        los = sorted({w[2] for w in mf["win"]})
        a = sorted({x[1] for x in mf["a"]})
        b = sorted({x[1] for x in mf["b"]})
        c = sorted(set(mf["c"]))
        masks = [mf["mask"] + i for i in sorted(set(mf["idx"]))] if mf["mask"] else []
        b2 = sorted(set(mf["b2"]))
        line.append(f"MF win(lo,hi)={h(los)},{h(his)} A={h(a)} B={h(b)} C={h(c)} "
                    f"mask+idx={h(masks)}"
                    + "".join(f" B2=[{h(x)},{h(y)}]={u16(im.d[x:x+2])}..{u16(im.d[y:y+2])}" for x, y in b2))
        derived = set(los) | set(his) | set(a) | set(b) | set(c)
        full = all(len(s) == 1 for s in (los, his, a, b, c)) and len(masks) == 5
        if full:
            tally["misfire"][0] += 1
        if mu:
            tally["misfire"][1] += 1
            want_w = {x for x in mu["misfire"] if x < 0x89000}
            want_m = {x for x in mu["misfire"] if x >= 0x89000}
            # u16-поля в разметке даны парами байт; сверяем по началам полей.
            want_fields, used = set(), set()
            for x in sorted(want_w):
                if x in used:
                    continue
                want_fields.add(x)
                if x + 1 in want_w:
                    used.add(x + 1)
            if full and want_fields == derived and want_m == set(masks):
                tally["misfire"][2] += 1
                line.append("misfire=MARKUP")
            elif full:
                tally["misfire"][3] += 1
                line.append(f"misfire!=MARKUP {h(sorted(want_fields))} {h(sorted(want_m))}")
        print("  ".join(line))
    n = len(files)
    print()
    for k, (got, inm, same, diff) in tally.items():
        print(f"{k:8s} выведено из кода {got}/{n}; в разметке {inm}; совпало {same}; расходится {diff}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
