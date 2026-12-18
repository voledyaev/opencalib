"""Read-only recognition of the two M74 temperature-request channels and their correction."""

import argparse
import hashlib
import json
import re
from pathlib import Path

from derive_misfire_params import EXTP_RAM, RE_FAN, Img, u16

ROOT = Path(__file__).resolve().parents[1]
PRIMARY = re.compile(
    re.escape(EXTP_RAM)
    + rb"\x43(.) (..) \xed\x02 (..) \x0d\x06"
    + re.escape(EXTP_RAM)
    + rb"\x43(.) \2 \x8d\x01 (..)",
    re.DOTALL | re.VERBOSE,
)
SECONDARY = re.compile(
    re.escape(EXTP_RAM)
    + rb"\xf3(.) (..) \x43\1 (..) \x8d\x02 (..) \x0d\x08"
    + re.escape(EXTP_RAM)
    + rb"\xf3\1 \2 \x43\1 (..) \xed\x01 (..)",
    re.DOTALL | re.VERBOSE,
)


def latch(on, off):
    return on[0] & 15 == 15 and off[0] == on[0] - 1 and on[1] == off[1]


def result_register(raw, move):
    if move is None:
        return raw
    if move[1] & 15 != raw[0] & 15:
        return None
    return bytes([0xF0 | (move[1] >> 4)])


def correction_source(code, pos, register):
    b = code[pos - 12 : pos]
    if (
        b[:1] == b"\x9a"
        and b[2] == 3
        and b[3] & 15 == 0
        and b[4:6] == bytes([0xF3, register])
        and b[8:] == bytes([0x0D, 1, 0xE1, register & 15])
    ):
        return b[1], b[3] >> 4, u16(b[6:8])
    return None


def derive_fan_channels(im):
    """Return file offsets, decoded thresholds and exact code windows, or None."""
    c = im.c
    candidates = [m for m in RE_FAN.finditer(c) if m.start() % 2 == 0]
    if len(candidates) != 1:
        return None
    m = candidates[0]
    # The two SUBB instructions consume the correction used by CMPB.
    p1 = m.start()
    p2 = m.start(4) - 2
    for pos, raw, move in ((p1, m[2], m[3]), (p2, m[5], m[6])):
        out = result_register(raw, move)
        if out is None:
            return None
        subtract = ((raw[0] & 15) << 4) | (c[pos + 1] & 15)
        if c[pos + 6 : pos + 10] != bytes([0xE1, out[0] & 15, 0x0D, 4 if move else 3]) or c[
            pos + 14 : pos + 16
        ] != bytes([0x21, subtract]):
            return None
    source = correction_source(c, p2, c[p2 + 1])
    shared = p2 == p1 + 16 and c[p1 + 1] == c[p2 + 1]
    if shared:
        source = correction_source(c, p1, c[p1 + 1])
    if source is None:
        return None
    flag_byte, flag_bit, operand = source
    delta = im.cal(operand)
    if delta is None:
        return None
    first_off, first_on = im.cal(u16(m[1])), im.cal(u16(m[4]))
    off_reg, on_reg = result_register(m[2], m[3]), result_register(m[5], m[6])
    first = [
        t
        for t in PRIMARY.finditer(c, m.end(), m.end() + 512)
        if t.start() % 2 == 0 and latch(t[3], t[5]) and (t[1], t[4]) == (on_reg, off_reg)
    ]
    if len(first) != 1 or first_off is None or first_on is None:
        return None
    (a,) = first
    # Distinguish other hysteresis loops in the same routine by the actual T
    # operand, different request latch, and the ROM layout relative to delta.
    second = [
        t
        for t in SECONDARY.finditer(c, max(0, p1 - 1600), p1 + 1600)
        if t.start() % 2 == 0
        and t[2] == a[2]
        and latch(t[4], t[6])
        and t[4] != a[3]
        and im.cal(u16(t[3])) == delta + 3
        and im.cal(u16(t[5])) == delta + 2
    ]
    if len(second) != 1:
        return None
    (b,) = second
    start = p1 - 12 if shared else p1
    dpp_setup = bytes.fromhex("e600 2103 e601 2003 e602 2203")
    initializers = [hit.start() for hit in re.finditer(dpp_setup, c) if hit.start() % 2 == 0]
    if len(initializers) != 1:
        return None
    (init,) = initializers
    return {
        "first_off": first_off,
        "first_on": first_on,
        "second_off": delta + 2,
        "second_on": delta + 3,
        "correction": delta,
        "corrects_off": shared,
        "corrects_on": True,
        "flag_operand": flag_byte,
        "flag_bit": flag_bit,
        "temperature_operand": u16(a[2]),
        "first_compare": a.start(),
        "second_compare": b.start(),
        "code_guards": [
            {"addr": lo, "size": hi - lo, "sha256": hashlib.sha256(c[lo:hi]).hexdigest()}
            for lo, hi in ((start, a.end()), (b.start(), b.end()), (init, init + len(dpp_setup)))
        ],
    }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--images", type=Path, default=ROOT / "images/stock_public")
    args = p.parse_args()
    markup = json.loads((ROOT / "data/markup.json").read_text())
    print("ПО SHA256 Разметка Канал1_выкл/вкл_C Канал2_выкл/вкл_C Поправка_C Для_порогов")
    for path in sorted(args.images.glob("*.bin")):
        im = Img(str(path))
        row = derive_fan_channels(im)
        sha = hashlib.sha256(im.d).hexdigest()
        if row is None:
            print(path.stem, sha, "нет совпадения")
            continue
        temps = [im.d[row[k]] - 40 for k in ("first_off", "first_on", "second_off", "second_on")]
        print(
            path.stem,
            sha,
            path.stem in markup,
            *temps,
            im.d[row["correction"]],
            "оба" if row["corrects_off"] else "только включение подтверждено",
        )


if __name__ == "__main__":
    main()
