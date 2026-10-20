"""Паспорт блока в области EEPROM: суммы записей и смена VIN."""

from __future__ import annotations

import glob
import os
import struct

import pytest

from opencalib import passport
from _images import DIR, STOCK

need_stock = pytest.mark.skipif(not os.path.exists(STOCK), reason="нет заводского образа")

# Синтетический: формат VIN (17 знаков, без I, O, Q), ни одной машине не принадлежит.
VIN = "TST00000000000001"


def _with_eep():
    paths = [STOCK] + sorted(glob.glob(os.path.join(DIR, "dumps", "*.bin"))) \
        + sorted(glob.glob(os.path.join(DIR, "stock_public", "*.bin")))
    out = []
    for p in paths:
        if os.path.exists(p) and os.path.getsize(p) >= passport.EEP_END:
            out.append(p)
    return out


@need_stock
def test_record_sum_on_every_image():
    """Сумма записи = сумма 32-битных слов кроме поля суммы -- на всех образах.

    Исключение -- сорванное чтение m74_5dbc585a (шум вместо данных, см.
    images/README.md): в нём заголовков записей быть не должно вовсе.
    """
    total = 0
    for p in _with_eep():
        data = open(p, "rb").read()
        ok, bad = passport.all_records_ok(data)
        if "5dbc585a" in p:
            continue
        assert not bad, f"{p}: {bad[:5]}"
        total += ok
    assert total > 800


@need_stock
def test_set_vin_touches_only_vin_and_sums():
    data = bytearray(open(STOCK, "rb").read())
    before = bytes(data)
    n = passport.set_vin(data, VIN)
    assert n == 128  # 64 записи в каждом из двух блоков
    for block, info in passport.read(bytes(data)).items():
        assert not info["bad"]
        assert info["fields"][0][1] == VIN.encode()
    changed = {i for i in range(len(data)) if data[i] != before[i]}
    allowed = set()
    for block in passport.BLOCKS:
        for off, _, _ in passport.records(before, block):
            allowed |= set(range(off + 8, off + 12))
            allowed |= set(range(off + passport.HEADER, off + passport.HEADER + 17))
    assert changed and changed <= allowed
    assert data[:passport.EEP_START] == before[:passport.EEP_START]
    assert passport.all_records_ok(bytes(data))[1] == []


@need_stock
def test_refuses_bad_vin_and_broken_record():
    data = bytearray(open(STOCK, "rb").read())
    with pytest.raises(passport.PassportError):
        passport.set_vin(data, "TST0000000000000O")  # буква O
    off = passport.records(bytes(data), 0x22)[0][0]
    data[off + 40] ^= 1
    snapshot = bytes(data)
    with pytest.raises(passport.PassportError):
        passport.set_vin(data, VIN)
    assert bytes(data) == snapshot


def test_refuses_unknown_layout():
    with pytest.raises(passport.PassportError):
        passport.set_vin(bytearray(passport.EEP_END), VIN)


@need_stock
def test_flash_vin_is_factory_placeholder():
    """Строка по 0x70000 -- заглушка, одинаковая у заводских образов разных версий.

    Кодом она не читается (см. passport.py), поэтому VIN блока не задаёт.
    """
    seen = set()
    for p in glob.glob(os.path.join(DIR, "stock_public", "*.bin")):
        s = open(p, "rb").read()[0x70000:0x70011]
        if s.isalnum():
            seen.add(s)
    assert len(seen) == 1 and passport.VIN_RE.fullmatch(next(iter(seen)).decode())


@need_stock
def test_date_and_counters():
    data = bytearray(open(STOCK, "rb").read())
    passport.set_date(data, "01-02-2003")
    passport.default_counters(data)
    for info in passport.read(bytes(data)).values():
        assert not info["bad"]
        assert info["fields"][4][1] == b"01-02-2003"
        assert all(v == (1 << 8 * n) - 1 for (_, v), (_, n, _) in
                   zip(info["counters"], passport.COUNTERS))
        assert info["lock"] == 1
    with pytest.raises(passport.PassportError):
        passport.set_date(data, "2013-12-20")


@need_stock
def test_counters_default_is_ones():
    """FUN_c12e00 (ветка пустого паспорта в загрузчике) пишет счётчики из ONES, не ZEROS.

    `F6 8F mem` -- mov mem,ONES (19 слов), `F7 8F mem` -- movb (2 байта:
    0x11EE и флаг запрета 0x21BA); ссылок на ZEROS (`8E`) нет.
    """
    body = open(STOCK, "rb").read()[0x12E72:0x12F0E]
    assert body.count(b"\xf6\x8f") == 19
    assert body.count(b"\xf7\x8f") == 2
    assert b"\xf6\x8e" not in body and b"\xf7\x8e" not in body


@need_stock
def test_body_and_engine():
    data = bytearray(open(STOCK, "rb").read())
    passport.set_text(data, passport.BODY_OFF, "0000001")
    passport.set_text(data, passport.ENGINE_OFF, "1000002")
    for info in passport.read(bytes(data)).values():
        assert not info["bad"]
        assert info["fields"][1][1] == b"0000001"
        assert info["fields"][3][1] == b"1000002"
    for bad in ("100000", "10000020", "100000й"):
        with pytest.raises(passport.PassportError):
            passport.set_text(data, passport.ENGINE_OFF, bad)
