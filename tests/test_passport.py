"""ECU identification in EEPROM, record checksums and VIN changes."""

from __future__ import annotations

import glob
import os
import struct
from pathlib import Path

import pytest

from opencalib import passport
from _images import DIR, STOCK

need_stock = pytest.mark.skipif(not os.path.exists(STOCK), reason="нет заводского образа")

# Synthetic VIN in the 17-character format without I, O, Q. No real vehicle.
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
    """On all images, sum the 32-bit words excluding the checksum field itself.

    The failed read m74_5dbc585a contains noise (see images/README.md) and should have
    no record headers at all.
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
    assert n == 128  # 64 records in each of two blocks.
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
        passport.set_vin(data, "TST0000000000000O")  # Letter O.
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
    """The string at 0x70000 is a placeholder shared by different factory versions.

    The code never reads it (see passport.py), so it cannot set the ECU VIN.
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
    """FUN_c12e00 initializes counters from ONES on the empty identification branch in the
    bootloader.

    `F6 8F mem` encodes mov mem,ONES (19 words). `F7 8F mem` encodes movb for two bytes
    at 0x11EE and inhibit flag 0x21BA. No references to ZEROS (`8E`) occur.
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


@pytest.mark.parametrize("size", [passport.EEP_START, passport.EEP_START + 1, passport.EEP_END - 1])
def test_record_scan_refuses_incomplete_eeprom(size):
    with pytest.raises(passport.PassportError, match="нет полной области EEPROM"):
        passport.all_records_ok(bytes(size))


@need_stock
@pytest.mark.parametrize("short_input,size,error", [
    ("target", passport.EEP_START - 1, "до начала области EEPROM"),
    ("source", passport.EEP_END - 1, "нет полной области EEPROM"),
])
def test_eeprom_transfer_refuses_short_image(short_input, size, error, tmp_path, capsys):
    from opencalib.cli import main

    stock = Path(STOCK)
    short = tmp_path / "short.bin"
    short.write_bytes(stock.read_bytes()[:size])
    target, source = (short, stock) if short_input == "target" else (stock, short)
    output = tmp_path / "out.bin"
    output.write_bytes(b"existing output")
    assert main(["passport", str(target), "--eep-from", str(source),
                 "--date", "01-02-2003", "-o", str(output)]) == 1
    assert error in capsys.readouterr().out
    assert output.read_bytes() == b"existing output"


@need_stock
def test_eeprom_transfer_can_complete_768k_image(tmp_path):
    from opencalib.cli import main

    stock = Path(STOCK)
    complete = stock.read_bytes()
    target = tmp_path / "768k.bin"
    target.write_bytes(complete[:passport.EEP_START])
    output = tmp_path / "out.bin"
    assert main(["passport", str(target), "--eep-from", str(stock),
                 "--date", "01-02-2003", "-o", str(output)]) == 0
    expected = bytearray(complete)
    passport.set_date(expected, "01-02-2003")
    assert output.read_bytes() == expected


def test_display_requires_unambiguous_valid_payload():
    data = bytearray(passport.EEP_END)
    layout = [f[:3] for f in passport.FIELDS] + passport.COUNTERS + [passport.LOCK]
    for i, (ptr, length, offset) in enumerate(layout):
        struct.pack_into("<4H", data, passport.TABLE + 8 * i, ptr, 0x380, length, offset)
    first, second = passport.BLOCKS[0x22]
    for offset in (first, second):
        data[offset:offset + 4] = bytes.fromhex("5a222256")
        struct.pack_into("<I", data, offset + 4, 17)
        struct.pack_into("<I", data, offset + 8,
                         passport.record_sum(data[offset:offset + passport.RECORD]))
    assert passport.read(data)[0x22]["latest"] == first
    data[second + passport.HEADER] = 1
    struct.pack_into("<I", data, second + 8,
                     passport.record_sum(data[second:second + passport.RECORD]))
    info = passport.read(data)[0x22]
    assert info["conflicting"] == [first, second] and "fields" not in info
    struct.pack_into("<I", data, second + 4, 18)
    info = passport.read(data)[0x22]
    assert info["bad"] == [hex(second)] and info["latest"] == first and info["seq"] == 17
    data[first + passport.HEADER] ^= 1
    info = passport.read(data)[0x22]
    assert info["bad"] == [hex(first), hex(second)] and "fields" not in info
