"""Тесты скалярных параметров."""

from __future__ import annotations

import os

import pytest

from opencalib import core, params
from _images import STOCK

need_stock = pytest.mark.skipif(not os.path.exists(STOCK), reason="нет заводского образа")


def test_slot_formula_minus40():
    s = params.Slot(0, 1, "minus40")
    data = bytearray([142])
    assert s.read(data) == 102
    s.write(data, 93)
    assert data[0] == 133


def test_slot_formula_raw_is_le16():
    s = params.Slot(0, 2, "raw")
    data = bytearray([0x70, 0x17])  # 0x1770 = 6000
    assert s.read(data) == 6000
    s.write(data, 6600)
    assert bytes(data) == b"\xc8\x19"


def test_slot_rejects_out_of_range():
    byte_slot = params.Slot(0, 1, "minus40")
    with pytest.raises(ValueError):
        byte_slot.write(bytearray(1), 250)  # 250+40 не влезает в байт

    word_slot = params.Slot(0, 2, "raw")
    with pytest.raises(ValueError):
        word_slot.write(bytearray(2), 70000)


@need_stock
def test_reads_known_stock_values():
    fw = core.Firmware.load(STOCK)
    _, vent = fw.read_param("Ind_Vent")
    assert vent == [98, 102]
    _, fuel = fw.read_param("Ind_FuelOff")
    assert sorted(fuel) == [6000, 6500]


@need_stock
def test_set_roundtrip_and_checksum():
    fw = core.Firmware.load(STOCK)
    changes = fw.set_param("Ind_Vent", [88, 93])
    assert len(changes) == 2
    _, after = fw.read_param("Ind_Vent")
    assert after == [88, 93]

    # КС ломается правкой и восстанавливается пересчётом
    assert not fw.verify_checksum()
    fw.fix_checksum()
    assert fw.verify_checksum()


@need_stock
def test_set_skips_none_and_unchanged():
    fw = core.Firmware.load(STOCK)
    # первый слот не трогаем, второй ставим в текущее же значение
    assert fw.set_param("Ind_Vent", [None, 102]) == []
    _, vals = fw.read_param("Ind_Vent")
    assert vals == [98, 102]


@need_stock
def test_set_rejects_wrong_count():
    fw = core.Firmware.load(STOCK)
    with pytest.raises(ValueError):
        fw.set_param("Ind_Vent", [90])


@need_stock
def test_param_edit_touches_only_its_bytes():
    fw = core.Firmware.load(STOCK)
    before = bytes(fw.data)
    fw.set_param("Ind_Vent", [88, 93])
    fw.fix_checksum()
    csum = set(fw._csum_params().pos)
    changed = {i for i in range(len(before)) if before[i] != fw.data[i]}
    assert changed - csum == {0x80072, 0x80073}
