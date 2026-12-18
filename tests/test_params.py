"""Scalar parameter tests."""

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
        byte_slot.write(bytearray(1), 250)  # 250+40 exceeds one byte.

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

    # Editing invalidates the checksum. Recalculation restores it.
    assert not fw.verify_checksum()
    fw.fix_checksum()
    assert fw.verify_checksum()


@need_stock
def test_set_skips_none_and_unchanged():
    fw = core.Firmware.load(STOCK)
    # Leave the first slot alone and set the second to its current value.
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


@pytest.mark.parametrize("invalid", [70000, "invalid"])
def test_set_param_failure_preserves_all_slots(monkeypatch, invalid):
    fw = core.Firmware(bytes(4))
    p = params.Param("synthetic", "synthetic", "", [
        params.Slot(0, 2, "raw"), params.Slot(2, 2, "raw")])
    monkeypatch.setattr(fw, "read_param", lambda key: (p, p.read(fw.data)))
    with pytest.raises(ValueError):
        fw.set_param("synthetic", [100, invalid])
    assert bytes(fw.data) == bytes(4)
    assert fw.log == []


@need_stock
@pytest.mark.parametrize("values", [[102, 98], [103, None], [None, 97]])
def test_i444_fan_rejects_reversed_pair_atomically(values):
    fw = core.Firmware.load(STOCK)
    before = bytes(fw.data)
    with pytest.raises(ValueError, match="отключение.*выше.*включение"):
        fw.set_param("Ind_Vent", values)
    assert bytes(fw.data) == before
    assert fw.log == []


@need_stock
def test_i444_fan_partial_edits_use_current_thresholds():
    fw = core.Firmware.load(STOCK)
    fw.set_param("Ind_Vent", [None, 100])
    fw.set_param("Ind_Vent", [100, None])
    assert fw.read_param("Ind_Vent")[1] == [100, 100]
    before, log = bytes(fw.data), list(fw.log)
    with pytest.raises(ValueError, match="отключение.*выше.*включение"):
        fw.set_param("Ind_Vent", [101, None])
    assert bytes(fw.data) == before and fw.log == log


@need_stock
def test_i444_fan_cli_rejection_preserves_destination(tmp_path, capsys):
    from opencalib import cli

    dest = tmp_path / "output.bin"
    dest.write_bytes(b"existing output")
    assert cli.main(["set", STOCK, "Ind_Vent", "103", "-", "-o", str(dest)]) == 1
    assert "отключение" in capsys.readouterr().out
    assert dest.read_bytes() == b"existing output"


@need_stock
def test_set_requires_an_unambiguous_parameter():
    fw = core.Firmware.load(STOCK)
    original = bytes(fw.data)
    for key in ("", "   ", "о"):
        with pytest.raises(KeyError) as error:
            fw.set_param(key, [6000, 5600])
        if key == "о":
            assert all(name in str(error.value) for name in ("Ind_Vent", "Ind_FuelOff"))
        assert fw.data == original and not fw.log
    assert fw.read_param(" вентил ")[0].key == "Ind_Vent"
    assert fw.read_param("ind_fuelOFF")[0].key == "Ind_FuelOff"
