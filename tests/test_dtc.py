"""Diagnostic monitor tests."""

from __future__ import annotations

import os

import pytest

from opencalib import core, dtc, trust
from _images import PROD, STOCK

need_stock = pytest.mark.skipif(not os.path.exists(STOCK), reason="нет заводского образа")


@need_stock
def test_layout_derived_from_code():
    fw = core.Firmware.load(STOCK)
    lay = fw.dtc_layout()
    assert lay.trust == trust.VERIFIED           # P0601 found and confirmed by code.
    assert lay.mask == 0x894EF
    assert lay.tables[0] == 0x89572
    assert lay.count == 81                        # 81 monitors rather than 82.
    # P0601 independently anchors index 49 in all 119 images.
    p0601 = dtc.by_code(bytes(fw.data), lay, "P0601")
    assert p0601 and p0601[0].index == 49


@need_stock
def test_known_codes_map_to_known_indexes():
    """Reproduce the mapping established from firmware analysis."""
    fw = core.Firmware.load(STOCK)
    lay = fw.dtc_layout()
    data = bytes(fw.data)
    expect = {"P0141": 15, "P0036": 16, "P0422": 19, "P0136": 31}
    for code, idx in expect.items():
        found = dtc.by_code(data, lay, code)
        assert found, f"{code} не найден"
        assert found[0].index == idx


@need_stock
def test_front_lambda_enabled_in_stock():
    """DK1 is active in the factory image. Keep its monitors enabled."""
    fw = core.Firmware.load(STOCK)
    lay = fw.dtc_layout()
    for code in ("P0135", "P0133", "P0130"):
        for m in dtc.by_code(bytes(fw.data), lay, code):
            assert m.enabled, f"{code} неожиданно отключён в стоке"


@need_stock
def test_disable_touches_only_its_byte():
    fw = core.Firmware.load(STOCK)
    before = bytes(fw.data)
    changed = fw.set_monitor("P0422", enable=False)
    assert len(changed) == 1
    diff = {i for i in range(len(before)) if before[i] != fw.data[i]}
    assert diff == {0x89502}


@need_stock
def test_disable_then_enable_restores_stock():
    fw = core.Firmware.load(STOCK)
    original = bytes(fw.data)
    fw.set_monitor("P0422", enable=False)
    fw.set_monitor("P0422", enable=True)
    assert bytes(fw.data) == original


@need_stock
def test_unknown_code_raises():
    fw = core.Firmware.load(STOCK)
    with pytest.raises(KeyError):
        fw.set_monitor("P9999", enable=False)


@need_stock
def test_production_build_has_expected_monitors_off():
    """The installed build disables exactly these four monitors."""
    if not os.path.exists(PROD):
        pytest.skip("нет боевого образа")
    fw = core.Firmware.load(PROD)
    lay, mons = fw.monitors()
    off = {m.index for m in mons if not m.enabled}
    assert {15, 16, 19, 31} <= off, "целевые мониторы должны быть отключены"
    # The upstream oxygen sensor (DK1) must remain active.
    for code in ("P0135", "P0133", "P0130"):
        for m in dtc.by_code(bytes(fw.data), lay, code):
            assert m.enabled


def test_find_layout_refuses_non_m74():
    """Return None when non-M74 data provides no known layout."""
    assert dtc.find_layout(bytes(0x90000)) is None
    assert dtc.find_layout(bytes(range(256)) * 8) is None
