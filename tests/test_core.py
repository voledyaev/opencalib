"""Engine tests on real images.

Third-party firmware stays outside the repository. Tests that require missing files are
skipped. Synthetic tests always run.
"""

from __future__ import annotations

import os

import pytest

from opencalib import checksum, core, markup
from _images import DONOR, PROD, STOCK


need_stock = pytest.mark.skipif(not os.path.exists(STOCK), reason="нет заводского образа")


# --- Markup database ---

def test_db_loads():
    db = markup.load()
    assert db["_meta"]["ecu_total"] == 106
    # Two old flags relied on fitted CRC_offset constants; the native
    # calculation does not match their public reference fields.
    assert db["_meta"]["ecu_checked"] == 51


def test_our_ecu_is_checked():
    e = markup.get("I444GI04")
    assert e["type"] == "М74"
    assert e["trust"]["checked"] is True
    assert e["functions"]["dk2"]["edits"]


def test_checksum_refuses_when_not_derivable():
    """Derive the checksum from the image code and reject a missing routine explicitly.

    find_params must raise UnsupportedECU for junk input. Other checksum schemes (797+)
    also lack the M74 routine.
    """
    with pytest.raises(checksum.UnsupportedECU):
        checksum.find_params(bytes(0x90000))


# --- Edit logic on synthetic data ---

def _fw(size=64):
    return core.Firmware(bytes(range(size)) if size <= 256 else bytes(size))


def test_apply_is_atomic():
    """One mismatch cancels the entire set."""
    fw = _fw()
    good = core.Edit(0x10, 0x10, 0xAA)
    bad = core.Edit(0x20, 0xFF, 0xBB)  # The actual value is 0x20.
    with pytest.raises(core.ApplyError) as ei:
        fw.apply([good, bad])
    assert len(ei.value.mismatches) == 1
    assert fw.data[0x10] == 0x10, "первая правка не должна была примениться"


def test_apply_counts_only_real_changes():
    fw = _fw()
    same = core.Edit(0x05, 0x05, 0x05)   # Already at the target value.
    real = core.Edit(0x06, 0x06, 0x99)
    assert fw.apply([same, real]) == 1


def test_check_does_not_modify():
    fw = _fw()
    before = bytes(fw.data)
    fw.check([core.Edit(0x01, 0x01, 0xEE)])
    assert bytes(fw.data) == before


# --- Checksum ---

@need_stock
def test_stock_checksum_valid():
    fw = core.Firmware.load(STOCK)
    assert fw.sw_id == "I444GI04"
    assert fw.verify_checksum()


@need_stock
def test_checksum_breaks_on_edit_and_fix_restores():
    fw = core.Firmware.load(STOCK)
    fw.data[0x80238] ^= 0xFF
    assert not fw.verify_checksum()
    fw.fix_checksum()
    assert fw.verify_checksum()


@need_stock
def test_checksum_independent_of_current_field():
    """Recalculation is independent of the current checksum field."""
    fw = core.Firmware.load(STOCK)
    hi1, lo1 = fw.fix_checksum()
    for p in fw._csum_params().pos:
        fw.data[p] = 0x00
    hi2, lo2 = fw.fix_checksum()
    assert (hi1, lo1) == (hi2, lo2)


# --- Reproduce the production build ---

@need_stock
def test_dk2_matches_production_build():
    """Applying the downstream oxygen sensor (DK2) disable set must reproduce the
    installed build except for the VIN and its dependent checksum.
    """
    if not os.path.exists(PROD):
        pytest.skip("нет боевого образа")
    fw = core.Firmware.load(STOCK)
    fw.apply(fw.plan("dk2"))
    fw.fix_checksum()
    prod = open(PROD, "rb").read()

    vin = set(range(0x70000, 0x70011))
    csum = set(fw._csum_params().pos)
    diff = [i for i in range(len(prod))
            if fw.data[i] != prod[i] and i not in vin and i not in csum]
    assert diff == [], f"расхождение вне VIN и КС: {[hex(x) for x in diff[:10]]}"


@need_stock
def test_plan_refuses_on_already_patched_image():
    """Reject a second application to an already edited image."""
    fw = core.Firmware.load(STOCK)
    edits = fw.plan("dk2")
    fw.apply(edits)
    assert fw.check(edits), "проверка обязана заметить, что сток уже не сток"


# --- Dumps read from the ECU ---

@pytest.mark.skipif(not os.path.exists(DONOR), reason="нет дампа чужого тюна")
def test_block_dump_with_reserved_9b1e_verifies_as_is():
    """Reading sector 0x0F000 from the ECU returns repeating 9b1e. On I444GI04 and all
    later versions the checksum routine skips this sector, so the dump passes
    unchanged.

    The database calculation covered 0..0x8FFFE including this sector and falsely
    rejected such dumps. The donor dump has a valid checksum recalculated by the tuner.
    """
    fw = core.Firmware.load(DONOR)
    assert bytes(fw.data[0xF000:0xF004]) == bytes.fromhex("9b1e9b1e")
    # Page 0x303 ends at 0x2FFF, excluding sector 0x0F000 from the checksum.
    assert (0x303, 0x2FFF) in fw._csum_params().routine
    assert fw.verify_checksum()


@pytest.mark.parametrize("addr,expect,value", [(2, 2, 256), (2, 2, -1), (-1, 63, 7), (64, 0, 7), (2, 256, 7)])
def test_apply_rejects_invalid_edit_before_any_mutation(addr, expect, value):
    fw = _fw()
    before = bytes(fw.data)
    with pytest.raises(ValueError):
        fw.apply([core.Edit(1, 1, 99), core.Edit(addr, expect, value)])
    assert bytes(fw.data) == before
    assert fw.log == []
