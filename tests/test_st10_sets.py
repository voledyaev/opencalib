"""Regression for a recipe that changes an actual interpolation breakpoint."""

from pathlib import Path
import runpy

import pytest

from opencalib import core, markup
from opencalib.checksum_b120 import PROFILES
from _images import C166_DIR


audit = runpy.run_path(str(Path(__file__).parents[1] / "tools/audit_st10_sets.py"))["audit"]


@pytest.mark.parametrize("sw", ["I428RF09", "I429RF02"])
def test_stock_matching_does_not_make_m74k_dk1_recipe_valid(sw):
    path = Path(C166_DIR) / (sw + ".bin")
    if not path.exists():
        pytest.skip("нет заводского образа " + sw)
    data = path.read_bytes()
    result = audit(data, markup.get(sw))
    assert all(not s["stock_mismatches"] for s in result["sets"].values())
    axes = result["sets"]["dk1"]["edited_axes"]
    assert len(axes) == 1
    assert axes[0]["axis"] == 0x7196F
    assert axes[0]["before_increasing"] and not axes[0]["after_increasing"]
    assert axes[0]["before"][2] == 41 and axes[0]["after"][2] == 0
    curves = {c["values"]: c for c in result["sets"]["dk1"]["edited_curves"]}
    assert curves[0x71978]["after"] == [0, 0, 0, 0, 0, 0, 2560, 0]
    assert curves[0x71978]["untouched_nonzero_bytes"] == [0x71985]
    assert curves[0x719A8]["kind"] == "1D_u16_axis_u16_values"
    assert curves[0x719A8]["after"] == [0] * 8
    assert curves[0x72914]["kind"] == "1D_u16_axis_u8_values"
    assert curves[0x72914]["after"] == [0] * 10
    misfire = {c for m in result["sets"]["misfire"]["monitor_edits"] for c in m["codes"]}
    assert {"P0300", "P0301", "P0302", "P0303", "P0304", "P0363"} <= misfire
    purge = {c for m in result["sets"]["adsorber"]["monitor_edits"] for c in m["codes"]}
    assert purge == {"P0441", "P0444", "P0445"}


@pytest.mark.parametrize("sw", ["I428RF09", "I429RF02"])
def test_invalid_recipe_cannot_be_planned(sw):
    fw = core.Firmware(sw.encode("ascii") + bytes(0x90000 - len(sw)))
    before = bytes(fw.data)
    with pytest.raises(KeyError, match="0x71971"):
        fw.plan("dk1")
    assert bytes(fw.data) == before
    assert "error" not in markup.functions("I444GI04")["dk1"]


def test_legacy_797_does_not_claim_tricore_architecture():
    entries = [v for k, v in markup.load().items() if not k.startswith("_") and v["type"] == "797+"]
    assert len(entries) == 46
    assert all(v.get("unsupported") for v in entries if v["id"] not in PROFILES)
    assert all("TriCore" not in v.get("unsupported", "") and "ME17" not in v.get("unsupported", "") for v in entries)
    b120 = next(v for v in entries if v["id"] == "B120EQ16")
    assert b120["checksum_profile"] and not b120.get("unsupported")


@pytest.mark.parametrize("sw", [f"{vendor}303{version}" for vendor in "IA" for version in ("CD04", "CE05", "CF06")])
def test_m73_calibration_pages_and_byte_curve_width(sw):
    path = Path(C166_DIR) / (sw + ".bin")
    if not path.exists():
        pytest.skip("нет заводского образа " + sw)
    result = audit(path.read_bytes(), markup.get(sw))
    assert all(not s["stock_mismatches"] for s in result["sets"].values())
    curves = {c["values"]: c for c in result["sets"]["dk1"]["edited_curves"]}
    assert curves[0x65978]["after"] == [0, 0, 0, 0, 0, 0, 2560, 0]
    assert curves[0x65978]["untouched_nonzero_bytes"] == [0x65985]
    assert curves[0x65964]["before"] == [1200, 900, 550, 250, 50]
    assert curves[0x65964]["after"] == [176, 900, 550, 250, 50]
    # A u8 output curve occupies 6595F..65963. Reading it as u16 would
    # falsely associate the adjacent edit at 65965 with this descriptor.
    assert 0x6595F not in curves


@pytest.mark.parametrize("sw", [f"{vendor}303{version}" for vendor in "IA" for version in ("CD04", "CE05")])
def test_m73_byte_curve_is_not_read_as_words(sw):
    path = Path(C166_DIR) / (sw + ".bin")
    if not path.exists():
        pytest.skip("нет заводского образа " + sw)
    result = audit(path.read_bytes(), markup.get(sw))
    byte_curve = next(t for t in result["descriptor_tables"] if t["values"] == 0x6595F)
    assert byte_curve["kind"] == "1D_u8_axis_u8_values"
