"""New word-profile catalogues bind their own helper/callers and retain input integrity status."""
import hashlib
from pathlib import Path
import runpy

import pytest

from opencalib import checksum_b120, core, maps
from _images import DIR

ROOT = Path(__file__).resolve().parents[1]
INITIAL = {"B120EQ16", "B120ER16", "B120ER19", "B122HR01", "B126ER02"}
SOFTWARE = sorted(set(checksum_b120.PROFILES) - INITIAL)


@pytest.fixture(params=SOFTWARE)
def firmware(request):
    path = Path(DIR) / "stock_public_797" / (request.param + ".bin")
    if not path.exists():
        pytest.skip("нет заводского образа " + request.param)
    return core.Firmware.load(str(path))


@pytest.fixture
def builder(monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT / "tools"))
    return runpy.run_path(str(ROOT / "tools/build_797_maps.py"))


def test_map_builder_scope_is_exactly_canonical_word_registry(builder):
    assert len(builder["HELPERS"]) == 42
    assert set(builder["HELPERS"]) == set(checksum_b120.PROFILES)
    assert not {"22XC052S", "33XCO305", "B1C02Q05", "B174DR04"} & builder["HELPERS"].keys()


def test_own_factory_catalogue_preserves_structural_and_reference_status(firmware, builder):
    data = bytes(firmware.data)
    sw = firmware.sw_id
    raw = builder["build_catalogue"](sw, data)
    assert raw == maps.catalog(sw)
    meta = raw["_meta"]
    assert meta["image_sha256"] == hashlib.sha256(data).hexdigest()
    assert meta["reference_checksum_matches"] is firmware.verify_checksum()
    actual = checksum_b120.verify(data)
    assert [d["index"] for d in meta["reference_checksum_differences"]] == [m.index for m in actual]
    assert meta["reference_checksum_status"] == ("stored_table_mismatch" if actual else "matches")
    assert meta["count_2d"] == 1 and not meta["complete"]
    assert meta["count_1d"] in (65, 68) and not meta["omitted_candidates"]
    cat = maps.load(sw)
    for m in (m for m in cat.maps if m.kind == "1D"):
        assert m.kind == "1D" and m.descriptor_format == "compact_u8_1d"
        assert m.trust == "checked" and m.purpose_trust == "unknown" and maps.needs_confirm(m)
        assert not firmware.map_problems(m)
        assert m.read(data) == m.stock and m.x.read(data) == m.x.stock
        helper = m.code_guards[0]
        assert helper["addr"] == builder["HELPERS"][sw] and helper["size"] == 116
        assert int(m.interp[4:], 16) == helper["addr"]
        assert [guard["addr"] for guard in m.code_guards[1:]] == [int(site, 16) for site in m.callers]
        assert m.desc // 0x4000 == (m.data + m.size - 1) // 0x4000
        assert m.data + m.size <= 0xB7800 or m.desc >= 0xB7B00
    assert bytes(firmware.data) == data


def test_own_helper_tail_and_caller_pointer_reject_before_edit(firmware):
    data = bytes(firmware.data)
    m = maps.load(firmware.sw_id).maps[0]
    helper, caller = m.code_guards[:2]
    for address in (helper["addr"] + helper["size"] - 1, caller["addr"] + 2):
        fw = core.Firmware(data)
        fw.data[address] ^= 1
        before, log = bytes(fw.data), list(fw.log)
        assert any("код потребителя" in p for p in fw.map_problems(m))
        with pytest.raises(ValueError, match="код потребителя"):
            fw.set_map(m, {"data": {0: m.stock[0] ^ 1}})
        assert bytes(fw.data) == before and fw.log == log


def test_map_edit_save_reopens_with_own_checksum_and_original_stock_untouched(firmware, tmp_path):
    sw = firmware.sw_id
    original = bytes(firmware.data)
    m = maps.load(sw).maps[0]
    firmware.set_map(m, {"data": {0: m.stock[0] ^ 1}}, {"data": {0: m.stock[0]}})
    target = tmp_path / (sw + "_map.bin")
    saved = firmware.save(str(target))
    assert "48" in saved["checksum"]
    reopened = core.Firmware.load(str(target))
    assert reopened.sw_id == sw and reopened.verify_checksum()
    assert m.read(reopened.data)[0] == m.stock[0] ^ 1 and not reopened.map_problems(m)
    meta = maps.catalog(sw)["_meta"]
    assert meta["image_sha256"] == hashlib.sha256(original).hexdigest()
    assert (Path(DIR) / "stock_public_797" / (sw + ".bin")).read_bytes() == original
