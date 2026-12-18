"""Far descriptors must be checked before editing an ST10 calibration."""
import hashlib
from pathlib import Path
import struct

import pytest

from opencalib import core, maps
from _images import C166_DIR

SOFTWARE = ("I428RF09", "I429RF02") + tuple(
    p + "303" + s for p in "IA" for s in ("CD04", "CE05", "CF06"))


@pytest.mark.parametrize("sw", SOFTWARE)
def test_st10_catalog_descriptor_guards_and_edit_roundtrip(sw, tmp_path):
    path = Path(C166_DIR) / (sw + ".bin")
    if not path.exists():
        pytest.skip("нет заводского образа " + sw)
    data = path.read_bytes()
    cat = maps.load(sw)
    assert hashlib.sha256(data).hexdigest() == cat.meta["image_sha256"]
    writable = []
    for m in cat.maps:
        assert m.descriptor_format in ("st10_far_1d", "st10_far_2d")
        assert m.trust == "checked" and m.purpose_trust == "unknown"
        assert maps.needs_confirm(m)
        assert m.read(data) == m.stock
        assert m.x.read(data) == m.x.stock
        if m.y:
            assert m.y.read(data) == m.y.stock
        problems = m.problems(data, cat.dpp)
        if problems:
            assert not all(a < b for a, b in zip(m.x.stock, m.x.stock[1:]))
        else:
            writable.append(m)
        # The page is part of a far pointer. Checking just the low word would
        # accept a descriptor referring to a different physical calibration.
        changed = bytearray(data)
        changed[m.desc + 8] ^= 1
        assert m.problems(changed, cat.dpp)
        changed = bytearray(data)
        struct.pack_into("<H", changed, m.desc + 2, 0x4000)
        assert m.problems(changed, cat.dpp)
    assert writable
    for kind in ("1D", "2D"):
        m = next(m for m in writable if m.kind == kind)
        fw = core.Firmware(data)
        edits, _ = maps.plan(m, data, "data", {0: m.stock[0] ^ 1}, {0: m.stock[0]})
        fw.apply(edits)
        output = tmp_path / (kind + ".bin")
        fw.save(str(output))
        reopened = core.Firmware.load(str(output))
        assert reopened.verify_checksum()
        assert m.read(reopened.data)[0] == m.stock[0] ^ 1
        assert not m.problems(reopened.data, cat.dpp)


def test_unknown_descriptor_format_blocks_edit():
    cat = maps.load("I303CD04")
    m = cat.maps[0]
    original = m.descriptor_format
    try:
        m.descriptor_format = "unimplemented"
        assert m.problems(b"", {}) == ["неизвестный формат дескриптора карты"]
    finally:
        m.descriptor_format = original


def test_invalid_axis_in_open_image_blocks_data_edit():
    path = Path(C166_DIR) / "I303CE05.bin"
    if not path.exists():
        pytest.skip("нет заводского образа I303CE05")
    fw = core.Firmware.load(str(path))
    m = next(m for m in maps.load("I303CE05").maps if m.kind == "2D")
    # The descriptor still matches, but external edits made its Y axis invalid.
    fw.data[m.y.addr:m.y.addr + 2] = fw.data[m.y.addr + 2:m.y.addr + 4]
    before = bytes(fw.data)
    with pytest.raises(ValueError, match="не возрастает"):
        fw.set_map(m, {"data": {0: 1}})
    assert bytes(fw.data) == before and not fw.log


@pytest.mark.parametrize("sw", SOFTWARE)
def test_factory_st10_views_bind_to_stock_and_refuse_edits(sw):
    path = Path(C166_DIR) / (sw + ".bin")
    if not path.exists():
        pytest.skip("нет заводского образа " + sw)
    fw = core.Firmware.load(str(path))
    stock = bytes(fw.data)
    cat = fw.map_catalog()
    views = [m for m in cat.maps if m.read_only and m.kind == "2D"]
    assert len(views) == (27 if sw.startswith("I4") else 28)
    assert not cat.factory_only_missing
    native = next(m for m in cat.maps if m.kind == "2D" and not m.read_only)
    for m in views:
        assert int(native.interp[4:], 16) in m.caller_helpers
        assert len(m.caller_helpers) == len(m.callers) == len(m.caller_descriptors)
        nx, ny = m.shape
        assert not m.name and m.purpose_trust == "unknown"
        assert not m.structure_problems(stock, cat.dpp)
        assert any("только просмотр" in reason for reason in m.problems(stock, cat.dpp))
        assert m.read(stock) == list(stock[m.data:m.data + nx * ny])
        assert m.x.read(stock) == list(struct.unpack_from(f"<{nx}H", stock, m.x.addr))
        assert m.y.read(stock) == list(struct.unpack_from(f"<{ny}H", stock, m.y.addr))
        with pytest.raises(ValueError, match="только просмотр"):
            fw.set_map(m, {"data": {0: 0}})
        with pytest.raises(ValueError, match="только просмотр"):
            maps.plan(m, stock, "data", {0: 0})
    assert bytes(fw.data) == stock and not fw.log
    # Retain the identity and descriptors, but lose the exact factory binding.
    fw.data[-1] ^= 1
    changed = fw.map_catalog()
    assert changed.factory_only_missing == sum(m.read_only for m in cat.maps)
    assert not any(m.read_only for m in changed.maps)
    assert changed.find(native.id) is not None
    with pytest.raises(ValueError, match="эталоном"):
        views[0].grid(fw.data)


def test_cli_factory_st10_map_read_and_force_refusal(tmp_path, capsys):
    from opencalib.cli import main

    path = Path(C166_DIR) / "I428RF09.bin"
    if not path.exists():
        pytest.skip("нет заводского образа I428RF09")
    assert main(["map", str(path), "0x716F8"]) == 0
    assert "только просмотр" in capsys.readouterr().out
    output = tmp_path / "out.bin"
    output.write_bytes(b"existing output")
    for option, value in (("--set", "0,0=1"), ("--set-x", "0=1"), ("--set-y", "0=1")):
        assert main(["map", str(path), "0x716F8", option, value,
                     "--force", "-o", str(output)]) == 1
        assert output.read_bytes() == b"existing output"


def test_st10_factory_digest_does_not_replace_descriptor_or_code_checks():
    from copy import deepcopy

    path = Path(C166_DIR) / "I428RF09.bin"
    if not path.exists():
        pytest.skip("нет заводского образа I428RF09")
    stock = path.read_bytes()
    record = next(m for m in maps.catalog("I428RF09")["factory_maps"] if m["kind"] == "2D")
    damaged = dict(record, data=record["data"] + 2)
    with pytest.raises(ValueError, match="дескриптор"):
        maps.Map(damaged).grid(stock)
    damaged = deepcopy(record)
    damaged["desc"] += 2
    damaged["caller_descriptors"][0] += 2
    with pytest.raises(ValueError, match="дескриптор"):
        maps.Map(damaged).grid(stock)
    alias = next(m for m in maps.catalog("I428RF09")["factory_maps"] if len(set(m["caller_helpers"])) == 2)
    damaged = deepcopy(alias)
    damaged["caller_helpers"][1] = damaged["caller_helpers"][0]
    with pytest.raises(ValueError, match="интерполятор"):
        maps.Map(damaged).read(stock)
    damaged = deepcopy(record)
    damaged["code_guards"][0]["sha256"] = "0" * 64
    with pytest.raises(ValueError, match="код потребителя"):
        maps.Map(damaged).read(stock)


@pytest.mark.parametrize("meta", ({"sw": "OTHER"}, {"image_sha256": ""}, {"image_sha256": None}))
def test_st10_factory_views_require_own_catalogue_identity(monkeypatch, meta):
    raw = maps.catalog("I428RF09")
    damaged = {**raw, "_meta": {**raw["_meta"], **meta}}
    monkeypatch.setattr(maps, "catalog", lambda sw: damaged)
    with pytest.raises(ValueError, match="контракта каталога"):
        maps.load("I428RF09", raw["_meta"]["image_sha256"])
