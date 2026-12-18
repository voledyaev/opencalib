"""Factory-only curves and the live inverse-axis dependency on I428/I429."""
from copy import deepcopy
from pathlib import Path
import struct

import pytest

from _images import C166_DIR
from opencalib import cli, core, maps

SOFTWARE = ("I428RF09", "I429RF02") + tuple(
    p + "303" + suffix for p in "IA" for suffix in ("CD04", "CE05", "CF06"))


def stock_image(sw):
    path = Path(C166_DIR) / (sw + ".bin")
    if not path.exists():
        pytest.skip("нет заводского образа " + sw)
    return path


@pytest.mark.parametrize("sw", SOFTWARE)
def test_factory_curve_descriptor_signed_cells_and_write_refusal(sw):
    fw = core.Firmware.load(str(stock_image(sw)))
    stock = bytes(fw.data)
    cat = fw.map_catalog()
    rows = [m for m in cat.maps if m.kind == "1D" and m.read_only]
    assert len(rows) == (5 if sw.startswith("I4") else 1 if sw.endswith("CF06") else 3)
    assert sum(m.dtype == "s8" for m in rows) == (2 if sw.startswith("I4") else 1)
    for m in rows:
        n = struct.unpack_from("<H", stock, m.desc)[0]
        assert n == m.shape[0] and not m.x.signed
        assert m.read(stock) == m.stock == list(struct.unpack_from(
            f"<{n}{'b' if m.dtype == 's8' else 'B'}", stock, m.data))
        assert not m.diff_stock(stock)
        assert any("только просмотр" in p for p in m.problems(stock, cat.dpp))
        for part in ("data", "x"):
            with pytest.raises(ValueError, match="только просмотр"):
                fw.set_map(m, {part: {0: 0}})
    assert bytes(fw.data) == stock and not fw.log
    # Intact ROM and descriptors, but the selected factory snapshot is gone.
    fw.data[-1] ^= 1
    assert all(fw.map_catalog().find(m.id) is None for m in rows)
    with pytest.raises(ValueError, match="эталоном"):
        rows[0].read(fw.data)


def test_wrong_curve_cell_sign_refused_even_when_stock_has_no_high_bytes():
    fw = core.Firmware.load(str(stock_image("I428RF09")))
    raw = next(m for m in maps.catalog("I428RF09")["factory_maps"] if m["data"] == 0x73eed)
    assert raw["dtype"] == "s8" and set(raw["stock"]) == {0}
    damaged = deepcopy(raw)
    damaged["dtype"] = "u8"
    with pytest.raises(ValueError, match="тип ячеек"):
        maps.Map(damaged).read(fw.data)


@pytest.mark.parametrize("sw", SOFTWARE[:2])
def test_hidden_factory_axis_still_protects_editable_values_after_reopen(sw, tmp_path):
    fw = core.Firmware.load(str(stock_image(sw)))
    writable = fw.find_map("0x74FCC")
    factory = fw.find_map("0x74FF5")
    assert writable.data == factory.x.addr and writable.x.addr == factory.data
    fw.set_map(writable, {"data": {0: 1}})
    assert fw.map_catalog().find(factory.id) is None
    target = tmp_path / "edit.bin"
    fw.save(str(target))
    reopened = core.Firmware.load(str(target))
    assert reopened.verify_checksum() and reopened.map_catalog().find(factory.id) is None
    for image in (fw, reopened):
        before, log = bytes(image.data), list(image.log)
        with pytest.raises(ValueError, match="0x74FF5.*не возрастает"):
            image.set_map(image.find_map(writable.id), {"data": {0: 10}})
        assert bytes(image.data) == before and image.log == log
        assert image.set_map(image.find_map(writable.id), {"data": {0: 2}})


def test_cli_signed_factory_curve_and_guard(tmp_path, capsys):
    path = str(stock_image("I428RF09"))
    assert cli.main(["map", path, "0x72316"]) == 0
    text = capsys.readouterr().out
    assert "s8" in text and "-128" in text and "только просмотр" in text
    out = tmp_path / "result.bin"
    out.write_bytes(b"existing file")
    assert cli.main(["map", path, "0x72316", "--set", "6=-127", "--force", "-o", str(out)]) == 1
    assert out.read_bytes() == b"existing file"


def test_cli_editable_signed_cell_roundtrip_and_bounds(tmp_path, capsys):
    path = stock_image("I428RF09")
    fw = core.Firmware.load(str(path))
    m = fw.find_map("0x70F4A")
    assert m.dtype == "s8" and m.limits == (-128, 127)
    assert m.read(fw.data)[4] == m.stock[4] == -3 and fw.data[m.data + 4] == 0xFD
    assert not m.diff_stock(fw.data)
    out = tmp_path / "edit.bin"
    for value in (128, -129, 253):
        assert cli.main(["map", str(path), m.id, "--set", f"4={value}",
                         "--force", "-o", str(out)]) == 1
        assert "-128..127" in capsys.readouterr().out and not out.exists()
    for value in (-128, -1, 127):
        assert cli.main(["map", str(path), m.id, "--set", f"4={value}",
                         "--force", "-o", str(out)]) == 0
        reopened = core.Firmware.load(str(out))
        assert reopened.verify_checksum() and reopened.data[m.data + 4] == value & 255
        assert m.read(reopened.data)[4] == value and m.diff_stock(reopened.data) == 1
