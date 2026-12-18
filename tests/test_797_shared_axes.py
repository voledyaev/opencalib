"""Factory-only viewing and rejection of inconsistent 797 sibling metadata."""
import copy
import json
from pathlib import Path

import pytest

from opencalib import cli, core, grid797, maps
from _images import DIR

ROOT = Path(__file__).resolve().parents[1]
ENTRIES = json.loads((ROOT / "data/re/797_maps_2d/shared_axes.json").read_bytes())


@pytest.mark.parametrize("entry", ENTRIES, ids=[r["software"] for r in ENTRIES])
def test_sibling_uses_factory_bytes_and_shared_axes(entry):
    sw = entry["software"]
    path = Path(DIR) / "stock_public_797" / (sw + ".bin")
    if not path.exists():
        pytest.skip("нет заводского образа " + sw)
    fw = core.Firmware.load(str(path))
    original = bytes(fw.data)
    cat = fw.map_catalog()
    m = next(m for m in cat.maps if m.descriptor_format == grid797.FORMAT)
    baseline = next(m for m in cat.maps if m.descriptor_format == "separate_u8_2d")
    assert m.read_only and m.expected_image_sha256 == fw.sha256() == entry["image_sha256"]
    assert m.data == entry["values"] == baseline.data - 192
    assert m.shape == (12, 16) and m.x.addr == baseline.x.addr and m.y.addr == baseline.y.addr
    assert baseline in m.shared["x"] and baseline in m.shared["y"]
    assert m.x.read(original) == m.x.stock == baseline.x.stock
    assert m.y.read(original) == m.y.stock == baseline.y.stock
    assert m.read(original) == m.stock == list(original[m.data:m.data + 192])
    assert m.grid(original)[-1] == list(original[m.data + 176:m.data + 192])
    for part in ("data", "x", "y"):
        with pytest.raises(ValueError, match="только просмотр"):
            fw.set_map(m, {part: {0: 0}})
    assert fw.data == original and not fw.log
    fw.data[-1] ^= 1
    changed = fw.map_catalog()
    assert not changed.find(m.id)
    main = changed.find(baseline.id)
    assert all(m.id in [owner.id for owner in main.shared[axis]] for axis in ("x", "y"))
    with pytest.raises(ValueError, match="эталоном 797"):
        m.read(fw.data)


def test_shifted_fields_and_cli_refusal(tmp_path, capsys):
    sw = "B120EQ16"
    path = Path(DIR) / "stock_public_797" / (sw + ".bin")
    if not path.exists():
        pytest.skip("нет заводского образа " + sw)
    d = path.read_bytes()
    raw, = maps.catalog(sw)["factory_maps"]
    for field in ("data", "desc", "x", "y", "shape", "stock", "callers", "read_only", "code_guards"):
        changed = copy.deepcopy(raw)
        if field in ("data", "desc"):
            changed[field] += 2
        elif field in ("x", "y"):
            changed[field]["addr"] += 1
        elif field == "shape":
            changed[field].reverse()
        elif field == "stock":
            changed[field][-1] ^= 1
        elif field == "callers":
            changed[field][-1] = hex(int(changed[field][-1], 16) + 2)
        elif field == "code_guards":
            changed[field].pop()
        else:
            changed[field] = False
        with pytest.raises(ValueError, match="797"):
            maps.Map(changed).read(d)
    m = maps.Map(raw)
    assert cli.main(["map", str(path), m.id]) == 0
    assert "только просмотр" in capsys.readouterr().out.lower()
    dest = tmp_path / "existing.bin"
    dest.write_bytes(b"keep")
    assert cli.main(["map", str(path), m.id, "--set", "0,0=42", "--force", "-o", str(dest)]) != 0
    assert dest.read_bytes() == b"keep"


def test_native_operand_and_helper_controls():
    sw = "B120EQ16"
    path = Path(DIR) / "stock_public_797" / (sw + ".bin")
    if not path.exists():
        pytest.skip("нет заводского образа " + sw)
    m = maps.Map(maps.catalog(sw)["factory_maps"][0])
    writer, consumer = (int(c, 16) for c in m.callers)
    data = path.read_bytes()
    row, col, values, lookup = grid797.binding(data, writer, consumer)
    assert (row + 1, col + 1, values) == (m.x.addr, m.y.addr, m.data)
    axis = data[writer + 21] << 16 | int.from_bytes(data[writer + 22:writer + 24], "little")
    for address in (writer + 2, writer + 18, writer + 30, consumer + 6, consumer + 16,
                    consumer + 30, consumer + 38, row, col, axis + 129, lookup + 115):
        changed = bytearray(data)
        changed[address] ^= 1
        with pytest.raises(ValueError):
            grid797.binding(changed, writer, consumer)


def test_hidden_axis_owner_after_edit_and_reopen(tmp_path, capsys):
    path = Path(DIR) / "stock_public_797/B120EQ16.bin"
    if not path.exists():
        pytest.skip("нет заводского образа B120EQ16")
    fw = core.Firmware.load(str(path))
    stock = fw.map_catalog()
    sibling = next(m for m in stock.maps if m.descriptor_format == grid797.FORMAT)
    baseline = next(m for m in stock.maps if m.descriptor_format == "separate_u8_2d")
    value = baseline.x.stock[-1] + 1
    fw.set_map(baseline, {"x": {11: value}})
    changed = tmp_path / "axis.bin"
    fw.save(str(changed))
    reopened = core.Firmware.load(str(changed))
    cat = reopened.map_catalog()
    main = cat.find(baseline.id)
    assert reopened.verify_checksum() and main.x.read(reopened.data)[-1] == value
    assert cat.find(sibling.id) is None
    assert all(sibling.id in [owner.id for owner in main.shared[a]] for a in ("x", "y"))
    with pytest.raises(ValueError, match="эталоном 797"):
        next(owner for owner in main.shared["x"] if owner.id == sibling.id).read(reopened.data)
    assert cli.main(["map", str(changed), main.id]) == 0
    warnings = [line for line in capsys.readouterr().out.splitlines() if "общая" in line]
    assert len(warnings) == 2 and all(sibling.id in line for line in warnings)
    assert cli.main(["map", str(changed), main.id, "--set-x", f"11={value + 1}",
                     "--force", "--dry-run"]) == 0
    assert any("изменится" in line and sibling.id in line
               for line in capsys.readouterr().out.splitlines())
    assert cli.main(["map", str(changed), sibling.id]) != 0
    for at in (int(sibling.callers[1], 16) + 22, int(baseline.callers[1], 16) + 22):
        broken = core.Firmware(bytes(reopened.data))
        broken.data[at] ^= 1
        main = broken.map_catalog().find(baseline.id)
        assert all(sibling.id not in [owner.id for owner in main.shared[a]] for a in ("x", "y"))
