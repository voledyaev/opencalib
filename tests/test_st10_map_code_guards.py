"""ST10 map edits must retain the measured caller/helper code association."""
import hashlib
from pathlib import Path
import runpy

import pytest

from opencalib import core, maps
from _images import C166_DIR

ROOT = Path(__file__).resolve().parents[1]
SOFTWARE = ("I428RF09", "I429RF02") + tuple(
    p + "303" + suffix for p in "IA" for suffix in ("CD04", "CE05", "CF06"))
CODE_END = 0x60000


def stock(sw):
    path = Path(C166_DIR) / (sw + ".bin")
    if not path.exists():
        pytest.skip("нет заводского образа " + sw)
    return path.read_bytes()


@pytest.mark.parametrize("sw", SOFTWARE)
def test_st10_binding_guard_is_reproducible_and_disjoint_from_editable_ranges(sw, monkeypatch):
    data = stock(sw)
    monkeypatch.syspath_prepend(str(ROOT / "tools"))
    builder = runpy.run_path(str(ROOT / "tools/build_st10_maps.py"))
    assert builder["build"](sw, data) == maps.catalog(sw)
    cat = maps.load(sw)
    for m in cat.maps:
        assert m.purpose_trust == "unknown" and maps.needs_confirm(m)
        assert m.code_guards
        guard = m.code_guards[0]
        assert guard == {"addr": 0, "size": CODE_END,
                         "sha256": hashlib.sha256(data[:CODE_END]).hexdigest()}
        assert guard["addr"] <= int(m.interp[4:], 16) < guard["addr"] + guard["size"]
        assert all(guard["addr"] <= int(caller, 16) < guard["addr"] + guard["size"]
                   for caller in m.callers)
        assert m.data >= CODE_END and m.data + m.size * m.width <= len(data)
        for axis in (m.x, m.y):
            if axis:
                assert axis.addr >= CODE_END and axis.addr + axis.n * axis.width <= len(data)


@pytest.mark.parametrize("changed_binding", ("caller_descriptor", "helper_tail"))
def test_actual_st10_caller_pointer_or_helper_tail_blocks_edit_before_mutation(changed_binding):
    data = stock("I303CE05")
    fw = core.Firmware(data)
    m = fw.find_map("0x64ED0")
    assert m.desc == 0x23956 and m.interp == "FUN_0324fc"
    assert "0x24304" in m.callers and not fw.map_problems(m)
    assert bytes(fw.data[0x24304:0x24308]) == bytes.fromhex("e6fc5639")
    # CFG byte-check: 324FC..325AA has four RETS. 325A8 is its final RETS,
    # beyond the short helper signature accepted when deriving the catalogue.
    assert bytes(fw.data[0x325A8:0x325AA]) == bytes.fromhex("db00")
    address = 0x24306 if changed_binding == "caller_descriptor" else 0x325A9
    fw.data[address] ^= 1
    if changed_binding == "caller_descriptor":
        assert int.from_bytes(fw.data[0x24306:0x24308], "little") == 0x3957
    before, log = bytes(fw.data), list(fw.log)
    assert any("код потребителя" in problem for problem in fw.map_problems(m))
    with pytest.raises(ValueError, match="код потребителя"):
        fw.set_map(m, {"data": {0: m.stock[0] ^ 1}})
    assert bytes(fw.data) == before and fw.log == log


@pytest.mark.parametrize("sw", SOFTWARE)
def test_st10_calibration_axes_and_data_stay_writable_through_save(sw, tmp_path):
    data = stock(sw)
    cat = maps.load(sw)
    for kind in ("1D", "2D"):
        fw = core.Firmware(data)
        m = next(m for m in cat.maps if m.kind == kind and not fw.map_problems(m))
        assert m.x.stock[0] + 1 < m.x.stock[1]
        changes = {"data": {0: m.stock[0] ^ 1}, "x": {0: m.x.stock[0] + 1}}
        if m.y:
            assert m.y.stock[0] + 1 < m.y.stock[1]
            changes["y"] = {0: m.y.stock[0] + 1}
        fw.set_map(m, changes)
        output = tmp_path / (sw + "_" + kind + ".bin")
        fw.save(str(output))
        reopened = core.Firmware.load(str(output))
        assert reopened.verify_checksum()
        assert bytes(reopened.data[:CODE_END]) == data[:CODE_END]
        assert not reopened.map_problems(m)
        assert m.read(reopened.data)[0] == changes["data"][0]
        assert m.x.read(reopened.data)[0] == changes["x"][0]
        if m.y:
            assert m.y.read(reopened.data)[0] == changes["y"][0]
