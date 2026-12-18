"""Каталог карт: data/maps/I444GI04.json обязан описывать заводской образ."""

from __future__ import annotations

import json
import os
import struct

import pytest
from _images import STOCK

CATALOG = os.path.join(os.path.dirname(__file__), "..", "data", "maps", "I444GI04.json")


def _read(d, addr, dtype, n):
    if dtype == "u8":
        return list(d[addr:addr + n])
    return list(struct.unpack_from("<%dH" % n, d, addr))


@pytest.mark.skipif(not os.path.exists(STOCK), reason="нет заводского образа")
def test_catalog_matches_stock():
    """
    Каталог хранит стоковые значения осей и данных. Если они разошлись с
    образом, каталог собран не с того файла или испорчен -- тогда любые
    адреса из него под подозрением.
    """
    cat = json.load(open(CATALOG, encoding="utf-8"))
    d = open(STOCK, "rb").read()
    import hashlib
    assert cat["_meta"]["image_sha256"] == hashlib.sha256(d).hexdigest()
    for m in cat["maps"]:
        n = m["shape"][0] * (m["shape"][1] if m["kind"] == "2D" else 1)
        assert _read(d, m["data"], m["dtype"], n) == m["stock"], hex(m["data"])
        for k in ("x", "y"):
            if k in m:
                a = m[k]
                assert _read(d, a["addr"], a["dtype"], a["n"]) == a["stock"], hex(a["addr"])


def test_catalog_counts():
    cat = json.load(open(CATALOG, encoding="utf-8"))
    assert (cat["_meta"]["count_2d"], cat["_meta"]["count_1d"]) == (25, 184)
    # Назначение без уровня доверия хуже, чем никакого.
    for m in cat["maps"]:
        if m["name"]:
            assert m["purpose_trust"] != "unknown"


# --- правка карт через движок ---

from opencalib import cli, core, maps  # noqa: E402

needs_stock = pytest.mark.skipif(not os.path.exists(STOCK), reason="нет заводского образа")


@needs_stock
def test_temperature_input_needs_all_callers_and_adc_conversion(capsys):
    fw = core.Firmware.load(STOCK)
    cat = fw.map_catalog()
    curves = [m for m in cat.maps if m.coolant_x]
    assert len(curves) == 37 and len({m.x.addr for m in curves}) == 22
    assert sum(len(m.callers) for m in curves) == 54
    assert cat.find("0x89B2D").coolant_x and not cat.find("0x85384").coolant_x
    assert cli.main(["map", STOCK, "0x898CA"]) == 0
    output = capsys.readouterr().out
    assert "Температура ОЖ" in output and "-35" in output and "115" in output
    m = cat.find("0x898CA")
    fw.set_map(m, {"x": {0: 6}})
    assert fw.find_map(m.id).coolant_x and fw.data[m.x.addr] == 6
    # A second caller's descriptor, the ADC transfer curve, or the loading
    # instruction can change independently of the displayed curve.
    for address in (0x81E74, 0x85310, 0x1768E - 2):
        fw.data[address] ^= 1
        assert not fw.find_map(m.id).coolant_x
        fw.data[address] ^= 1


@needs_stock
def test_descriptors_match_known_images():
    """
    Дескриптор каждой карты перечитывается из образа и сверяется с каталогом.
    """
    fw = core.Firmware.load(STOCK)
    closed = sorted(m.id for m in fw.map_catalog().maps if not m.read_only and fw.map_problems(m))
    assert closed == []
    assert fw.map_catalog().find("0x86222") is None


@needs_stock
def test_set_map_writes_and_save_fixes_checksum(tmp_path):
    fw = core.Firmware.load(STOCK)
    m = fw.find_map("0x87226")
    notes = fw.set_map(m, {"data": {0: 180, 17: 170}, "y": {15: 8000}})
    assert len(notes) == 3
    assert m.read(bytes(fw.data))[0] == 180 and m.read(bytes(fw.data))[17] == 170
    assert m.y.read(bytes(fw.data))[15] == 8000
    out = tmp_path / "o.bin"
    fw.save(str(out))
    assert core.Firmware.load(str(out)).verify_checksum()


@needs_stock
def test_set_map_is_atomic():
    """Ось, не прошедшая проверку, не оставляет данные записанными."""
    fw = core.Firmware.load(STOCK)
    before = bytes(fw.data)
    m = fw.find_map("0x87226")
    with pytest.raises(ValueError):
        fw.set_map(m, {"data": {0: 1}, "x": {1: m.x.stock[0]}})
    with pytest.raises(ValueError):
        fw.set_map(m, {"data": {0: 1, 1: 256}})
    with pytest.raises(core.ApplyError):
        fw.set_map(m, {"data": {0: 1}}, expect={"data": {0: m.stock[0] + 1}})
    assert bytes(fw.data) == before


@needs_stock
def test_closed_map_refuses_edit():
    fw = core.Firmware.load(STOCK)
    m = fw.find_map("0x87226")
    fw.data[m.x.addr + 2:m.x.addr + 4] = fw.data[m.x.addr:m.x.addr + 2]
    with pytest.raises(ValueError, match="не возрастает"):
        fw.set_map(m, {"data": {0: 1}})


def test_shared_axes_cover_main_family():
    cat = maps.load("I444GI04")
    m = cat.find("0x87226")
    assert {"0x86FD6", "0x870D6", "0x87326"} <= {o.id for o in m.shared["y"]}


def test_cli_specs():
    cur = list(range(16))
    assert cli._parse_specs(["0,1=9"], cur, [4, 4]) == {1: 9}
    assert cli._parse_specs(["*,3+=2"], cur, [4, 4]) == {3: 5, 7: 9, 11: 13, 15: 17}
    assert cli._parse_specs(["1-2-=1"], cur, [16]) == {1: 0, 2: 1}
    with pytest.raises(ValueError):
        cli._parse_specs(["5,0=1"], cur, [4, 4])


@pytest.mark.parametrize("spec,dims", [("=1", [4]), (",=1", [4, 4]),
                                       (",1=1", [4, 4]), ("1, =1", [4, 4])])
def test_map_edit_requires_explicit_wildcard(spec, dims):
    with pytest.raises(ValueError, match="пропущен индекс"):
        cli._parse_specs([spec], list(range(16)), dims)


@pytest.mark.parametrize("options", [("--stock", "--diff"), ("--stock", "--set-x", "1=4"),
                                     ("--diff", "--set", "0,0=1")])
def test_conflicting_map_modes_preserve_output(tmp_path, options):
    target = tmp_path / "out.bin"
    target.write_bytes(b"previous output")
    assert cli.main(["map", "unused.bin", "0x87226", *options, "-o", str(target)]) == 2
    assert target.read_bytes() == b"previous output"


@needs_stock
def test_factory_grid_uses_factory_axes_after_edit(tmp_path, capsys):
    fw = core.Firmware.load(STOCK)
    m = fw.find_map("0x87226")
    fw.set_map(m, {"x": {0: 181}, "y": {0: 601}})
    image = str(tmp_path / "axes.bin")
    fw.save(image)
    for options, x0, y0 in [(["--stock"], 180, 600), (["--diff"], 181, 601), ([], 181, 601)]:
        assert cli.main(["map", image, m.id, *options]) == 0
        lines = capsys.readouterr().out.splitlines()
        heading = next(i for i, line in enumerate(lines) if line.startswith("строки -- ось X"))
        assert int(lines[heading + 1].split()[0]) == y0
        assert int(lines[heading + 3].split("|")[0]) == x0


def test_name_lookup_requires_one_map():
    catalog = maps.load("I444GI04")
    assert catalog.find("  ") is None
    with pytest.raises(ValueError, match="0x8505E, 0x85152"):
        catalog.find("обороты")
    assert catalog.find("  ВАРИАНТ 2  ").id == "0x85152"
    assert catalog.find("0x8505E").data == 0x8505E


@needs_stock
@pytest.mark.parametrize("key,spec,message", [
    ("обороты", "0=1", "0x8505E, 0x85152"),
    ("0x87226", ",=1", "пропущен индекс"),
])
def test_ambiguous_edit_keeps_file_even_with_force(key, spec, message, tmp_path, capsys):
    output = tmp_path / "out.bin"
    output.write_bytes(b"original")
    assert cli.main(["map", STOCK, key, "--set", spec, "--force", "-o", str(output)]) != 0
    assert message in capsys.readouterr().out
    assert output.read_bytes() == b"original"


@needs_stock
def test_factory_signed_grids_read_only_and_exact_binding(tmp_path):
    from copy import deepcopy
    fw = core.Firmware.load(STOCK)
    stock = bytes(fw.data)
    catalog = fw.map_catalog()
    signed = [m for m in catalog.maps if m.descriptor_format == maps.M74_SIGNED_GRID]
    assert len(catalog.maps) == 220
    assert [m.data for m in signed] == [0x84772, 0x848B6, 0x849FA, 0x84C82]
    assert sum(len(m.callers) for m in signed) == 7
    assert sum(v < 0 for m in signed for v in m.read(stock)) == 73
    writable_spans = []
    for previous in catalog.maps:
        if previous.read_only:
            continue
        writable_spans.append((previous.data, previous.data + previous.size * previous.width))
        for axis in (previous.x, previous.y):
            if axis:
                writable_spans.append((axis.addr, axis.addr + axis.n * axis.width))
    for m in signed:
        assert all(lo >= stop or hi <= start for lo, hi in m.structure_spans()
                   for start, stop in writable_spans)
        assert m.shape == (16, 16) and m.y.unit == "об/мин" and not m.unit
        assert m.read(stock) == m.stock and not m.x.signed and not m.y.signed
        assert all(other.read_only for shared in m.shared.values() for other in shared)
        for part in ("data", "x", "y"):
            with pytest.raises(ValueError, match="только просмотр"):
                fw.set_map(m, {part: {0: 1}})
    target = tmp_path / "out.bin"
    target.write_bytes(b"sentinel")
    assert cli.main(["map", STOCK, signed[0].id, "--force", "--set", "0,0=1", "-o", str(target)]) != 0
    assert target.read_bytes() == b"sentinel"
    for field in ("data", "dtype", "shape", "desc", "caller_descriptors", "stock"):
        row = deepcopy(maps.catalog("I444GI04")["factory_maps"][1])
        if field in ("data", "desc"):
            row[field] += 2
        elif field == "dtype":
            row[field] = "u8"
        elif field == "shape":
            row[field] = []
        else:
            row[field][-1] += 1
        assert maps.Map(row).read_problems(stock)
    fw.data[-1] ^= 1
    assert len(fw.map_catalog().maps) == 209 and fw.map_catalog().factory_only_missing == 11
    mismatched = maps.load("I444GI04", signed[0].expected_image_sha256, data=bytes(fw.data))
    assert mismatched.factory_only_missing == 11 and mismatched.find(signed[0].id) is None
    with pytest.raises(ValueError, match="заводским эталоном"):
        signed[0].read(fw.data)


@needs_stock
def test_auxiliary_grids_require_both_calls_and_have_distinct_signedness():
    fw = core.Firmware.load(STOCK)
    phase = fw.find_map("0x8A3C2")
    warm = fw.find_map("0x8A514")
    assert phase.dtype == "s8" and min(phase.read(fw.data)) == -15
    assert warm.dtype == "u8" and max(warm.read(fw.data)) == 255
    for m in (phase, warm):
        assert m.read_only and m.shape == (8, 8)
        assert len(m.caller_descriptors) == 2 and not m.read_problems(fw.data)
        with pytest.raises(ValueError, match="только просмотр"):
            fw.set_map(m, {"data": {0: 1}})
        m.caller_descriptors = [m.desc, m.desc]
        assert m.read_problems(fw.data)
    fw.data[-1] ^= 1
    assert not fw.map_catalog().find(phase.id) and not fw.map_catalog().find(warm.id)


@needs_stock
def test_consumer_notes_require_matching_aliases_and_program():
    fw = core.Firmware.load(STOCK)
    assert fw.find_map("0x898CA").curve_peer.id == "0x85CE4"
    assert fw.find_map("0x84FEE").x.unit == "об/мин"
    assert fw.find_map("0x8A370").y.unit == "об/мин"
    for key, alias in (("0x85CE4", 0x827BC), ("0x84FEE", 0x81E62), ("0x8A370", 0x81DB4)):
        fw.data[alias] ^= 1
        m = fw.find_map(key)
        assert not m.note and not m.group and not m.curve_peer
        if key == "0x85CE4":
            assert not fw.find_map("0x898CA").curve_peer
        fw.data[alias] ^= 1
    fw.data[0x24116] ^= 1
    assert not any(m.group for m in fw.map_catalog().maps)


@needs_stock
def test_reviewed_calls_reject_changed_aliases_and_forwarding_code():
    fw = core.Firmware.load(STOCK)
    cat = fw.map_catalog()
    assert cat.find("0x89B2D").callers == ["0xC2415C"]
    assert cat.find("0x85FFB").callers == ["0xC2D814"]
    assert cat.find("0x851F7").caller_descriptors == [0x81D66, 0x81D9C, 0x81DAE]
    for addr, key in ((0x81D9C, "0x851F7"), (0x1551E, "0x851F7"),
                      (0x43B18, "0x8A6FA"), (0x829F4, "0x8A6FA")):
        m = cat.find(key)
        fw.data[addr] ^= 1
        before = bytes(fw.data)
        with pytest.raises(ValueError, match="копия дескриптора|код потребителя"):
            fw.set_map(m, {"data": {0: 1}})
        assert before == fw.data
        fw.data[addr] ^= 1


@needs_stock
def test_factory_word_curves_preserve_sign_and_shared_axes(tmp_path):
    fw = core.Firmware.load(STOCK)
    cat = fw.map_catalog()
    curves = [m for m in cat.maps if m.descriptor_format == maps.M74_WORD_CURVE]
    assert [m.id for m in curves] == ["0x86742", "0x86748", "0x88D74", "0x88D80", "0x899DA"]
    assert curves[1].x.read(fw.data) == [-1536, -384, -103, 103, 384, 1536]
    assert curves[2].read(fw.data) == [328, 0, 0, 0, 0, -328]
    assert curves[2].limits == (-32768, 32767) and curves[2].shared["x"] == [curves[3]]
    assert curves[0].shared["x"] == [curves[1]]
    assert len(curves[-1].read(fw.data)) == 70 and not curves[-1].x.signed
    for m in curves:
        assert m.read(fw.data) == m.stock
        assert (m.data, m.data + m.width * m.size) in m.structure_spans()
        with pytest.raises(ValueError, match="только просмотр"):
            fw.set_map(m, {"x": {0: 1}})
        m.caller_descriptors[-1] += 2
        assert m.read_problems(fw.data)
    output = tmp_path / "untouched.bin"
    assert cli.main(["map", STOCK, "0x88D74", "--force", "--set", "0=1", "-o", str(output)]) != 0
    assert not output.exists()
    fw.data[-1] ^= 1
    assert all(fw.map_catalog().find(m.id) is None for m in curves)
