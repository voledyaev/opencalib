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
    assert (cat["_meta"]["count_2d"], cat["_meta"]["count_1d"]) == (25, 187)
    # Назначение без уровня доверия хуже, чем никакого.
    for m in cat["maps"]:
        if m["name"]:
            assert m["purpose_trust"] != "unknown"


# --- правка карт через движок ---

from opencalib import cli, core, maps  # noqa: E402

needs_stock = pytest.mark.skipif(not os.path.exists(STOCK), reason="нет заводского образа")


@needs_stock
def test_descriptors_match_known_images():
    """
    Дескриптор каждой карты перечитывается из образа и сверяется с каталогом.
    На стоке закрыты ровно три карты FUN_c1fa64 с невозрастающей осью --
    остальное открыто. Если число изменилось, разошёлся каталог или проверка.
    """
    fw = core.Firmware.load(STOCK)
    closed = sorted(m.id for m in fw.map_catalog().maps if fw.map_problems(m))
    assert closed == ["0x86222", "0x86748", "0x88D74"]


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
    with pytest.raises(ValueError):
        fw.set_map(fw.find_map("0x86222"), {"data": {0: 1}})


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
