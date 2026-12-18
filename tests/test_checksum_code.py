"""ROM checksum derived from firmware code (tools/verify_checksum.py). See
docs/CHECKSUM.md.
"""

from __future__ import annotations

import csv
import os
import struct
import sys

import pytest

from _images import DIR, STOCK

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
import verify_checksum as vc  # noqa: E402

PUBLIC = os.path.join(DIR, "stock_public")
OFFICIAL = os.path.join(PUBLIC, "official_checksums.csv")

# Single-digit typos in the checksum table. The image field matches the computation.
TABLE_TYPOS = {"I444GS10", "I484DK05"}


@pytest.mark.skipif(not os.path.exists(STOCK), reason="нет заводского образа")
def test_stock_routine_and_field_from_code():
    d = open(STOCK, "rb").read()
    routine = vc.find_routine(d)
    assert [p for _, p, _ in routine] == list(range(0x300, 0x323))
    # Page 0x303 ends at 0x2FFF, excluding sector 0x0F000 from the checksum.
    assert [(p, lim) for _, p, lim in routine if lim != 0x3FFF] == [(0x303, 0x2FFF)]
    entry, _, _, field = vc.find_store_and_field(d, routine, vc.dpp_layout(d))
    assert (entry, field) == (0xC0CB32, 0x8A28A)
    # Matches machine code emulation in EmuChecksum.java.
    assert vc.ecu_sum(d, routine) == 0x0368D0BD
    assert struct.unpack_from("<H", d, field)[0] == 0xD0BD


@pytest.mark.skipif(not os.path.exists(OFFICIAL), reason="нет публичных образов")
def test_code_sum_equals_official_table():
    # The public checkout includes the CSV, but firmware is supplied locally.
    # Keep the coverage assertion for any populated reference directory.
    if not any(name.lower().endswith(".bin") for name in os.listdir(PUBLIC)):
        pytest.skip("нет образов М74 для сверки с таблицей КС")
    official = {r["sw_id"]: int(r["checksum"], 16)
                for r in csv.DictReader(open(OFFICIAL, encoding="utf-8"))}
    checked, wrong = 0, []
    for sw, cs in official.items():
        path = os.path.join(PUBLIC, sw + ".bin")
        if not os.path.exists(path):
            continue
        d = open(path, "rb").read()
        routine = vc.find_routine(d)
        assert len(routine) >= 8, sw
        checked += 1
        if vc.ecu_sum(d, routine) & 0xFFFF != cs and sw not in TABLE_TYPOS:
            wrong.append(sw)
    assert checked >= 100
    assert wrong == []
