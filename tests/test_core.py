"""Тесты движка на реальных образах.

Образы не лежат в репозитории: это чужие прошивки, и держать их в git
незачем. Тесты, которым они нужны, пропускаются, если файлов нет, --
но те, что проверяют логику на синтетике, идут всегда.
"""

from __future__ import annotations

import os

import pytest

from opencalib import checksum, core, markup
from _images import DONOR, PROD, STOCK


need_stock = pytest.mark.skipif(not os.path.exists(STOCK), reason="нет заводского образа")


# --- база разметки ---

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
    """КС выводится из кода образа; если процедуры нет -- явный отказ.

    На мусоре (не прошивка М74) find_params обязан бросить UnsupportedECU,
    а не вернуть неверные параметры молча. Так же сработает для семейств с
    другой схемой КС (797+): их код не содержит нашу процедуру.
    """
    with pytest.raises(checksum.UnsupportedECU):
        checksum.find_params(bytes(0x90000))


# --- логика правок на синтетике ---

def _fw(size=64):
    return core.Firmware(bytes(range(size)) if size <= 256 else bytes(size))


def test_apply_is_atomic():
    """Одна несовпавшая правка отменяет весь набор."""
    fw = _fw()
    good = core.Edit(0x10, 0x10, 0xAA)
    bad = core.Edit(0x20, 0xFF, 0xBB)  # там на самом деле 0x20
    with pytest.raises(core.ApplyError) as ei:
        fw.apply([good, bad])
    assert len(ei.value.mismatches) == 1
    assert fw.data[0x10] == 0x10, "первая правка не должна была примениться"


def test_apply_counts_only_real_changes():
    fw = _fw()
    same = core.Edit(0x05, 0x05, 0x05)   # значение уже целевое
    real = core.Edit(0x06, 0x06, 0x99)
    assert fw.apply([same, real]) == 1


def test_check_does_not_modify():
    fw = _fw()
    before = bytes(fw.data)
    fw.check([core.Edit(0x01, 0x01, 0xEE)])
    assert bytes(fw.data) == before


# --- контрольная сумма ---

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
    """Пересчёт не зависит от того, что лежит в поле КС сейчас."""
    fw = core.Firmware.load(STOCK)
    hi1, lo1 = fw.fix_checksum()
    for p in fw._csum_params().pos:
        fw.data[p] = 0x00
    hi2, lo2 = fw.fix_checksum()
    assert (hi1, lo1) == (hi2, lo2)


# --- воспроизводимость боевой сборки ---

@need_stock
def test_dk2_matches_production_build():
    """
    Отключение ДК2 из разметки должно дать ровно ту сборку, что стоит в
    машине -- с точностью до VIN и зависящей от него суммы.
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
    """Повторное применение к уже правленому образу должно быть отвергнуто."""
    fw = core.Firmware.load(STOCK)
    edits = fw.plan("dk2")
    fw.apply(edits)
    assert fw.check(edits), "проверка обязана заметить, что сток уже не сток"


# --- дампы, снятые с блока ---

@pytest.mark.skipif(not os.path.exists(DONOR), reason="нет дампа чужого тюна")
def test_block_dump_with_reserved_9b1e_verifies_as_is():
    """
    Сектор 0x0F000 при чтении с блока отдаёт повтор 9b1e. У I444GI04 (как и у
    всех поздних версий) процедура КС этот сектор НЕ суммирует, поэтому дамп с
    блока проходит проверку как есть -- занулять сектор не нужно.

    Это исправляет прежнее заблуждение: расчёт из базы суммировал всю область
    0..0x8FFFE, включая сектор, и ошибочно браковал такой дамп. Донорский дамп
    тюнингованный, но его КС самого тюна валидна -- тюнер её пересчитал.
    """
    fw = core.Firmware.load(DONOR)
    assert bytes(fw.data[0xF000:0xF004]) == bytes.fromhex("9b1e9b1e")
    # предел страницы 0x303 -- 0x2FFF: сектор 0x0F000 вне суммы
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
