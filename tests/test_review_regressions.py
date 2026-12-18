"""Mutable firmware must not retain stale checksum geometry or guessed identity."""
from pathlib import Path

import pytest

from opencalib import checksum, core
from _images import DIR, STOCK


def stock(path):
    path = Path(path)
    if not path.exists():
        pytest.skip('нет заводского образа ' + path.name)
    return core.Firmware.load(str(path))


@pytest.mark.parametrize('mutation', ('apply', 'public_data'))
def test_checksum_limit_change_cannot_reuse_cached_geometry(mutation):
    firmware = stock(STOCK)
    assert firmware.verify_checksum()  # Populate the formerly stale Params cache.
    # Actual I444GI04 loop: page304, last included byte13FFF=40. The one-byte
    # limit change removes a nonzero byte, so cached/new geometry disagree.
    assert firmware.data[0xcbb4:0xcbb6] == b'\xff\x3f'
    assert firmware.data[0x13fff] == 0x40
    if mutation == 'apply':
        firmware.apply([core.Edit(0xcbb4, 0xff, 0xfe)])
    else:
        firmware.data[0xcbb4] = 0xfe
    firmware.fix_checksum()
    fresh = checksum.find_params(bytes(firmware.data))
    assert checksum.verify(bytes(firmware.data), fresh)
    assert firmware.verify_checksum()


def test_word_canonical_identity_wins_over_earlier_ascii_candidate():
    firmware = stock(Path(DIR) / 'stock_public_797/B120EQ16.bin')
    # This gap is outside the audited word-checksum blocks. The canonical ID,
    # code anchors and block descriptors remain factory bytes and still verify.
    firmware.data[0x8000:0x8008] = b'B120ER16'
    profile = checksum.find_params(bytes(firmware.data))
    assert profile.software == 'B120EQ16'
    assert checksum.verify(bytes(firmware.data), profile)
    assert set(firmware.candidates()) == {'B120ER16', 'B120EQ16'}
    assert firmware.sw_id == 'B120EQ16'
    assert firmware.map_catalog().sw_id == 'B120EQ16'


def test_uncanonical_ambiguous_ids_do_not_select_first_markup():
    firmware = core.Firmware(b'I303CE05\0I444GI04')
    assert set(firmware.candidates()) == {'I303CE05', 'I444GI04'}
    assert firmware.sw_id is None
    assert firmware.map_catalog() is None


def test_legacy_identity_is_refreshed_after_public_data_change():
    firmware = core.Firmware(b'I444GI04')
    assert firmware.sw_id == 'I444GI04'
    firmware.data[:] = b'I303CE05'
    assert firmware.sw_id == 'I303CE05'


@pytest.mark.parametrize('order', (('dk1', 'dk2'), ('dk2', 'dk1')))
def test_conflicting_real_m73_recipes_reject_before_any_write(order):
    firmware = stock(Path(DIR) / 'stock_public_c166/I303CE05.bin')
    edits = firmware.plan(order[0]) + firmware.plan(order[1])
    assert {edit.value for edit in edits if edit.addr == 0x6022c} == {0, 2}
    before = bytes(firmware.data)
    with pytest.raises((ValueError, core.ApplyError)):
        firmware.apply(edits)
    assert bytes(firmware.data) == before and not firmware.log


def test_identical_duplicate_targets_change_only_one_byte():
    firmware = core.Firmware(b'\x00')
    edits = [core.Edit(0, 0, 1, 'first use'), core.Edit(0, 0, 1, 'same target')]
    assert firmware.apply(edits) == 1
    assert bytes(firmware.data) == b'\x01'
    assert len(firmware.log) == 1


def test_unknown_map_part_cannot_modify_y_or_partially_apply_data():
    from opencalib import maps
    firmware = stock(STOCK)
    m = firmware.find_map('0x87226')
    before, log = bytes(firmware.data), list(firmware.log)
    with pytest.raises(ValueError, match='неизвестные части карты'):
        firmware.set_map(m, {'data': {0: m.stock[0] + 1}, 'typo': {15: 7501}})
    assert bytes(firmware.data) == before and firmware.log == log
    with pytest.raises(ValueError, match='неизвестная часть карты'):
        maps.plan(m, before, 'typo', {15: 7501})
    with pytest.raises(ValueError, match='неизвестная ось'):
        m.axis('typo')


@pytest.mark.parametrize('index', [-1, 100000, '0'])
def test_invalid_map_expect_index_rejects_before_mutation(index):
    firmware = stock(STOCK)
    m = firmware.find_map('0x87226')
    before, log = bytes(firmware.data), list(firmware.log)
    with pytest.raises(ValueError, match='индекс ожидания'):
        firmware.set_map(m, {'data': {0: m.stock[0] + 1}},
                         {'data': {index: m.stock[-1]}})
    assert bytes(firmware.data) == before and firmware.log == log
