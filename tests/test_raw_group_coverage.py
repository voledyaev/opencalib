"""Unavailable raw fields must be visible, never skipped or read from the tail."""
from pathlib import Path

import pytest

from opencalib import core, cli
from _images import DIR


@pytest.fixture
def firmware(monkeypatch):
    monkeypatch.setattr(core.markup, 'identify', lambda data: ['SYNTH'])
    monkeypatch.setattr(core.markup, 'get', lambda sw: {'raw': {
        'test': {'title': 'test', 'addr': [-1, 1, 4]}}})
    return core.Firmware(bytes([9, 10, 11, 12]))


def test_raw_group_reports_all_declared_addresses(firmware):
    group = firmware.raw_groups()['test']
    assert group['values'] == [(1, 10)]
    assert group['unavailable'] == [-1, 4]


def test_cli_incomplete_raw_group_is_explicit_failure(firmware, monkeypatch, capsys):
    monkeypatch.setattr(cli.core.Firmware, 'load', lambda path: firmware)
    assert cli.main(['raw', 'ignored.bin']) == 2
    text = capsys.readouterr().out
    assert '0x00001=0A' in text
    assert 'НЕДОСТУПНО: -0x1, 0x4' in text and 'вне образа' in text
    assert not firmware.log and bytes(firmware.data) == bytes([9, 10, 11, 12])


def test_b1c02_missing_raw_fields_remain_in_inventory():
    path = Path(DIR) / 'stock_public_797/B1C02Q05.bin'
    if not path.exists():
        pytest.skip('нет заводского образа B1C02Q05')
    firmware = core.Firmware.load(str(path))
    assert firmware.sw_id == 'B1C02Q05'
    groups = firmware.raw_groups()
    assert sum(len(g['unavailable']) for g in groups.values()) == 7
    assert sum(len(g['values']) for g in groups.values()) == 0
    assert groups['pressure']['unavailable'] == [-1]
