"""A source byte list cannot authorize adjacent writes at undeclared addresses."""
import pytest

from opencalib import core, params, markup


@pytest.mark.parametrize('formula,addresses', [('raw', [10, 4]), ('raw', [4, 5, 8]),
                                               ('raw', [4, 4]), ('u8', [4, 4]),
                                               ('unexpected', [4, 5]), ('raw', []),
                                               ('u8', [False]), ('raw', [False, 1])])
def test_bad_layout_refuses_before_any_parameter_write(formula, addresses, monkeypatch):
    monkeypatch.setattr(core.markup, 'identify', lambda data: ['SYNTH'])
    monkeypatch.setattr(markup, 'params', lambda sw: {'test': {
        'title': 'test', 'unit': '', 'formula': formula, 'addr': addresses}})
    firmware = core.Firmware(bytes(range(16)))
    before = bytes(firmware.data)
    with pytest.raises(ValueError):
        firmware.set_param('test', [0xBEEF])
    assert bytes(firmware.data) == before and not firmware.log


def test_current_database_keeps_all_212_scalar_definitions():
    count = 0
    for sw, entry in markup.load().items():
        if sw == '_meta':
            continue
        definitions = entry.get('params', {})
        loaded = {p.key: p for p in params.for_ecu(sw)}
        assert set(loaded) == set(definitions)
        for key, meta in definitions.items():
            addresses = meta['addr'] if isinstance(meta['addr'], list) else [meta['addr']]
            covered = [a for slot in loaded[key].slots
                       for a in range(slot.addr, slot.addr + slot.width)]
            assert sorted(covered) == sorted(addresses)
            count += 1
    assert count == 212
