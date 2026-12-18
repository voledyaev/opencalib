"""Identical software IDs can have distinct, exact-factory read-only layouts."""
import copy
import hashlib
import struct

import pytest

from opencalib import core, maps


def snapshot(address, values):
    data = bytearray(144)
    data[:8] = bytes.fromhex('e6f80000da000000')
    struct.pack_into('<I', data, 8, 16)         # indexed descriptor slot
    struct.pack_into('<HH', data, 20, 2, 1)     # descriptor type and mode
    struct.pack_into('<H', data, 30, 2)         # two table words
    struct.pack_into('<I', data, 34, 64)        # axis descriptor
    struct.pack_into('<I', data, 42, address)
    struct.pack_into('<H', data, 70, 38)        # inline axis offset
    struct.pack_into('<H', data, 92, 1)         # last axis index
    struct.pack_into('<2H', data, 102, 0, 20)
    struct.pack_into('<2H', data, address, *values)
    digest = hashlib.sha256(data).hexdigest()
    return bytes(data), {'_meta': {'sw': 'SYNTH', 'factory_only': True, 'read_only': True,
                                  'image_sha256': digest}, 'maps': [{
        'kind': '1D', 'descriptor_format': 'bosch_indexed_readonly',
        'read_only': True, 'expected_image_sha256': digest,
        'code_guards': [{'addr': 0, 'size': len(data), 'sha256': digest}],
        'desc': 16, 'data': address, 'dtype': 'u16', 'shape': [2],
        'native_table_base': 8, 'callers': ['0x0'], 'caller_descriptors': [16],
        'x': {'addr': 102, 'n': 2, 'dtype': 'u16', 'signed': True, 'stock': [0, 20]},
        'stock': values}]}


@pytest.fixture
def catalogs(monkeypatch):
    first, base = snapshot(132, [10, 11])
    second, variant = snapshot(136, [12, 13])
    digest = hashlib.sha256(second).hexdigest()
    base['_variants'] = {digest: variant}
    monkeypatch.setattr(maps, 'catalog', lambda sw: base)
    return first, second, base, digest


def test_exact_hash_selects_variant_without_mutating_default(catalogs):
    first, second, base, digest = catalogs
    before = copy.deepcopy(base)
    alternate = maps.load('SYNTH', digest)
    assert alternate.maps[0].read(second) == [12, 13]
    default = maps.load('SYNTH')
    assert default.maps[0].read(first) == [10, 11]
    assert base == before


def test_unknown_hash_does_not_pick_a_supported_variant(catalogs):
    _, _, _, _ = catalogs
    unknown = b'ef'
    selected = maps.load('SYNTH', hashlib.sha256(unknown).hexdigest())
    with pytest.raises(ValueError, match='заводским эталоном'):
        selected.maps[0].read(unknown)


def test_core_uses_current_image_hash(catalogs, monkeypatch):
    first, second, _, _ = catalogs
    monkeypatch.setattr(core.markup, 'identify', lambda data: ['SYNTH'])
    assert core.Firmware(second).map_catalog().maps[0].data == 136
    assert core.Firmware(first).map_catalog().maps[0].data == 132


def test_variant_cannot_enable_editable_or_foreign_contract(catalogs):
    _, _, base, digest = catalogs
    base['_variants'][digest]['_meta']['read_only'] = False
    with pytest.raises(ValueError, match='read-only'):
        maps.load('SYNTH', digest)


@pytest.mark.parametrize('field,value', [('read_only', False),
                                      ('descriptor_format', 'm74_near'),
                                      ('expected_image_sha256', '0' * 64)])
def test_readonly_metadata_cannot_hide_an_editable_child(catalogs, field, value):
    _, _, base, digest = catalogs
    base['_variants'][digest]['maps'][0][field] = value
    with pytest.raises(ValueError, match='таблица варианта'):
        maps.load('SYNTH', digest)

def test_default_reference_checks_every_child_policy(catalogs):
    first, _, base, _ = catalogs
    base["maps"][0]["read_only"] = False
    with pytest.raises(ValueError, match="read-only контракт"):
        maps.load("SYNTH", hashlib.sha256(first).hexdigest())
