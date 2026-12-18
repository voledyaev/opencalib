"""Additional word profiles inherit only the exact compact-u8 byte contract."""
import hashlib
import json
from pathlib import Path
import runpy

import pytest

from opencalib import checksum, core, maps
from _images import DIR

ROOT = Path(__file__).parents[1]
SOFTWARE = ('B120ER16', 'B120ER19', 'B122HR01', 'B126ER02')
COUNTS = dict(zip(SOFTWARE, (65, 65, 65, 68)))


@pytest.fixture(params=SOFTWARE)
def firmware(request):
    path = Path(DIR) / 'stock_public_797' / (request.param + '.bin')
    if not path.exists():
        pytest.skip('нет заводского образа ' + request.param)
    return core.Firmware.load(str(path))


@pytest.fixture
def builder(monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT / 'tools'))
    return runpy.run_path(str(ROOT / 'tools/build_797_maps.py'))


def test_factory_catalogue_is_partial_typed_and_reproducible(firmware, builder):
    sw = firmware.sw_id
    proof = json.loads((ROOT / 'data/re/797_additional' / (sw + '.json')).read_text())
    assert hashlib.sha256(firmware.data).hexdigest() == proof['sha256']
    p = checksum.find_params(firmware.data)
    assert isinstance(p, checksum.BlockParams) and p.software == sw
    assert firmware.verify_checksum()
    raw = builder['build_catalogue'](sw, bytes(firmware.data))
    assert raw == maps.catalog(sw)
    cat = maps.load(sw)
    assert len(cat.maps) == COUNTS[sw] + 1
    assert not raw['_meta']['complete'] and raw['_meta']['count_2d'] == 1
    for m in (m for m in cat.maps if m.kind == '1D'):
        assert m.kind == '1D' and m.descriptor_format == 'compact_u8_1d'
        assert m.trust == 'checked' and m.purpose_trust == 'unknown'
        assert maps.needs_confirm(m)
        assert not firmware.map_problems(m)
        assert m.read(firmware.data) == m.stock
        assert m.x.read(firmware.data) == m.x.stock


@pytest.mark.parametrize('changed_contract', ('header', 'helper_tail', 'caller_pointer'))
def test_changed_own_contract_rejects_atomic_edit(firmware, changed_contract):
    m = maps.load(firmware.sw_id).maps[0]
    helper, caller = m.code_guards[:2]
    addresses = {'header': m.desc,
                 'helper_tail': helper['addr'] + helper['size'] - 1,
                 'caller_pointer': caller['addr'] + 2}
    firmware.data[addresses[changed_contract]] ^= 1
    before = bytes(firmware.data)
    with pytest.raises(ValueError):
        firmware.set_map(m, {'data': {0: (m.stock[0] + 1) % 256}})
    assert bytes(firmware.data) == before and not firmware.log


def test_edit_save_reopen_preserves_own_checksum_profile(firmware, tmp_path):
    sw = firmware.sw_id
    m = maps.load(sw).maps[0]
    old = m.read(firmware.data)[0]
    new = (old + 1) % 256
    firmware.set_map(m, {'data': {0: new}}, {'data': {0: old}})
    output = tmp_path / (sw + '.bin')
    saved = firmware.save(str(output))
    assert saved['checksum'] and '48' in saved['checksum']
    reopened = core.Firmware.load(str(output))
    assert reopened.sw_id == sw and reopened.verify_checksum()
    assert checksum.find_params(reopened.data).software == sw
    assert m.read(reopened.data)[0] == new and not reopened.map_problems(m)


def test_builder_rejects_factory_sha_change(firmware, builder):
    m = maps.load(firmware.sw_id).maps[0]
    firmware.data[m.data] ^= 1
    with pytest.raises(ValueError, match='factory proof belongs to a different image'):
        builder['build_catalogue'](firmware.sw_id, bytes(firmware.data))


def test_full_helper_equality_includes_last_instruction(firmware, builder):
    native = json.loads((ROOT / 'data/re/b120_aux_sets/B120EQ16.json').read_text())['misfire_curve']
    body = bytes.fromhex(native['helper_body_hex'])
    at = builder['HELPERS'][firmware.sw_id]
    assert bytes(firmware.data[at:at + len(body)]) == body
    firmware.data[at + len(body) - 1] ^= 1
    with pytest.raises(ValueError, match='full compact helper body differs'):
        builder['validate_helper'](bytes(firmware.data), at, body, native['helper_body_sha256'])


def test_builder_rejects_other_software_name(firmware, builder):
    wrong = SOFTWARE[(SOFTWARE.index(firmware.sw_id) + 1) % len(SOFTWARE)]
    with pytest.raises(ValueError, match='canonical checksum profile does not match'):
        builder['build_catalogue'](wrong, bytes(firmware.data))
