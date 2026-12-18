"""Own 797 2D composition guards must reject stale code before mutation."""
import hashlib
import json
from pathlib import Path
import runpy

import pytest

from opencalib import checksum_b120, core, maps
from _images import DIR

ROOT = Path(__file__).resolve().parents[1]
PROOF = ROOT / 'data/re/797_maps_2d/layout_manifest.json'
LAYOUTS = {p['software']: p for p in json.loads(PROOF.read_text())['profiles']}


@pytest.fixture(params=sorted(checksum_b120.PROFILES))
def firmware(request):
    path = Path(DIR) / 'stock_public_797' / (request.param + '.bin')
    if not path.exists():
        pytest.skip('нет заводского образа ' + request.param)
    return core.Firmware.load(str(path))


def grid(firmware):
    return next(m for m in maps.load(firmware.sw_id).maps if m.kind == '2D')


def test_own_2d_layout_guard_and_reference_integrity(firmware):
    assert set(LAYOUTS) == set(checksum_b120.PROFILES)
    row = LAYOUTS[firmware.sw_id]
    m = grid(firmware)
    assert hashlib.sha256(firmware.data).hexdigest() == row['source_sha256']
    assert m.data == row['values'] and m.shape == (12, 16)
    assert m.desc == row['row_count_address'] and m.x.addr == row['row_axis'] and m.y.addr == row['column_axis']
    assert m.interp == f"FUN_{row['lookup_helper']:06x}"
    assert m.callers == [hex(row['axis_writer']), hex(row['consumer'])]
    assert m.code_guards == [{'addr': 0, 'size': 0xB0000, 'sha256': row['code_guard']['sha256']}]
    assert not firmware.map_problems(m)
    assert m.read(firmware.data) == m.stock
    assert m.x.read(firmware.data) == row['row_axis_values'] and m.y.read(firmware.data) == row['column_axis_values']
    assert m.purpose_trust == 'unknown' and maps.needs_confirm(m)
    meta = maps.catalog(firmware.sw_id)['_meta']
    assert meta['count_2d'] == 1 and not meta['complete']
    assert meta['reference_checksum_matches'] is firmware.verify_checksum()
    assert meta['reference_checksum_matches'] is row['reference_checksum_matches']


@pytest.mark.parametrize('target', ['writer_pointer', 'consumer_pointer', 'axis_helper_tail', 'lookup_helper_tail'])
def test_own_2d_code_binding_blocks_before_mutation(firmware, target):
    row = LAYOUTS[firmware.sw_id]
    addresses = dict(writer_pointer=row['axis_writer'] + 2, consumer_pointer=row['consumer'] + 22,
                     axis_helper_tail=row['axis_helper_end'] - 1, lookup_helper_tail=row['lookup_helper_end'] - 1)
    m = grid(firmware)
    firmware.data[addresses[target]] ^= 1
    before, log = bytes(firmware.data), list(firmware.log)
    assert any('код потребителя' in p for p in firmware.map_problems(m))
    with pytest.raises(ValueError, match='код потребителя'):
        firmware.set_map(m, {'data': {0: m.stock[0] ^ 1}})
    assert bytes(firmware.data) == before and firmware.log == log


def test_own_2d_edit_axes_save_reopen_checksum(firmware, tmp_path):
    original = bytes(firmware.data)
    m = grid(firmware)
    new = m.stock[0] ^ 1
    firmware.set_map(m, {'data': {0: new}, 'x': {11: m.x.stock[11] + 1}, 'y': {15: m.y.stock[15] + 1}})
    path = tmp_path / (firmware.sw_id + '_2d.bin')
    firmware.save(str(path))
    reopened = core.Firmware.load(str(path))
    assert reopened.sw_id == firmware.sw_id and reopened.verify_checksum()
    assert m.read(reopened.data)[0] == new
    assert m.x.read(reopened.data)[11] == m.x.stock[11] + 1
    assert m.y.read(reopened.data)[15] == m.y.stock[15] + 1
    assert not reopened.map_problems(m)
    assert (Path(DIR) / 'stock_public_797' / (firmware.sw_id + '.bin')).read_bytes() == original


@pytest.mark.parametrize('field', ['source_sha256', 'axis_writer_sha256', 'consumer_sha256', 'axis_helper_sha256',
                                  'lookup_helper_sha256', 'values', 'row_axis', 'group_key', 'native_representative'])
def test_builder_rejects_wrong_own_proof(monkeypatch, field):
    sw = 'B126ER02'
    path = Path(DIR) / 'stock_public_797' / (sw + '.bin')
    if not path.exists():
        pytest.skip('нет заводского образа ' + sw)
    monkeypatch.syspath_prepend(str(ROOT / 'tools'))
    builder = runpy.run_path(str(ROOT / 'tools/build_797_maps.py'))
    manifest = json.loads(PROOF.read_text())
    row = next(p for p in manifest['profiles'] if p['software'] == sw)
    if field.endswith('sha256'):
        row[field] = '0' * 64
    elif field == 'group_key':
        row[field][0] ^= 2
    elif field == 'native_representative':
        row[field] = 'B120EQ16'
    else:
        row[field] += 1
    original_read = Path.read_text
    def read_text(path, *args, **kwargs):
        return json.dumps(manifest) if path == PROOF else original_read(path, *args, **kwargs)
    monkeypatch.setattr(Path, 'read_text', read_text)
    with pytest.raises(ValueError, match='2D native proof'):
        builder['build_catalogue'](sw, path.read_bytes())
