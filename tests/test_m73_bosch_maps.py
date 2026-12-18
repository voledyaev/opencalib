"""Exact factory read-only views cannot imply M73 Bosch edit/save support."""
from __future__ import annotations

import hashlib
import json
import math
from pathlib import Path
import shutil
import struct
import sys

import pytest

from opencalib import checksum, cli, core, maps
from _images import C166_DIR

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import build_m73_bosch_maps as builder  # noqa: E402


@pytest.fixture(params=('I373DB04', 'A308DA01'))
def factory(request):
    sw = request.param
    path = Path(C166_DIR) / (sw + '.bin')
    if not path.exists():
        pytest.skip('нет заводского образа ' + sw)
    return sw, path, path.read_bytes()


def test_factory_records_have_bound_readonly_types_and_lookahead():
    for sw, spec in builder.PROFILES.items():
        raw = json.loads((ROOT / 'data/maps' / (sw + '.json')).read_text())
        assert raw['_meta']['factory_only'] and raw['_meta']['read_only']
        assert raw['_meta']['count_1d'] == sum(m['kind'] == '1D' for m in raw['maps'])
        assert raw['_meta']['count_2d'] == sum(m['kind'] == '2D' for m in raw['maps'])
        assert len({m['data'] for m in raw['maps']}) == len(raw['maps'])
        for record in raw['maps']:
            assert record['read_only'] is True and record['factory_only'] is True
            assert record['expected_image_sha256'] == spec['image']
            assert record['descriptor_format'] == 'bosch_indexed_readonly'
            assert record['dtype'] == 'u16' and record['unit'] == ''
            assert record['trust'] == 'checked' and record['purpose_trust'] == 'unknown'
            expected_cells = math.prod(record['shape'])
            assert len(record['stock']) == expected_cells
            assert record['consumer_read_guard']['size'] == len(record['stock']) * 2 + record['unconditional_lookahead_bytes']


def test_builder_reproduces_catalogue_and_reads_typed_axes(factory):
    sw, _, data = factory
    generated = builder.build(sw, C166_DIR)
    expected = json.loads((ROOT / 'data/maps' / (sw + '.json')).read_text())
    assert generated == expected
    assert hashlib.sha256(data).hexdigest() == generated['_meta']['image_sha256']
    fw = core.Firmware(data)
    cat = fw.map_catalog()
    assert cat.sw_id == sw and len(cat.maps) == len(expected['maps'])
    for m, raw in zip(cat.maps, expected['maps']):
        assert m.read_only and m.read(data) == raw['stock'] == m.stock
        assert m.expected_image_sha256 == generated['_meta']['image_sha256']
        assert m.problems(data, cat.dpp) == ['только просмотр: запись таблиц М73 Bosch не поддержана']
        for name in ('x', 'y'):
            axis = m.axis(name)
            if axis is None:
                continue
            assert axis.dtype == 'u16' and axis.signed and axis.unit == ''
            assert axis.read(data) == axis.stock
            assert all(a < b for a, b in zip(axis.stock, axis.stock[1:]))
        if m is cat.maps[0] and sw == 'I373DB04':
            assert raw['x']['stock'][0] == 60416
            assert m.x.stock[:5] == [-5120, -3840, -2560, -1280, 0]
        if m.kind == '2D':
            assert raw['native_axis_order'] == {'x': 'native_y', 'y': 'native_x'}
            if m is cat.maps[1]:
                assert m.x.stock == [800, 1440, 2080, 2720, 3360, 4000, 4640, 5280]
                assert m.y.stock == [1540, 1860, 2260, 2820, 3700, 4820, 6180, 8000]
            assert m.grid(data)[1][2] == struct.unpack_from('<H', data, m.data + 2 * (m.cols + 2))[0]


def test_all_edit_paths_and_save_refuse_without_changes(factory, tmp_path, capsys):
    sw, path, data = factory
    fw = core.Firmware(data)
    tables = fw.map_catalog().maps
    rectangular = next(m for m in tables if m.kind == "2D" and m.shape[0] != m.shape[1])
    for m in [*tables[:2], rectangular]:
        before, log = bytes(fw.data), list(fw.log)
        assert cli.main(['map', str(path), m.id]) == 0
        assert 'только просмотр' in capsys.readouterr().out
        with pytest.raises(ValueError, match='только просмотр'):
            maps.plan(m, data, 'data', {0: m.stock[0] ^ 1}, {0: m.stock[0]})
        with pytest.raises(ValueError, match='только просмотр'):
            maps.plan(m, data, 'x', {0: m.x.stock[0] - 1}, None)
        with pytest.raises(ValueError, match='только просмотр'):
            fw.set_map(m, {'data': {0: m.stock[0] ^ 1}})
        assert bytes(fw.data) == before and fw.log == log
        destination = tmp_path / (m.kind + '.bin')
        destination.write_bytes(b'previous-complete-output')
        assert cli.main(['map', str(path), m.id, '--set', '0=1', '--force', '-o', str(destination)]) == 1
        assert 'только просмотр' in capsys.readouterr().out
        with pytest.raises(checksum.UnsupportedECU, match='только проверка'):
            fw.save(str(destination))
        assert bytes(fw.data) == before and fw.log == log
        assert destination.read_bytes() == b'previous-complete-output'
        assert not list(tmp_path.glob('.opencalib-*'))
    assert sw == fw.sw_id


def test_factory_sha_and_consumer_guards_reject_changed_input(factory):
    sw, _, data = factory
    cat = maps.load(sw)
    raw = json.loads((ROOT / 'data/maps' / (sw + '.json')).read_text())
    for m, record in zip(cat.maps, raw['maps']):
        for address in (m.desc, m.data, m.x.addr, record['consumer_read_guard']['addr'] + record['consumer_read_guard']['size'] - 1,
                        record['code_guards'][0]['addr']):
            changed = bytearray(data)
            changed[address] ^= 1
            problems = m.problems(changed, cat.dpp)
            assert any('заводским эталоном' in p for p in problems)
            assert any('контракт таблицы' in p for p in problems)
            with pytest.raises(ValueError, match='заводским эталоном'):
                m.read(changed)
        # An unrelated application byte must fail the full-image guard too.
        changed = bytearray(data)
        changed[0x78000] ^= 1
        assert any('заводским эталоном' in p for p in m.problems(changed, cat.dpp))
        with pytest.raises(ValueError, match='заводским эталоном'):
            m.read(changed)


def test_modified_factory_cannot_be_shown_as_bound_tables(factory, tmp_path, capsys):
    _, _, data = factory
    changed = bytearray(data)
    changed[0x78000] ^= 1
    path = tmp_path / 'modified.bin'
    path.write_bytes(changed)
    assert cli.main(['maps', str(path)]) == 1
    assert 'Просмотр таблиц закрыт' in capsys.readouterr().out


@pytest.mark.parametrize('artifact', ('manifest.json', 'I373DB03.bin.txt'))
def test_builder_rejects_changed_native_source(factory, tmp_path, artifact):
    sw, _, _ = factory
    evidence = tmp_path / 'evidence'
    shutil.copytree(builder.EVIDENCE, evidence)
    with (evidence / artifact).open('ab') as stream:
        stream.write(b'\n')
    with pytest.raises(ValueError, match='native (manifest|inventory) SHA differs'):
        builder.build(sw, C166_DIR, evidence)



def test_builder_does_not_transfer_to_other_crc_profile():
    with pytest.raises(ValueError, match='unmeasured software'):
        builder.build('I373ZZ99')


def test_all_30_factory_snapshots_select_26_canonical_readonly_catalogues():
    manifest = builder.load_manifest()
    catalogues = {sw: json.loads((ROOT / 'data/maps' / (sw + '.json')).read_text())
                  for sw in manifest['canonical_variants']}
    assert len(catalogues) == 26
    assert sum(1 + len(raw.get('_variants', {})) for raw in catalogues.values()) == 30
    assert sum(len(raw['maps']) + sum(len(v['maps']) for v in raw.get('_variants', {}).values())
               for raw in catalogues.values()) == 5299
    for source in manifest['profiles']:
        path = Path(C166_DIR) / source['file']
        if not path.exists():
            pytest.skip('нет заводского образа ' + source['file'])
        data = path.read_bytes()
        fw = core.Firmware(data)
        assert fw.sw_id == source['software']
        cat = fw.map_catalog()
        assert cat.meta['image_sha256'] == source['sha256']
        assert cat.meta['read_only'] is True and cat.meta['factory_only'] is True
        assert len(cat.maps) == cat.meta['count_1d'] + cat.meta['count_2d']
        for m, measured in zip(cat.maps, source['maps']):
            assert m.read_only and m.expected_image_sha256 == source['sha256']
            assert m.read(data) == measured['values']
            native_axes = measured['axes'] if m.kind == '1D' else measured['axes'][::-1]
            for axis, native in zip([m.x] if m.y is None else [m.x, m.y], native_axes):
                assert axis.addr == native['values'] == native['descriptor'] + native['inline_offset']
                assert axis.read(data) == native['signed16']
                assert data[axis.addr:axis.addr + axis.n * 2] == data[native['mirror_values']:native['mirror_values'] + axis.n * 2]
            with pytest.raises(ValueError, match='только просмотр'):
                maps.plan(m, data, 'data', {0: m.stock[0] ^ 1}, None)


def test_real_variant_mixed_case_identity_and_unknown_hash_refuse(tmp_path):
    # A3028's second snapshot has a different full helper/layout group under
    # the same canonical software. Picking the default would show wrong cells.
    manifest = builder.load_manifest()
    source = next(p for p in manifest['profiles'] if p['file'] == 'A3028RA01_v2.bin')
    path = Path(C166_DIR) / source['file']
    if not path.exists():
        pytest.skip('нет заводского образа ' + source['file'])
    data = path.read_bytes()
    selected = maps.load(source['software'].lower(), source['sha256'])
    assert selected.meta['image_sha256'] == source['sha256']
    default = maps.load(source['software'])
    assert default.meta['image_sha256'] != source['sha256']
    with pytest.raises(ValueError, match='заводским эталоном'):
        default.maps[0].read(data)
    changed = bytearray(data)
    changed[0x78000] ^= 1
    fw = core.Firmware(changed)
    assert fw.sw_id == source['software']
    before, log = bytes(fw.data), list(fw.log)
    for m in fw.map_catalog().maps:
        with pytest.raises(ValueError, match='заводским эталоном'):
            m.read(fw.data)
        with pytest.raises(ValueError, match='только просмотр'):
            fw.set_map(m, {'data': {0: 1}})
    output = tmp_path / 'variant.bin'
    output.write_bytes(b'previous-complete-output')
    with pytest.raises(checksum.UnsupportedECU, match='только проверка'):
        fw.save(str(output))
    assert bytes(fw.data) == before and fw.log == log
    assert output.read_bytes() == b'previous-complete-output'


def test_all_reported_caller_aliases_resolve_to_the_displayed_axes_and_cells():
    for source in builder.load_manifest()['profiles']:
        path = Path(C166_DIR) / source['file']
        if not path.exists():
            pytest.skip('нет заводского образа ' + source['file'])
        data = path.read_bytes()
        catalog = maps.load(source['software'], hashlib.sha256(data).hexdigest())
        for m in catalog.maps:
            assert m.read(data) == m.stock
            assert len(m.callers) == len(m.caller_descriptors) > 0
            assert len(set(m.callers)) == len(m.callers)
            for caller, descriptor in zip(m.callers, m.caller_descriptors):
                at = int(caller, 16)
                assert data[at:at+2] == b'\xe6\xf8' and data[at+4] == 0xda
                assert data[at+5] << 16 | int.from_bytes(data[at+6:at+8], 'little') == source['dispatch']
                idx = struct.unpack_from('<H', data, at+2)[0]
                slot = source['base'] + 4*idx
                assert struct.unpack_from('<I', data, slot)[0] == descriptor
                mode = struct.unpack_from('<H', data, descriptor+6)[0]
                n = struct.unpack_from('<H', data, descriptor+14)[0]
                if mode == 1:
                    assert m.shape == (n,)
                    addr = struct.unpack_from('<I', data, descriptor+26)[0]
                    axes = [(m.x,18)]
                else:
                    assert mode == 2 and m.shape == (struct.unpack_from('<H',data,descriptor+16)[0], n)
                    addr = struct.unpack_from('<I', data, descriptor+36)[0]
                    axes = [(m.y,20),(m.x,24)]
                assert addr == m.data
                for axis, offset in axes:
                    desc = struct.unpack_from('<I',data,descriptor+offset)[0]
                    assert axis.addr == desc + struct.unpack_from('<H',data,desc+6)[0]
                    assert axis.stock == list(struct.unpack_from(f'<{axis.n}h',data,axis.addr))


def test_incomplete_alias_evidence_never_publishes_part_of_a_group(factory, tmp_path):
    from bosch_table_inventory import confirmed

    sw, path, data = factory
    source = next(p for p in builder.load_manifest()['profiles'] if p['file'] == path.name)
    original = ROOT / 'data/re/m73_bosch_catalog' / (path.name + '.json')
    report = json.loads(original.read_bytes())
    groups = confirmed(source, data, original.parent, False)
    aliased = next(g for g in groups if len(g) > 1)
    caller = aliased[-1]['caller']['addr']
    report['bindings'] = [row for row in report['bindings'] if row[0] != caller]
    expected = tmp_path / original.name
    expected.write_text(json.dumps(report))
    with pytest.raises(ValueError, match='missing or mismatched'):
        confirmed(source, data, tmp_path, False)
    report['blocked'][str(caller)] = 'synthetic failed caller'
    expected.write_text(json.dumps(report))
    assert [g[0]['data'] for g in confirmed(source, data, tmp_path, False)] == [
        g[0]['data'] for g in groups if g[0]['data'] != aliased[0]['data']]


@pytest.mark.parametrize("field", ["data", "axis", "shape", "stock", "caller"])
def test_shifted_bosch_catalogue_field_fails_read(factory, field):
    sw, _, data = factory
    record = json.loads((ROOT / 'data/maps' / (sw + '.json')).read_text())['maps'][1]
    if field == "data":
        record["data"] += 2
    elif field == "axis":
        record["x"]["addr"] += 2
    elif field == "shape":
        record["shape"][0] += 1
    elif field == "stock":
        record["stock"][0] ^= 1
    else:
        record["callers"][0] = "0x0"
    with pytest.raises(ValueError, match="дескриптор"):
        maps.Map(record).read(data)


@pytest.mark.parametrize("shape", [[], [8], [8, 8, 8], [True, 8], ["8", 8]])
def test_malformed_bosch_dimensions_fail_before_offset_arithmetic(factory, shape):
    sw, _, data = factory
    record = json.loads((ROOT / 'data/maps' / (sw + '.json')).read_text())['maps'][1]
    record["shape"] = shape
    with pytest.raises(ValueError, match="размерность"):
        maps.Map(record).read(data)
